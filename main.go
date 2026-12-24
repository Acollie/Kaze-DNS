package main

import (
	"context"
	"dns-server/blocklist"
	"dns-server/resolver"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/miekg/dns"
)

const shutdownTimeout = 5 * time.Second

type config struct {
	listen     string
	apiListen  string
	apiToken   string
	upstreams  string
	blocklists string
	refresh    time.Duration
	block      string
	allow      string
	state      string
	hosts      string
	hostsFile  string
	cacheSize  int
	queryLog   int
	groups     string
	logQueries bool
}

// parseConfig reads flags, falling back to KAZE_* environment variables: the
// flag -api-listen is KAZE_API_LISTEN.
func parseConfig(fs *flag.FlagSet, args []string) (config, error) {
	var c config
	fs.StringVar(&c.listen, "listen", ":53", "DNS listen `address` (UDP and TCP)")
	fs.StringVar(&c.apiListen, "api-listen", ":2112", "HTTP API and metrics listen `address`; empty disables it")
	fs.StringVar(&c.apiToken, "api-token", "", "bearer `token` for changing the blocklist and reading the query log over HTTP; without one only loopback clients can")
	fs.StringVar(&c.upstreams, "upstreams", resolver.DnsGoogleServer+","+resolver.DnsCloudFlare, "comma-separated upstream `resolvers`: ip, ip:port, tls://name@ip or https://name/path@ip")
	fs.StringVar(&c.blocklists, "blocklists", blocklist.DefaultSource, "comma-separated blocklist `URLs or files`; empty for none")
	fs.DurationVar(&c.refresh, "refresh", 24*time.Hour, "`interval` between blocklist reloads; 0 loads them once")
	fs.StringVar(&c.block, "block", "", "comma-separated `domains` to block; *.example.com includes subdomains")
	fs.StringVar(&c.allow, "allow", "", "comma-separated `domains` never to block; *.example.com includes subdomains")
	fs.StringVar(&c.state, "state", "", "`file` that keeps blocklist changes made over HTTP; empty loses them on restart")
	fs.StringVar(&c.hosts, "hosts", "", "comma-separated local names, as `name=ip`; repeat a name to give it several addresses")
	fs.StringVar(&c.hostsFile, "hosts-file", "", "hosts `file` with local names")
	fs.IntVar(&c.cacheSize, "cache-size", 10000, "maximum `number` of cached replies; 0 disables the cache")
	fs.IntVar(&c.queryLog, "query-log", 10000, "`number` of recent queries kept in memory for /queries and /stats; 0 keeps none")
	fs.StringVar(&c.groups, "groups", "", "JSON `file` with rules for particular clients")
	fs.BoolVar(&c.logQueries, "log-queries", false, "also write every query with its client and outcome to the log output")

	var envErr error
	fs.VisitAll(func(f *flag.Flag) {
		name := "KAZE_" + strings.ToUpper(strings.ReplaceAll(f.Name, "-", "_"))
		if value, ok := os.LookupEnv(name); ok {
			if err := f.Value.Set(value); err != nil {
				envErr = errors.Join(envErr, fmt.Errorf("invalid %s: %w", name, err))
			}
		}
	})
	if envErr != nil {
		return c, envErr
	}
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() > 0 {
		return c, fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	if len(splitList(c.upstreams)) == 0 {
		return c, errors.New("at least one upstream is required")
	}
	return c, nil
}

func splitList(s string) []string {
	var items []string
	for item := range strings.SplitSeq(s, ",") {
		if item = strings.TrimSpace(item); item != "" {
			items = append(items, item)
		}
	}
	return items
}

func main() {
	c, err := parseConfig(flag.CommandLine, os.Args[1:])
	if err != nil {
		log.Fatal(err)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, c); err != nil {
		log.Fatal(err)
	}
}

// run serves until ctx ends or a server fails.
func run(ctx context.Context, c config) error {
	blocks := blocklist.New()
	for _, domain := range splitList(c.block) {
		if err := blocks.Add(domain); err != nil && !errors.Is(err, blocklist.ErrAlreadyExists) {
			return fmt.Errorf("-block: %w", err)
		}
	}
	for _, domain := range splitList(c.allow) {
		if err := blocks.Allow(domain); err != nil {
			return fmt.Errorf("-allow: %w", err)
		}
	}

	if c.state != "" {
		if err := blocks.UseState(c.state); err != nil {
			return fmt.Errorf("-state: %w", err)
		}
	} else if c.apiListen != "" {
		log.Print("Blocklist changes made over HTTP will be lost on restart; set -state to keep them")
	}
	local, err := loadHosts(c)
	if err != nil {
		return err
	}

	sources := splitList(c.blocklists)
	if c.groups != "" {
		extra, err := loadGroups(c.groups, blocks, sources)
		if err != nil {
			return fmt.Errorf("-groups: %w", err)
		}
		sources = append(sources, extra...)
	}

	handler, err := resolver.New(splitList(c.upstreams), blocks, c.cacheSize, c.queryLog)
	if err != nil {
		return err
	}
	handler.APIToken = c.apiToken
	handler.LogQueries = c.logQueries
	handler.Local = local
	serveDNS := dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
		if err := handler.DNSResolver(w, r); err != nil {
			log.Printf("Failed to resolve: %v", err)
		}
	})

	failed := make(chan error, 3)
	var shutdowns []func(context.Context) error
	for _, network := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: c.listen, Net: network, Handler: serveDNS}
		shutdowns = append(shutdowns, srv.ShutdownContext)
		go func() {
			if err := srv.ListenAndServe(); err != nil {
				failed <- fmt.Errorf("DNS over %s: %w", network, err)
			}
		}()
	}
	if c.apiListen != "" {
		srv := &http.Server{Addr: c.apiListen, Handler: handler.API(), ReadHeaderTimeout: 10 * time.Second}
		shutdowns = append(shutdowns, srv.Shutdown)
		go func() {
			if err := srv.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
				failed <- fmt.Errorf("HTTP API: %w", err)
			}
		}()
	}
	log.Printf("Serving DNS on %s and the HTTP API on %q", c.listen, c.apiListen)

	// Queries are answered while the lists load, which also lets the download
	// work on a machine that uses this server as its own resolver.
	for _, source := range sources {
		go blocks.Refresh(ctx, source, c.refresh)
	}

	select {
	case err = <-failed:
	case <-ctx.Done():
		log.Print("Stopping")
	}
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	for _, shutdown := range shutdowns {
		// Fails for a server that never started, which is already reported.
		_ = shutdown(shutdownCtx)
	}
	return err
}

func loadHosts(c config) (*resolver.LocalHosts, error) {
	local := resolver.NewLocalHosts()
	for _, item := range splitList(c.hosts) {
		name, addr, ok := strings.Cut(item, "=")
		if !ok {
			return nil, fmt.Errorf("-hosts: %q is not name=ip", item)
		}
		if err := local.Add(strings.TrimSpace(name), strings.TrimSpace(addr)); err != nil {
			return nil, fmt.Errorf("-hosts: %w", err)
		}
	}
	if c.hostsFile != "" {
		file, err := os.Open(c.hostsFile)
		if err != nil {
			return nil, fmt.Errorf("-hosts-file: %w", err)
		}
		defer file.Close()
		if err := local.AddFile(file); err != nil {
			return nil, fmt.Errorf("-hosts-file: %s: %w", c.hostsFile, err)
		}
	}
	return local, nil
}

func loadGroups(path string, blocks *blocklist.BlocksCli, shared []string) ([]string, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	extra, err := blocks.UseGroups(file, shared)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return extra, nil
}
