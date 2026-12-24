package main

import (
	"context"
	"flag"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func parse(args ...string) (config, error) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	return parseConfig(fs, args)
}

func Test_parseConfig(t *testing.T) {
	t.Setenv("KAZE_CACHE_SIZE", "5")
	t.Setenv("KAZE_API_LISTEN", "")
	t.Setenv("KAZE_REFRESH", "1h")
	c, err := parse("-refresh", "2h")
	require.NoError(t, err)
	require.Equal(t, 5, c.cacheSize)
	require.Empty(t, c.apiListen)
	require.Equal(t, 2*time.Hour, c.refresh, "a flag beats the environment")
	require.Equal(t, ":53", c.listen)

	_, err = parse("-upstreams", " , ")
	require.Error(t, err)
	_, err = parse("extra")
	require.Error(t, err)
	t.Setenv("KAZE_REFRESH", "daily")
	_, err = parse()
	require.ErrorContains(t, err, "KAZE_REFRESH")
}

func Test_run(t *testing.T) {
	// Reserve a port that is free for both UDP and TCP.
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := l.Addr().String()

	c := config{listen: addr, upstreams: "127.0.0.1:1", block: "ads.example"}
	require.Error(t, run(t.Context(), c), "the port is taken")
	require.NoError(t, l.Close())

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- run(ctx, c) }()
	for _, network := range []string{"udp", "tcp"} {
		client := &dns.Client{Net: network}
		require.Eventually(t, func() bool {
			in, _, err := client.Exchange(new(dns.Msg).SetQuestion("ads.example.", dns.TypeA), addr)
			return err == nil && len(in.Answer) == 1
		}, 5*time.Second, 10*time.Millisecond)
	}
	cancel()
	require.NoError(t, <-done)

	c.block = "not a domain"
	require.Error(t, run(t.Context(), c))
}

func Test_loadHosts(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hosts")
	require.NoError(t, os.WriteFile(path, []byte("192.168.1.11 printer.home\n"), 0o600))
	_, err := loadHosts(config{hosts: "nas.home=192.168.1.10, nas.home = fd00::10", hostsFile: path})
	require.NoError(t, err)

	for _, c := range []config{{hosts: "nas.home"}, {hosts: "nas.home=x"}, {hostsFile: path + "x"}} {
		_, err := loadHosts(c)
		require.Error(t, err)
	}
}
