package resolver

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	encryptedTimeout = 3 * time.Second // for a whole exchange, connecting included
	maxIdleConns     = 8               // per DNS-over-TLS upstream
	maxIdleTime      = 30 * time.Second
	dohMediaType     = "application/dns-message"
)

// upstream is a resolver that queries are forwarded to.
type upstream interface {
	// exchange sends query. network is the client's transport, udp or tcp,
	// which only matters to unencrypted upstreams.
	exchange(query *dns.Msg, network string) (*dns.Msg, error)
	encrypted() bool
	String() string
}

// parseUpstream understands
//
//	9.9.9.9 or 9.9.9.9:53                    unencrypted
//	tls://dns.quad9.net@9.9.9.9              DNS over TLS
//	https://dns.quad9.net/dns-query@9.9.9.9  DNS over HTTPS
//
// The address after @ is where to connect; the host name is what the server's
// certificate must be for. It is required with a host name, because looking the
// name up could need this very server, or tell others in plain text which
// resolver is used. roots are the trusted CAs, or nil for the system's.
func parseUpstream(server string, roots *x509.CertPool) (upstream, error) {
	fail := func(problem string) (upstream, error) {
		return nil, fmt.Errorf("upstream %q: %s", server, problem)
	}
	scheme, rest, ok := strings.Cut(server, "://")
	if !ok {
		addr, ok := addrPort(server, "53")
		if !ok {
			return fail("want an IP address, tls://name@ip or https://name/path@ip")
		}
		return plainUpstream(addr), nil
	}
	if scheme != "tls" && scheme != "https" {
		return fail("the scheme must be tls or https")
	}

	pin := ""
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		rest, pin = rest[:at], rest[at+1:]
	}
	u, err := url.Parse(scheme + "://" + rest)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return fail("not a valid address")
	}
	if pin == "" {
		pin = u.Hostname()
	}
	ip, err := netip.ParseAddr(strings.Trim(pin, "[]"))
	if err != nil {
		return fail("add the IP address to connect to, as in tls://dns.quad9.net@9.9.9.9")
	}
	tlsConfig := &tls.Config{
		ServerName:         u.Hostname(),
		RootCAs:            roots,
		MinVersion:         tls.VersionTLS12,
		ClientSessionCache: tls.NewLRUClientSessionCache(0),
	}

	if scheme == "tls" {
		if u.Path != "" || u.RawQuery != "" {
			return fail("a tls upstream has no path")
		}
		port := u.Port()
		if port == "" {
			port = "853"
		}
		return &dotUpstream{name: server, addr: net.JoinHostPort(ip.String(), port), tls: tlsConfig}, nil
	}

	port := u.Port()
	if port == "" {
		port = "443"
	}
	if u.Path == "" {
		u.Path = "/dns-query"
	}
	dialer := &net.Dialer{Timeout: encryptedTimeout}
	return &dohUpstream{name: server, url: u.String(), client: &http.Client{
		Timeout: encryptedTimeout,
		// A redirect could lead to another host or to plain HTTP.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		// Proxy is unset on purpose: a proxy from the environment would have
		// to be looked up too.
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
			},
			TLSClientConfig:   tlsConfig,
			ForceAttemptHTTP2: true,
			IdleConnTimeout:   90 * time.Second,
			// Notices a connection that died without being closed.
			HTTP2: &http.HTTP2Config{SendPingTimeout: 10 * time.Second, PingTimeout: encryptedTimeout},
		},
	}}, nil
}

// addrPort completes an IP address with a port, unless it has one.
func addrPort(s, port string) (string, bool) {
	if ap, err := netip.ParseAddrPort(s); err == nil {
		return ap.String(), true
	}
	ip, err := netip.ParseAddr(strings.Trim(s, "[]"))
	return net.JoinHostPort(ip.String(), port), err == nil
}

type plainUpstream string

func (u plainUpstream) String() string  { return string(u) }
func (u plainUpstream) encrypted() bool { return false }

// exchange uses the client's transport, so that a client retrying a truncated
// reply over TCP gets the full answer.
func (u plainUpstream) exchange(query *dns.Msg, network string) (*dns.Msg, error) {
	in, _, err := (&dns.Client{Net: network}).Exchange(query, string(u))
	return in, err
}

type dotUpstream struct {
	name string
	addr string
	tls  *tls.Config

	mu   sync.Mutex
	idle []idleConn // most recently used last
}

type idleConn struct {
	*dns.Conn
	since time.Time
}

func (u *dotUpstream) String() string  { return u.name }
func (u *dotUpstream) encrypted() bool { return true }

func (u *dotUpstream) exchange(query *dns.Msg, _ string) (*dns.Msg, error) {
	ctx, cancel := context.WithTimeout(context.Background(), encryptedTimeout)
	defer cancel()

	if conn := u.takeIdle(); conn != nil {
		// Leave time for a new connection in case this one has died.
		if in, err := u.roundTrip(conn, query, time.Now().Add(encryptedTimeout/2)); err == nil {
			return in, nil
		}
		u.closeIdle(0) // the others have probably died too
	}
	raw, err := (&tls.Dialer{Config: u.tls}).DialContext(ctx, "tcp", u.addr)
	if err != nil {
		return nil, err
	}
	deadline, _ := ctx.Deadline()
	return u.roundTrip(&dns.Conn{Conn: raw}, query, deadline)
}

// roundTrip sends query over conn, and then keeps conn for reuse or, after any
// error, closes it, so that a late reply cannot reach another query.
func (u *dotUpstream) roundTrip(conn *dns.Conn, query *dns.Msg, deadline time.Time) (in *dns.Msg, err error) {
	defer func() {
		if err != nil {
			_ = conn.Close()
			return
		}
		u.mu.Lock()
		defer u.mu.Unlock()
		if len(u.idle) >= maxIdleConns {
			_ = conn.Close()
			return
		}
		u.idle = append(u.idle, idleConn{conn, time.Now()})
	}()
	if err := conn.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := conn.WriteMsg(query); err != nil {
		return nil, err
	}
	if in, err = conn.ReadMsg(); err != nil {
		return nil, err
	}
	if in.Id != query.Id {
		return nil, dns.ErrId
	}
	return in, nil
}

func (u *dotUpstream) takeIdle() *dns.Conn {
	u.closeIdle(maxIdleTime)
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.idle) == 0 {
		return nil
	}
	last := len(u.idle) - 1
	conn := u.idle[last].Conn
	u.idle = u.idle[:last]
	return conn
}

// closeIdle closes the connections that have been idle for at least age.
func (u *dotUpstream) closeIdle(age time.Duration) {
	u.mu.Lock()
	defer u.mu.Unlock()
	var keep []idleConn
	for _, conn := range u.idle {
		if time.Since(conn.since) >= age {
			_ = conn.Close()
		} else {
			keep = append(keep, conn)
		}
	}
	u.idle = keep
}

type dohUpstream struct {
	name   string
	url    string
	client *http.Client
}

func (u *dohUpstream) String() string  { return u.name }
func (u *dohUpstream) encrypted() bool { return true }

func (u *dohUpstream) exchange(query *dns.Msg, _ string) (*dns.Msg, error) {
	body, err := query.Pack()
	if err != nil {
		return nil, err
	}
	body[0], body[1] = 0, 0 // the ID, which HTTP makes redundant (RFC 8484)
	req, err := http.NewRequest(http.MethodPost, u.url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", dohMediaType)
	req.Header.Set("Accept", dohMediaType)
	resp, err := u.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %s", resp.Status)
	}
	if got := resp.Header.Get("Content-Type"); got != dohMediaType {
		return nil, fmt.Errorf("unexpected content type %q", got)
	}
	content, err := io.ReadAll(io.LimitReader(resp.Body, dns.MaxMsgSize+1))
	if err != nil {
		return nil, err
	}
	if len(content) > dns.MaxMsgSize {
		return nil, errors.New("reply is too large")
	}
	in := new(dns.Msg)
	if err := in.Unpack(content); err != nil {
		return nil, err
	}
	return in, nil
}
