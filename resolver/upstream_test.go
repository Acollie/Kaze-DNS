package resolver

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// The certificate of httptest is valid for 127.0.0.1 and example.com.
func testCert(t *testing.T) (*tls.Config, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewTLSServer(nil)
	defer srv.Close()
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return &tls.Config{Certificates: srv.TLS.Certificates}, roots
}

// connCounter counts and remembers accepted connections.
type connCounter struct {
	net.Listener
	mu    sync.Mutex
	conns []net.Conn
}

func (l *connCounter) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.mu.Lock()
		l.conns = append(l.conns, conn)
		l.mu.Unlock()
	}
	return conn, err
}

func (l *connCounter) count() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.conns)
}

func startDoT(t *testing.T, handler dns.HandlerFunc) (*connCounter, *x509.CertPool) {
	t.Helper()
	config, roots := testCert(t)
	raw, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	l := &connCounter{Listener: raw}
	started := make(chan struct{})
	srv := &dns.Server{Listener: tls.NewListener(l, config), Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return l, roots
}

// use replaces the handler's upstreams.
func use(t *testing.T, h *Handler, roots *x509.CertPool, servers ...string) {
	t.Helper()
	h.upstreams = nil
	for _, server := range servers {
		u, err := parseUpstream(server, roots)
		require.NoError(t, err)
		h.upstreams = append(h.upstreams, u)
	}
	h.orderUpstreams()
}

func Test_parseUpstream(t *testing.T) {
	for in, want := range map[string]string{
		"1.1.1.1":           "1.1.1.1:53",
		"1.1.1.1:5353":      "1.1.1.1:5353",
		"2606:4700::1111":   "[2606:4700::1111]:53",
		"[2606:4700::1111]": "[2606:4700::1111]:53",
		"[::1]:5353":        "[::1]:5353",
	} {
		u, err := parseUpstream(in, nil)
		require.NoError(t, err)
		require.Equal(t, plainUpstream(want), u)
	}
	for in, want := range map[string][2]string{ // address and certificate name
		"tls://1.1.1.1":                      {"1.1.1.1:853", "1.1.1.1"},
		"tls://dns.quad9.net@9.9.9.9":        {"9.9.9.9:853", "dns.quad9.net"},
		"tls://dns.example:8853@2620:fe::fe": {"[2620:fe::fe]:8853", "dns.example"},
		"tls://[2620:fe::fe]":                {"[2620:fe::fe]:853", "2620:fe::fe"},
		"tls://dns.quad9.net@[2620:fe::fe]":  {"[2620:fe::fe]:853", "dns.quad9.net"},
	} {
		u, err := parseUpstream(in, nil)
		require.NoError(t, err)
		require.Equal(t, want, [2]string{u.(*dotUpstream).addr, u.(*dotUpstream).tls.ServerName})
	}
	for in, want := range map[string]string{
		"https://dns.quad9.net@9.9.9.9":            "https://dns.quad9.net/dns-query",
		"https://dns.nextdns.io/abc123@45.90.28.0": "https://dns.nextdns.io/abc123",
		"https://1.1.1.1/dns-query":                "https://1.1.1.1/dns-query",
	} {
		u, err := parseUpstream(in, nil)
		require.NoError(t, err)
		require.Equal(t, want, u.(*dohUpstream).url)
	}
	for _, in := range []string{
		"", "dns.quad9.net", "tls:1.1.1.1", "http://1.1.1.1/dns-query", "tls://", "tls://@1.1.1.1",
		"tls://dns.quad9.net", "https://dns.quad9.net/dns-query", "tls://1.1.1.1/path", "tls://a@b@1.1.1.1",
	} {
		_, err := parseUpstream(in, nil)
		require.Error(t, err, in)
	}
}

func TestUpstream_DoT(t *testing.T) {
	var count atomic.Int32
	l, roots := startDoT(t, answering(&count, "60 IN A 192.0.2.1"))
	h := newHandler(0)
	use(t, h, roots, "tls://example.com:"+portOf(l)+"@127.0.0.1")
	query := new(dns.Msg).SetQuestion("a.test.", dns.TypeA)

	for range 5 {
		require.Len(t, ask(t, h, query).Answer, 1)
	}
	require.Equal(t, 1, l.count(), "the connection is reused")

	// A server may close idle connections whenever it likes.
	l.mu.Lock()
	_ = l.conns[0].Close()
	l.mu.Unlock()
	require.Len(t, ask(t, h, query).Answer, 1)
	require.Equal(t, 2, l.count())

	var wg sync.WaitGroup
	for range 30 {
		wg.Go(func() {
			w := &recorder{}
			if err := h.DNSResolver(w, query.Copy()); err != nil || len(w.msg.Answer) != 1 {
				t.Error("concurrent query failed", err)
			}
		})
	}
	wg.Wait()
	require.LessOrEqual(t, len(h.upstreams[0].(*dotUpstream).idle), maxIdleConns)
}

func portOf(l net.Listener) string {
	_, port, _ := net.SplitHostPort(l.Addr().String())
	return port
}

func startDoH(t *testing.T, handler http.HandlerFunc) (string, *connCounter, *x509.CertPool) {
	t.Helper()
	srv := httptest.NewUnstartedServer(handler)
	l := &connCounter{Listener: srv.Listener}
	srv.Listener = l
	srv.EnableHTTP2 = true
	srv.StartTLS()
	t.Cleanup(srv.Close)
	roots := x509.NewCertPool()
	roots.AddCert(srv.Certificate())
	return portOf(l), l, roots
}

func TestUpstream_DoH(t *testing.T) {
	port, l, roots := startDoH(t, func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		query := new(dns.Msg)
		if query.Unpack(body) != nil || query.Id != 0 || r.ProtoMajor != 2 || r.Method != "POST" ||
			!strings.HasPrefix(r.Host, "example.com:") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		m := new(dns.Msg).SetReply(query)
		rr, _ := dns.NewRR(query.Question[0].Name + " 60 IN A 192.0.2.1")
		m.Answer = []dns.RR{rr}
		data, _ := m.Pack()
		w.Header().Set("Content-Type", dohMediaType)
		_, _ = w.Write(data)
	})
	h := newHandler(0)
	use(t, h, roots, "https://example.com:"+port+"/dns-query@127.0.0.1")
	for range 5 {
		require.Len(t, ask(t, h, new(dns.Msg).SetQuestion("a.test.", dns.TypeA)).Answer, 1)
	}
	require.Equal(t, 1, l.count(), "the connection is reused")
}

func TestUpstream_DoH_badReplies(t *testing.T) {
	var redirected atomic.Bool
	target := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { redirected.Store(true) }))
	defer target.Close()
	port, _, roots := startDoH(t, func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/redirect":
			http.Redirect(w, r, target.URL, http.StatusTemporaryRedirect)
		case "/html":
			_, _ = w.Write([]byte("<html>"))
		case "/garbage":
			w.Header().Set("Content-Type", dohMediaType)
			_, _ = w.Write([]byte("x"))
		default:
			w.WriteHeader(http.StatusInternalServerError)
		}
	})
	for _, path := range []string{"/redirect", "/html", "/garbage", "/error"} {
		h := newHandler(0)
		use(t, h, roots, "https://127.0.0.1:"+port+path)
		requireServfail(t, h)
	}
	require.False(t, redirected.Load())
}

func requireServfail(t *testing.T, h *Handler) {
	t.Helper()
	w := &recorder{}
	err := h.DNSResolver(w, new(dns.Msg).SetQuestion("secret.test.", dns.TypeA))
	require.Error(t, err)
	require.NotContains(t, err.Error(), "secret")
	require.Equal(t, dns.RcodeServerFailure, w.msg.Rcode)
}

func TestUpstream_certificates(t *testing.T) {
	var count atomic.Int32
	dot, dotRoots := startDoT(t, answering(&count, "60 IN A 192.0.2.1"))
	dohPort, _, dohRoots := startDoH(t, func(http.ResponseWriter, *http.Request) { count.Add(1) })
	for _, tt := range []struct {
		name, server string
		roots        *x509.CertPool
	}{
		{"DoT, untrusted", "tls://127.0.0.1:" + portOf(dot), x509.NewCertPool()},
		{"DoT, wrong name", "tls://wrong.test:" + portOf(dot) + "@127.0.0.1", dotRoots},
		{"DoH, untrusted", "https://127.0.0.1:" + dohPort, x509.NewCertPool()},
		{"DoH, wrong name", "https://wrong.test:" + dohPort + "@127.0.0.1", dohRoots},
	} {
		t.Run(tt.name, func(t *testing.T) {
			h := newHandler(0)
			use(t, h, tt.roots, tt.server)
			requireServfail(t, h)
		})
	}
	require.Zero(t, count.Load(), "no query reached a server that was not verified")
}

func TestUpstream_mixed(t *testing.T) {
	var plain, encrypted atomic.Int32
	plainAddr := startUpstream(t, answering(&plain, "60 IN A 192.0.2.1"))
	l, roots := startDoT(t, answering(&encrypted, "60 IN A 192.0.2.2"))
	query := new(dns.Msg).SetQuestion("a.test.", dns.TypeA)
	dead := "tls://127.0.0.1:1"

	// The unencrypted upstream comes last although it is listed first.
	h := newHandler(0)
	use(t, h, roots, plainAddr, dead, "tls://127.0.0.1:"+portOf(l))
	ask(t, h, query)
	ask(t, h, query)
	require.Zero(t, plain.Load())
	require.EqualValues(t, 2, encrypted.Load())
	require.EqualValues(t, 1, h.preferred.Load())

	// It is used if nothing else works, but does not become the preferred one.
	use(t, h, roots, plainAddr, dead)
	h.preferred.Store(0)
	ask(t, h, query)
	require.EqualValues(t, 1, plain.Load())
	require.Zero(t, h.preferred.Load())
	require.True(t, strings.HasPrefix(h.upstreams[0].String(), "tls://"))
}
