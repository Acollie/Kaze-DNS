package resolver

import (
	"cmp"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"dns-server/blocklist"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

// startUpstream runs a local stand-in for the upstream resolver on UDP and
// returns its address.
func startUpstream(t *testing.T, handler dns.HandlerFunc) string {
	t.Helper()
	conn, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: conn, Handler: handler, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })
	return conn.LocalAddr().String()
}

func answering(count *atomic.Int32, records ...string) dns.HandlerFunc {
	return func(w dns.ResponseWriter, r *dns.Msg) {
		count.Add(1)
		m := new(dns.Msg).SetReply(r)
		for _, record := range records {
			rr, err := dns.NewRR(r.Question[0].Name + " " + record)
			if err != nil {
				panic(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		m.SetEdns0(1232, false)
		_ = w.WriteMsg(m)
	}
}

func newHandler(cacheSize int, upstreams ...string) *Handler {
	h, err := New(upstreams, blocklist.New(), cacheSize, 100)
	if err != nil {
		panic(err)
	}
	return h
}

func ask(t *testing.T, h *Handler, query *dns.Msg) *dns.Msg {
	t.Helper()
	w := &recorder{}
	require.NoError(t, h.DNSResolver(w, query))
	require.Equal(t, query.Id, w.msg.Id)
	require.Equal(t, query.Question, w.msg.Question)
	require.True(t, w.msg.Response)
	return w.msg
}

func TestHandler_NoQuestion(t *testing.T) {
	w := &recorder{}
	require.Error(t, newHandler(0).DNSResolver(w, new(dns.Msg)))
	require.Equal(t, dns.RcodeFormatError, w.msg.Rcode)
}

func TestHandler_Forwarding(t *testing.T) {
	var count atomic.Int32
	h := newHandler(0, startUpstream(t, answering(&count, "60 IN AAAA 2001:db8::1")))

	query := new(dns.Msg).SetQuestion("Allowed.example.", dns.TypeAAAA)
	got := ask(t, h, query)
	require.Len(t, got.Answer, 1)
	require.Nil(t, got.IsEdns0(), "the client did not use EDNS")

	query.SetEdns0(4096, true)
	got = ask(t, h, query)
	require.True(t, got.IsEdns0().Do())
	require.Len(t, got.Extra, 1)
	require.EqualValues(t, 2, count.Load(), "the cache is disabled")
}

func TestHandler_Blocked(t *testing.T) {
	var count atomic.Int32
	h := newHandler(10, startUpstream(t, answering(&count, "60 IN A 192.0.2.1")))
	query := new(dns.Msg).SetQuestion("ads.example.", dns.TypeA)

	// Blocking takes effect even if the answer is already cached.
	require.Equal(t, "192.0.2.1", ask(t, h, query).Answer[0].(*dns.A).A.String())
	require.NoError(t, h.blocklist.Add("ads.example"))
	require.Equal(t, "0.0.0.0", ask(t, h, query).Answer[0].(*dns.A).A.String())

	got := ask(t, h, new(dns.Msg).SetQuestion("ads.example.", dns.TypeAAAA))
	require.Equal(t, "::", got.Answer[0].(*dns.AAAA).AAAA.String())
	got = ask(t, h, new(dns.Msg).SetQuestion("ads.example.", dns.TypeHTTPS))
	require.Equal(t, dns.RcodeSuccess, got.Rcode)
	require.Empty(t, got.Answer)
	require.EqualValues(t, 1, count.Load())
}

func TestHandler_UpstreamFailure(t *testing.T) {
	var badCount, goodCount atomic.Int32
	bad := startUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		badCount.Add(1)
		other := new(dns.Msg).SetQuestion("other.example.", dns.TypeA)
		other.Id = r.Id
		_ = w.WriteMsg(new(dns.Msg).SetReply(other))
	})
	good := startUpstream(t, answering(&goodCount, "60 IN A 192.0.2.1"))
	query := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)

	w := &recorder{}
	require.Error(t, newHandler(10, bad).DNSResolver(w, query))
	require.Equal(t, dns.RcodeServerFailure, w.msg.Rcode)
	require.Equal(t, query.Id, w.msg.Id)

	// The second query goes straight to the upstream that worked.
	badCount.Store(0)
	h := newHandler(0, bad, good)
	ask(t, h, query)
	ask(t, h, query)
	require.EqualValues(t, 1, badCount.Load())
	require.EqualValues(t, 2, goodCount.Load())
}

func TestHandler_Cache(t *testing.T) {
	var count atomic.Int32
	h := newHandler(10, startUpstream(t, answering(&count, "60 IN A 192.0.2.1")))
	now := time.Now()
	h.cache.now = func() time.Time { return now }

	require.EqualValues(t, 60, ask(t, h, new(dns.Msg).SetQuestion("a.example.", dns.TypeA)).Answer[0].Header().Ttl)
	now = now.Add(45 * time.Second)
	for range 2 { // a hit must not alter the stored reply
		require.EqualValues(t, 15, ask(t, h, new(dns.Msg).SetQuestion("A.EXAMPLE.", dns.TypeA)).Answer[0].Header().Ttl)
	}
	require.EqualValues(t, 1, count.Load())

	// DNSSEC clients need a different answer.
	ask(t, h, new(dns.Msg).SetQuestion("a.example.", dns.TypeA).SetEdns0(1232, true))
	require.EqualValues(t, 2, count.Load())

	now = now.Add(15 * time.Second)
	ask(t, h, new(dns.Msg).SetQuestion("a.example.", dns.TypeA))
	require.EqualValues(t, 3, count.Load())

	for i := range 50 {
		ask(t, h, new(dns.Msg).SetQuestion(fmt.Sprintf("n%d.example.", i), dns.TypeA))
	}
	require.Len(t, h.cache.entries, 10)
}

func TestHandler_Truncates(t *testing.T) {
	var records []string
	for i := range 40 {
		records = append(records, fmt.Sprintf("60 IN A 192.0.2.%d", i))
	}
	var count atomic.Int32
	h := newHandler(10, startUpstream(t, answering(&count, records...)))
	query := new(dns.Msg).SetQuestion("big.example.", dns.TypeA)

	got := ask(t, h, query)
	require.True(t, got.Truncated)
	require.LessOrEqual(t, got.Len(), dns.MinMsgSize)

	// The full reply is cached, so the retry over TCP gets all of it.
	w := &recorder{tcp: true}
	require.NoError(t, h.DNSResolver(w, query))
	require.False(t, w.msg.Truncated)
	require.Len(t, w.msg.Answer, 40)
	require.EqualValues(t, 1, count.Load())
}

func Test_cacheTTL(t *testing.T) {
	const soa = "example. 300 IN SOA ns.example. admin.example. 1 2 3 4 30"
	tests := []struct {
		name       string
		rcode      int
		answer, ns string
		truncated  bool
		want       uint32
	}{
		{name: "answer", answer: "a.example. 60 IN A 192.0.2.1", want: 60},
		{name: "lowest TTL wins", answer: "a.example. 60 IN A 192.0.2.1", ns: "example. 20 IN NS ns.example.", want: 20},
		{name: "zero TTL", answer: "a.example. 0 IN A 192.0.2.1"},
		{name: "very long TTL", answer: "a.example. 9999999 IN A 192.0.2.1", want: maxCacheTTL},
		{name: "truncated", answer: "a.example. 60 IN A 192.0.2.1", truncated: true},
		{name: "NXDOMAIN", rcode: dns.RcodeNameError, ns: soa, want: 30},
		{name: "NXDOMAIN without SOA", rcode: dns.RcodeNameError},
		{name: "no data", ns: soa, want: 30},
		{name: "no data without SOA"},
		{name: "dangling CNAME", answer: "a.example. 60 IN CNAME b.example."},
		{name: "SERVFAIL", rcode: dns.RcodeServerFailure, ns: soa},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
			m.Rcode, m.Truncated = tt.rcode, tt.truncated
			for text, section := range map[string]*[]dns.RR{tt.answer: &m.Answer, tt.ns: &m.Ns} {
				if text != "" {
					rr, err := dns.NewRR(text)
					require.NoError(t, err)
					*section = append(*section, rr)
				}
			}
			require.Equal(t, tt.want, cacheTTL(m))
		})
	}
}

func TestHandler_API(t *testing.T) {
	const local, remote = "127.0.0.1:1000", "192.168.1.5:1000"
	tests := []struct {
		name, method, path, from, token, sent, site, host string
		want                                              int
	}{
		{name: "add from loopback", method: "POST", path: "/add?inputURL=a.example", from: local, want: 201},
		{name: "add from IPv6 loopback", method: "POST", path: "/add?inputURL=a.example", from: "[::1]:1000", want: 201},
		{name: "add from the network", method: "POST", path: "/add?inputURL=a.example", from: remote, want: 403},
		{name: "remove from the network", method: "POST", path: "/remove?inputURL=blocked.example", from: remote, want: 403},
		{name: "allow from the network", method: "POST", path: "/allow?inputURL=blocked.example", from: remote, want: 403},
		{name: "right token", method: "POST", path: "/add?inputURL=a.example", from: remote, token: "s", sent: "Bearer s", want: 201},
		{name: "wrong token", method: "POST", path: "/add?inputURL=a.example", from: remote, token: "s", sent: "Bearer x", want: 401},
		{name: "token is needed from loopback too", method: "POST", path: "/add?inputURL=a.example", from: local, token: "s", want: 401},
		{name: "GET does not change anything", method: "GET", path: "/add?inputURL=a.example", from: local, want: 405},
		{name: "web page", method: "POST", path: "/add?inputURL=a.example", from: local, site: "cross-site", want: 403},
		{name: "DNS rebinding", method: "POST", path: "/add?inputURL=a.example", from: local, host: "evil.example:2112", want: 403},
		{name: "loopback by address", method: "GET", path: "/stats", from: local, host: "127.0.0.1:2112", want: 200},
		{name: "loopback by IPv6 address", method: "GET", path: "/stats", from: "[::1]:1000", host: "[::1]:2112", want: 200},
		{name: "any host name with a token", method: "GET", path: "/stats", from: remote, host: "dns.home", token: "s", sent: "Bearer s", want: 200},
		{name: "queries", method: "GET", path: "/queries", from: local, want: 200},
		{name: "queries from the network", method: "GET", path: "/queries", from: remote, want: 403},
		{name: "queries without the token", method: "GET", path: "/queries", from: local, token: "s", want: 401},
		{name: "queries after DNS rebinding", method: "GET", path: "/queries", from: local, host: "evil.example", want: 403},
		{name: "stats from the network", method: "GET", path: "/stats", from: remote, want: 403},
		{name: "stats without the token", method: "GET", path: "/stats", from: local, token: "s", want: 401},
		{name: "bad client", method: "GET", path: "/queries?client=x", from: local, want: 400},
		{name: "bad outcome", method: "GET", path: "/stats?outcome=x", from: local, want: 400},
		{name: "bad limit", method: "GET", path: "/queries?limit=0", from: local, want: 400},
		{name: "missing domain", method: "POST", path: "/add", from: local, want: 400},
		{name: "duplicate", method: "POST", path: "/add?inputURL=blocked.example", from: local, want: 400},
		{name: "remove", method: "POST", path: "/remove?inputURL=blocked.example", from: local, want: 200},
		{name: "remove missing", method: "POST", path: "/remove?inputURL=a.example", from: local, want: 404},
		{name: "allow", method: "POST", path: "/allow?inputURL=*.example", from: local, want: 201},
		{name: "pause", method: "POST", path: "/pause?duration=5m", from: local, want: 200},
		{name: "pause without a duration", method: "POST", path: "/pause", from: local, want: 400},
		{name: "pause for too long", method: "POST", path: "/pause?duration=25h", from: local, want: 400},
		{name: "pause from the network", method: "POST", path: "/pause?duration=5m", from: remote, want: 403},
		{name: "pause without the token", method: "POST", path: "/pause?duration=5m", from: local, token: "s", want: 401},
		{name: "pause with GET", method: "GET", path: "/pause?duration=5m", from: local, want: 405},
		{name: "resume", method: "POST", path: "/resume", from: local, want: 200},
		{name: "resume from the network", method: "POST", path: "/resume", from: remote, want: 403},
		{name: "status", method: "GET", path: "/status", from: remote, token: "s", want: 200},
		{name: "list", method: "GET", path: "/list", from: remote, token: "s", want: 200},
		{name: "metrics", method: "GET", path: "/metrics", from: remote, token: "s", want: 200},
		{name: "health", method: "GET", path: "/health", from: remote, token: "s", want: 200},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := newHandler(0)
			h.APIToken = tt.token
			require.NoError(t, h.blocklist.Add("blocked.example"))
			r := httptest.NewRequest(tt.method, tt.path, nil)
			r.RemoteAddr = tt.from
			r.Host = cmp.Or(tt.host, "localhost:2112")
			if tt.sent != "" {
				r.Header.Set("Authorization", tt.sent)
			}
			if tt.site != "" {
				r.Header.Set("Sec-Fetch-Site", tt.site)
			}
			w := httptest.NewRecorder()
			h.API().ServeHTTP(w, r)
			require.Equal(t, tt.want, w.Code, w.Body)
			if tt.path == "/list" {
				require.Equal(t, "blocked.example\n", w.Body.String())
			}
			if w.Code == http.StatusUnauthorized || w.Code == http.StatusForbidden || w.Code == http.StatusMethodNotAllowed {
				require.Equal(t, []string{"blocked.example"}, h.blocklist.Get())
				require.True(t, h.blocklist.Blocked("blocked.example"))
			}
		})
	}
}

func TestHandler_PauseAPI(t *testing.T) {
	h := newHandler(0)
	call := func(method, path string) string {
		r := httptest.NewRequest(method, path, nil)
		r.RemoteAddr = "127.0.0.1:1000"
		r.Host = "localhost"
		w := httptest.NewRecorder()
		h.API().ServeHTTP(w, r)
		require.Equal(t, http.StatusOK, w.Code)
		return w.Body.String()
	}
	require.JSONEq(t, `{"blocking":true}`, call("GET", "/status"))
	require.Contains(t, call("POST", "/pause?duration=5m"), `"blocking":false,"paused_until":"`)
	require.JSONEq(t, `{"blocking":true}`, call("POST", "/resume"))
}

func TestHandler_CNAME(t *testing.T) {
	var count atomic.Int32
	h := newHandler(10, startUpstream(t, func(w dns.ResponseWriter, r *dns.Msg) {
		count.Add(1)
		m := new(dns.Msg).SetReply(r)
		for _, record := range []string{ // out of order, and one that is not in the chain
			"cdn.tracker.example. 60 IN A 192.0.2.1",
			"mid.example. 60 IN CNAME CDN.tracker.example.",
			"www.example. 60 IN CNAME mid.example.",
			"stray.example. 60 IN CNAME unrelated.example.",
		} {
			rr, err := dns.NewRR(record)
			if err != nil {
				panic(err)
			}
			m.Answer = append(m.Answer, rr)
		}
		_ = w.WriteMsg(m)
	}))
	query := new(dns.Msg).SetQuestion("www.example.", dns.TypeA)
	blocked := func() bool {
		answer := ask(t, h, query).Answer
		return len(answer) == 1 && answer[0].(*dns.A).A.Equal(net.IPv4zero)
	}

	require.NoError(t, h.blocklist.Add("unrelated.example"))
	require.False(t, blocked())

	// From here on the reply comes from the cache, and rule changes apply to it.
	require.NoError(t, h.blocklist.Add("*.tracker.example"))
	require.True(t, blocked())
	require.NoError(t, h.blocklist.Allow("www.example"))
	require.False(t, blocked())
	require.NoError(t, h.blocklist.Add("www.example"))
	require.True(t, blocked())
	_, err := h.blocklist.Pause(time.Minute)
	require.NoError(t, err)
	require.False(t, blocked())
	require.EqualValues(t, 1, count.Load())
}

func Test_cnameChain_loop(t *testing.T) {
	m := new(dns.Msg).SetQuestion("a.example.", dns.TypeA)
	for _, record := range []string{"a.example. 60 IN CNAME b.example.", "b.example. 60 IN CNAME a.example."} {
		rr, err := dns.NewRR(record)
		require.NoError(t, err)
		m.Answer = append(m.Answer, rr)
	}
	require.Equal(t, []string{"a.example.", "b.example.", "a.example."}, cnameChain(m))
}

func TestHandler_LocalHosts(t *testing.T) {
	var count atomic.Int32
	h := newHandler(10, startUpstream(t, answering(&count, "60 IN A 192.0.2.1")))
	h.Local = NewLocalHosts()
	require.NoError(t, h.Local.Add("NAS.home", "192.168.1.10"))
	require.NoError(t, h.Local.Add("nas.home.", "192.168.1.10"))
	require.NoError(t, h.Local.Add("nas.home", "fd00::10"))
	require.NoError(t, h.Local.AddFile(strings.NewReader("# devices\n\n192.168.1.10 files.home\n192.168.1.11\tprinter.home printer # hall\n")))
	require.NoError(t, h.blocklist.Add("*.home")) // local names win

	tests := []struct {
		name  string
		qtype uint16
		want  []string
	}{
		{"nas.HOME.", dns.TypeA, []string{"192.168.1.10"}},
		{"nas.home.", dns.TypeAAAA, []string{"fd00::10"}},
		{"nas.home.", dns.TypeANY, []string{"192.168.1.10", "fd00::10"}},
		{"nas.home.", dns.TypeMX, nil},
		{"files.home.", dns.TypeA, []string{"192.168.1.10"}},
		{"printer.home.", dns.TypeAAAA, nil},
		{"printer.", dns.TypeA, []string{"192.168.1.11"}},
		{"10.1.168.192.in-addr.arpa.", dns.TypePTR, []string{"nas.home."}},
		{"11.1.168.192.in-addr.arpa.", dns.TypePTR, []string{"printer.home."}},
		{"0.1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.d.f.ip6.arpa.", dns.TypePTR, []string{"nas.home."}},
	}
	for _, tt := range tests {
		t.Run(tt.name+dns.TypeToString[tt.qtype], func(t *testing.T) {
			got := ask(t, h, new(dns.Msg).SetQuestion(tt.name, tt.qtype))
			require.Equal(t, dns.RcodeSuccess, got.Rcode)
			require.True(t, got.Authoritative)
			var values []string
			for _, rr := range got.Answer {
				values = append(values, dns.Field(rr, 1))
			}
			require.Equal(t, tt.want, values)
		})
	}
	require.Zero(t, count.Load(), "local names are not forwarded")
	ask(t, h, new(dns.Msg).SetQuestion("12.1.168.192.in-addr.arpa.", dns.TypePTR))
	require.EqualValues(t, 1, count.Load())

	for _, bad := range [][2]string{{"nas.home", "nas"}, {"nas.home", "fe80::1%en0"}, {"bad name", "192.168.1.1"}, {"", "192.168.1.1"}} {
		require.Error(t, h.Local.Add(bad[0], bad[1]))
	}
	require.ErrorContains(t, h.Local.AddFile(strings.NewReader("192.168.1.1 a.home\n192.168.1.2")), "line 2")
}

func TestHandler_Groups(t *testing.T) {
	var count atomic.Int32
	h := newHandler(10, startUpstream(t, answering(&count, "60 IN CNAME cdn.video.example.", "60 IN A 192.0.2.1")))
	_, err := h.blocklist.UseGroups(strings.NewReader(`{
		"kids": {"clients": ["192.168.1.0/28"], "block": ["*.video.example"]},
		"office": {"clients": ["192.168.1.5"], "shared": false}
	}`), nil)
	require.NoError(t, err)
	blocked := func(client string) bool {
		w := &recorder{client: client}
		require.NoError(t, h.DNSResolver(w, new(dns.Msg).SetQuestion("www.example.", dns.TypeA)))
		return len(w.msg.Answer) == 1
	}

	// One cached reply serves everyone, each by their own rules.
	require.False(t, blocked("192.168.1.99"))
	require.True(t, blocked("192.168.1.2"))
	require.True(t, blocked("::ffff:192.168.1.2"))
	require.False(t, blocked("192.168.1.5"))
	require.False(t, blocked("192.168.1.99"))

	require.NoError(t, h.blocklist.Add("www.example"))
	require.True(t, blocked("192.168.1.99"))
	require.False(t, blocked("192.168.1.5"))
	require.EqualValues(t, 1, count.Load())
}

type recorder struct {
	dns.ResponseWriter
	msg    *dns.Msg
	tcp    bool
	client string
}

func (r *recorder) LocalAddr() net.Addr {
	if r.tcp {
		return &net.TCPAddr{}
	}
	return &net.UDPAddr{}
}
func (r *recorder) RemoteAddr() net.Addr      { return &net.UDPAddr{IP: net.ParseIP(r.client), Port: 1000} }
func (r *recorder) WriteMsg(m *dns.Msg) error { r.msg = m; return nil }
