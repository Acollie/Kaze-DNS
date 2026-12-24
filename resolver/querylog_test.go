package resolver

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func TestQueryLog(t *testing.T) {
	var count atomic.Int32
	h := newHandler(10, startUpstream(t, answering(&count, "60 IN CNAME cdn.tracker.example.", "60 IN A 192.0.2.1")))
	h.Local = NewLocalHosts()
	require.NoError(t, h.Local.Add("laptop.home", "192.168.1.2"))
	require.NoError(t, h.blocklist.Add("ads.example"))
	query := func(client, name string) {
		require.NoError(t, h.DNSResolver(&recorder{client: client}, new(dns.Msg).SetQuestion(name, dns.TypeA)))
	}
	get := func(path string, into any) {
		r := httptest.NewRequest("GET", path, nil)
		r.RemoteAddr, r.Host = "127.0.0.1:1000", "localhost"
		w := httptest.NewRecorder()
		h.API().ServeHTTP(w, r)
		require.Equal(t, 200, w.Code, w.Body)
		require.Equal(t, "no-store", w.Header().Get("Cache-Control"))
		require.NoError(t, json.Unmarshal(w.Body.Bytes(), into))
	}

	var s stats
	get("/stats", &s)
	require.Zero(t, s.Queries)
	require.NotNil(t, s.TopDomains)

	query("192.168.1.2", "WWW.example.")
	query("192.168.1.2", "www.example.")
	query("192.168.1.2", "laptop.home.")
	query("192.168.1.3", "ads.example.")
	require.NoError(t, h.blocklist.Add("cdn.tracker.example"))
	query("::ffff:192.168.1.3", "www.example.")

	get("/stats", &s)
	require.Equal(t, 5, s.Queries)
	require.NotNil(t, s.Since)
	require.Equal(t, map[string]int{"forwarded": 1, "cached": 1, "local": 1, "blocked": 2}, s.Outcomes)
	require.Equal(t, []domainCount{{"www.example", 2}, {"laptop.home", 1}}, s.TopDomains)
	require.Equal(t, []domainCount{{"ads.example", 1}, {"www.example", 1}}, s.TopBlocked)
	require.Len(t, s.Clients, 2)
	require.Equal(t, "laptop.home", s.Clients[0].Name)
	require.Equal(t, 3, s.Clients[0].Queries)
	require.Equal(t, 2, s.Clients[1].Blocked)

	s = stats{}
	get("/stats?client=192.168.1.3&limit=1", &s)
	require.Equal(t, 2, s.Queries)
	require.Len(t, s.TopBlocked, 1)

	var records []queryRecord
	get("/queries?limit=2", &records)
	require.Len(t, records, 2)
	require.Equal(t, "www.example", records[0].Name)
	require.Equal(t, "cdn.tracker.example", records[0].AliasOf)
	require.Equal(t, "192.168.1.3", records[0].Client.String())
	require.Equal(t, "ads.example", records[1].Name)
	get("/queries?client=192.168.1.2&outcome=local", &records)
	require.Len(t, records, 1)
}

func TestQueryLog_bounded(t *testing.T) {
	l := &queryLog{size: 3}
	for i := range 8 {
		l.add(queryRecord{Name: fmt.Sprint(i)})
	}
	require.Len(t, l.records, 3)
	var names []string
	for _, record := range l.matching(logFilter{}) {
		names = append(names, record.Name)
	}
	require.Equal(t, []string{"7", "6", "5"}, names)
}

func TestQueryLog_off(t *testing.T) {
	h := newHandler(0)
	h.queries = &queryLog{}
	require.NoError(t, h.blocklist.Add("ads.example"))
	ask(t, h, new(dns.Msg).SetQuestion("ads.example.", dns.TypeA))
	require.Empty(t, h.queries.records)
	w := httptest.NewRecorder()
	h.Stats(w, httptest.NewRequest("GET", "/stats", nil))
	require.Equal(t, 404, w.Code)
}
