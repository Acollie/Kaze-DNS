package resolver

import (
	"cmp"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

// Outcomes of a query.
const (
	outcomeLocal     = "local"
	outcomeBlocked   = "blocked"
	outcomeCached    = "cached"
	outcomeForwarded = "forwarded"
	outcomeFailed    = "failed"
)

type queryRecord struct {
	Time    time.Time  `json:"time"`
	Client  netip.Addr `json:"client"`
	Name    string     `json:"name"`
	Type    string     `json:"type"`
	Outcome string     `json:"outcome"`
	AliasOf string     `json:"alias_of,omitempty"` // the CNAME target that got it blocked
}

// queryLog keeps the latest queries in memory. The statistics are computed from
// them, so that its size bounds all memory that clients can make it use.
type queryLog struct {
	mu      sync.Mutex
	size    int
	records []queryRecord
	next    int // the oldest record, once the log is full
}

func (l *queryLog) add(record queryRecord) {
	if l.size <= 0 {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.records) < l.size {
		l.records = append(l.records, record)
		return
	}
	l.records[l.next] = record
	l.next = (l.next + 1) % l.size
}

// matching returns the records that match, newest first.
func (l *queryLog) matching(f logFilter) []queryRecord {
	l.mu.Lock()
	defer l.mu.Unlock()
	found := []queryRecord{}
	for i := range l.records {
		record := l.records[(l.next+len(l.records)-1-i)%len(l.records)]
		if (!f.client.IsValid() || f.client == record.Client) && (f.outcome == "" || f.outcome == record.Outcome) {
			found = append(found, record)
		}
	}
	return found
}

type logFilter struct {
	client  netip.Addr
	outcome string
	limit   int
}

func parseLogFilter(query url.Values, defaultLimit int) (logFilter, error) {
	f := logFilter{outcome: query.Get("outcome"), limit: defaultLimit}
	if s := query.Get("client"); s != "" {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return f, errors.New("client must be an IP address")
		}
		f.client = addr.Unmap()
	}
	switch f.outcome {
	case "", outcomeLocal, outcomeBlocked, outcomeCached, outcomeForwarded, outcomeFailed:
	default:
		return f, errors.New("outcome must be local, blocked, cached, forwarded or failed")
	}
	if s := query.Get("limit"); s != "" {
		limit, err := strconv.Atoi(s)
		if err != nil || limit < 1 {
			return f, errors.New("limit must be a positive number")
		}
		f.limit = limit
	}
	return f, nil
}

func (f logFilter) cut(n int) int { return min(f.limit, n) }

// Queries lists the latest queries, newest first.
func (h *Handler) Queries(w http.ResponseWriter, r *http.Request) {
	h.serveLog(w, r, 100, func(records []queryRecord, f logFilter) any {
		return records[:f.cut(len(records))]
	})
}

// Stats summarizes the queries in the log.
func (h *Handler) Stats(w http.ResponseWriter, r *http.Request) {
	h.serveLog(w, r, 10, h.summarize)
}

func (h *Handler) serveLog(w http.ResponseWriter, r *http.Request, defaultLimit int, view func([]queryRecord, logFilter) any) {
	if h.queries.size <= 0 {
		http.Error(w, "the query log is turned off", http.StatusNotFound)
		return
	}
	f, err := parseLogFilter(r.URL.Query(), defaultLimit)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store") // keeps browsing data out of browser caches
	_ = json.NewEncoder(w).Encode(view(h.queries.matching(f), f))
}

type domainCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
}

type clientCount struct {
	Client  netip.Addr `json:"client"`
	Name    string     `json:"name,omitempty"` // its local name, if it has one
	Queries int        `json:"queries"`
	Blocked int        `json:"blocked"`
}

type stats struct {
	Since      *time.Time     `json:"since,omitempty"` // time of the oldest query counted
	Queries    int            `json:"queries"`
	Outcomes   map[string]int `json:"outcomes"`
	TopDomains []domainCount  `json:"top_domains"`
	TopBlocked []domainCount  `json:"top_blocked"`
	Clients    []clientCount  `json:"clients"`
}

func (h *Handler) summarize(records []queryRecord, f logFilter) any {
	s := stats{Queries: len(records), Outcomes: map[string]int{}, Clients: []clientCount{}}
	if len(records) > 0 {
		s.Since = &records[len(records)-1].Time
	}
	domains, blocked := map[string]int{}, map[string]int{}
	clients := map[netip.Addr]clientCount{}
	for _, record := range records {
		s.Outcomes[record.Outcome]++
		client := clients[record.Client]
		client.Queries++
		if record.Outcome == outcomeBlocked {
			client.Blocked++
			blocked[record.Name]++
		} else {
			domains[record.Name]++
		}
		clients[record.Client] = client
	}
	s.TopDomains = top(domains, f)
	s.TopBlocked = top(blocked, f)
	for addr, client := range clients {
		client.Client = addr
		client.Name = h.Local.nameOf(addr)
		s.Clients = append(s.Clients, client)
	}
	slices.SortFunc(s.Clients, func(a, b clientCount) int {
		return cmp.Or(cmp.Compare(b.Queries, a.Queries), a.Client.Compare(b.Client))
	})
	s.Clients = s.Clients[:f.cut(len(s.Clients))]
	return s
}

func top(counts map[string]int, f logFilter) []domainCount {
	list := make([]domainCount, 0, len(counts))
	for name, count := range counts {
		list = append(list, domainCount{name, count})
	}
	slices.SortFunc(list, func(a, b domainCount) int {
		return cmp.Or(cmp.Compare(b.Count, a.Count), cmp.Compare(a.Name, b.Name))
	})
	return list[:f.cut(len(list))]
}

// displayName is how names appear in the log: lower case, without final dot.
func displayName(name string) string {
	if name == "." {
		return name
	}
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// clientAddr returns the client's IP address, or the zero Addr if unknown.
func clientAddr(w dns.ResponseWriter) netip.Addr {
	ap, err := netip.ParseAddrPort(w.RemoteAddr().String())
	if err != nil {
		return netip.Addr{}
	}
	return ap.Addr().Unmap().WithZone("")
}
