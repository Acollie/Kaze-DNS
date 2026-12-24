package resolver

import (
	"dns-server/blocklist"
	"log"
	"slices"
	"sync/atomic"
)

type Handler struct {
	// APIToken, if set, is the bearer token needed to change the blocklist or
	// read the query log over HTTP. If empty, only loopback clients can.
	APIToken string
	// LogQueries logs every query with its client and outcome.
	LogQueries bool
	// Local, if set, holds names to answer without an upstream.
	Local *LocalHosts

	cache     *dnsCache
	queries   *queryLog
	blocklist *blocklist.BlocksCli

	upstreams []upstream   // encrypted ones first
	primary   int          // how many of them take turns; the rest are fallbacks
	preferred atomic.Int32 // index of the primary upstream that answered last
}

// New returns a Handler that forwards to servers; see parseUpstream for their
// form. A cacheSize of 0 disables the cache and a logSize of 0 the query log.
func New(servers []string, blocks *blocklist.BlocksCli, cacheSize, logSize int) (*Handler, error) {
	h := &Handler{
		cache:     newCache(cacheSize),
		queries:   &queryLog{size: logSize},
		blocklist: blocks,
	}
	for _, server := range servers {
		u, err := parseUpstream(server, nil)
		if err != nil {
			return nil, err
		}
		h.upstreams = append(h.upstreams, u)
	}
	h.orderUpstreams()
	return h, nil
}

// orderUpstreams makes unencrypted upstreams a last resort if there are
// encrypted ones, however the user ordered them.
func (h *Handler) orderUpstreams() {
	slices.SortStableFunc(h.upstreams, func(a, b upstream) int {
		switch {
		case a.encrypted() == b.encrypted():
			return 0
		case a.encrypted():
			return -1
		}
		return 1
	})
	h.primary = slices.IndexFunc(h.upstreams, func(u upstream) bool { return !u.encrypted() })
	if h.primary <= 0 { // all of one kind
		h.primary = len(h.upstreams)
		return
	}
	log.Printf("WARNING: queries are sent unencrypted to %v when no encrypted upstream answers", h.upstreams[h.primary:])
}
