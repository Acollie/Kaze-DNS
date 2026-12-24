package resolver

import (
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const maxCacheTTL = 24 * 60 * 60 // seconds

// cacheKey holds everything in a query that can change the upstream's answer.
type cacheKey struct {
	name           string
	qtype, qclass  uint16
	do, cd, ad, rd bool
}

type cacheEntry struct {
	msg     *dns.Msg // never modified once stored
	stored  time.Time
	expires time.Time
}

type dnsCache struct {
	mu      sync.Mutex
	size    int
	entries map[cacheKey]cacheEntry
	now     func() time.Time
}

func newCache(size int) *dnsCache {
	return &dnsCache{size: size, entries: map[cacheKey]cacheEntry{}, now: time.Now}
}

func keyFor(r *dns.Msg) cacheKey {
	q := r.Question[0]
	opt := r.IsEdns0()
	return cacheKey{
		name: strings.ToLower(q.Name), qtype: q.Qtype, qclass: q.Qclass,
		do: opt != nil && opt.Do(), cd: r.CheckingDisabled, ad: r.AuthenticatedData, rd: r.RecursionDesired,
	}
}

// get returns a copy of the cached reply with its TTLs reduced by its age.
func (c *dnsCache) get(key cacheKey) *dns.Msg {
	c.mu.Lock()
	entry, ok := c.entries[key]
	now := c.now()
	if ok && !now.Before(entry.expires) {
		delete(c.entries, key)
		ok = false
	}
	c.mu.Unlock()
	if !ok {
		return nil
	}
	msg := entry.msg.Copy()
	age := uint32(now.Sub(entry.stored) / time.Second)
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			rr.Header().Ttl -= min(age, rr.Header().Ttl)
		}
	}
	return msg
}

// put stores a copy of msg, which must have no OPT record.
func (c *dnsCache) put(key cacheKey, msg *dns.Msg) {
	ttl := cacheTTL(msg)
	if c.size <= 0 || ttl == 0 {
		return
	}
	msg = msg.Copy()
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, exists := c.entries[key]; !exists && len(c.entries) >= c.size {
		c.evict()
	}
	now := c.now()
	c.entries[key] = cacheEntry{msg: msg, stored: now, expires: now.Add(time.Duration(ttl) * time.Second)}
}

// evict looks at a few arbitrary entries and drops the one closest to expiry.
func (c *dnsCache) evict() {
	var victim cacheKey
	var soonest time.Time
	seen := 0
	for key, entry := range c.entries {
		if seen == 0 || entry.expires.Before(soonest) {
			victim, soonest = key, entry.expires
		}
		if seen++; seen == 8 {
			break
		}
	}
	delete(c.entries, victim)
}

// cacheTTL returns for how many seconds msg can be cached: the lowest TTL in
// it, or the SOA's negative TTL (RFC 2308) if it has no answer.
func cacheTTL(msg *dns.Msg) uint32 {
	if msg.Truncated || (msg.Rcode != dns.RcodeSuccess && msg.Rcode != dns.RcodeNameError) {
		return 0
	}
	ttl := uint32(maxCacheTTL)
	hasSOA := false
	for _, section := range [][]dns.RR{msg.Answer, msg.Ns, msg.Extra} {
		for _, rr := range section {
			ttl = min(ttl, rr.Header().Ttl)
			if soa, ok := rr.(*dns.SOA); ok {
				hasSOA = true
				ttl = min(ttl, soa.Minttl)
			}
		}
	}
	if !hasSOA && (msg.Rcode == dns.RcodeNameError || !answers(msg)) {
		return 0
	}
	return ttl
}

// answers reports whether msg has a record of the type asked for, rather than
// nothing or a CNAME that leads nowhere.
func answers(msg *dns.Msg) bool {
	for _, rr := range msg.Answer {
		if t := rr.Header().Rrtype; msg.Question[0].Qtype == dns.TypeANY || t == msg.Question[0].Qtype {
			return true
		}
	}
	return false
}
