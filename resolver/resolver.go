package resolver

import (
	"dns-server/metrics"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSResolver answers r from the local names, the blocklist, the cache or an
// upstream, in that order. It always writes a reply; the error is for logging.
func (h *Handler) DNSResolver(w dns.ResponseWriter, r *dns.Msg) error {
	metrics.OpsProcessed.Inc()

	if len(r.Question) != 1 {
		metrics.Failures.Inc()
		_ = reply(w, r, new(dns.Msg).SetRcode(r, dns.RcodeFormatError))
		return fmt.Errorf("%d questions in the request, want 1", len(r.Question))
	}
	question := r.Question[0]

	if local := h.Local.reply(r); local != nil {
		h.logQuery(w, question, outcomeLocal, "")
		return reply(w, r, local)
	}

	if _, blocked := h.blocklist.BlockedFor(clientAddr(w), question.Name); blocked {
		return h.block(w, r, "")
	}

	key := keyFor(r)
	if cached := h.cache.get(key); cached != nil {
		metrics.CacheHits.Inc()
		return h.relay(w, r, cached, outcomeCached)
	}
	metrics.CacheMisses.Inc()

	response, err := h.forward(r, w.LocalAddr().Network())
	if err != nil {
		metrics.Failures.Inc()
		h.logQuery(w, question, outcomeFailed, "")
		_ = reply(w, r, new(dns.Msg).SetRcode(r, dns.RcodeServerFailure))
		return err // without the name, which only the query log may hold
	}
	h.cache.put(key, response)
	return h.relay(w, r, response, outcomeForwarded)
}

// relay passes on an upstream's reply unless it leads to a blocked name. The
// cache holds replies as they came, for all clients, so this also applies rule
// changes and the rules of the client's group to them.
func (h *Handler) relay(w dns.ResponseWriter, r, response *dns.Msg, outcome string) error {
	if name, blocked := h.blocklist.BlockedFor(clientAddr(w), cnameChain(response)...); blocked {
		return h.block(w, r, name)
	}
	h.logQuery(w, r.Question[0], outcome, "")
	return reply(w, r, response)
}

func (h *Handler) block(w dns.ResponseWriter, r *dns.Msg, aliasOf string) error {
	metrics.Blocked.Inc()
	h.logQuery(w, r.Question[0], outcomeBlocked, aliasOf)
	return reply(w, r, blockedReply(r))
}

// cnameChain returns the name asked for and the names it is an alias of, in
// order. Records that are not part of the chain are ignored, as clients do.
func cnameChain(m *dns.Msg) []string {
	targets := map[string]string{}
	for _, rr := range m.Answer {
		if cname, ok := rr.(*dns.CNAME); ok {
			targets[strings.ToLower(cname.Hdr.Name)] = strings.ToLower(cname.Target)
		}
	}
	name := strings.ToLower(m.Question[0].Name)
	chain := []string{name}
	for range len(targets) { // bounded, in case of a loop
		next, ok := targets[name]
		if !ok {
			break
		}
		chain = append(chain, next)
		name = next
	}
	return chain
}

// logQuery records a query. aliasOf is the CNAME target it was blocked for.
func (h *Handler) logQuery(w dns.ResponseWriter, q dns.Question, outcome, aliasOf string) {
	record := queryRecord{
		Time: time.Now(), Client: clientAddr(w), Name: displayName(q.Name),
		Type: dns.Type(q.Qtype).String(), Outcome: outcome, AliasOf: aliasOf,
	}
	h.queries.add(record)
	if h.LogQueries {
		if aliasOf != "" {
			outcome += ", alias of " + aliasOf
		}
		log.Printf("query %s %s from %s: %s", record.Name, record.Type, record.Client, outcome)
	}
}

// blockedReply gives the null address for A and AAAA and no records for other
// types. Clients give up on it at once, whereas NXDOMAIN makes some of them try
// search domains or another resolver.
func blockedReply(r *dns.Msg) *dns.Msg {
	m := new(dns.Msg).SetReply(r)
	hdr := dns.RR_Header{Name: r.Question[0].Name, Rrtype: r.Question[0].Qtype, Class: dns.ClassINET, Ttl: blockedTTL}
	switch hdr.Rrtype {
	case dns.TypeA:
		m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.IPv4zero}}
	case dns.TypeAAAA:
		m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.IPv6zero}}
	}
	return m
}

// forward asks the upstreams in turn, starting with the one that answered last
// so that a dead one does not delay every query. Unencrypted upstreams next to
// encrypted ones always come last. The reply has no OPT record.
func (h *Handler) forward(r *dns.Msg, network string) (*dns.Msg, error) {
	// EDNS is hop-by-hop (RFC 6891), so the client's OPT is not passed on.
	query := r.Copy()
	query.Id = dns.Id()
	opt := r.IsEdns0()
	stripOPT(query)
	query.SetEdns0(maxUDPSize, opt != nil && opt.Do())

	start := int(h.preferred.Load())
	for i := range h.upstreams {
		index := i
		if i < h.primary {
			index = (start + i) % h.primary
		}
		server := h.upstreams[index]
		in, err := server.exchange(query, network)
		if err == nil && !sameQuestion(in, query) {
			err = errors.New("reply is for a different question")
		}
		if err != nil {
			metrics.Failures.Inc()
			log.Printf("Failed to query upstream %s: %v", server, err)
			continue
		}
		if index < h.primary {
			h.preferred.Store(int32(index))
		}
		stripOPT(in)
		return in, nil
	}
	return nil, errors.New("all upstreams failed")
}

func sameQuestion(in, query *dns.Msg) bool {
	if len(in.Question) != 1 {
		return false
	}
	a, b := in.Question[0], query.Question[0]
	return a.Qtype == b.Qtype && a.Qclass == b.Qclass && strings.EqualFold(a.Name, b.Name)
}

func stripOPT(m *dns.Msg) {
	var extra []dns.RR
	for _, rr := range m.Extra {
		if rr.Header().Rrtype != dns.TypeOPT {
			extra = append(extra, rr)
		}
	}
	m.Extra = extra
}

// reply fits response, which must have no OPT record, to the client's request
// and writes it.
func reply(w dns.ResponseWriter, r, response *dns.Msg) error {
	response.Id = r.Id
	response.Response = true
	response.RecursionDesired = r.RecursionDesired
	response.RecursionAvailable = true
	response.Question = r.Question // echoes the client's upper and lower case
	response.Compress = true

	size := dns.MinMsgSize
	if opt := r.IsEdns0(); opt != nil {
		response.SetEdns0(maxUDPSize, opt.Do())
		size = min(max(size, int(opt.UDPSize())), maxUDPSize)
	}
	if w.LocalAddr().Network() == "udp" {
		response.Truncate(size)
	}
	if err := w.WriteMsg(response); err != nil {
		return fmt.Errorf("failed to write response: %w", err)
	}
	return nil
}
