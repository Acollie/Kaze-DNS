package resolver

import (
	"bufio"
	"dns-server/blocklist"
	"fmt"
	"io"
	"net/netip"
	"strings"

	"github.com/miekg/dns"
)

// LocalHosts holds names that are answered here and never forwarded.
type LocalHosts struct {
	addrs map[string][]netip.Addr // by lower-case name with trailing dot
	names map[string]string       // the first name of each address, by reverse name
}

func NewLocalHosts() *LocalHosts {
	return &LocalHosts{addrs: map[string][]netip.Addr{}, names: map[string]string{}}
}

// Add maps name to addr, in addition to any address it already has.
func (l *LocalHosts) Add(name, addr string) error {
	ip, err := netip.ParseAddr(addr)
	if err != nil || ip.Zone() != "" {
		return fmt.Errorf("%q is not an IP address", addr)
	}
	ip = ip.Unmap()
	key := strings.ToLower(strings.TrimSuffix(name, "."))
	if !blocklist.ValidName(key) {
		return fmt.Errorf("%q is not a host name", name)
	}
	key += "."
	for _, known := range l.addrs[key] {
		if known == ip {
			return nil
		}
	}
	l.addrs[key] = append(l.addrs[key], ip)

	reverse, err := dns.ReverseAddr(ip.String())
	if err != nil {
		return err
	}
	if _, ok := l.names[reverse]; !ok {
		l.names[reverse] = key
	}
	return nil
}

// AddFile adds every entry of a hosts file: an address and its names per line.
func (l *LocalHosts) AddFile(r io.Reader) error {
	scanner := bufio.NewScanner(r)
	for number := 1; scanner.Scan(); number++ {
		line, _, _ := strings.Cut(scanner.Text(), "#")
		fields := strings.Fields(line)
		if len(fields) == 1 {
			return fmt.Errorf("line %d: no host name", number)
		}
		for i := 1; i < len(fields); i++ {
			if err := l.Add(fields[i], fields[0]); err != nil {
				return fmt.Errorf("line %d: %w", number, err)
			}
		}
	}
	return scanner.Err()
}

// nameOf returns the name of an address without its final dot, or "".
func (l *LocalHosts) nameOf(addr netip.Addr) string {
	reverse, err := dns.ReverseAddr(addr.String())
	if l == nil || err != nil {
		return ""
	}
	return strings.TrimSuffix(l.names[reverse], ".")
}

// reply answers r if it is about a local name or the address of one, and
// returns nil if not. A record type the name does not have gives an empty
// answer rather than NXDOMAIN, because the name does exist.
func (l *LocalHosts) reply(r *dns.Msg) *dns.Msg {
	q := r.Question[0]
	if l == nil || q.Qclass != dns.ClassINET {
		return nil
	}
	key := strings.ToLower(q.Name)
	addrs, isName := l.addrs[key]
	target, isReverse := l.names[key]
	if !isName && !isReverse {
		return nil
	}

	m := new(dns.Msg).SetReply(r)
	m.Authoritative = true
	wants := func(t uint16) bool { return q.Qtype == t || q.Qtype == dns.TypeANY }
	header := func(t uint16) dns.RR_Header {
		return dns.RR_Header{Name: q.Name, Rrtype: t, Class: dns.ClassINET, Ttl: localTTL}
	}
	for _, addr := range addrs {
		if addr.Is4() && wants(dns.TypeA) {
			m.Answer = append(m.Answer, &dns.A{Hdr: header(dns.TypeA), A: addr.AsSlice()})
		}
		if addr.Is6() && wants(dns.TypeAAAA) {
			m.Answer = append(m.Answer, &dns.AAAA{Hdr: header(dns.TypeAAAA), AAAA: addr.AsSlice()})
		}
	}
	if isReverse && wants(dns.TypePTR) {
		m.Answer = append(m.Answer, &dns.PTR{Hdr: header(dns.TypePTR), Ptr: target})
	}
	return m
}
