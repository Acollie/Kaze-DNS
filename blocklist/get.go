package blocklist

import (
	"maps"
	"net/netip"
	"slices"
	"strings"
)

// Blocked reports whether a DNS name is now blocked for clients in no group.
func (b *BlocksCli) Blocked(name string) bool {
	_, blocked := b.BlockedFor(netip.Addr{}, name)
	return blocked
}

// BlockedFor checks a name and the CNAME targets it leads to, in order, and
// returns the one that blocks it for client, if any.
//
// The rules of the client's group come first. If they say nothing about any of
// the names, the shared rules decide, unless blocking is paused or the group
// opted out of them.
func (b *BlocksCli) BlockedFor(client netip.Addr, names ...string) (string, bool) {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if g := b.groupOf(client); g != nil {
		listed := func(name string) bool {
			return g.block.matches(name) || slices.ContainsFunc(g.sources, func(source string) bool {
				return b.sources[source].matches(name)
			})
		}
		if name, v := decide(names, g.allow, listed); v != undecided {
			return name, v == blocked
		}
		if !g.shared {
			return "", false
		}
	}
	if b.paused() {
		return "", false
	}
	name, v := decide(names, b.allow, b.listed)
	return name, v == blocked
}

type verdict int

const (
	undecided verdict = iota
	allowed
	blocked
)

// decide returns the first name that is allowed or listed. An allowed name
// clears the rest of the chain: allowing a site must also allow the servers it
// is an alias for.
func decide(names []string, allow entries, listed func(string) bool) (string, verdict) {
	for _, name := range names {
		name = normalize(name)
		if allow.matches(name) {
			return name, allowed
		}
		if listed(name) {
			return name, blocked
		}
	}
	return "", undecided
}

// blocked applies the shared lists alone, whether or not blocking is paused.
func (b *BlocksCli) blocked(name string) bool {
	return !b.allow.matches(name) && b.listed(name)
}

func (b *BlocksCli) listed(name string) bool {
	if b.custom.matches(name) {
		return true
	}
	for source, list := range b.sources {
		if !b.groupOnly[source] && list.matches(name) {
			return true
		}
	}
	return false
}

func (b *BlocksCli) inSources(entry string) bool {
	for source, list := range b.sources {
		if !b.groupOnly[source] && list.has(entry) {
			return true
		}
	}
	return false
}

// allowCovers reports whether the allowlist cancels an entry completely. An
// allowed exact name only makes a hole in a wildcard.
func (b *BlocksCli) allowCovers(entry string) bool {
	if name, ok := strings.CutPrefix(entry, "*."); ok {
		return entries{wildcard: b.allow.wildcard}.matches(name)
	}
	return b.allow.matches(entry)
}

// Get returns the shared entries in effect, sorted and without duplicates.
func (b *BlocksCli) Get() []string {
	b.mu.RLock()
	seen := map[string]struct{}{}
	collect := func(list entries) {
		for name := range list.exact {
			if !b.allowCovers(name) {
				seen[name] = struct{}{}
			}
		}
		for name := range list.wildcard {
			if entry := "*." + name; !b.allowCovers(entry) {
				seen[entry] = struct{}{}
			}
		}
	}
	collect(b.custom)
	for source, list := range b.sources {
		if !b.groupOnly[source] {
			collect(list)
		}
	}
	b.mu.RUnlock()
	return slices.Sorted(maps.Keys(seen))
}
