package blocklist

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"slices"
)

// groupConfig is the JSON form of the rules for some clients.
type groupConfig struct {
	Clients    []string `json:"clients"` // IP addresses or CIDR ranges
	Block      []string `json:"block"`
	Allow      []string `json:"allow"`
	Blocklists []string `json:"blocklists"`
	// Shared says whether the rules for everyone apply too. Default true.
	Shared *bool `json:"shared"`
}

type group struct {
	block   entries
	allow   entries
	sources []string // keys of BlocksCli.sources
	shared  bool
}

type clientRange struct {
	prefix netip.Prefix
	group  *group
}

// UseGroups reads rules for particular clients: a JSON object of groups by
// name. It returns the blocklists to load that are not in shared, the sources
// for everyone; these then affect only the groups that name them.
func (b *BlocksCli) UseGroups(r io.Reader, shared []string) ([]string, error) {
	var configs map[string]groupConfig
	dec := json.NewDecoder(r)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&configs); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errors.New("unexpected text after the groups")
	}

	var ranges []clientRange
	owner := map[netip.Prefix]string{}
	groupOnly := map[string]bool{}
	var extra []string
	for name, config := range configs {
		g := &group{block: newEntries(), allow: newEntries(), sources: config.Blocklists, shared: true}
		if config.Shared != nil {
			g.shared = *config.Shared
		}
		for _, rules := range []struct {
			inputs []string
			set    entries
		}{{config.Block, g.block}, {config.Allow, g.allow}} {
			for _, input := range rules.inputs {
				entry, err := parseEntry(input)
				if err != nil {
					return nil, fmt.Errorf("group %q: %w", name, err)
				}
				rules.set.add(entry)
			}
		}
		if len(config.Clients) == 0 {
			return nil, fmt.Errorf("group %q has no clients", name)
		}
		for _, input := range config.Clients {
			prefix, err := parseClient(input)
			if err != nil {
				return nil, fmt.Errorf("group %q: %w", name, err)
			}
			if other, taken := owner[prefix]; taken && other != name {
				return nil, fmt.Errorf("%s is in both group %q and group %q", prefix, other, name)
			}
			owner[prefix] = name
			ranges = append(ranges, clientRange{prefix, g})
		}
		for _, source := range config.Blocklists {
			if !slices.Contains(shared, source) && !groupOnly[source] {
				groupOnly[source] = true
				extra = append(extra, source)
			}
		}
	}
	// The first match is then the most specific one.
	slices.SortFunc(ranges, func(x, y clientRange) int { return cmp.Compare(y.prefix.Bits(), x.prefix.Bits()) })

	b.mu.Lock()
	defer b.mu.Unlock()
	b.ranges = ranges
	b.groupOnly = groupOnly
	return extra, nil
}

func parseClient(input string) (netip.Prefix, error) {
	if addr, err := netip.ParseAddr(input); err == nil && addr.Zone() == "" {
		addr = addr.Unmap()
		return netip.PrefixFrom(addr, addr.BitLen()), nil
	}
	prefix, err := netip.ParsePrefix(input)
	if err != nil || prefix.Addr().Is4In6() {
		return netip.Prefix{}, fmt.Errorf("%q is not an IP address or CIDR range", input)
	}
	return prefix.Masked(), nil
}

// groupOf returns the group with the most specific range that has client, or
// nil. The caller holds mu.
func (b *BlocksCli) groupOf(client netip.Addr) *group {
	for _, r := range b.ranges {
		if r.prefix.Contains(client) {
			return r.group
		}
	}
	return nil
}
