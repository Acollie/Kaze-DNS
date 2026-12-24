// Package blocklist decides which domain names are blocked.
//
// An entry is either a plain name, which matches only itself, or "*.name",
// which matches name and everything below it.
package blocklist

import (
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

var (
	ErrAlreadyExists = errors.New("already exists")
	ErrDoesNotExist  = errors.New("does not exist")
	ErrAllowed       = errors.New("covered by a wider allowlist entry")
	ErrInvalid       = errors.New("not a valid domain name")
)

// BlocksCli is a set of blocked names, safe for concurrent use.
type BlocksCli struct {
	// changeMu serializes changes and guards statePath and decisions. It is
	// taken before mu.
	changeMu   sync.Mutex
	statePath  string // empty if changes are not saved
	decisions  map[string]decision
	configured map[string]bool // entries added before UseState

	mu      sync.RWMutex
	custom  entries            // added one by one
	sources map[string]entries // downloaded lists by source, replaced on refresh
	allow   entries            // wins over custom and sources

	ranges    []clientRange   // groups of clients with rules of their own
	groupOnly map[string]bool // sources that only groups use

	pausedUntil time.Time
	now         func() time.Time
}

func New() *BlocksCli {
	return &BlocksCli{
		custom:  newEntries(),
		sources: map[string]entries{},
		allow:   newEntries(),
		now:     time.Now,
	}
}

type entries struct {
	exact    map[string]struct{}
	wildcard map[string]struct{} // keyed without the "*."
}

func newEntries() entries {
	return entries{exact: map[string]struct{}{}, wildcard: map[string]struct{}{}}
}

// slot returns the map an entry belongs in and its key there.
func (e entries) slot(entry string) (map[string]struct{}, string) {
	if name, ok := strings.CutPrefix(entry, "*."); ok {
		return e.wildcard, name
	}
	return e.exact, entry
}

func (e entries) add(entry string) {
	m, key := e.slot(entry)
	m[key] = struct{}{}
}

func (e entries) has(entry string) bool {
	m, key := e.slot(entry)
	_, ok := m[key]
	return ok
}

func (e entries) remove(entry string) {
	m, key := e.slot(entry)
	delete(m, key)
}

func (e entries) set(entry string, present bool) {
	if present {
		e.add(entry)
	} else {
		e.remove(entry)
	}
}

func (e entries) len() int { return len(e.exact) + len(e.wildcard) }

// matches reports whether name is covered by an exact or wildcard entry.
func (e entries) matches(name string) bool {
	if _, ok := e.exact[name]; ok {
		return true
	}
	if len(e.wildcard) == 0 {
		return false
	}
	for {
		if _, ok := e.wildcard[name]; ok {
			return true
		}
		_, parent, ok := strings.Cut(name, ".")
		if !ok {
			return false
		}
		name = parent
	}
}

// normalize makes hosts-file entries and DNS question names comparable:
// DNS names are case-insensitive and questions carry a trailing dot.
func normalize(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// parseEntry turns user input into an entry. It accepts a name, "*.name" or a
// URL, of which only the host is used.
func parseEntry(input string) (string, error) {
	input = strings.TrimSpace(input)
	if strings.Contains(input, "://") {
		u, err := url.Parse(input)
		if err != nil {
			return "", fmt.Errorf("%q: %w", input, ErrInvalid)
		}
		input = u.Hostname()
	}
	entry := normalize(input)
	if !ValidName(strings.TrimPrefix(entry, "*.")) {
		return "", fmt.Errorf("%q: %w", input, ErrInvalid)
	}
	return entry, nil
}

// ValidName reports whether a normalized name could be a DNS name rather than
// an IP address or stray text.
func ValidName(name string) bool {
	if name == "" || len(name) > 253 {
		return false
	}
	labels := strings.Split(name, ".")
	for _, label := range labels {
		if label == "" || len(label) > 63 {
			return false
		}
		for _, c := range label {
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return false
			}
		}
	}
	return strings.Trim(labels[len(labels)-1], "0123456789") != ""
}
