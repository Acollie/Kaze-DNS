package blocklist

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"
)

const (
	// DefaultSource is the StevenBlack unified hosts list.
	DefaultSource = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"

	maxListBytes = 64 << 20
	minRetry     = 30 * time.Second
	maxRetry     = time.Hour
)

var httpClient = &http.Client{Timeout: time.Minute}

// Refresh loads source, an http(s) URL or a file path, and reloads it every
// interval until ctx ends; an interval of 0 loads it once. A failed load keeps
// the previous contents and is retried with a growing delay.
func (b *BlocksCli) Refresh(ctx context.Context, source string, interval time.Duration) {
	retry := minRetry
	for {
		wait := interval
		if n, err := b.Load(ctx, source); err != nil {
			if ctx.Err() != nil {
				return
			}
			wait = retry
			retry = min(retry*2, maxRetry)
			log.Printf("Failed to load blocklist %s, retrying in %s: %v", source, wait, err)
		} else {
			retry = minRetry
			log.Printf("Loaded %d entries from %s", n, source)
			if interval <= 0 {
				return
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// Load reads source once, replaces what it contributed before and returns the
// number of entries.
func (b *BlocksCli) Load(ctx context.Context, source string) (int, error) {
	content, err := read(ctx, source)
	if err != nil {
		return 0, err
	}
	list := parseBlockList(content)
	if list.len() == 0 {
		return 0, errors.New("no domains found")
	}
	b.setSource(source, list)
	return list.len(), nil
}

// parseBlockList understands hosts files, plain domain lists (including
// "*.name") and the "||name^" form of adblock lists. Other lines are ignored.
func parseBlockList(content string) entries {
	list := newEntries()
	for line := range strings.Lines(content) {
		line, _, _ = strings.Cut(line, "#")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if addr, err := netip.ParseAddr(fields[0]); err == nil {
			// Only null and loopback addresses mean "block".
			if !addr.IsUnspecified() && !addr.IsLoopback() {
				continue
			}
			fields = fields[1:]
		} else if len(fields) > 1 {
			continue
		}
		for _, field := range fields {
			if name, ok := strings.CutPrefix(field, "||"); ok {
				if name, ok = strings.CutSuffix(name, "^"); !ok {
					continue
				}
				field = "*." + name
			}
			entry := normalize(field)
			name := strings.TrimPrefix(entry, "*.")
			// Single labels are local names such as localhost.
			if strings.Contains(name, ".") && name != "localhost.localdomain" && ValidName(name) {
				list.add(entry)
			}
		}
	}
	return list
}

func read(ctx context.Context, source string) (string, error) {
	if !strings.HasPrefix(source, "http://") && !strings.HasPrefix(source, "https://") {
		content, err := os.ReadFile(source)
		return string(content), err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, source, nil)
	if err != nil {
		return "", err
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxListBytes+1))
	if err != nil {
		return "", err
	}
	if len(body) > maxListBytes {
		return "", fmt.Errorf("larger than %d bytes", maxListBytes)
	}
	return string(body), nil
}
