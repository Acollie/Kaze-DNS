package blocklist

import (
	"errors"
	"time"
)

// MaxPause keeps a pause from being forgotten.
const MaxPause = 24 * time.Hour

var ErrPauseLength = errors.New("duration must be more than 0 and at most 24h")

// Pause turns the shared rules off for d and returns when they resume. The rules
// of groups stay on, so that a pause does not lift limits set for some clients.
// It replaces an earlier pause and does not survive a restart.
func (b *BlocksCli) Pause(d time.Duration) (time.Time, error) {
	if d <= 0 || d > MaxPause {
		return time.Time{}, ErrPauseLength
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pausedUntil = b.now().Add(d)
	return b.pausedUntil, nil
}

// Resume ends a pause early.
func (b *BlocksCli) Resume() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.pausedUntil = time.Time{}
}

// PausedUntil returns when blocking resumes, or the zero time if it is on.
func (b *BlocksCli) PausedUntil() time.Time {
	b.mu.RLock()
	defer b.mu.RUnlock()
	if !b.paused() {
		return time.Time{}
	}
	return b.pausedUntil
}

func (b *BlocksCli) paused() bool { return b.now().Before(b.pausedUntil) }
