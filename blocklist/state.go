package blocklist

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"slices"
)

// ErrNotSaved means that a change was undone because it could not be saved.
var ErrNotSaved = errors.New("change not saved")

// decision is the outcome of the changes made to one entry while running.
type decision string

const (
	decidedBlock  decision = "block"
	decidedAllow  decision = "allow"
	decidedRemove decision = "remove" // of an entry that the configuration adds
)

// stateFile is the JSON form of the decisions. Downloaded lists and entries
// from the configuration are not in it.
type stateFile struct {
	Block  []string `json:"block"`
	Allow  []string `json:"allow"`
	Remove []string `json:"remove"`
}

// UseState applies the changes saved in path and saves later ones there. Call
// it once, after adding the configured entries, which the saved changes
// override. It fails if the file is damaged or cannot be written.
func (b *BlocksCli) UseState(path string) error {
	b.changeMu.Lock()
	defer b.changeMu.Unlock()

	content, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	var state stateFile
	if len(bytes.TrimSpace(content)) > 0 {
		dec := json.NewDecoder(bytes.NewReader(content))
		dec.DisallowUnknownFields() // the next save would drop them
		if err := dec.Decode(&state); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	decisions := map[string]decision{}
	for _, group := range []struct {
		entries []string
		d       decision
	}{{state.Block, decidedBlock}, {state.Remove, decidedRemove}, {state.Allow, decidedAllow}} {
		for _, input := range group.entries {
			entry, err := parseEntry(input)
			if err != nil {
				return fmt.Errorf("%s: %w", path, err)
			}
			decisions[entry] = group.d
		}
	}

	b.configured = map[string]bool{}
	b.mu.Lock()
	for _, set := range []entries{b.custom, b.allow} {
		for name := range set.exact {
			b.configured[name] = true
		}
		for name := range set.wildcard {
			b.configured["*."+name] = true
		}
	}
	for entry, d := range decisions {
		if d == decidedRemove && !b.configured[entry] {
			delete(decisions, entry) // no longer configured, so nothing to undo
			continue
		}
		if (d != decidedBlock && b.custom.has(entry)) || (d != decidedAllow && b.allow.has(entry)) {
			log.Printf("Saved change %q for %s overrides the configuration", d, entry)
		}
		b.custom.set(entry, d == decidedBlock)
		b.allow.set(entry, d == decidedAllow)
	}
	b.mu.Unlock()

	b.decisions = decisions
	b.statePath = path
	return b.save()
}

// change runs fn, which may alter entry in the custom and allow sets, and saves
// the result. If either step fails, the entry is left as it was. The file is
// written without holding mu, so that queries do not wait for the disk.
func (b *BlocksCli) change(entry string, fn func() error) error {
	b.changeMu.Lock()
	defer b.changeMu.Unlock()

	b.mu.Lock()
	wasCustom, wasAllowed := b.custom.has(entry), b.allow.has(entry)
	restore := func() {
		b.custom.set(entry, wasCustom)
		b.allow.set(entry, wasAllowed)
	}
	if err := fn(); err != nil {
		restore()
		b.mu.Unlock()
		return err
	}
	isCustom, isAllowed := b.custom.has(entry), b.allow.has(entry)
	b.mu.Unlock()

	if b.statePath == "" {
		return nil
	}
	previous, existed := b.decisions[entry]
	switch {
	case isAllowed:
		b.decisions[entry] = decidedAllow
	case isCustom:
		b.decisions[entry] = decidedBlock
	case b.configured[entry]:
		b.decisions[entry] = decidedRemove
	default:
		delete(b.decisions, entry)
	}
	if err := b.save(); err != nil {
		if existed {
			b.decisions[entry] = previous
		} else {
			delete(b.decisions, entry)
		}
		b.mu.Lock()
		restore()
		b.mu.Unlock()
		return fmt.Errorf("%w: %w", ErrNotSaved, err)
	}
	return nil
}

// save replaces the state file in one step, so that a crash leaves either the
// old or the new version. The caller holds changeMu.
func (b *BlocksCli) save() error {
	state := stateFile{Block: []string{}, Allow: []string{}, Remove: []string{}}
	for entry, d := range b.decisions {
		switch d {
		case decidedBlock:
			state.Block = append(state.Block, entry)
		case decidedAllow:
			state.Allow = append(state.Allow, entry)
		case decidedRemove:
			state.Remove = append(state.Remove, entry)
		}
	}
	slices.Sort(state.Block)
	slices.Sort(state.Allow)
	slices.Sort(state.Remove)
	content, err := json.MarshalIndent(state, "", "  ")
	if err != nil {
		return err
	}

	tmp, err := os.CreateTemp(filepath.Dir(b.statePath), filepath.Base(b.statePath)+".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // fails harmlessly after the rename
	_, err = tmp.Write(append(content, '\n'))
	if err == nil {
		err = tmp.Sync()
	}
	if err = errors.Join(err, tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), b.statePath)
}
