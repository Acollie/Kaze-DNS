package blocklist

// Add blocks an entry. It also undoes an earlier Allow or Remove of the same
// entry.
func (b *BlocksCli) Add(input string) error {
	entry, err := parseEntry(input)
	if err != nil {
		return err
	}
	return b.change(entry, func() error {
		wasAllowed := b.allow.has(entry)
		b.allow.remove(entry)
		if b.allowCovers(entry) {
			return ErrAllowed
		}
		if !wasAllowed && (b.custom.has(entry) || b.inSources(entry)) {
			return ErrAlreadyExists
		}
		b.custom.add(entry)
		return nil
	})
}

// Allow exempts an entry from blocking, whichever list it is on.
func (b *BlocksCli) Allow(input string) error {
	entry, err := parseEntry(input)
	if err != nil {
		return err
	}
	return b.change(entry, func() error {
		b.allow.add(entry)
		return nil
	})
}

func (b *BlocksCli) setSource(source string, list entries) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.sources[source] = list
}
