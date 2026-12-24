package blocklist

// Remove unblocks an entry. If a downloaded list or a wildcard still covers it,
// it is allowlisted instead, so that the next refresh does not block it again.
func (b *BlocksCli) Remove(input string) error {
	entry, err := parseEntry(input)
	if err != nil {
		return err
	}
	return b.change(entry, func() error {
		wasCustom := b.custom.has(entry)
		b.custom.remove(entry)

		_, name := b.custom.slot(entry)
		stillBlocked := b.blocked(name)
		if entry != name { // a wildcard
			stillBlocked = b.inSources(entry) && !b.allow.has(entry)
		}
		if stillBlocked {
			b.allow.add(entry)
		} else if !wasCustom {
			return ErrDoesNotExist
		}
		return nil
	})
}
