package guard

// What an alert rests on. The signals weigh very differently, and a line
// that says "read a trap" beside one that says "sent back a fake secret"
// does not show it: a scanner reads traps all day, and only the client a
// value was made for can send it back. Evidence names the kind, in words
// that stay the same, and Why says what it is worth.
const (
	// EvidenceTrapRead is a trap that was read. Scanners, rude crawlers and
	// mistyped URLs read traps too.
	EvidenceTrapRead = "trap_read"
	// EvidenceTrail is a request for the locked trap, whose path only
	// another trap names: the client read one and followed it.
	EvidenceTrail = "trail_followed"
	// EvidenceSecondTrap is a trap that holds fake secrets, read after one
	// of another kind.
	EvidenceSecondTrap = "second_trap"
	// EvidenceSecret is a fake secret that came back from the client it
	// was made for.
	EvidenceSecret = "secret_reused"
	// EvidenceMasked is the same with its middle hidden, known by its ends.
	EvidenceMasked = "masked_secret"
	// EvidenceForeign is a fake secret that was made for another client.
	EvidenceForeign = "foreign_secret"
	// EvidenceStale is a fake secret that was made for this client, too long
	// ago to say who sends it now.
	EvidenceStale = "stale_secret"
	// EvidenceLock is the locked trap opened with the client's own token.
	EvidenceLock = "lock_opened"
)

// Rests is the kind of evidence an alert rests on: the line's own word, or
// for a line written before lines had one, what its signal tells. It is
// empty for a line that is no evidence, such as a release.
func (e Event) Rests() string {
	if e.Evidence != "" {
		return e.Evidence
	}
	return map[string]string{
		"trap_hit":       EvidenceTrapRead,
		"secret_reuse":   EvidenceSecret,
		"masked_secret":  EvidenceMasked,
		"foreign_secret": EvidenceForeign,
		"stale_secret":   EvidenceStale,
		"trap_unlocked":  EvidenceLock,
	}[e.Signal]
}

// Why says in a sentence what a kind of evidence is worth, for the line
// that raises a client: watch and the messages say it there.
func Why(evidence string) string {
	return map[string]string{
		EvidenceTrapRead:   "A hint: scanners and crawlers ask for such paths too.",
		EvidenceTrail:      "Strong: only a trap names this path, so it read one and followed it.",
		EvidenceSecondTrap: "More than a hint: it went on to a second trap of another kind, and this one holds secrets. Scanners do that too.",
		EvidenceSecret:     "Proof: that value was made for this client alone.",
		EvidenceMasked:     "Proof by its ends: they match a value made for this client alone.",
		EvidenceForeign:    "A hint: that value was made for another client, so the two share it, or someone was sent a link.",
		EvidenceStale:      "A hint: that value was made for this address long ago, and whoever kept it may be someone else.",
		EvidenceLock:       "Proof: the token that opens it was made for this client alone.",
	}[evidence]
}

// Rises reports a line that raised its client's level, or put it on the
// trail: the one that says why.
func (e Event) Rises() bool {
	return (e.From != e.Level || e.Signal == SignalTrail) && e.Level != Normal.String() && Why(e.Rests()) != "" // a kind this version has no sentence for says nothing
}
