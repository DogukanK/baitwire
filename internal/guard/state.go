package guard

import (
	"net/netip"
	"slices"
	"sort"
	"sync"
	"time"
)

// keyOf names the client of an address, as the table, the fake secrets and
// the alerts know it, with bits the length of an IPv6 client's prefix:
//   - an IPv4 address, or an IPv4-mapped one, is a client of its own;
//   - an IPv6 address is its prefix of that length, 2001:db8:1:2::/64 by
//     default, since a host or a home is given a /64 at least and may send
//     from any address in it; with bits 128 it is the address itself;
//   - an address that holds a client's IPv4 address is that IPv4 client:
//     NAT64's 64:ff9b::/96, where a translator in front shows every IPv4
//     client in one /64, Teredo's 2001::/32, whose /64 is its relay's, and
//     6to4's 2002::/16, whose IPv4 site holds a /48;
//   - an address no prefix length can be known for, or that names one host
//     by design, is a client of its own: the local-use NAT64 prefix
//     64:ff9b:1::/48, IPv4-compatible ::/96 (with :: and ::1), and
//     link-local fe80::/10 with its zone.
//
// A key, or any prefix no wider than one client, names the same client;
// anything else is kept as it is, and names none.
func keyOf(s string, bits int) string {
	a, err := netip.ParseAddr(s)
	if err == nil {
		key, _ := clientOf(a, bits)
		return key
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return s
	}
	if key, width := clientOf(p.Addr(), bits); p.Bits() >= width {
		return key
	}
	return s
}

// ClientOf is the client an address belongs to, as the alert log names it,
// for a guard that names an IPv6 client by bits leading bits (64 if zero).
// The access log has addresses and the alert log clients: this joins them.
func ClientOf(addr string, bits int) string {
	if bits == 0 {
		bits = 64
	}
	return keyOf(addr, bits)
}

var (
	nat64      = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local = netip.MustParsePrefix("64:ff9b:1::/48")
	teredo     = netip.MustParsePrefix("2001::/32")
	sixToFour  = netip.MustParsePrefix("2002::/16")
	compatible = netip.MustParsePrefix("::/96")
	linkLocal  = netip.MustParsePrefix("fe80::/10")
)

// clientOf is keyOf for an address, and how many of its leading bits
// another address must share with it to be the same client.
func clientOf(a netip.Addr, bits int) (key string, width int) {
	switch {
	case a.Is4():
		return a.String(), 32
	case a.Is4In6():
		return a.Unmap().WithZone("").String(), 128
	}
	plain := a.WithZone("")
	if v4, width, ok := embedded(plain); ok {
		return v4.String(), width
	}
	switch {
	case linkLocal.Contains(plain):
		return a.String(), 128 // the zone too: one link's host is not another's
	case nat64Local.Contains(plain), compatible.Contains(plain), bits >= 128:
		return plain.String(), 128
	}
	p, _ := plain.Prefix(bits)
	return p.String(), bits
}

// embedded is the IPv4 address that an IPv6 one stands for, where a
// translator in front made it of one: that address is the client. width is
// how many leading bits of the IPv6 address say so.
func embedded(plain netip.Addr) (v4 netip.Addr, width int, ok bool) {
	b := plain.As16()
	ipv4 := func(at int, xor byte) netip.Addr {
		return netip.AddrFrom4([4]byte{b[at] ^ xor, b[at+1] ^ xor, b[at+2] ^ xor, b[at+3] ^ xor})
	}
	switch {
	case nat64.Contains(plain):
		return ipv4(12, 0), 128, true
	case teredo.Contains(plain): // the client's public address, sent inverted
		return ipv4(12, 0xff), 128, true
	case sixToFour.Contains(plain):
		return ipv4(2, 0), 48, true
	}
	return netip.Addr{}, 0, false
}

// Level is how sure we are that a client is attacking.
type Level int

const (
	Normal    Level = iota
	Suspect         // touched a trap: a typo or a curious user can do that too
	Confirmed       // used a secret that only a trap ever handed out
)

func (l Level) String() string {
	return [...]string{"normal", "suspect", "confirmed"}[l]
}

// levelOf is the level of a name, and Normal for any other word.
func levelOf(name string) Level {
	switch name {
	case "suspect":
		return Suspect
	case "confirmed":
		return Confirmed
	}
	return Normal
}

// tracker keeps each client's level. A level only rises through raise; it
// falls back to Normal once ttl has passed since the client's last raise.
type tracker struct {
	mu  sync.Mutex
	ttl time.Duration
	max int
	now func() time.Time
	m   map[string]tracked
	// released is when each client was last released, as far as recall has
	// read: a line written just before a release can stand after it.
	released map[string]time.Time
}

// maxReleased is how many releases recall remembers. An operator makes
// them, one request each, so there are few; past that the oldest lines
// that could stand out of order are a day's work behind.
const maxReleased = 10_000

type tracked struct {
	level Level
	at    time.Time
	// guesses are the masked secrets the client sent that were none of its
	// own: see shortened. They go with the level.
	guesses int
	// first is the alert that raised the client from Normal, and served,
	// writes and redirected what the app has answered it since: what a
	// confirmation tells.
	first                      time.Time
	served, writes, redirected int
	// copies are its requests the tap saw a copy of since then.
	copies int
	// why is the alert that last raised the client's level. passed are
	// its requests for the app that were passed on while it was suspect
	// and while it was confirmed, which blocking would have refused, and
	// refused those that were.
	why     Reason
	passed  [2]int
	refused int
	// steps are the kinds of trap it read, trail the alert that put it on
	// the trail, if one did, and passedTrail the requests of passed[0] that
	// came after that: see Trail.
	steps       Trail
	trail       Reason
	passedTrail int
	// usedBy are the other clients that sent a fake secret made for this
	// one, the first maxUsedBy of them.
	usedBy []string
}

// maxUsedBy is how many clients are kept for that.
const maxUsedBy = 5

// Reason is the alert that put a client at its level: enough to find its
// line in the alert log, and to say in a word what it was.
type Reason struct {
	Alert  string    `json:"alert,omitempty"` // the line's id; absent when the level was read back from a line without one
	TS     time.Time `json:"ts"`
	Signal string    `json:"signal"`
	Decoy  string    `json:"decoy,omitempty"`
	// Renewal marks a reason that is not the alert that raised the client
	// but a later one that renewed its level: all that a log read back
	// still held, where the line that raised it had left the time read.
	Renewal bool `json:"renewal,omitempty"`
}

func newTracker(ttl time.Duration, max int, now func() time.Time) *tracker {
	return &tracker{ttl: ttl, max: max, now: now, m: map[string]tracked{}}
}

func (t *tracker) current(client string, now time.Time) Level {
	e, ok := t.m[client]
	if !ok || now.Sub(e.at) >= t.ttl {
		return Normal
	}
	return e.level
}

// raise lifts client to at least to, restarts its clock, and reports the
// level before and after. A raise to Normal, a signal that says nothing of
// the client itself, changes nothing: it neither restarts the clock nor
// takes a place in the table.
func (t *tracker) raise(client string, to Level) (from, now Level) {
	return t.raiseFor(client, to, Reason{})
}

// raiseFor is raise for an alert: why is kept as the level's reason if it
// raises the client.
func (t *tracker) raiseFor(client string, to Level, why Reason) (from, now Level) {
	t.mu.Lock()
	defer t.mu.Unlock()
	at := t.now()
	from = t.current(client, at)
	if to == Normal {
		return from, from
	}
	now = max(from, to)
	if _, ok := t.m[client]; !ok && len(t.m) >= t.max {
		t.evict(at)
	}
	e := tracked{level: now, at: at, first: at}
	if from != Normal { // what it guessed and did goes with its level
		e = t.m[client]
		e.level, e.at = now, at
	}
	if now > from { // under the same lock: two requests at once cannot give a level one's reason and the other's
		e.why = why
	}
	t.m[client] = e
	return from, now
}

// pass counts a request for the app that is passed on from a client that
// stood at s, which is above Normal.
func (t *tracker) pass(client string, s standing) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[client]; ok && s.level > Normal {
		e.passed[s.level-Suspect] = min(e.passed[s.level-Suspect]+1, 1<<30)
		if s.trail && s.level == Suspect {
			e.passedTrail = min(e.passedTrail+1, 1<<30)
		}
		t.m[client] = e
	}
}

// used notes on a client above Normal that another one sent a fake secret
// made for it. It raises neither.
func (t *tracker) used(client, by string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[client]; ok && t.current(client, t.now()) > Normal && len(e.usedBy) < maxUsedBy && !slices.Contains(e.usedBy, by) {
		e.usedBy = append(slices.Clip(e.usedBy), by) // a list above handed out is not written to
		t.m[client] = e
	}
}

// refuse counts a request of a blocked client that got the not-found
// answer in the app's place.
func (t *tracker) refuse(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[client]; ok {
		e.refused = min(e.refused+1, 1<<30)
		t.m[client] = e
	}
}

// recall gives client the level a line of the alert log says it had at
// at, as the raise that wrote the line did: for a table that has served
// nothing yet, line by line in the order they were written. A level whose
// ttl has run out since is not taken up, nor one from before a release, and
// then recall reports false.
func (t *tracker) recall(client string, level Level, at time.Time, why Reason, rise bool) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	if at.After(now) { // written by a clock that was ahead of this one
		at = now
	}
	if level == Normal || now.Sub(at) >= t.ttl || !at.After(t.released[client]) {
		return false
	}
	e, ok := t.m[client]
	if !ok || at.Sub(e.at) >= t.ttl { // none, or one that had run out by then
		// A table that makes room one tenth at a time sorts itself again
		// for every tenth: a log of a million clients would cost ninety
		// sorts. Read back, it may hold twice its size until it is cut
		// to size once, by trim.
		if !ok && len(t.m) >= 2*t.max {
			t.evictTo(now, t.max)
		}
		e = tracked{first: at}
	}
	// The line that raised it to where it is, as raise notes it; until one
	// is read, the first that names it, as a renewal.
	if rise && level >= e.level {
		e.why = why
	} else if e.why.Signal == "" {
		e.why, e.why.Renewal = why, true
	}
	e.level = max(e.level, level)
	if at.After(e.at) {
		e.at = at
	}
	t.m[client] = e
	return true
}

// forget is a release read back from the log: the client is Normal, and
// stays so for lines written before at.
func (t *tracker) forget(client string, at time.Time) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[client]; ok && !e.at.After(at) {
		delete(t.m, client)
	}
	if t.released == nil {
		t.released = map[string]time.Time{}
	}
	if len(t.released) < maxReleased && at.After(t.released[client]) {
		t.released[client] = at
	}
}

// trim ends a recall: the table is cut to its size, and what was kept
// only for the reading is let go.
func (t *tracker) trim() {
	t.mu.Lock()
	defer t.mu.Unlock()
	if len(t.m) > t.max {
		t.evictTo(t.now(), t.max)
	}
	t.released = nil
}

// answered counts a request the app answered a client above Normal, and
// what the app made of it if it was a write.
func (t *tracker) answered(client string, took Took) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[client]
	if !ok || t.current(client, t.now()) == Normal {
		return
	}
	defer func() { t.m[client] = e }()
	e.served = min(e.served+1, 1<<30)
	switch took {
	case TookWrite:
		e.writes = min(e.writes+1, 1<<30)
	case TookRedirect:
		e.redirected = min(e.redirected+1, 1<<30)
	}
}

// story is when a client above Normal was first raised, and what the app
// has answered it since, and how many copies the tap saw.
func (t *tracker) story(client string) (first time.Time, served, writes, redirected, copies int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.m[client]
	return e.first.UTC(), e.served, e.writes, e.redirected, e.copies
}

// copied counts a request of a client above Normal that the tap saw a copy
// of: what the app answered it is not known.
func (t *tracker) copied(client string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[client]; ok && t.current(client, t.now()) > Normal {
		e.copies = min(e.copies+1, 1<<30)
		t.m[client] = e
	}
}

// guessed adds n to the masked secrets a client above Normal sent that
// were none of its own, and returns how many that makes.
func (t *tracker) guessed(client string, n int) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	e, ok := t.m[client]
	if !ok || t.current(client, t.now()) == Normal {
		return n
	}
	e.guesses = min(e.guesses+n, 1<<20)
	t.m[client] = e
	return e.guesses
}

func (t *tracker) level(client string) Level {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.current(client, t.now())
}

// evict makes room by dropping a tenth of the table, lowest level and
// oldest first, so a flood of new addresses costs one sort per many
// requests instead of a scan per request.
func (t *tracker) evict(at time.Time) {
	t.evictTo(at, len(t.m)-max(1, len(t.m)/10))
}

// evictTo drops clients until keep are left, lowest level and oldest first.
func (t *tracker) evictTo(at time.Time, keep int) {
	type row struct {
		client string
		tracked
	}
	rows := make([]row, 0, len(t.m))
	for c, e := range t.m {
		if at.Sub(e.at) >= t.ttl {
			e.level = Normal // expired entries go first
		}
		rows = append(rows, row{c, e})
	}
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].level != rows[j].level {
			return rows[i].level < rows[j].level
		}
		return rows[i].at.Before(rows[j].at)
	})
	for _, r := range rows[:max(0, len(rows)-keep)] {
		delete(t.m, r.client)
	}
}

// Client is a client above normal, as the admin listener lists it.
type Client struct {
	Addr       string    `json:"client"`
	Level      string    `json:"level"`
	LastSignal time.Time `json:"last_signal"`
	// Until is when the level ends if no signal renews it: LastSignal and
	// the ttl.
	Until time.Time `json:"until"`
	// Blocked says whether its requests for the app get the not-found
	// answer now, as the policy has it. Allowed marks one that is let
	// through all the same: an address the allow list names.
	Blocked bool `json:"blocked"`
	Allowed bool `json:"allowed,omitempty"`
	// NotBlocked is why a client that the policy would block is not: see
	// NotBlockedProxy and NotBlockedObserve.
	NotBlocked string `json:"not_blocked,omitempty"`
	// Reason is the alert that raised it to this level.
	Reason *Reason `json:"reason,omitempty"`
	// Trail is the alert that put it on the trail: it read a trap and went
	// on to the next. Absent if it did not.
	Trail *Reason `json:"trail,omitempty"`
	// ValueUsedBy are other clients that sent a fake secret made for this
	// one, five at most: often one attacker that changes its address.
	ValueUsedBy []string `json:"value_used_by,omitempty"`
	// FirstAlert is when it left normal. Since then the app answered
	// Served of its requests. PassedAsSuspect and PassedAsConfirmed are
	// its requests for the app that were passed on while it was at that
	// level, which --block-from suspect and --policy block would have
	// refused, PassedOnTrail those of PassedAsSuspect it sent once on the
	// trail, which --block-from trail would have refused, and Refused those
	// that got the not-found answer instead. The counts
	// start again at a restart, and with a level that ran out or was
	// released.
	FirstAlert        time.Time `json:"first_alert"`
	Served            int       `json:"served"`
	PassedAsSuspect   int       `json:"passed_as_suspect"`
	PassedAsConfirmed int       `json:"passed_as_confirmed"`
	PassedOnTrail     int       `json:"passed_on_trail"`
	Refused           int       `json:"refused"`
	// Copied are its requests that went straight to the app and were seen
	// as copies, by a sensor's tap. None of them is in Served.
	Copied int `json:"copied,omitempty"`
}

// above lists the clients above Normal, most recent signal first.
func (t *tracker) above() []Client {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	out := []Client{}
	for c, e := range t.m {
		if l := t.current(c, now); l > Normal {
			one := Client{Addr: c, Level: l.String(), LastSignal: e.at.UTC(), Until: e.at.Add(t.ttl).UTC(),
				FirstAlert: e.first.UTC(), Served: e.served, PassedAsSuspect: e.passed[0], PassedAsConfirmed: e.passed[1], PassedOnTrail: e.passedTrail, Refused: e.refused, Copied: e.copies, ValueUsedBy: e.usedBy}
			if e.why.Signal != "" {
				why := e.why
				one.Reason = &why
			}
			if e.trail.Signal != "" {
				trail := e.trail
				one.Trail = &trail
			}
			out = append(out, one)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].LastSignal.After(out[j].LastSignal) })
	return out
}

// count is how many clients are suspect and how many confirmed now.
func (t *tracker) count() (suspect, confirmed int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for c := range t.m {
		switch t.current(c, now) {
		case Suspect:
			suspect++
		case Confirmed:
			confirmed++
		}
	}
	return suspect, confirmed
}

// release drops client back to Normal and reports the level it had.
func (t *tracker) release(client string) Level {
	t.mu.Lock()
	defer t.mu.Unlock()
	from := t.current(client, t.now())
	delete(t.m, client)
	return from
}
