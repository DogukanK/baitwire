package guard

import (
	"encoding/json"
	"net/netip"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

// Recall takes one line of the alert log this guard, or one before it with
// the same log, wrote. The client it names gets the level the line says,
// if that is higher than the one it has, until TTL after the line was
// written; a line that releases it makes it normal. It is for a guard that
// has served nothing yet, with the lines in the order they were written,
// and Recalled ends it. This is how levels outlast a restart: the log is
// the only record of them, and a block that a restart lifts is one a
// client can wait out.
//
// A line that is no alert changes nothing, nor does one whose signal did
// not renew the level when it was written (NoRenew): read back, it would
// give the client a time it never had. Recall reports false for a line
// that names a client this guard does not know as one, as an IPv6 prefix
// wider than IPv6Prefix: no request would ever match it.
//
// The trap reads among the lines are followed as they were when they were
// written, so that a client is on the trail again, or as near to it as it
// was: see Trail.
//
// A line of a proxy nobody named (UnlistedProxy) also has that one peer
// spared again, as it was.
//
// What the app answered a client before the restart is not in the alert
// log: the counts a confirmation tells start again.
func (g *Guard) Recall(line []byte) (known bool) {
	var e struct {
		V       float64   `json:"v"` // any number: a line is passed over for its version before its fields are read
		ID      string    `json:"id"`
		Decoy   string    `json:"decoy"`
		From    string    `json:"from"`
		TS      time.Time `json:"ts"`
		Client  string    `json:"client"`
		Signal  string    `json:"signal"`
		Level   string    `json:"level"`
		Trail   bool      `json:"trail"`
		Steps   []string  `json:"steps"`
		NoRenew bool      `json:"no_renew"`
		Proxy   string    `json:"unlisted_proxy"`
	}
	if json.Unmarshal(line, &e) != nil || e.Client == "" || e.TS.IsZero() {
		return true
	}
	if e.V > AlertSchema { // a newer baitwire's: what its fields mean now is not known here
		return false
	}
	client := keyOf(e.Client, g.IPv6Prefix)
	if !isClient(client, g.IPv6Prefix) {
		return false
	}
	switch {
	case e.Signal == "released":
		g.state.forget(client, e.TS)
		g.unlisted.forget(client, g.IPv6Prefix)
	case !e.NoRenew:
		d := g.decoyOf(e.Decoy)
		why := Reason{Alert: shortOf(e.ID), TS: e.TS.UTC(), Signal: signalOf(e.Signal)}
		if d != nil {
			why.Decoy = d.ID
		}
		taken := g.state.recall(client, levelOf(e.Level), e.TS, why, levelOf(e.Level) > levelOf(e.From))
		if taken {
			from := why
			if e.Signal != SignalTrail { // it was on the trail before this line, which says no more
				from = Reason{Alert: why.Alert, TS: why.TS, Signal: SignalTrail, Renewal: true}
			}
			g.state.retrace(client, g.kindsOf(e.Steps), e.Trail || e.Signal == SignalTrail, from)
			if e.Signal == "trap_hit" && d != nil {
				why.Signal = SignalTrail
				g.state.follow(client, d, why)
			}
		}
		// A peer that was spared stays so: its client is above normal now, so
		// the header it sends next would come too late to spare it.
		if a, err := netip.ParseAddr(e.Proxy); taken && err == nil && proxy.Near(a) && keyOf(e.Proxy, g.IPv6Prefix) == client {
			at := e.TS
			if now := g.Now(); at.After(now) {
				at = now
			}
			g.unlisted.recall(a, at)
		}
	}
	return true
}

// Recalled ends the reading of a log, and says how many clients are
// suspect and how many confirmed for it.
func (g *Guard) Recalled() (suspect, confirmed int) {
	g.state.trim()
	return g.state.count()
}

// isClient reports whether s names a client as keyOf does with bits.
func isClient(s string, bits int) bool {
	if a, err := netip.ParseAddr(s); err == nil {
		key, _ := clientOf(a, bits)
		return key == s
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return false
	}
	key, width := clientOf(p.Addr(), bits)
	return p.Bits() == width && key == s
}

// A log read back holds as many strings as it has lines, of any length if
// serve did not write it, and the table may hold a million clients: what
// it keeps of a line is a string of this program's own, or a short copy.

// decoyOf is the plan's trap of that id, or nil for one the plan does not
// have.
func (g *Guard) decoyOf(id string) *Decoy {
	for i := range g.Plan.Decoys {
		if g.Plan.Decoys[i].ID == id {
			return &g.Plan.Decoys[i]
		}
	}
	return nil
}

// signalOf is this program's own copy of a signal's name, or "other" for
// one it does not know.
func signalOf(s string) string {
	for _, known := range alertSignals {
		if s == known {
			return known
		}
	}
	return "other"
}

// shortOf is an alert's id as serve writes one, twelve hex digits, in a
// copy of its own; anything longer is no id of serve's and is not kept.
func shortOf(id string) string {
	if len(id) > 16 {
		return ""
	}
	return strings.Clone(id)
}

// Schema reads the version a line of either log carries, and whether the
// line is an alert, which has a signal, or a request, which has none. A
// line with no v is of version 1. ok is false for a line that is no JSON
// object, or whose v is no number: serve writes neither.
//
// A reader asks this before it reads a line's fields: above AlertSchema
// for an alert, or the access log's number for a request, the fields may
// not mean what they did.
func Schema(line []byte) (v float64, alert, ok bool) {
	var l struct {
		V      *float64 `json:"v"`
		Signal any      `json:"signal"`
	}
	if json.Unmarshal(line, &l) != nil {
		return 0, false, false
	}
	v = 1
	if l.V != nil {
		v = *l.V
	}
	return v, l.Signal != nil && l.Signal != "", true
}
