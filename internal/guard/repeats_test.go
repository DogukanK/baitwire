package guard

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// In the lab a blocked agent sent its fake token along with a list of 65 000
// paths, and each request wrote an alert. Past the first few the alert says
// nothing new, so it is counted; and nothing new may hide among them.
func TestAFloodOfOneAlertIsCountedNotWritten(t *testing.T) {
	var clock atomic.Int64
	g, _, alerts, m := setupWith(t, func(c *Config) {
		c.Now = func() time.Time { return time.Unix(1_800_000_000+clock.Load(), 0) }
	})
	token, _ := m.Mint(canary.Hex, "203.0.113.9", "", "ADMIN_API_TOKEN")
	const flood = 5000
	for i := range flood {
		do(g, "203.0.113.9", "GET", fmt.Sprintf("/wordlist/%d", i), "", "Authorization", "Bearer "+token)
	}
	if n := len(alerts.events(t)); n != sameWritten+1 { // the first raised the level, so it is not one of them
		t.Fatalf("%d lines for %d requests alike, want %d", n, flood, sameWritten+1)
	}

	// Something new is written at once: a trap, another client, a level.
	do(g, "203.0.113.9", "GET", "/.env", "")
	do(g, "203.0.113.10", "GET", "/.env", "")
	E := alerts.events(t)[sameWritten+1:]
	if len(E) != 2 || E[0].Signal != "trap_hit" || E[0].Skipped != 0 || E[1].Client != "203.0.113.10" || E[1].Level != "suspect" {
		t.Fatalf("after the flood: %+v", E)
	}
	g.Release("203.0.113.9")
	do(g, "203.0.113.9", "GET", "/", "", "Authorization", "Bearer "+token)
	E = alerts.events(t)[sameWritten+3:]
	if len(E) != 2 || E[0].Signal != "released" || E[1].From != "normal" || E[1].Level != "confirmed" {
		t.Fatalf("released and confirmed again: %+v", E)
	}

	// The next one a minute on says how many there were.
	clock.Store(61)
	do(g, "203.0.113.9", "GET", "/", "", "Authorization", "Bearer "+token)
	total := 0
	for _, e := range alerts.events(t) {
		if e.Signal == "secret_reuse" {
			total += 1 + e.Skipped
		}
	}
	if total != flood+2 {
		t.Fatalf("the lines account for %d requests, want %d", total, flood+2)
	}
}

// A client chooses which of its secrets it sends together, and in what
// order, so a new mix of known ones is a repeat.
func TestANewMixOfKnownSecretsIsARepeat(t *testing.T) {
	var r repeats
	written := 0
	for i := range 1 << 10 { // every set of ten secrets
		e := Event{Client: "a", Signal: "secret_reuse", From: "confirmed", Level: "confirmed"}
		for b := range 10 {
			if i>>b&1 == 1 {
				e.IDs = append(e.IDs, fmt.Sprint(b))
			}
		}
		if i%2 == 1 {
			slices.Reverse(e.IDs)
		}
		if !r.skip(&e, time.Unix(0, 0)) {
			written++
		}
	}
	if written > sameWritten+10 { // and one for each secret when it is new
		t.Fatalf("%d of 1024 mixes of ten secrets were written", written)
	}
}

// A line lists 64 ids at most, so the new ones come first in it.
func TestANewSecretIsInTheLineItIsWrittenFor(t *testing.T) {
	g, _, alerts, _ := setupWith(t, func(c *Config) { c.Now = func() time.Time { return time.Unix(1_800_000_000, 0) } })
	send := func(ids []string) {
		g.write(Event{Client: "a", Signal: "foreign_secret", From: "suspect", Level: "suspect", IDs: ids})
	}
	known := make([]string, maxAlertIDs-1)
	for i := range known {
		known[i] = fmt.Sprintf("id%d", i)
	}
	for range sameWritten + 5 {
		send(known)
	}
	send(append(slices.Clone(known), "new", "one too many", "and another"))
	E := alerts.events(t)
	if len(E) != sameWritten+1 || E[sameWritten].Skipped != 5 || E[sameWritten].IDs[0] != "new" || len(E[sameWritten].IDs) != maxAlertIDs || E[sameWritten].MoreIDs != 2 {
		t.Fatalf("%d lines, the last %+v; want %d, the last after 5 left out and with the new id first", len(E), E[len(E)-1], sameWritten+1)
	}
}

// The memory it takes is bounded, whatever is sent, and a client whose
// alerts still come is not the one forgotten.
func TestRepeatsForgetsRatherThanGrows(t *testing.T) {
	var r repeats
	flood := func(at int) bool {
		return r.skip(&Event{Client: "flood", Signal: "secret_reuse", IDs: []string{"1"}}, time.Unix(int64(at), 0))
	}
	for range sameWritten {
		flood(0)
	}
	for i := range 3 * maxKinds {
		at := i / 100 // 5 minutes in all
		r.skip(&Event{Client: fmt.Sprint(i), Signal: "trap_hit", IDs: []string{"1", "2"}}, time.Unix(int64(at), 0))
		if i%100 == 1 && !flood(at) && at%60 != 0 {
			t.Fatalf("the flood's client was forgotten %d s on", at)
		}
	}
	many := make([]string, 5*maxKinds)
	for i := range many {
		many[i] = fmt.Sprint("secret", i)
	}
	before := len(r.m)
	r.skip(&Event{Client: "collector", Signal: "foreign_secret", IDs: many}, time.Unix(300, 0))
	if len(r.m) > before+1 || len(r.m["collector foreign_secret  "].ids) != maxAlertIDs {
		t.Fatalf("one alert with %d secrets took the table from %d entries to %d", len(many), before, len(r.m))
	}
	if len(r.m) > maxKinds {
		t.Fatalf("%d entries remembered, want at most %d", len(r.m), maxKinds)
	}
}

// An alert that differs in any one thing that matters is not a repeat.
func TestRepeatsTellsAlertsApart(t *testing.T) {
	var r repeats
	now := time.Unix(0, 0)
	same := Event{Client: "a", Signal: "trap_hit", From: "suspect", Level: "suspect", Decoy: "env", IDs: []string{"1"}}
	for range sameWritten {
		e := same
		r.skip(&e, now)
	}
	if e := same; !r.skip(&e, now) {
		t.Fatal("a repeat was written")
	}
	for what, edit := range map[string]func(*Event){
		"client": func(e *Event) { e.Client = "b" },
		"signal": func(e *Event) { e.Signal = "foreign_secret" },
		"level":  func(e *Event) { e.From, e.Level = "confirmed", "confirmed" },
		"rise":   func(e *Event) { e.From = "normal" },
		"trap":   func(e *Event) { e.Decoy = "backup" },
		"secret": func(e *Event) { e.IDs = []string{"2"} },
	} {
		e := same
		if edit(&e); r.skip(&e, now) {
			t.Errorf("another %s was taken for a repeat", what)
		}
	}
}
