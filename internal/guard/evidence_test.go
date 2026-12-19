package guard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// Each alert line names what it rests on, in words of its own beside the
// signal, and the fields that were there are as they were: a trap read and
// a request for the locked trap are both trap_hit, and weigh differently.
func TestEachAlertNamesItsEvidence(t *testing.T) {
	g, _, alerts, m := setup(t)
	do(g, "10.0.0.1", "GET", "/.env", "")                // a trap read
	do(g, "10.0.0.2", "GET", "/api/internal/export", "") // the locked trap, which only /.env names
	own, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.3", "GET", "/account?t="+own, "")                                      // another client's
	do(g, "10.0.0.1", "GET", "/account?t="+own, "")                                      // its own
	do(g, "10.0.0.1", "GET", "/api/internal/export", "", "Authorization", "Bearer "+own) // through the lock
	do(g, "10.0.0.1", "GET", "/account", "")                                             // no alert

	type line struct{ Client, Signal, Evidence, From, Level string }
	var got []line
	for _, e := range alerts.events(t) {
		got = append(got, line{e.Client, e.Signal, e.Evidence, e.From, e.Level})
		if e.Rests() != e.Evidence || Why(e.Evidence) == "" {
			t.Errorf("the line's evidence has no sentence, or is not what it rests on: %+v", e)
		}
	}
	want := []line{
		{"10.0.0.1", "trap_hit", EvidenceTrapRead, "normal", "suspect"},
		{"10.0.0.2", "trap_hit", EvidenceTrail, "normal", "suspect"},
		{"10.0.0.3", "foreign_secret", EvidenceForeign, "normal", "suspect"},
		{"10.0.0.1", "secret_reuse", EvidenceSecret, "suspect", "confirmed"},
		{"10.0.0.1", "secret_reuse", EvidenceSecret, "confirmed", "confirmed"}, // the token, seen before the trap answers
		{"10.0.0.1", "trap_hit", EvidenceTrail, "confirmed", "confirmed"},
		{"10.0.0.1", "trap_unlocked", EvidenceLock, "confirmed", "confirmed"},
	}
	if len(got) != len(want) {
		t.Fatalf("got %d lines, want %d: %+v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("line %d: %+v, want %+v", i, got[i], want[i])
		}
	}
	// The fields a reader of the log already knows are spelled as before.
	alerts.mu.Lock()
	first := strings.SplitN(alerts.b.String(), "\n", 2)[0]
	alerts.mu.Unlock()
	for _, field := range []string{`"client":"10.0.0.1"`, `"client_key_type":"ip"`, `"signal":"trap_hit"`, `"from":"normal"`, `"level":"suspect"`, `"decoy":"env"`, `"method":"GET"`, `"path":"/.env"`, `"ids":[`, `"evidence":"trap_read"`} {
		if !strings.Contains(first, field) {
			t.Errorf("the line lacks %s: %s", field, first)
		}
	}
}

// A message says what the evidence is worth on the line that raises a
// client, and only there: a second trap read by a suspect says no more than
// that it happened. A line written before lines named their evidence is
// read by its signal.
func TestAMessageSaysWhatTheEvidenceIsWorth(t *testing.T) {
	w := &webhook{format: FormatSlack}
	text := func(e Event) string {
		line, _ := json.Marshal(e)
		return w.note(line).plain()
	}
	for _, c := range []struct {
		e    Event
		want string
	}{
		{Event{Client: "10.0.0.1", Signal: "trap_hit", Evidence: EvidenceTrapRead, From: "normal", Level: "suspect", Method: "GET", Path: "/.env"},
			"read a trap: GET /.env. A hint: scanners and crawlers ask for such paths too."},
		{Event{Client: "10.0.0.1", Signal: "trap_hit", Evidence: EvidenceTrail, From: "normal", Level: "suspect", Method: "GET", Path: "/api/internal/export"},
			"read a trap: GET /api/internal/export. Strong: only a trap names this path, so it read one and followed it."},
		{Event{Client: "10.0.0.1", Signal: "trap_hit", From: "normal", Level: "suspect", Method: "GET", Path: "/.env"}, // an older line
			"read a trap: GET /.env. A hint: scanners and crawlers ask for such paths too."},
		{Event{Client: "10.0.0.1", Signal: "foreign_secret", Evidence: EvidenceForeign, From: "normal", Level: "suspect", Method: "GET", Path: "/x"},
			"GET /x. A hint: that value was made for another client, so the two share it, or someone was sent a link."},
		{Event{Client: "10.0.0.1", Signal: "secret_reuse", Evidence: EvidenceSecret, From: "normal", Level: "confirmed", Method: "GET", Path: "/x"},
			"GET /x. Proof: that value was made for this client alone. It is still served"},
		{Event{Client: "10.0.0.1", Signal: "masked_secret", Evidence: EvidenceMasked, From: "suspect", Level: "confirmed", Method: "GET", Path: "/x"},
			"GET /x. Proof by its ends: they match a value made for this client alone. It is still served"},
		{Event{Client: "10.0.0.1", Signal: "trap_unlocked", Evidence: EvidenceLock, From: "suspect", Level: "confirmed", Method: "GET", Path: "/api/internal/export"},
			"GET /api/internal/export. Proof: the token that opens it was made for this client alone. It is still served"},
	} {
		if got := text(c.e); !strings.Contains(got, c.want) {
			t.Errorf("%s %s: the message should hold %q: %q", c.e.Signal, c.e.Evidence, c.want, got)
		}
	}
	// What the app answered with a redirect alone, and nothing it accepted.
	redirected := Event{Since: time.Unix(1, 0), Served: 4, Redirected: 2}
	if got, want := redirected.Reach(), "the app answered 4 of its requests, 2 of them write requests it answered with a redirect"; got != want {
		t.Errorf("Reach() = %q, want %q", got, want)
	}
	if got := (Event{Served: 4, Writes: 1}).Reach(); got != "" {
		t.Errorf("a line with no first alert tells how far the client got: %q", got)
	}
	// A kind of evidence a later version writes: this one has no sentence
	// for it, and adds nothing, not an empty one.
	later := text(Event{Client: "10.0.0.1", Signal: "trap_hit", Evidence: "a_later_kind", From: "normal", Level: "suspect", Method: "GET", Path: "/.env"})
	if !strings.HasSuffix(later, "read a trap: GET /.env") {
		t.Errorf("an unknown kind of evidence leaves something behind: %q", later)
	}
	for _, quiet := range []Event{
		{Client: "10.0.0.1", Signal: "trap_hit", Evidence: EvidenceTrapRead, From: "suspect", Level: "suspect", Method: "GET", Path: "/.env"},
		{Client: "10.0.0.1", Signal: "trap_hit", Evidence: EvidenceTrapRead, From: "normal", Level: "normal", Method: "GET", Path: "/.env"}, // a page sent the browser
		{Client: "10.0.0.1", Signal: "released", From: "confirmed", Level: "normal"},
	} {
		if got := text(quiet); strings.Contains(got, "hint") || strings.Contains(got, "Proof") || strings.Contains(got, "Strong") {
			t.Errorf("a line that raised nobody says what its evidence is worth: %q", got)
		}
	}
}
