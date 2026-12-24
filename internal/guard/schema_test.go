package guard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/wiretest"
)

// The lines of version 1 of the alert log, as they are written: each
// field's name and what it holds, with a ? after one left out when empty.
// A field that is here and gone from what is written, or that holds
// something else, was removed, renamed or changed: that is a new version.
// Raise AlertSchema, say in docs/reference/logs.md what changed, and then write
// the new line here. A field only added needs no new number: add it.
func TestTheAlertLogsFieldsAreThoseOfItsVersion(t *testing.T) {
	if AlertSchema != 1 {
		t.Fatalf("AlertSchema is %d: write the fields of that version below, and this number", AlertSchema)
	}
	for name, c := range map[string]struct{ got, want string }{
		"an alert": {wiretest.Shape(Event{}), "addr string?, body_unsearched bool?, client string, client_key_type string, copied number?, decoy string?, evidence string?, from string, host string?, id string, ids [string]?, instance string?, level string, " +
			"made_for [{client string, decoy string, path string, ts time}]?, mask_forms [string]?, method string?, " +
			"more_ids number?, no_renew bool?, not_blocked string?, path string?, redirected number?, replayed bool?, sensor bool?, served number?, signal string, since time?, skipped number?, steps [string]?, tap bool?, trail bool?, ts time, ua string?, unlisted_proxy string?, v number, writes number?"},
		"a message not delivered": {wiretest.Shape(Undelivered{}), "alert string?, reason string, signal string, skipped number?, ts time, v number"},
		"a digest": {wiretest.Shape(Digest{}), "alerts number, confirmed number, confirmed_clients [string]?, not_delivered number?, period_seconds number, requests number, " +
			"signal string, suspect number, traps [{path string, reads number}]?, ts time, v number"},
	} {
		for _, f := range strings.Split(c.want, ", ") {
			if !strings.Contains(", "+c.got+", ", ", "+f+", ") {
				t.Errorf("%s lost the field %q, or it changed: that is a new version of the alert log, see this test's comment", name, f)
			}
		}
		if c.got != c.want {
			t.Errorf("%s is written as\n  %s\nand this test lists\n  %s", name, c.got, c.want)
		}
	}
}

// Every line serve writes to the alert log, and every message a JSON
// webhook is sent, starts with its version.
func TestEveryAlertLineStartsWithItsVersion(t *testing.T) {
	url, got := endpoint(t)
	g, _, alerts, _ := setupWith(t, func(c *Config) { c.Webhook = url })
	do(g, "203.0.113.9", "GET", "/.env", "")
	sent := took(t, got).body // the alert, as the webhook is sent it
	g.writeUndelivered(Undelivered{TS: time.Now().UTC(), Signal: SignalNotDelivered, Reason: "it answered 500"})
	alerts.mu.Lock()
	lines := strings.Split(strings.TrimSpace(alerts.b.String()), "\n")
	alerts.mu.Unlock()
	if len(lines) != 2 {
		t.Fatalf("lines: %q", lines)
	}
	digest, _ := json.Marshal(g.digest(time.Hour))
	if err := Hello(url, FormatJSON); err != nil {
		t.Fatal(err)
	}
	hello := took(t, got).body
	if err := g.hook.test(); err != nil { // what baitwire webhook --test has serve send
		t.Fatal(err)
	}
	test := took(t, got).body
	for _, line := range append(lines, sent, string(digest), hello, test) {
		if !strings.HasPrefix(line, `{"v":1,`) {
			t.Errorf("a line that does not start with its version: %s", line)
		}
	}
}

// A line of a version above this one's is not read for a level: what its
// fields mean now is not known here. One with no version is from before
// there was one, and is read.
func TestRecallPassesOverALineOfANewerVersion(t *testing.T) {
	at := time.Now().UTC().Add(-time.Hour).Format(time.RFC3339Nano)
	line := func(v, client string) []byte {
		return []byte(`{` + v + `"ts":"` + at + `","client":"` + client + `","signal":"secret_reuse","from":"suspect","level":"confirmed"}`)
	}
	g, _, _, _ := setupWith(t, func(*Config) {})
	for _, c := range []struct {
		line  []byte
		v     float64
		known bool
	}{
		{line(``, "10.0.0.1"), 1, true},
		{line(`"v":1,`, "10.0.0.2"), 1, true},
		{line(`"v":2,`, "10.0.0.3"), 2, false},
		{line(`"v":2.0,`, "10.0.0.4"), 2, false}, // however the number is written
		{line(`"v":2e0,`, "10.0.0.5"), 2, false},
		{line(`"v":99999999999999999999,`, "10.0.0.6"), 1e20, false},
	} {
		if v, alert, ok := Schema(c.line); v != c.v || !alert || !ok || g.Recall(c.line) != c.known {
			t.Errorf("%s: v %v, alert %v, ok %v, known %v", c.line, v, alert, ok, g.Recall(c.line))
		}
	}
	// A request has no signal, and what is no object, or has a v that is
	// no number, is no line of serve's.
	if v, alert, ok := Schema([]byte(`{"v":3,"client":"10.0.0.1","method":"GET"}`)); v != 3 || alert || !ok {
		t.Errorf("a request: v %v, alert %v, ok %v", v, alert, ok)
	}
	for _, l := range []string{`not a line`, `[1]`, `{"v":"2","signal":"trap_hit"}`, `{"v":true}`} {
		if _, _, ok := Schema([]byte(l)); ok {
			t.Errorf("%s is read as a line of serve's", l)
		}
		if !g.Recall([]byte(l)) {
			t.Errorf("%s: counted as naming a client this guard does not know", l)
		}
	}
	if _, confirmed := g.Recalled(); confirmed != 2 {
		t.Errorf("%d confirmed", confirmed)
	}
	for _, c := range []string{"10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"} {
		if g.state.level(c) != Normal {
			t.Errorf("the newer line's client %s is %v", c, g.state.level(c))
		}
	}
}
