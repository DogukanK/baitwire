package guard

import (
	"bytes"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// recalled is a guard like the one that wrote log, started after it, that
// has read the log back.
func recalled(t *testing.T, log string, edit func(*Config)) (*Guard, *upstream) {
	t.Helper()
	g, up, _, _ := setupWith(t, edit)
	for _, line := range strings.Split(log, "\n") {
		g.Recall([]byte(line))
	}
	return g, up
}

// A restart with the alert log read back leaves each client where it was:
// the suspect a suspect, the confirmed one blocked, the released one free.
func TestLevelsOutlastARestart(t *testing.T) {
	blocking := func(c *Config) { c.Block = true }
	g, _, alerts, m := setupWith(t, blocking)
	confirm := func(from, client string) {
		tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		do(g, from, "GET", "/.env", "")
		do(g, from, "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	}
	do(g, "10.0.0.1", "GET", "/.env", "")
	confirm("10.0.0.2", "10.0.0.2")
	confirm("10.0.0.3", "10.0.0.3")
	confirm("[2001:db8:1:2::3]", "2001:db8:1:2::/64")
	if code := adminDo(t, g, "POST", "/clients/10.0.0.3/release", nil); code != http.StatusNoContent {
		t.Fatalf("release: %d", code)
	}
	if got := g.state.level("10.0.0.2"); got != Confirmed {
		t.Fatalf("before the restart 10.0.0.2 is %s", got)
	}
	alerts.mu.Lock()
	log := alerts.b.String() + `{"ts":"2026-12-18T10:00:00Z","signal":"not_delivered","alert":"x","reason":"y"}` + "\nnot a line\n\n"
	alerts.mu.Unlock()

	fresh, up := recalled(t, log, blocking)
	for client, want := range map[string]Level{"10.0.0.1": Suspect, "10.0.0.2": Confirmed, "10.0.0.3": Normal, "2001:db8:1:2::/64": Confirmed, "10.0.0.9": Normal} {
		if got := fresh.state.level(client); got != want {
			t.Errorf("%s is %s after the restart, want %s", client, got, want)
		}
	}
	if suspect, confirmed := fresh.Recalled(); suspect != 1 || confirmed != 2 {
		t.Errorf("%d suspect and %d confirmed, want 1 and 2", suspect, confirmed)
	}
	if w := do(fresh, "10.0.0.2", "GET", "/account", ""); w.Code != http.StatusNotFound || strings.Contains(strings.Join(up.seen, " "), "/account") {
		t.Errorf("the confirmed client is served after the restart: %d, the app saw %v", w.Code, up.seen)
	}
	if w := do(fresh, "[2001:db8:1:2::99]", "GET", "/account", ""); w.Code != http.StatusNotFound {
		t.Errorf("another address of the confirmed IPv6 client is served: %d", w.Code)
	}
	if w := do(fresh, "10.0.0.3", "GET", "/account", ""); w.Code != http.StatusOK {
		t.Errorf("the released client is not served: %d", w.Code)
	}

	// Without the log read back, as before: every client is normal.
	plain, _, _, _ := setupWith(t, blocking)
	if w := do(plain, "10.0.0.2", "GET", "/account", ""); w.Code != http.StatusOK {
		t.Errorf("a guard that read no log blocks: %d", w.Code)
	}
}

// A level is kept for what is left of its time, not for a new one.
func TestARecalledLevelRunsOutWhenItWouldHave(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	line := func(client, level string, at time.Time) string {
		return fmt.Sprintf(`{"id":"a","ts":%q,"client":%q,"signal":"secret_reuse","from":"suspect","level":%q}`, at.Format(time.RFC3339Nano), client, level)
	}
	log := strings.Join([]string{
		line("10.0.0.1", "confirmed", now.Add(-25*time.Hour)), // over
		line("10.0.0.2", "confirmed", now.Add(-23*time.Hour)), // an hour left
		line("10.0.0.3", "suspect", now.Add(-30*time.Hour)),   // over
		line("10.0.0.3", "suspect", now.Add(-10*time.Hour)),   // and a signal since
		line("10.0.0.4", "confirmed", now.Add(3*time.Hour)),   // a clock that was ahead: from now, then
		line("10.0.0.5", "normal", now.Add(-time.Hour)),       // a signal that says nothing of the client
		line("10.0.0.6", "confirmed", now.Add(-2*time.Hour)),
		line("10.0.0.6", "suspect", now.Add(-time.Hour)), // a level only rises
	}, "\n")
	g, _ := recalled(t, log, func(c *Config) { c.TTL, c.Now = 24*time.Hour, func() time.Time { return now } })
	want := map[string]Level{"10.0.0.1": Normal, "10.0.0.2": Confirmed, "10.0.0.3": Suspect, "10.0.0.4": Confirmed, "10.0.0.5": Normal, "10.0.0.6": Confirmed}
	for client, level := range want {
		if got := g.state.level(client); got != level {
			t.Errorf("%s is %s, want %s", client, got, level)
		}
	}
	if n := len(g.state.m); n != 4 {
		t.Errorf("the table holds %d clients, want the 4 above normal", n)
	}
	for _, c := range g.state.above() {
		if c.Addr == "10.0.0.3" && !c.LastSignal.Equal(now.Add(-10*time.Hour)) {
			t.Errorf("its last signal is %s", c.LastSignal)
		}
	}
	now = now.Add(61 * time.Minute)
	if got := g.state.level("10.0.0.2"); got != Normal {
		t.Errorf("an hour on, 10.0.0.2 is still %s", got)
	}
	if got := g.state.level("10.0.0.6"); got != Confirmed {
		t.Errorf("an hour on, 10.0.0.6 is %s", got)
	}
}

// A log of more clients than the table holds never grows it past twice
// that, leaves it at its size, and keeps the confirmed client that a flood
// of suspects came after.
func TestRecallKeepsTheTablesBound(t *testing.T) {
	now := time.Now()
	tr := newTracker(time.Hour, 10, func() time.Time { return now })
	tr.recall("10.9.9.9", Confirmed, now.Add(-30*time.Minute), Reason{}, false)
	for i := range 500 {
		tr.recall(fmt.Sprintf("10.0.%d.%d", i/250, i%250), Suspect, now.Add(-time.Minute), Reason{}, false)
		if len(tr.m) > 20 {
			t.Fatalf("%d clients while reading", len(tr.m))
		}
	}
	tr.forget("10.8.8.8", now)
	tr.trim()
	if len(tr.m) != 10 || tr.level("10.9.9.9") != Confirmed || tr.released != nil {
		t.Fatalf("%d clients, the confirmed one %s", len(tr.m), tr.level("10.9.9.9"))
	}
	// And the table makes room as before, a tenth at a time.
	tr.raise("10.7.7.7", Suspect)
	if len(tr.m) != 10 {
		t.Fatalf("%d clients after one more", len(tr.m))
	}
}

// A trap read that a page of another site may have sent says nothing of
// the client: it does not renew a suspect's level when it happens, and
// read back from the log it does not either. Without the mark on its line,
// each restart would give the client a day it never had.
func TestALineThatRenewedNothingRenewsNothingReadBack(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clock := func(c *Config) {
		c.TTL, c.Now, c.Block, c.BlockSuspects = 24*time.Hour, func() time.Time { return now }, true, true
	}
	g, _, alerts, _ := setupWith(t, clock)
	do(g, "10.0.0.1", "GET", "/.env", "")
	now = now.Add(23 * time.Hour)
	do(g, "10.0.0.1", "GET", "/.env", "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image") // an image tag on someone's page
	do(g, "10.0.0.2", "GET", "/.env", "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image") // and one for a client that is normal
	events := alerts.events(t)
	if len(events) != 3 || events[0].NoRenew || !events[1].NoRenew || events[1].Level != "suspect" || events[2].NoRenew || events[2].Level != "normal" {
		t.Fatalf("the lines: %+v", events)
	}
	alerts.mu.Lock()
	log := alerts.b.String()
	alerts.mu.Unlock()
	now = now.Add(2 * time.Hour) // 25 h after its own signal, 2 h after the page's
	if got := g.state.level("10.0.0.1"); got != Normal {
		t.Fatalf("the guard that ran on holds it %s", got)
	}
	fresh, _ := recalled(t, log, clock)
	if got := fresh.state.level("10.0.0.1"); got != Normal {
		t.Errorf("read back, it is %s", got)
	}
	now = now.Add(-90 * time.Minute) // and half an hour after the page's, its own time is not over
	fresh, _ = recalled(t, log, clock)
	if got := fresh.state.level("10.0.0.1"); got != Suspect {
		t.Errorf("within its own time it is %s", got)
	}
}

// A log written with one --ipv6-prefix and read with a narrower one names
// clients no request would match: those lines are reported, not taken for
// blocks. A wider one takes the address into its prefix.
func TestRecallKnowsOnlyClientsOfItsOwnPrefix(t *testing.T) {
	now := time.Now().UTC()
	line := func(client string) []byte {
		return fmt.Appendf(nil, `{"ts":%q,"client":%q,"signal":"secret_reuse","from":"suspect","level":"confirmed"}`, now.Add(-time.Hour).Format(time.RFC3339Nano), client)
	}
	g, _, _, _ := setupWith(t, func(c *Config) { c.IPv6Prefix = 64 })
	for client, known := range map[string]bool{
		"2001:db8:1::/56":     false, // written with 56
		"2001:db8:2:3::/64":   true,
		"2001:db8:4:5::6":     true, // written with 128: its /64 now
		"10.0.0.1":            true,
		"10.0.0.0/8":          false,
		"not an address":      false,
		"2001:db8:2:3::/64\n": false,
	} {
		if got := g.Recall(line(client)); got != known {
			t.Errorf("%q: known %v, want %v", client, got, known)
		}
	}
	if suspect, confirmed := g.Recalled(); suspect != 0 || confirmed != 3 || g.state.level("2001:db8:4:5::/64") != Confirmed {
		t.Errorf("%d suspect, %d confirmed, the table: %v", suspect, confirmed, g.state.above())
	}
	if g.Recall([]byte(`{"signal":"not_delivered","ts":"2026-12-18T10:00:00Z"}`)) != true || g.Recall([]byte("junk")) != true {
		t.Error("a line that is no alert is reported as an unknown client")
	}
}

// A signal written a moment before a release can stand after it in the
// log. The release holds.
func TestAReleaseHoldsAgainstALineWrittenJustBeforeIt(t *testing.T) {
	now := time.Now().UTC()
	at := func(d time.Duration) string { return now.Add(-time.Hour + d).Format(time.RFC3339Nano) }
	log := strings.Join([]string{
		`{"ts":"` + at(0) + `","client":"10.0.0.1","signal":"trap_hit","from":"normal","level":"suspect"}`,
		`{"ts":"` + at(10*time.Microsecond) + `","client":"10.0.0.1","signal":"released","from":"confirmed","level":"normal"}`,
		`{"ts":"` + at(5*time.Microsecond) + `","client":"10.0.0.1","signal":"secret_reuse","from":"suspect","level":"confirmed"}`,
		`{"ts":"` + at(0) + `","client":"10.0.0.2","signal":"released","from":"suspect","level":"normal"}`,
		`{"ts":"` + at(time.Minute) + `","client":"10.0.0.2","signal":"trap_hit","from":"normal","level":"suspect"}`,
	}, "\n")
	g, _ := recalled(t, log, func(*Config) {})
	if got := g.state.level("10.0.0.1"); got != Normal {
		t.Errorf("the released client is %s", got)
	}
	if got := g.state.level("10.0.0.2"); got != Suspect {
		t.Errorf("the client that came back after its release is %s", got)
	}
}

// Whatever a log holds, reading it back ends.
func FuzzRecall(f *testing.F) {
	f.Add([]byte(`{"ts":"2026-12-18T10:00:00Z","client":"10.0.0.1","signal":"trap_hit","level":"suspect"}`))
	f.Add([]byte(`{"ts":"2026-12-18T10:00:00Z","client":"::/0","signal":"released","level":"normal"}`))
	f.Add([]byte(`{"ts":1,"client":7}`))
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	g := New(http.NotFoundHandler(), Config{Plan: p, Minter: m, Alerts: io.Discard})
	f.Fuzz(func(t *testing.T, line []byte) {
		g.Recall(line)
	})
}
