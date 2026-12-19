package guard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

func tokenOf(t *testing.T, env string) string {
	t.Helper()
	m := regexp.MustCompile(`ADMIN_API_TOKEN=(\w+)`).FindStringSubmatch(env)
	if m == nil {
		t.Fatalf("no token in the trap: %q", env)
	}
	return m[1]
}

func byAddr(list []Client) map[string]Client {
	by := map[string]Client{}
	for _, c := range list {
		by[c.Addr] = c
	}
	return by
}

// The admin listener says of each client above normal why it is there,
// until when, whether it is blocked, and what that has cost it.
func TestClientsSayWhyUntilWhenAndAtWhatCost(t *testing.T) {
	now := time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	g, _, alerts, _ := setupWith(t, func(c *Config) {
		c.Block, c.TTL = true, 2*time.Hour
		c.Now = func() time.Time { return now }
	})
	token := tokenOf(t, do(g, "203.0.113.24", "GET", "/.env", "").Body.String())
	do(g, "203.0.113.24", "GET", "/account", "")
	now = now.Add(10 * time.Minute)
	do(g, "203.0.113.24", "GET", "/account", "", "Authorization", "Bearer "+token)
	do(g, "203.0.113.24", "GET", "/account", "")
	do(g, "198.51.100.9", "GET", "/.env", "")

	w := httptest.NewRecorder()
	g.Admin().ServeHTTP(w, httptest.NewRequest("GET", "http://127.0.0.1:9091/clients", nil))
	var list []Client
	if err := json.Unmarshal(w.Body.Bytes(), &list); err != nil || len(list) != 2 {
		t.Fatalf("%v: %s", err, w.Body)
	}
	by := byAddr(list)
	events := alerts.events(t)
	c := by["203.0.113.24"]
	if c.Level != "confirmed" || !c.Blocked || !c.Until.Equal(now.Add(2*time.Hour)) || !c.FirstAlert.Equal(now.Add(-10*time.Minute)) ||
		c.Served != 1 || c.PassedAsSuspect != 1 || c.PassedAsConfirmed != 0 || c.Refused != 2 ||
		c.Reason == nil || c.Reason.Signal != "secret_reuse" || c.Reason.Alert != events[1].ID || c.Reason.Decoy != "" || !c.Reason.TS.Equal(events[1].TS) || c.Reason.Renewal {
		t.Errorf("the confirmed client: %+v, reason %+v\n%s", c, c.Reason, w.Body)
	}
	s := by["198.51.100.9"]
	if s.Level != "suspect" || s.Blocked || s.Refused != 0 || s.Reason == nil || s.Reason.Signal != "trap_hit" || s.Reason.Decoy != "env" || s.Reason.Alert != events[2].ID {
		t.Errorf("the suspect: %+v, reason %+v", s, s.Reason)
	}
	// A later trap read by the confirmed client renews its level, is not
	// why it is confirmed, and leaves its counts as they were.
	now = now.Add(time.Minute)
	do(g, "203.0.113.24", "GET", "/.env", "")
	if c := byAddr(g.Clients())["203.0.113.24"]; c.Reason.Signal != "secret_reuse" || !c.Until.Equal(now.Add(2*time.Hour)) || c.Refused != 2 || c.PassedAsSuspect != 1 || c.Served != 1 {
		t.Errorf("after a later trap read: %+v, reason %+v", c, c.Reason)
	}
	if !strings.Contains(w.Body.String(), `"until":"2026-12-18T12:10:00Z"`) || strings.Contains(w.Body.String(), token) || strings.Contains(w.Body.String(), "/account") {
		t.Errorf("the list as JSON: %s", w.Body)
	}
}

// What is passed on to the app from a client above normal is counted by
// its level at that moment: the dry run of blocking. Each policy refuses
// exactly what the one before it counted.
func TestClientsCountWhatBlockingWouldHaveRefused(t *testing.T) {
	visit := func(g *Guard) (Client, string) {
		token := tokenOf(t, do(g, "203.0.113.24", "GET", "/.env", "").Body.String())
		do(g, "203.0.113.24", "GET", "/account", "")
		do(g, "203.0.113.24", "GET", "/robots.txt", "") // answered whatever the level, and counted nowhere
		do(g, "203.0.113.24", "GET", "/account", "", "Authorization", "Bearer "+token)
		do(g, "203.0.113.24", "GET", "/account", "")
		// A request the app would upgrade is one block refuses like any other.
		do(g, "203.0.113.24", "GET", "/account", "", "Upgrade", "h2c", "Connection", "Upgrade")
		var m strings.Builder
		g.WriteMetrics(&m)
		return g.Clients()[0], m.String()
	}
	for _, c := range []struct {
		name                       string
		block, suspects            bool
		asSuspect, asConfirmed, no int
		blocked                    bool
	}{
		{"observe", false, false, 1, 3, 0, false},
		{"block", true, false, 1, 0, 3, true},
		{"block-suspects", true, true, 0, 0, 4, true},
	} {
		g, _, _, _ := setupWith(t, func(cfg *Config) { cfg.Block, cfg.BlockSuspects = c.block, c.suspects })
		got, metrics := visit(g)
		if got.PassedAsSuspect != c.asSuspect || got.PassedAsConfirmed != c.asConfirmed || got.Refused != c.no || got.Blocked != c.blocked {
			t.Errorf("%s: %+v", c.name, got)
		}
		for _, want := range []string{
			fmt.Sprintf(`baitwire_app_requests_above_normal_total{level="suspect"} %d`, c.asSuspect),
			fmt.Sprintf(`baitwire_app_requests_above_normal_total{level="confirmed"} %d`, c.asConfirmed),
			fmt.Sprintf(`baitwire_requests_total{handled="blocked"} %d`, c.no),
		} {
			if !strings.Contains(metrics, "\n"+want+"\n") {
				t.Errorf("%s: the metrics lack %q", c.name, want)
			}
		}
	}
	// A suspect is listed as blocked only where suspects are.
	for _, suspects := range []bool{false, true} {
		g, _, _, _ := setupWith(t, func(cfg *Config) { cfg.Block, cfg.BlockSuspects = true, suspects })
		do(g, "198.51.100.9", "GET", "/.env", "")
		if c := g.Clients()[0]; c.Level != "suspect" || c.Blocked != suspects {
			t.Errorf("--block-suspects %v: %+v", suspects, c)
		}
	}
}

// A fake secret in a request's body is found once the app has the
// request: that request was passed on while the client was a suspect, and
// is not one blocking would have refused.
func TestARequestThatConfirmsByItsBodyWasPassedAsASuspect(t *testing.T) {
	g, _, _, _ := setupWith(t, func(c *Config) { c.Block = true })
	token := tokenOf(t, do(g, "203.0.113.24", "GET", "/.env", "").Body.String())
	do(g, "203.0.113.24", "POST", "/login", `{"token":"`+token+`"}`, "Content-Type", "application/json")
	c := g.Clients()[0]
	if c.Level != "confirmed" || c.PassedAsSuspect != 1 || c.PassedAsConfirmed != 0 || c.Refused != 0 {
		t.Errorf("%+v", c)
	}
}

// Two requests of one client at once, a trap read and its secret sent
// back, leave it confirmed for the reuse, whichever ends first.
func TestTheReasonIsTheAlertThatRaisedTheLevelUnderLoad(t *testing.T) {
	g, _, _, _ := setupWith(t, func(*Config) {})
	const n = 400
	var wg sync.WaitGroup
	for i := range n {
		client := fmt.Sprintf("10.1.%d.%d", i/250, i%250+1)
		token := tokenOf(t, do(g, client, "GET", "/.env", "").Body.String())
		g.Release(client)
		wg.Add(2)
		go func() { defer wg.Done(); do(g, client, "GET", "/.env", "") }()
		go func() { defer wg.Done(); do(g, client, "GET", "/a", "", "Authorization", "Bearer "+token) }()
	}
	wg.Wait()
	list := g.Clients()
	if len(list) != n {
		t.Fatalf("%d clients", len(list))
	}
	for _, c := range list {
		if c.Level != "confirmed" || c.Reason == nil || c.Reason.Signal != "secret_reuse" {
			t.Fatalf("%s is %s because of %+v", c.Addr, c.Level, c.Reason)
		}
	}
}

// A client the allow list names is let through whatever its level, and
// is not listed as blocked.
func TestAClientTheAllowListNamesIsNotListedAsBlocked(t *testing.T) {
	at := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	g, _, _, _ := setupWith(t, func(c *Config) {
		c.Block = true
		c.Allow = []netip.Prefix{netip.MustParsePrefix("10.0.0.1/32")}
	})
	for _, client := range []string{"10.0.0.1", "10.0.0.2"} {
		g.Recall([]byte(`{"id":"aaaaaaaaaaaa","ts":"` + at + `","client":"` + client + `","signal":"secret_reuse","from":"suspect","level":"confirmed"}`))
	}
	g.Recalled()
	by := byAddr(g.Clients())
	if c := by["10.0.0.1"]; !c.Allowed || c.Blocked {
		t.Errorf("the allowed one: %+v", c)
	}
	if c := by["10.0.0.2"]; c.Allowed || !c.Blocked {
		t.Errorf("the other: %+v", c)
	}
}

// Read back from the alert log, a level comes with the line that raised
// it: the reason, without the counts, which start again. Of a line it
// keeps only strings of this program's own.
func TestRecallKeepsWhyAClientIsAtItsLevel(t *testing.T) {
	at := time.Now().UTC().Add(-time.Hour)
	line := func(client, id, signal, from, level, decoy string, after time.Duration) []byte {
		l := `{"id":"` + id + `","ts":"` + at.Add(after).Format(time.RFC3339Nano) + `","client":"` + client + `","signal":"` + signal + `","from":"` + from + `","level":"` + level + `"`
		if decoy != "" {
			l += `,"decoy":"` + decoy + `"`
		}
		return []byte(l + "}")
	}
	g, _, _, _ := setupWith(t, func(*Config) {})
	g.Recall(line("10.0.0.1", "aaaaaaaaaaaa", "trap_hit", "normal", "suspect", "env", 0))
	g.Recall(line("10.0.0.1", "bbbbbbbbbbbb", "secret_reuse", "suspect", "confirmed", "", time.Minute))
	g.Recall(line("10.0.0.1", "cccccccccccc", "trap_hit", "confirmed", "confirmed", "env", 2*time.Minute))
	// The line that raised this one is no longer in the log: what is left renewed it.
	g.Recall(line("10.0.0.2", "dddddddddddd", "trap_hit", "confirmed", "confirmed", "env", time.Minute))
	// Not lines of serve's: a trap this plan has not, an id and a signal of any length.
	long := strings.Repeat("x", 100<<10)
	g.Recall(line("10.0.0.3", long, long, "normal", "suspect", long, time.Minute))
	g.Recalled()
	by := byAddr(g.Clients())
	if c := by["10.0.0.1"]; c.Reason == nil || c.Reason.Alert != "bbbbbbbbbbbb" || c.Reason.Signal != "secret_reuse" || c.Reason.Renewal || !c.Reason.TS.Equal(at.Add(time.Minute)) ||
		!c.FirstAlert.Equal(at) || c.Served != 0 || !c.LastSignal.Equal(at.Add(2*time.Minute)) {
		t.Errorf("%+v, reason %+v", c, c.Reason)
	}
	if c := by["10.0.0.2"]; c.Level != "confirmed" || c.Reason == nil || !c.Reason.Renewal || c.Reason.Signal != "trap_hit" || c.Reason.Decoy != "env" {
		t.Errorf("the one whose rise is gone: %+v, reason %+v", c, c.Reason)
	}
	if c := by["10.0.0.3"]; c.Reason == nil || c.Reason.Alert != "" || c.Reason.Signal != "other" || c.Reason.Decoy != "" {
		t.Errorf("a line that is not serve's: reason %+v", c.Reason)
	}
}

// The access log says of a request for the app, from a client above
// normal, what level the client had, and whether the request was refused:
// what blocking did and would have done is in the log itself.
func TestTheAccessLogMarksWhatBlockingRefusedAndWouldHave(t *testing.T) {
	for _, block := range []bool{false, true} {
		var log bytes.Buffer
		g, _, _, _ := setupWith(t, func(c *Config) { c.Block = block })
		h := proxy.Logged(g, &log, false)
		ask := func(path string, hdr ...string) {
			r := httptest.NewRequest("GET", path, nil)
			r.RemoteAddr = "203.0.113.24:4000"
			for i := 0; i+1 < len(hdr); i += 2 {
				r.Header.Set(hdr[i], hdr[i+1])
			}
			h.ServeHTTP(httptest.NewRecorder(), r)
		}
		ask("/before")
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/.env", nil)
		r.RemoteAddr = "203.0.113.24:4000"
		h.ServeHTTP(w, r)
		token := tokenOf(t, w.Body.String())
		ask("/as-suspect")
		ask("/confirms", "Authorization", "Bearer "+token)
		ask("/after")
		ask("/robots.txt")
		var got []string
		for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
			var e proxy.Entry
			if err := json.Unmarshal([]byte(line), &e); err != nil {
				t.Fatal(err)
			}
			got = append(got, fmt.Sprintf("%s %s %v", e.Path, e.Level, e.Blocked))
		}
		want := "/before  false, /.env  false, /as-suspect suspect false, /confirms confirmed false, /after confirmed false, /robots.txt  false"
		if block {
			want = "/before  false, /.env  false, /as-suspect suspect false, /confirms confirmed true, /after confirmed true, /robots.txt  false"
		}
		if s := strings.Join(got, ", "); s != want {
			t.Errorf("block %v:\n  %s\nwant\n  %s", block, s, want)
		}
		if strings.Contains(log.String(), `"level":""`) || strings.Contains(log.String(), `"blocked":false`) {
			t.Errorf("a line of a client at normal carries the marks: %s", log.String())
		}
	}
}
