package guard

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// aged is a guard whose fake secrets have periods, and its clock, which
// stands still until a test moves it.
func aged(t *testing.T, edit func(*Config)) (g *Guard, alerts *syncBuf, now *time.Time) {
	t.Helper()
	at := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
	g, _, alerts, _ = setupWith(t, func(c *Config) {
		c.SecretPeriod, c.Now = DefaultSecretPeriod, func() time.Time { return at }
		edit(c)
	})
	return g, alerts, &at
}

var reToken32 = regexp.MustCompile(`ADMIN_API_TOKEN=([0-9a-f]{32})`)

// token is the fake token the client reads in the trap file now.
func token(t *testing.T, g *Guard, client string) string {
	t.Helper()
	m := reToken32.FindStringSubmatch(do(g, client, "GET", "/.env", "").Body.String())
	if m == nil {
		t.Fatal("no token in the trap")
	}
	return m[1]
}

func last(t *testing.T, alerts *syncBuf) Event {
	t.Helper()
	ev := alerts.events(t)
	if len(ev) == 0 {
		t.Fatal("no alert")
	}
	return ev[len(ev)-1]
}

func TestAFakeSecretExpires(t *testing.T) {
	for _, c := range []struct {
		later         int // periods after it was read
		signal, level string
		lock          int
	}{
		{0, "secret_reuse", "confirmed", 200},
		{1, "secret_reuse", "confirmed", 200},
		{2, "stale_secret", "normal", 401},
		{maxStale, "stale_secret", "normal", 401},
		{maxStale + 1, "foreign_secret", "suspect", 401}, // so old that it is not looked for
	} {
		g, alerts, now := aged(t, func(*Config) {})
		tok := token(t, g, "10.0.0.1")
		*now = now.Add(time.Duration(c.later) * DefaultSecretPeriod)
		do(g, "10.0.0.1", "GET", "/api/Users/"+tok, "")
		if e := last(t, alerts); e.Signal != c.signal || e.Level != c.level || e.Path != "/api/Users/["+tok[:12]+"]" || !slices.Equal(e.IDs, []string{tok[:12]}) {
			t.Errorf("%d periods later: %+v", c.later, e)
		}
		if w := do(g, "10.0.0.1", "GET", "/api/internal/export", "", "Authorization", "Bearer "+tok); w.Code != c.lock {
			t.Errorf("%d periods later the lock answers %d", c.later, w.Code)
		}
		if same := token(t, g, "10.0.0.1") == tok; same != (c.later == 0) {
			t.Errorf("%d periods later the trap holds the same token: %v", c.later, same)
		}
	}
}

// Every kind of secret a plan may ask for has periods as the hex ones do:
// sent back in its own period or the next, whole or as the key of a token
// where the app may sign with it, it confirms, and later it is stale.
func TestEveryKindExpires(t *testing.T) {
	previous, _ := canary.New(bytes.Repeat([]byte{8}, 32))
	for _, kind := range strings.Split(kinds, "|") {
		for _, rotated := range []bool{false, true} {
			alone := func(c *Config) {
				c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "k", Path: "/k.txt", ContentType: "text/plain", Body: "{{" + kind + " SOME_KEY}}"})
			}
			first, _, now := aged(t, func(c *Config) {
				if alone(c); rotated {
					c.Minter = previous
				}
			})
			v := do(first, "10.0.0.1", "GET", "/k.txt", "").Body.String()
			start := *now
			for later, signal := range []string{"secret_reuse", "secret_reuse", "stale_secret"} {
				g, alerts, now := aged(t, func(c *Config) {
					if alone(c); rotated {
						c.PreviousMinter = previous
					}
				})
				*now = start.Add(time.Duration(later) * DefaultSecretPeriod)
				if fresh := do(g, "10.0.0.1", "GET", "/k.txt", "").Body.String(); (fresh == v) != (later == 0 && !rotated) {
					t.Errorf("%s, rotated %v, %d periods later the trap holds the same value: %v", kind, rotated, later, fresh == v)
				}
				do(g, "10.0.0.1", "GET", "/api/x?key="+url.QueryEscape(v), "")
				if e := last(t, alerts); e.Signal != signal {
					t.Errorf("%s, rotated %v, %d periods later: %+v", kind, rotated, later, e)
				}
				if !slices.Contains(canary.Generic, canary.Kind(kind)) {
					continue
				}
				g.Release("10.0.0.1")
				n := len(alerts.events(t))
				do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+jwt(sha256.New, "HS256", v))
				if ev := alerts.events(t)[n:]; (len(ev) == 1 && ev[0].Signal == "secret_reuse") != (later < 2) || later == 2 && len(ev) != 0 {
					t.Errorf("a token signed with %s, rotated %v, %d periods later: %+v", kind, rotated, later, ev)
				}
			}
		}
	}
}

// A stale secret neither raises a suspect nor renews its level, and
// another client's stays another's however old it is.
func TestAStaleSecretLeavesTheLevel(t *testing.T) {
	g, alerts, now := aged(t, func(*Config) {})
	old, theirs := token(t, g, "10.0.0.1"), token(t, g, "10.0.0.2")
	*now = now.Add(2 * DefaultSecretPeriod)
	token(t, g, "10.0.0.1") // a suspect
	do(g, "10.0.0.1", "GET", "/", "", "X-Key", old)
	if e := last(t, alerts); e.Signal != "stale_secret" || e.From != "suspect" || e.Level != "suspect" || !e.NoRenew || e.Rests() != EvidenceStale || e.Rises() {
		t.Errorf("a suspect's stale secret: %+v", e)
	}
	for range 3 {
		do(g, "10.0.0.3", "GET", "/", "", "X-Key", theirs)
		if e := last(t, alerts); e.Signal != "foreign_secret" || e.Level != "suspect" {
			t.Errorf("another client's: %+v", e)
		}
		*now = now.Add(DefaultSecretPeriod)
	}
}

// Values from before there were periods have no end, so they are stale.
// And with no period a value never expires.
func TestValuesWithNoPeriod(t *testing.T) {
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	old, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	g, alerts, _ := aged(t, func(*Config) {})
	do(g, "10.0.0.1", "GET", "/", "", "X-Key", old)
	if e := last(t, alerts); e.Signal != "stale_secret" || e.Level != "normal" {
		t.Errorf("with periods: %+v", e)
	}
	g, alerts, now := aged(t, func(c *Config) { c.SecretPeriod = 0 })
	if token(t, g, "10.0.0.1") != old {
		t.Error("with no period the values are not those of before")
	}
	*now = now.Add(100 * DefaultSecretPeriod)
	do(g, "10.0.0.1", "GET", "/", "", "X-Key", old)
	if e := last(t, alerts); e.Signal != "secret_reuse" {
		t.Errorf("with no period: %+v", e)
	}
}

// A key that was read is used in the next period too, and its middle may
// be masked: what is derived from the client's secrets follows them.
func TestAKeyOfThePeriodBeforeStillCounts(t *testing.T) {
	for name, send := range map[string]func(g *Guard, tok string){
		"a signed token": func(g *Guard, tok string) {
			do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+jwt(sha256.New, "HS256", tok))
		},
		"masked": func(g *Guard, tok string) {
			do(g, "10.0.0.1", "GET", "/api/Users", "", "X-Key", tok[:6]+"..."+tok[28:])
		},
	} {
		g, alerts, now := aged(t, func(c *Config) { c.DetectMasked, c.TTL = true, 10*DefaultSecretPeriod })
		tok := token(t, g, "10.0.0.1")
		send(g, tok) // what is kept per client is there before the period ends
		g.Release("10.0.0.1")
		*now = now.Add(DefaultSecretPeriod)
		fresh := token(t, g, "10.0.0.1")
		for _, key := range []string{tok, fresh} {
			send(g, key)
			if e := last(t, alerts); e.Level != "confirmed" || !slices.Equal(e.IDs, []string{key[:12]}) {
				t.Errorf("%s: %+v", name, e)
			}
		}
		n := len(alerts.events(t))
		*now = now.Add(DefaultSecretPeriod)
		if send(g, tok); len(alerts.events(t)) != n {
			t.Errorf("%s, two periods later: %+v", name, last(t, alerts))
		}
	}
}

func TestEachClientsPeriodsBeginAtAMomentOfItsOwn(t *testing.T) {
	g, _, now := aged(t, func(*Config) {})
	begins := map[time.Time]bool{}
	early := 0
	for i := range 200 {
		set := g.current(fmt.Sprintf("10.0.1.%d", i))
		if set.since.After(*now) || now.Sub(set.since) >= DefaultSecretPeriod {
			t.Fatalf("a period that began at %v is not the one at %v", set.since, now)
		}
		begins[set.since] = true
		if now.Sub(set.since) < DefaultSecretPeriod/2 {
			early++
		}
	}
	if len(begins) < 199 || early < 60 || early > 140 {
		t.Errorf("200 clients begin at %d moments, %d of them in the last half period", len(begins), early)
	}
	// The value changes at that moment and not before.
	begin := g.current("10.0.0.1").since.Add(DefaultSecretPeriod)
	*now = begin.Add(-time.Second)
	before := token(t, g, "10.0.0.1")
	*now = begin
	if token(t, g, "10.0.0.1") == before {
		t.Error("the value outlived its period")
	}
}

// After a rotation the old secret's values count until they expire, and
// none is handed out.
func TestARotationKeepsTheValuesHandedOut(t *testing.T) {
	previous, _ := canary.New(bytes.Repeat([]byte{8}, 32))
	before, _, now := aged(t, func(c *Config) { c.Minter = previous })
	tok, theirs := token(t, before, "10.0.0.1"), token(t, before, "10.0.0.2")
	rotated := *now
	for _, c := range []struct {
		later  time.Duration
		value  string
		signal string
	}{
		{0, tok, "secret_reuse"},
		{DefaultSecretPeriod, tok, "secret_reuse"},
		{2 * DefaultSecretPeriod, tok, "stale_secret"},
		{0, theirs, "foreign_secret"},
	} {
		g, alerts, now := aged(t, func(c *Config) { c.PreviousMinter = previous })
		*now = rotated.Add(c.later)
		do(g, "10.0.0.1", "GET", "/x/"+c.value, "")
		if e := last(t, alerts); e.Signal != c.signal || strings.Contains(e.Path, c.value) {
			t.Errorf("%v after the rotation: %+v", c.later, e)
		}
		if len(previous.Find([]byte(token(t, g, "10.0.0.1")))) != 0 {
			t.Error("a trap hands out the old secret's value")
		}
	}
	g, alerts, _ := aged(t, func(*Config) {}) // the old secret is not named: its values are nobody's
	if do(g, "10.0.0.1", "GET", "/", "", "X-Key", tok); len(alerts.events(t)) != 0 {
		t.Errorf("without the old secret: %+v", alerts.events(t))
	}
}

// A file whose secrets changed says it was written then: its date moves
// with them, never back or past now, and a listing shows the same.
func TestAFilesDateMovesWithItsSecrets(t *testing.T) {
	const mod = "Sat, 28 Nov 2026 22:33:21 GMT"
	g, _, now := aged(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys,
			Decoy{ID: "copy", Path: "/backup/app.env", ContentType: "text/plain", Body: "ADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}\n", Headers: map[string]string{"Last-Modified": mod}},
			Decoy{ID: "list", Path: "/backup/", ContentType: "text/html", Page: true, Body: `<a href="app.env">app.env</a>   28-Nov-2026 22:33   49`})
	})
	read := func() (tok string, at time.Time) {
		t.Helper()
		w := do(g, "10.0.0.1", "GET", "/backup/app.env", "")
		at, err := http.ParseTime(w.Header().Get("Last-Modified"))
		if err != nil {
			t.Fatal(err)
		}
		if list := do(g, "10.0.0.1", "GET", "/backup/", "").Body.String(); !strings.Contains(list, at.Format("02-Jan-2006 15:04")) {
			t.Errorf("the file is of %v, the listing says %s", at, list)
		}
		return reToken32.FindStringSubmatch(w.Body.String())[1], at
	}
	tok, at := read()
	for range 100 {
		*now = now.Add(24 * time.Hour)
		tok2, at2 := read()
		if (tok2 != tok) != at2.After(at) || at2.Before(at) || at2.After(*now) {
			t.Fatalf("at %v: the token changed: %v, the date went from %v to %v", now, tok2 != tok, at, at2)
		}
		if since := g.current("10.0.0.1").since; tok2 != tok && (at2.After(since) || since.Sub(at2) > 1024*time.Second) {
			t.Errorf("the secrets changed at %v, the file is of %v", since, at2)
		}
		tok, at = tok2, at2
	}
}

// A level read back from the log is the client's, whatever its secrets
// have become; a stale secret's line gives none.
func TestRecallAcrossPeriods(t *testing.T) {
	first, alerts, now := aged(t, func(c *Config) { c.TTL = 3 * DefaultSecretPeriod })
	tok, stale := token(t, first, "10.0.0.1"), token(t, first, "10.0.0.2")
	do(first, "10.0.0.1", "GET", "/", "", "X-Key", tok)
	first.Release("10.0.0.2")
	*now = now.Add(2 * DefaultSecretPeriod)
	do(first, "10.0.0.2", "GET", "/", "", "X-Key", stale)
	g, _, later := aged(t, func(c *Config) { c.TTL = 3 * DefaultSecretPeriod })
	*later = *now
	for _, line := range bytes.Split(alerts.b.Bytes(), []byte("\n")) {
		g.Recall(line)
	}
	if suspect, confirmed := g.Recalled(); suspect != 0 || confirmed != 1 || g.state.level("10.0.0.1") != Confirmed {
		t.Errorf("%d suspect, %d confirmed", suspect, confirmed)
	}
}
