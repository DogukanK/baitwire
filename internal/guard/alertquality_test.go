package guard

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// bracketed is an address as do wants it before a port.
func bracketed(addr string) string {
	if strings.Contains(addr, ":") {
		return "[" + addr + "]"
	}
	return addr
}

// An alert names the exact address, what the client called itself, the host
// it asked for and the serve that saw it. Both texts are cut, and hold no
// fake secret's value, whole, encoded or masked.
func TestAnAlertSaysWhoAskedAndWhatFor(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) { c.Instance, c.DetectMasked = "web-1", true })
	do(g, "[2001:db8:1:2::9]", "GET", "/.env", "", "User-Agent", "curl/8.23.0")
	ev := alerts.events(t)
	if e := ev[0]; e.Client != "2001:db8:1:2::/64" || e.Addr != "2001:db8:1:2::9" || e.UA != "curl/8.23.0" || e.Host != "example.com" || e.Instance != "web-1" {
		t.Errorf("the line: %+v", e)
	}
	if !g.Release("2001:db8:1:2::9") {
		t.Fatal("not released")
	}
	if e := alerts.events(t)[1]; e.Addr != "" || e.UA != "" || e.Host != "" || e.Instance != "web-1" {
		t.Errorf("a release: %+v", e)
	}

	tok, id := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	for ua, want := range map[string]string{
		"agent " + tok:                       "agent [" + id + "]",
		"agent%3A" + tok:                     "agent:[" + id + "]",
		"agent " + sixAndFour(tok):           "agent [" + id + "~]",
		strings.Repeat("é", 300):             strings.Repeat("é", 128),
		"x" + strings.Repeat("é", 300):       "x" + strings.Repeat("é", 127), // cut between letters
		strings.Repeat(tok+" ", 200) + "end": strings.Repeat("["+id+"] ", 200)[:maxAlertText],
	} {
		if got := g.said("10.0.0.1", ua); got != want {
			t.Errorf("%.60q is written %q, want %q", ua, got, want)
		}
	}
}

// The alert on another client's secret says whose it was and when that one
// read it, and the reader's story says who used it. Nobody's level moves
// for it but as before.
func TestAForeignSecretNamesItsReader(t *testing.T) {
	now := time.Now()
	url, got := endpoint(t)
	g, _, alerts, m := setupWith(t, func(c *Config) {
		c.Now = func() time.Time { return now }
		c.Webhook, c.WebhookFormat, c.Block = url, FormatSlack, true
	})
	theirs, _ := m.Mint(canary.Hex, "203.0.113.24", "", "ADMIN_API_TOKEN")
	do(g, "203.0.113.24", "GET", "/.env", "")
	took(t, got)
	now = now.Add(40 * time.Second)
	do(g, "198.51.100.7", "GET", "/api/x", "", "Authorization", "Bearer "+theirs)
	do(g, "198.51.100.7", "GET", "/api/x", "", "Authorization", "Bearer "+theirs)
	e := alerts.events(t)[1]
	if e.Signal != "foreign_secret" || e.Level != "suspect" || len(e.MadeFor) != 1 || e.MadeFor[0].Client != "203.0.113.24" || e.MadeFor[0].Decoy != "env" || e.MadeFor[0].Path != "/.env" {
		t.Fatalf("the line: %+v", e)
	}
	if want := "made for 203.0.113.24, which read /.env 40 s before; sent by 198.51.100.7"; e.Whose() != want {
		t.Errorf("in words: %q, want %q", e.Whose(), want)
	}
	if text := took(t, got).body; !strings.Contains(text, " The value was made for `203.0.113.24`, which read `/.env` 40 s before; sent by `198.51.100.7`.") {
		t.Errorf("the message: %s", text)
	}
	if a, b := g.state.level("203.0.113.24"), g.state.level("198.51.100.7"); a != Suspect || b != Suspect {
		t.Errorf("the reader is %v and the sender %v, want both suspect", a, b)
	}
	for _, c := range g.Clients() {
		if want := c.Addr == "203.0.113.24"; slices.Equal(c.ValueUsedBy, []string{"198.51.100.7"}) != want {
			t.Errorf("%s: its value was used by %v", c.Addr, c.ValueUsedBy)
		}
	}

	// A read nobody remembers is not guessed at: none here, one too old,
	// and a HEAD, which shows no secret.
	never, _ := m.Mint(canary.Hex, "203.0.113.99", "", "ADMIN_API_TOKEN")
	do(g, "203.0.113.99", "HEAD", "/.env", "")
	do(g, "198.51.100.8", "GET", "/", "", "X-Key", never)
	now = now.Add(25 * time.Hour)
	do(g, "198.51.100.9", "GET", "/", "", "X-Key", theirs)
	for _, e := range alerts.events(t)[2:] {
		if e.Signal == "foreign_secret" && e.Client != "198.51.100.7" && (e.MadeFor != nil || e.Whose() != "") {
			t.Errorf("a reader out of nowhere: %+v", e)
		}
	}
}

func TestTheHandoutsAreBounded(t *testing.T) {
	var h handouts
	d, start := &Decoy{ID: "env", Path: "/.env"}, time.Now()
	for i := range maxHandouts + 10 {
		h.note([]string{fmt.Sprint(i)}, fmt.Sprint("c", i), d, start.Add(time.Duration(i)*time.Millisecond))
	}
	if len(h.m) > maxHandouts {
		t.Errorf("%d remembered, want at most %d", len(h.m), maxHandouts)
	}
	at := start.Add(time.Minute)
	if h.readers([]string{"0"}, at, time.Hour) != nil || len(h.readers([]string{fmt.Sprint(maxHandouts)}, at, time.Hour)) != 1 {
		t.Error("the oldest makes room, and not the newest")
	}

	// One alert names a few readers, however many secrets it holds.
	g, _, alerts, m := setupWith(t, func(*Config) {})
	var all []string
	for i := range maxReaders + 4 {
		c := fmt.Sprintf("10.1.0.%d", i)
		do(g, c, "GET", "/.env", "")
		v, _ := m.Mint(canary.Hex, c, "", "ADMIN_API_TOKEN")
		all = append(all, v)
	}
	do(g, "10.2.0.1", "POST", "/x", strings.Join(all, " "))
	ev := alerts.events(t)
	if e := ev[len(ev)-1]; len(e.IDs) != maxReaders+4 || len(e.MadeFor) != maxReaders {
		t.Errorf("%d ids and %d readers", len(e.IDs), len(e.MadeFor))
	}
}

func TestAMaskedSecretsAlertSaysHowItWasMasked(t *testing.T) {
	for want, mask := range map[string]func(v string) string{
		"first-6-last-4 dots":      sixAndFour,
		"first-6-last-4 ellipsis":  func(v string) string { return v[:6] + "…" + v[len(v)-4:] },
		"first-8-last-4 asterisks": func(v string) string { return v[:8] + "********" + v[len(v)-4:] },
		"first-4-last-5 dots":      func(v string) string { return v[:4] + "....." + v[len(v)-5:] },
	} {
		g, _, alerts, m := setupWith(t, masking)
		v, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
		do(g, "10.0.0.1", "GET", "/.env", "")
		do(g, "10.0.0.1", "GET", "/api/x", "", "Authorization", "Bearer "+mask(v))
		ev := alerts.events(t)
		if e := ev[len(ev)-1]; e.Signal != "masked_secret" || !slices.Equal(e.MaskForms, []string{want}) {
			t.Errorf("want %q: %+v", want, e)
		}
		line, _ := json.Marshal(ev[len(ev)-1])
		if text := string(chat(FormatSlack, line)); !strings.Contains(text, " The mask: "+want+".") {
			t.Errorf("the message: %s", text)
		}
	}
}

// texts is a chat that keeps what it is sent.
type texts struct {
	*httptest.Server
	mu  sync.Mutex
	got []string
}

func newTexts(t *testing.T) *texts {
	s := &texts{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		defer s.mu.Unlock()
		s.got = append(s.got, string(b))
	}))
	t.Cleanup(s.Close)
	return s
}

// A flood of confirmations from one /48 makes the first messages and then
// one that counts the rest, and a network not heard of yet is told by
// itself. The log has a line for every client, and a program gets them all.
func TestAFloodOfConfirmationsIsFolded(t *testing.T) {
	hush(t)
	const more = 25
	for _, format := range []string{FormatSlack, FormatJSON} {
		hook := newTexts(t)
		g, _, alerts, m := setupWith(t, func(c *Config) {
			c.Webhook, c.WebhookFormat, c.WebhookLevel, c.Block = hook.URL, format, Confirmed, true
		})
		confirm := func(addr string) {
			v, _ := m.Mint(canary.Hex, keyOf(addr, 64), "", "ADMIN_API_TOKEN")
			do(g, bracketed(addr), "GET", "/api/x", "", "Authorization", "Bearer "+v)
			for i := 0; len(g.hook.urgent) > 0 && i < 500; i++ { // the queue is not what is tried here
				time.Sleep(time.Millisecond)
			}
		}
		for i := range foldAfter + more {
			confirm(fmt.Sprintf("2001:db8:7:%x::1", i))
		}
		confirm("198.51.100.7")
		confirm("198.51.100.8") // its network is known by now
		g.Close(5 * time.Second)

		if n := len(alerts.events(t)); n != foldAfter+more+2 {
			t.Errorf("%s: the log has %d lines", format, n)
		}
		all := strings.Join(hook.got, "\n")
		if format == FormatJSON {
			if len(hook.got) != foldAfter+more+2 || strings.Contains(all, signalFolded) {
				t.Errorf("a program was sent %d messages, want each line", len(hook.got))
			}
			continue
		}
		if len(hook.got) != foldAfter+1+2 {
			t.Errorf("%d messages, want %d, one for the new network and two summaries:\n%s", len(hook.got), foldAfter, all)
		}
		for _, want := range []string{
			"baitwire: 25 more clients of `2001:db8:7::/48` were confirmed from ", "`2001:db8:7:a::/64`, ", " and 20 more. They are blocked from now on.",
			"baitwire: `198.51.100.7` (now confirmed", "baitwire: 1 more client of `198.51.100.0/24` was confirmed from ", ": `198.51.100.8`. It is blocked from now on.",
		} {
			if strings.Count(all, want) != 1 {
				t.Errorf("not once in the messages: %q\n%s", want, all)
			}
		}
	}
}

// While serve runs, a summary goes when its time is over; one the webhook
// does not take is noted in the log and held, as any confirmation is.
func TestASummaryGoesByItselfAndIsNotLost(t *testing.T) {
	hush(t)
	var refuse sync.Map
	got := make(chan string, 64)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if _, no := refuse.Load("now"); no {
			w.WriteHeader(404)
		}
		got <- string(b)
	}))
	defer srv.Close()
	var lost sync.Map
	w := webhookTo(srv.URL, FormatSlack)
	w.foldEvery = 50 * time.Millisecond
	w.lost = func(line []byte, why string) { lost.Store("why", why) }
	go w.run()
	defer w.stop(time.Second)
	next := func() string {
		t.Helper()
		select {
		case s := <-got:
			return s
		case <-time.After(5 * time.Second):
			t.Fatal("no message")
			return ""
		}
	}
	for i := range foldAfter {
		w.send(event(fmt.Sprintf("10.0.0.%d", i), "secret_reuse", "suspect", "confirmed"))
		next()
	}
	w.send(event("10.0.0.100", "secret_reuse", "suspect", "confirmed"))
	w.send(event("10.0.0.101", "secret_reuse", "suspect", "confirmed"))
	if s := next(); !strings.Contains(s, "2 more clients of `10.0.0.0/24` were confirmed") || !strings.Contains(s, "They are still served.") {
		t.Errorf("the summary: %s", s)
	}
	refuse.Store("now", true)
	w.send(event("10.0.0.102", "secret_reuse", "suspect", "confirmed"))
	next()
	// miss holds the line before it tells the log: wait for both.
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
		if _, told := lost.Load("why"); told && w.health().Held > 0 {
			break
		}
	}
	refuse.Delete("now")
	if why, _ := lost.Load("why"); why != "it answered 404 Not Found; it told of 1 confirmed client of 10.0.0.0/24" {
		t.Errorf("the log is told: %v", why)
	}
	if queued, _ := w.resend(); queued != 1 {
		t.Errorf("%d sent again", queued)
	}
	if s := next(); !strings.Contains(s, "1 more client of `10.0.0.0/24` was confirmed") {
		t.Errorf("sent again: %s", s)
	}
}

// However many networks a flood comes from, the messages stay few.
func TestAFloodFromManyNetworksIsFoldedTogether(t *testing.T) {
	w := webhookTo("http://127.0.0.1:1", FormatSlack)
	t.Cleanup(func() { // the summaries' minute ends in another test, one that may count allocations
		w.mu.Lock()
		defer w.mu.Unlock()
		w.folds = nil
	})
	alone := 0
	for i := range 200 {
		if !w.fold(event(fmt.Sprintf("10.0.%d.1", i), "secret_reuse", "suspect", "confirmed")) {
			alone++
		}
	}
	if rest := w.folds[""]; alone != foldAfter+foldFresh || len(w.folds) != maxFolds+1 || rest == nil || rest.Count != 200-alone-maxFolds {
		t.Errorf("%d told alone, %d summaries, together %+v", alone, len(w.folds), rest)
	}
}

// A client in an --observe-only range is confirmed and alerted on as any
// other, and never blocked; its neighbour is.
func TestObserveOnlyAlertsAndNeverBlocks(t *testing.T) {
	file := filepath.Join(t.TempDir(), "observe.txt")
	put := func(s string) {
		if err := os.WriteFile(file, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	g, up, alerts, m := setupWith(t, func(c *Config) { c.Block, c.BlockSuspects, c.ObserveFile = true, true, file })
	if _, err := g.ReloadObserve(); err == nil || !strings.Contains(err.Error(), "is not there") {
		t.Errorf("a file that is not there: %v", err)
	}
	put("# shared\n198.51.100.0/24 the office\n2001:db8:40::/48\n")
	if n, err := g.ReloadObserve(); n != 2 || err != nil {
		t.Fatal(n, err)
	}
	reaches := func(addr string) bool {
		t.Helper()
		before := len(up.seen)
		do(g, bracketed(addr), "GET", "/account", "")
		return len(up.seen) > before
	}
	for addr, spared := range map[string]bool{"198.51.100.7": true, "2001:db8:40:1::5": true, "64:ff9b::198.51.100.9": true, "203.0.113.5": false, "2001:db8:41::5": false} {
		do(g, bracketed(addr), "GET", "/.env", "")
		v, _ := m.Mint(canary.Hex, keyOf(addr, 64), "", "ADMIN_API_TOKEN")
		do(g, bracketed(addr), "GET", "/api/x", "", "Authorization", "Bearer "+v)
		ev := alerts.events(t)
		e, want := ev[len(ev)-1], ""
		if spared {
			want = NotBlockedObserve
		}
		if e.Level != "confirmed" || e.NotBlocked != want || e.UnlistedProxy != "" {
			t.Errorf("%s: %+v", addr, e)
		}
		if reaches(addr) != spared {
			t.Errorf("%s: reaches the app: %v", addr, !spared)
		}
		for _, c := range g.Clients() {
			if c.Addr == keyOf(addr, 64) && (c.Blocked == spared || c.NotBlocked != want) {
				t.Errorf("listed: %+v", c)
			}
		}
	}
	// Under a policy that blocks nobody the alert says it too: what bans from
	// the log has nothing else to go by.
	watching, _, logged, _ := setupWith(t, func(c *Config) { c.ObserveFile = file })
	if _, err := watching.ReloadObserve(); err != nil {
		t.Fatal(err)
	}
	do(watching, "198.51.100.7", "GET", "/.env", "")
	do(watching, "203.0.113.5", "GET", "/.env", "")
	if ev := logged.events(t); ev[0].NotBlocked != NotBlockedObserve || ev[1].NotBlocked != "" {
		t.Errorf("with policy observe: %+v", ev)
	}
	// A file that cannot be read changes nothing; a range taken out does.
	for _, bad := range []string{"198.51.100.0/24\nnonsense\n", "0.0.0.0/0\n"} {
		put(bad)
		if n, err := g.ReloadObserve(); n != 2 || err == nil {
			t.Errorf("%q: %d ranges, %v", bad, n, err)
		}
	}
	if !reaches("198.51.100.7") {
		t.Error("a bad file blocked the office")
	}
	put("")
	if n, err := g.ReloadObserve(); n != 0 || err != nil || reaches("198.51.100.7") {
		t.Errorf("a range taken out still spares: %d, %v", n, err)
	}
}
