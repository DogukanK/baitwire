package guard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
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

// Until the app's shape is learned the health says so, with why; from then
// on a blocked client and a trap get it.
func TestTheShapeIsTakenUpWhileServing(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "DENY")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<h1>Not here</h1>")
	}))
	defer app.Close()
	g, _, _, m := setupWith(t, func(c *Config) { c.Block, c.Upstream = true, mustURL(t, app.URL) })
	g.NotLearned(errors.New("connection refused"))
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	blocked := func() string {
		return do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+tok).Body.String()
	}
	if got := blocked(); got != "404 page not found\n" {
		t.Fatalf("before: %q", got)
	}
	h := g.Health(context.Background())
	if h.OK() || h.App.Learned || !strings.Contains(strings.Join(h.Problems, " "), "has not learned yet how the app answers") || !strings.Contains(h.Problems[0], "connection refused") {
		t.Errorf("the health before: %+v, %+v", h, h.App)
	}
	metric := func(line string) {
		t.Helper()
		var b strings.Builder
		if g.WriteMetrics(&b); !strings.Contains(b.String(), "\n"+line+"\n") {
			t.Errorf("the metrics lack %q", line)
		}
	}
	metric("baitwire_app_learned 0")

	par := learned(t, app)
	var wg sync.WaitGroup // for the race detector: requests of every kind while it is swapped in
	for i := range 4 {
		wg.Go(func() {
			for range 50 {
				blocked()
				do(g, fmt.Sprintf("10.0.1.%d", i), "GET", "/.env", "")
				do(g, fmt.Sprintf("10.0.2.%d", i), "GET", "/robots.txt", "")
				do(g, fmt.Sprintf("10.0.2.%d", i), "GET", "/", "")
				g.Health(context.Background())
			}
		})
	}
	g.Learned(par)
	wg.Wait()

	if got := blocked(); got != "<h1>Not here</h1>" {
		t.Errorf("after: %q", got)
	}
	if h := g.Health(context.Background()); !h.OK() || !h.App.Learned {
		t.Errorf("the health after: %+v, %+v", h, h.App)
	}
	metric("baitwire_app_learned 1")
}

// spend uses up all that clients may have for large bodies, from as many
// addresses as that takes, and small bodies' reserve too.
func spend(t *testing.T, b *budget, above bool) (dones []func()) {
	t.Helper()
	for i := range 100 {
		done, why := b.take(fmt.Sprintf("192.0.2.%d", i), above, false, int(b.most()/share/2/searchCost))
		if why != notCut {
			b.mu.Lock()
			b.left[bySmall] = 0
			b.mu.Unlock()
			return dones
		}
		dones = append(dones, done)
	}
	t.Fatal("the budget has no end")
	return nil
}

// Where the time for searching bodies is used up, a body reaches the app
// unsearched and is counted; there is time again a little later.
func TestABodyPastTheBudgetIsSkippedAndCounted(t *testing.T) {
	now := time.Now()
	g, up, alerts, m := setupWith(t, func(c *Config) { c.SearchBudget = 0.5 })
	g.search.now = func() time.Time { return now } // no search takes time by this clock
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	big := strings.Repeat("x ", 32<<10) + tok

	dones := spend(t, g.search, false)
	do(g, "10.0.0.1", "POST", "/api/x", big)
	if ev := alerts.events(t); len(ev) != 0 { // nor a line for a client at level normal: anybody could fill the log
		t.Fatalf("alerts: %+v", ev)
	}
	if n := g.n.unsearched.Load(); n != 1 || len(up.bodies) != 1 {
		t.Errorf("%d counted, and the app got %d", n, len(up.bodies))
	}
	var b strings.Builder
	if g.WriteMetrics(&b); !strings.Contains(b.String(), "\nbaitwire_bodies_unsearched_total 1\n") {
		t.Error("the metrics do not count it")
	}

	// A small body, and one of a client that read a trap, still are.
	small, _ := m.Mint(canary.Hex, "10.0.0.2", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.2", "POST", "/api/x", small)
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.1", "POST", "/api/x", big)
	var reused []string
	for _, e := range alerts.events(t) {
		if e.Signal == "secret_reuse" {
			reused = append(reused, e.Client)
			if e.BodyUnsearched {
				t.Errorf("searched whole, and the alert denies it: %+v", e)
			}
		}
	}
	if !slices.Equal(reused, []string{"10.0.0.2", "10.0.0.1"}) {
		t.Errorf("reuse by %v", reused)
	}

	for _, done := range dones {
		done()
	}
	now = now.Add(time.Second) // the small bodies' reserve is not in dones
	do(g, "10.0.0.3", "POST", "/api/x", big)
	if n := g.n.unsearched.Load(); n != 1 {
		t.Errorf("with time again, %d counted", n)
	}
}

// A client above normal whose body was not searched is named in an alert
// line, which leaves its level as it is, and the app gets the body.
func TestACutBodyOfASuspectIsAnAlert(t *testing.T) {
	now := time.Now()
	g, up, alerts, m := setupWith(t, func(c *Config) { c.SearchBudget = 0.5 })
	g.search.now = func() time.Time { return now }
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	spend(t, g.search, true)
	do(g, "10.0.0.1", "POST", "/api/x", strings.Repeat("x ", 32<<10)+tok)
	ev := alerts.events(t)
	if len(ev) != 2 {
		t.Fatalf("alerts: %+v", ev)
	}
	if e := ev[1]; e.Signal != "body_unsearched" || !e.BodyUnsearched || e.Client != "10.0.0.1" || e.Level != "suspect" || !e.NoRenew || e.Path != "/api/x" || e.Method != "POST" {
		t.Errorf("got %+v", e)
	}
	if len(up.bodies) != 1 {
		t.Errorf("the app got %d bodies", len(up.bodies))
	}
}

// The line for a body that was left out says what every alert says of its
// request, and a client --observe-only names is let through before and after.
func TestACutBodyOfAnObservedClient(t *testing.T) {
	file := filepath.Join(t.TempDir(), "observe.txt")
	if err := os.WriteFile(file, []byte("10.0.0.0/24 # the office\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	g, up, alerts, _ := setupWith(t, func(c *Config) {
		c.SearchBudget, c.Block, c.BlockSuspects, c.ObserveFile, c.Instance = 0.5, true, true, file, "front-1"
	})
	if _, err := g.ReloadObserve(); err != nil {
		t.Fatal(err)
	}
	g.search.now = func() time.Time { return now }
	do(g, "10.0.0.1", "GET", "/.env", "")
	spend(t, g.search, true)
	for range 2 {
		if w := do(g, "10.0.0.1", "POST", "/api/x", strings.Repeat("x ", 32<<10), "User-Agent", "curl/8"); w.Code != http.StatusOK {
			t.Errorf("the observed client got %d", w.Code)
		}
	}
	ev := alerts.events(t)
	e := ev[len(ev)-1]
	if len(ev) != 2 || e.Signal != "body_unsearched" || e.Level != "suspect" || e.NotBlocked != NotBlockedObserve || !e.NoRenew ||
		e.Addr != "10.0.0.1" || e.UA != "curl/8" || e.Host != "example.com" || e.Instance != "front-1" {
		t.Errorf("got %+v", ev)
	}
	if len(up.bodies) != 2 {
		t.Errorf("the app got %d bodies", len(up.bodies))
	}
}

// An alert for a body that was searched in some ways and not in all says so.
func TestAnAlertSaysThatItsBodyWasNotSearchedWhole(t *testing.T) {
	now := time.Now()
	g, _, alerts, m := setupWith(t, func(c *Config) { c.SearchBudget = 0.5 })
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	body := tok + "%41" + strings.Repeat("x", 20<<10) // the escape makes a second reading
	calls := 0
	g.search.now = func() time.Time {
		if calls++; calls == 2 { // as the first reading ends, it has taken an hour
			now = now.Add(time.Hour)
		}
		return now
	}
	do(g, "10.0.0.1", "POST", "/api/x", body)
	ev := alerts.events(t)
	if len(ev) != 1 || ev[0].Signal != "secret_reuse" || !ev[0].BodyUnsearched || g.n.unsearched.Load() != 1 {
		t.Fatalf("%d counted, alerts %+v", g.n.unsearched.Load(), ev)
	}
}

func TestTheBudgetRefillsAndForgetsALongDebt(t *testing.T) {
	now := time.Now()
	b := newBudget(0.5)
	b.now = func() time.Time { return now }
	done, why := b.take("a", false, false, 10_000)
	if why != notCut {
		t.Fatal("a fresh budget is empty")
	}
	now = now.Add(time.Hour) // a search that took an hour, by the clock
	done()
	if _, why := b.take("b", false, false, 10_000); why != cutPool {
		t.Errorf("after an hour was spent: %v", why)
	}
	now = now.Add(5 * time.Second)
	for _, client := range []string{"a", "b"} {
		if _, why := b.take(client, false, false, 10_000); why != notCut {
			t.Errorf("the debt outlives what may be saved up, for %s", client)
		}
	}
	if done, why := newBudget(0).take("a", false, false, 1<<30); why != notCut {
		t.Error("no limit limits")
	} else {
		done()
	}
}

// While there is time to spare a client's own use does not count: one that
// is alone may have it all. When little is left it is cut for its share,
// and another client still gets some.
func TestAClientsShareCountsOnlyWhenTimeIsShort(t *testing.T) {
	for _, above := range []bool{false, true} {
		now := time.Now()
		b := newBudget(2)
		b.now = func() time.Time { return now }
		piece := int(b.most() / 100 / searchCost)
		for i := range 500 { // five times what is saved up, at nine tenths of the rate, where its share is a quarter
			if _, why := b.take("alone", above, false, piece); why != notCut {
				t.Fatalf("above %v: cut at piece %d with time to spare: %v", above, i, why)
			}
			now = now.Add(time.Duration(float64(b.most()) / 100 / 2 / 0.9))
		}
		why := notCut
		for range 200 { // and now all at once
			if _, why = b.take("alone", above, false, piece); why != notCut {
				break
			}
		}
		if why != cutShare {
			t.Errorf("above %v: a flood from one client ends with %v", above, why)
		}
		if _, why := b.take("other", above, false, piece); why != notCut {
			t.Errorf("above %v: nothing is left for another: %v", above, why)
		}
	}
}

// However many clients at level normal send however much, in small bodies
// and large, those above it keep their part.
func TestNoFloodTakesWhatIsKeptForSuspects(t *testing.T) {
	now := time.Now()
	b := newBudget(2)
	b.now = func() time.Time { return now }
	spend(t, b, false)
	read, why := 0, notCut
	for ; read < 100_000 && why == notCut; read++ {
		_, why = b.take(fmt.Sprintf("n%d", read), false, true, 4*smallBody)
	}
	// On credit, up to as much as the budget saves up.
	if most := int(b.most() / (4 * smallBody * searchCost)); why != cutPool || read < most || read > most+2 {
		t.Errorf("%d small bodies on credit, want %d, and then %v", read, most, why)
	}
	if _, why := b.take("s", true, true, 4*smallBody); why != notCut {
		t.Errorf("a small body of a client above normal: %v", why)
	}
	b.mu.Lock()
	b.left[byAbove] = b.holds(byAbove)
	b.mu.Unlock()
	piece, got := int(b.most()/100/searchCost), 0
	for i := range 100 {
		if _, why := b.take(fmt.Sprintf("s%d", i), true, false, piece); why == notCut {
			got++
		}
	}
	if got != 25 {
		t.Errorf("clients above normal got %d hundredths, want 25", got)
	}
}

// One client that floods small bodies gets to twice its share, on credit
// from what is kept for small ones, and leaves the rest alone: another's
// large body is still searched, and so is its small one.
func TestAFloodOfSmallBodiesHasACeiling(t *testing.T) {
	now := time.Now()
	g, _, alerts, m := setupWith(t, func(c *Config) { c.SearchBudget = 0.5 })
	b := g.search
	b.now = func() time.Time { return now }
	var spent time.Duration
	why := notCut
	for range 100_000 {
		if _, why = b.take("10.0.0.1", false, true, 4*smallBody); why != notCut {
			break
		}
		spent += 4 * smallBody * searchCost
	}
	if most := b.most() / share; why != cutShare || spent > 2*most || spent < 2*most-5*time.Millisecond {
		t.Errorf("the flood got %s of a share of %s, and then %v", spent, most, why)
	}
	if b.left[byAny] != b.holds(byAny) || b.left[byAbove] != b.holds(byAbove) {
		t.Errorf("the flood took from the others' time: %v", b.left)
	}
	do(g, "10.0.0.1", "POST", "/api/x", strings.Repeat("x", smallBody))
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "body_unsearched" || ev[0].Client != "10.0.0.1" || ev[0].Level != "normal" {
		t.Errorf("the flooder is not named: %+v", ev)
	}
	for i, pad := range []int{0, 32 << 10} {
		client := fmt.Sprintf("10.0.0.%d", i+2)
		tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		do(g, client, "POST", "/api/x", strings.Repeat("x ", pad)+tok)
		if ev := alerts.events(t); ev[len(ev)-1].Signal != "secret_reuse" || ev[len(ev)-1].Client != client {
			t.Errorf("another client's body, padded by %d: %+v", pad, ev[len(ev)-1])
		}
	}
}

// Where other clients have used up all there is, the credit for small bodies
// too, a fake secret sent as it was handed out in a small body still
// confirms, and the alert says that the search was not whole. A small body
// with nothing in it is named as well, once a minute.
func TestNoFloodHidesAPlainSecretInASmallBody(t *testing.T) {
	now := time.Now()
	g, _, alerts, m := setupWith(t, func(c *Config) { c.SearchBudget = 0.5 })
	g.search.now = func() time.Time { return now }
	spend(t, g.search, false)
	why := notCut
	for i := 0; i < 100_000 && why == notCut; i++ {
		_, why = g.search.take(fmt.Sprintf("n%d", i), false, true, 4*smallBody)
	}
	if why != cutPool {
		t.Fatalf("the small bodies' credit ends with %v", why)
	}
	g.search.mu.Lock()
	g.search.left[bySmall] = g.search.deepest(bySmall) // the last crumb, which a body of a few bytes would fit in
	g.search.mu.Unlock()
	secret := func(client string) string {
		v, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		return v
	}
	asSent, escaped := secret("10.0.0.1"), secret("10.0.0.2")
	for client, body := range map[string]string{
		"10.0.0.1": `{"key":"` + asSent + `"}`,
		"10.0.0.2": fmt.Sprintf("k=%%%02x", escaped[0]) + escaped[1:],
	} {
		do(g, client, "POST", "/api/x", body)
		ev := alerts.events(t)
		if e := ev[len(ev)-1]; e.Signal != "secret_reuse" || e.Client != client || e.Level != "confirmed" || !e.BodyUnsearched {
			t.Errorf("%s: %+v", body, e)
		}
	}
	before := len(alerts.events(t))
	for range 5 {
		do(g, "10.0.0.3", "POST", "/api/x", "nothing")
	}
	ev := alerts.events(t)[before:]
	if len(ev) != 1 || ev[0].Signal != "body_unsearched" || ev[0].Client != "10.0.0.3" || ev[0].Level != "normal" {
		t.Errorf("five small bodies not searched whole: %+v", ev)
	}
}

// A client that floods to use up its share, and all there is, cannot then
// send its secret unseen: a small body is searched all the same, in every
// way it can hide there, and a large one is named in the alert log, once a
// minute, at whatever level the client is.
func TestAFloodDoesNotHideWhatFollowsIt(t *testing.T) {
	now := time.Now()
	g, up, alerts, m := setupWith(t, func(c *Config) {
		c.SearchBudget = 0.5
		c.Now = func() time.Time { return now }
	})
	g.search.now = func() time.Time { return now }
	for range 2000 {
		if _, why := g.search.take("10.0.0.1", false, false, 10_000); why == cutShare {
			break
		} else if why != notCut {
			t.Fatalf("one client ran into %v", why)
		}
	}
	spend(t, g.search, false) // and others use up the rest

	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	big := strings.Repeat("x ", 32<<10) + tok
	for range 30 {
		do(g, "10.0.0.1", "POST", "/api/x", big)
	}
	ev := alerts.events(t)
	if len(ev) != 1 || ev[0].Signal != "body_unsearched" || ev[0].Client != "10.0.0.1" || ev[0].Level != "normal" || !ev[0].BodyUnsearched {
		t.Fatalf("30 large bodies past its share: %+v", ev)
	}
	now = now.Add(time.Minute)
	g.search.mu.Lock() // still short, a minute on
	g.search.at = now
	for i := range g.search.spent[0] {
		if g.search.spent[0][i].used > 0 {
			g.search.spent[0][i].at = now
		}
	}
	g.search.mu.Unlock()
	do(g, "10.0.0.1", "POST", "/api/x", big)
	if ev = alerts.events(t); len(ev) != 2 || ev[1].Skipped != 29 {
		t.Fatalf("a minute later: %+v", ev)
	}
	if len(up.bodies) != 31 {
		t.Errorf("the app got %d bodies", len(up.bodies))
	}

	for i := range 3 {
		client := fmt.Sprintf("10.0.1.%d", i)
		own, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		body := []string{own, fmt.Sprintf("k=%%%02x", own[0]) + own[1:], own[:20] + "=\r\n" + own[20:]}[i]
		do(g, client, "POST", "/api/x", body)
		if ev = alerts.events(t); ev[len(ev)-1].Signal != "secret_reuse" || ev[len(ev)-1].Client != client || ev[len(ev)-1].BodyUnsearched {
			t.Errorf("a small body with the secret, way %d: %+v", i, ev[len(ev)-1])
		}
	}
	do(g, "10.0.0.1", "POST", "/api/x", tok) // and the flooder itself
	if ev = alerts.events(t); ev[len(ev)-1].Signal != "secret_reuse" || ev[len(ev)-1].Client != "10.0.0.1" || ev[len(ev)-1].Level != "confirmed" {
		t.Errorf("the flooder's own: %+v", ev[len(ev)-1])
	}
}

// rawHead is an answer's head as it stands on the wire.
func rawHead(t *testing.T, addr, target string) (names []string) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", target)
	for in := bufio.NewScanner(c); in.Scan() && in.Text() != ""; {
		if name, _, ok := strings.Cut(in.Text(), ":"); ok {
			names = append(names, name)
		}
	}
	return names
}

// Over HTTP/1.1 a trap, a locked one, the app's own answer and a blocked
// client's have their header names as the app writes them.
func TestHeaderNamesAreWrittenAsTheAppWritesThem(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h["ETag"], h["X-XSS-Protection"], h["x-request-id"] = []string{`"abc"`}, []string{"0"}, []string{"one"}
		h.Set("X-Powered-By", "Express")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			h["WWW-Authenticate"] = []string{"Bearer"}
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusNotFound)
		}
		io.WriteString(w, "hello")
	}))
	defer app.Close()
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "lock", Path: "/internal/export", Requires: "ADMIN_API_TOKEN", LockedBody: "no", Body: "yes",
		LockedHeaders: map[string]string{"WWW-Authenticate": "Bearer"}},
		Decoy{ID: "lock2", Path: "/api/x/export", Requires: "ADMIN_API_TOKEN", LockedBody: "no", Body: "yes"},
		Decoy{ID: "tagged", Path: "/tagged", ContentType: "text/plain", Body: "x", Headers: map[string]string{"Etag": `"1"`}})
	par := learned(t, app)
	if err := par.LearnCasing(context.Background(), mustURL(t, app.URL), nil, p); err != nil {
		t.Fatal(err)
	}
	if want := []string{"ETag", "WWW-Authenticate", "X-XSS-Protection", "x-request-id"}; !slices.Equal(par.HeaderNames(), want) {
		t.Fatalf("learned %v, want %v", par.HeaderNames(), want)
	}
	g := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par, Block: true})
	front := httptest.NewServer(g)
	defer front.Close()
	addr := front.Listener.Addr().String()
	check := func(what, target string, want ...string) {
		t.Helper()
		got := rawHead(t, addr, target)
		for _, name := range want {
			if !slices.Contains(got, name) {
				t.Errorf("%s: %v lacks %s", what, got, name)
			}
		}
		seen := map[string]bool{}
		for _, name := range got {
			if k := http.CanonicalHeaderKey(name); seen[k] || k == "Etag" && name != "ETag" || k == "X-Request-Id" && name != "x-request-id" {
				t.Errorf("%s: %s in %v", what, name, got)
			} else {
				seen[k] = true
			}
		}
	}
	check("the app's own answer", "/", "ETag", "X-XSS-Protection", "x-request-id", "X-Powered-By", "Content-Length", "Date")
	check("a trap", "/tagged", "ETag", "X-XSS-Protection", "x-request-id", "X-Powered-By", "Content-Length", "Date")
	check("a locked trap", "/internal/export", "WWW-Authenticate", "X-XSS-Protection")
	tok, _ := m.Mint(canary.Hex, "127.0.0.1", "", "ADMIN_API_TOKEN")
	check("a blocked client's answer", "/?k="+tok, "X-XSS-Protection", "x-request-id")
}

// A 103 before the answer, and an answer in an old or another protocol.
func TestHeaderNamesAreReadPastAnEarlyAnswer(t *testing.T) {
	serve := func(answer string) string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				http.ReadRequest(bufio.NewReader(c))
				io.WriteString(c, answer)
				c.Close()
			}
		}()
		return "http://" + l.Addr().String()
	}
	p := &Parity{}
	ask := func(url string) error {
		return p.LearnCasing(context.Background(), mustURL(t, url), nil, &Plan{})
	}
	if err := ask(serve("HTTP/1.1 103 Early Hints\r\nLink: x\r\n\r\nHTTP/1.1 200 OK\r\nETag: x\r\ncontent-type: text/plain\r\nContent-Length: 0\r\n\r\n")); err != nil || !slices.Equal(p.HeaderNames(), []string{"ETag"}) {
		t.Errorf("got %v, %v", p.HeaderNames(), err)
	}
	if err := ask(serve("SSH-2.0-x\r\n\r\n")); err == nil {
		t.Error("no error for what is no HTTP")
	}
}
