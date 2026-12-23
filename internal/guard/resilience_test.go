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

// spend uses up all that the clients at level normal may have for bodies of
// any size, from as many addresses as that takes.
func spend(t *testing.T, b *budget, who int) (dones []func()) {
	t.Helper()
	for i := range 100 {
		done, ok := b.take(fmt.Sprintf("192.0.2.%d", i), who, int(b.most()/share/2/searchCost))
		if !ok {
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

	dones := spend(t, g.search, byAny)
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
	spend(t, g.search, bySmall)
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
	spend(t, g.search, byAbove)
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
	done, ok := b.take("a", byAny, 1000)
	if !ok {
		t.Fatal("a fresh budget is empty")
	}
	now = now.Add(time.Hour) // a search that took an hour, by the clock
	done()
	if _, ok := b.take("b", byAny, 1); ok {
		t.Error("there is time after an hour was spent")
	}
	now = now.Add(5 * time.Second)
	for _, client := range []string{"a", "b"} {
		if _, ok := b.take(client, byAny, 1); !ok {
			t.Errorf("the debt outlives what may be saved up, for %s", client)
		}
	}
	if done, ok := newBudget(0).take("a", byAny, 1<<30); !ok {
		t.Error("no limit limits")
	} else {
		done()
	}
}

// One client gets its share and no more, above normal too, and leaves the
// rest to the others. It has it back a little later.
func TestOneClientCannotUseUpTheBudget(t *testing.T) {
	for _, who := range []int{byAny, bySmall, byAbove} {
		now := time.Now()
		b := newBudget(2)
		b.now = func() time.Time { return now }
		piece := int(b.most() / 100 / searchCost)
		got := 0
		for ; got < 200; got++ {
			if _, ok := b.take("flood", who, piece); !ok {
				break
			}
		}
		if got < 20 || got > 100/share {
			t.Errorf("pool %d: one client got %d hundredths", who, got)
		}
		if _, ok := b.take("other", who, piece); !ok {
			t.Errorf("pool %d: nothing is left for another", who)
		}
		now = now.Add(time.Second)
		if _, ok := b.take("flood", who, piece); !ok {
			t.Errorf("pool %d: it gets nothing back", who)
		}
	}
}

// However many clients at level normal send however much, in small bodies
// and large, those above it keep their part.
func TestNoFloodTakesWhatIsKeptForSuspects(t *testing.T) {
	now := time.Now()
	b := newBudget(2)
	b.now = func() time.Time { return now }
	spend(t, b, bySmall)
	spend(t, b, byAny)
	if _, ok := b.take("a", bySmall, 1000); ok {
		t.Error("the flood left time")
	}
	piece, got := int(b.most()/100/searchCost), 0
	for i := range 100 {
		if _, ok := b.take(fmt.Sprintf("s%d", i), byAbove, piece); ok {
			got++
		}
	}
	if got != 25 {
		t.Errorf("clients above normal got %d hundredths, want 25", got)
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
