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

// Where the time for searching bodies is used up, a body reaches the app
// unsearched and is counted; there is time again a little later.
func TestABodyPastTheBudgetIsSkippedAndCounted(t *testing.T) {
	now := time.Now()
	g, up, alerts, m := setupWith(t, func(c *Config) { c.SearchBudget = 0.5 })
	g.search.now = func() time.Time { return now } // no search takes time by this clock
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	big := strings.Repeat("x ", 32<<10) + tok

	done, ok := g.search.take(int(g.search.most()/2/searchCost), true) // what large bodies may have, in use
	if !ok {
		t.Fatal("no time to begin with")
	}
	do(g, "10.0.0.1", "POST", "/api/x", big)
	if ev := alerts.events(t); len(ev) != 0 {
		t.Fatalf("the body was searched: %+v", ev)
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

	done()
	do(g, "10.0.0.3", "POST", "/api/x", big)
	if n := g.n.unsearched.Load(); n != 1 {
		t.Errorf("with time again, %d counted", n)
	}
}

// An alert for a body that was searched in some ways and not in all says so.
func TestAnAlertSaysThatItsBodyWasNotSearchedWhole(t *testing.T) {
	now := time.Now()
	g, _, alerts, m := setupWith(t, func(c *Config) { c.SearchBudget = 0.5 })
	g.search.now = func() time.Time { return now }
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	body := tok + "%41" + strings.Repeat("x", 20<<10) // the escape makes a second reading
	// The clock moves on as the first reading ends, by all there is.
	calls := 0
	g.search.now = func() time.Time {
		if calls++; calls == 2 {
			g.search.left = 0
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
	b := &budget{rate: 0.5, now: func() time.Time { return now }}
	done, ok := b.take(1000, true)
	if !ok {
		t.Fatal("a fresh budget is empty")
	}
	now = now.Add(time.Hour) // a search that took an hour, by the clock
	done()
	if _, ok := b.take(1, true); ok {
		t.Error("there is time after an hour was spent")
	}
	now = now.Add(3 * time.Second) // a second of debt at most, at half a second for each
	if _, ok := b.take(1, true); !ok {
		t.Error("the debt outlives what may be saved up")
	}
	if done, ok := (&budget{}).take(1<<30, false); !ok {
		t.Error("no limit limits")
	} else {
		done()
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
