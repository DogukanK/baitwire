package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// behindItsOwnEdge is a guard whose edge is the app itself, and what asks it as
// that edge does.
func behindItsOwnEdge(t *testing.T, app http.HandlerFunc) (g *Guard, ask func(path string) *httptest.ResponseRecorder) {
	t.Helper()
	srv := httptest.NewUnstartedServer(app)
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	t.Cleanup(srv.Close)
	p, err := ParsePlan([]byte(`{"robots_disallow":["/backup/"],"decoys":[{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"},{"id":"export","path":"/api/internal/export","content_type":"application/json","body":"{}","requires":"KEY","locked_body":"{}"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	par := learned(t, srv)
	learnPlan(t, par, srv, p)
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	forward := proxy.Forward(mustURL(t, srv.URL))
	g = New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if proxy.IsAsked(r) {
			forward.ServeHTTP(w, r)
			return
		}
		proxy.Defer(w, r)
	}), Config{Plan: p, Minter: m, Alerts: io.Discard, Sensor: true, Parity: par, As: mustURL(t, srv.URL)})
	secret := []byte("9f3c1b7a5e2d8046c1f0b39d7a6e5528b4d1f7093ac68e2d5b70914fe3a8c6d2")
	h := proxy.RealIP(g, nil, secret)
	return g, func(path string) *httptest.ResponseRecorder {
		return do(h, "192.0.2.1", "GET", path, "", proxy.EdgeHeader, string(secret), proxy.DeferHeader, "1", "X-Forwarded-For", "203.0.113.9")
	}
}

const appRobots = "User-agent: *\nDisallow: /admin/\n"

// What serve's own question gets may be made for serve alone: a login, a
// challenge, a not-found answer of the moment. None of it takes the place of
// the app's robots.txt, nor of what the app answers beside a trap.
func TestAnAnswerForServeAloneIsNotTheApps(t *testing.T) {
	hush(t)
	defer func(d time.Duration) { keptFor = d }(keptFor)
	keptFor = 0 // each good answer is copied
	var mode atomic.Pointer[string]
	set := func(s string) { mode.Store(&s) }
	set("ok")
	var asked atomic.Int32
	g, ask := behindItsOwnEdge(t, func(w http.ResponseWriter, r *http.Request) {
		robots := r.URL.Path == "/robots.txt"
		nonce := make([]byte, 18)
		rand.Read(nonce)
		switch m := *mode.Load(); {
		case m == "302":
			w.Header().Set("Location", "/login")
			w.WriteHeader(302)
			return
		case m == "200 html":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<h1>prove that you are human</h1>")
			return
		case m == "401", m == "403", m == "429", m == "503":
			var code int
			fmt.Sscan(m, &code)
			w.WriteHeader(code)
			return
		case m == "404 once" && robots && asked.Add(1) == 1, m == "404" && robots:
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		if !robots {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "Text/Plain; Charset=UTF-8")
		w.Header().Set("ETag", `"5e1a2b3c-21"`)
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2026 03:04:05 GMT")
		w.Header().Set("Content-Security-Policy", "script-src 'nonce-"+base64.StdEncoding.EncodeToString(nonce)+"'")
		w.Header().Set("X-Shop-Visit", base64.StdEncoding.EncodeToString(nonce)) // a session by a name of its own
		w.Header().Set("Set-Cookie", "a=b")
		w.Header().Set("Set-Cookie2", "a=b")
		io.WriteString(w, appRobots)
	})
	was := ask("/robots.txt")
	if b := was.Body.String(); !strings.Contains(b, "/admin/") || !strings.Contains(b, "/backup/") {
		t.Fatalf("robots.txt: %q", b)
	}
	csp := map[string]bool{}
	for _, m := range []string{"302", "200 html", "404 once", "401", "403", "429", "503", "ok"} {
		set(m)
		asked.Store(0)
		got := ask("/robots.txt")
		if got.Body.String() != was.Body.String() || got.Header().Get("Last-Modified") != was.Header().Get("Last-Modified") || got.Header().Get("Etag") != was.Header().Get("Etag") || got.Header().Get("X-Frame-Options") != "DENY" {
			t.Errorf("%s: robots.txt %d %v %q", m, got.Code, got.Header(), got.Body)
		}
		if got.Header().Get("Set-Cookie") != "" || got.Header().Get("Set-Cookie2") != "" {
			t.Errorf("%s: a client gets serve's cookie: %v", m, got.Header())
		}
		for _, k := range []string{"Content-Security-Policy", "X-Shop-Visit"} {
			if v := got.Header().Get(k); v != "" && csp[v] {
				t.Errorf("%s: %s is another client's: %s", m, k, v)
			} else {
				csp[v] = true
			}
		}
		trap := ask("/.env")
		if trap.Code != 200 || !strings.HasPrefix(trap.Body.String(), "KEY=") || trap.Header().Get("X-Frame-Options") != "DENY" || trap.Header().Get("Location") != "" {
			t.Errorf("%s: a trap: %d %v %q", m, trap.Code, trap.Header(), trap.Body)
		}
	}
	set("404") // for a minute: the app has none any more
	keptFor = time.Hour
	for range 3 {
		if b := ask("/robots.txt").Body.String(); b != was.Body.String() {
			t.Errorf("a robots.txt that is gone for a moment: %q", b)
		}
	}
	keptFor = 0
	if b := ask("/robots.txt").Body.String(); strings.Contains(b, "/admin/") || !strings.Contains(b, "/backup/") || !g.robotsKept.Load().gone {
		t.Errorf("a robots.txt that is gone: %q", b)
	}
	set("ok")
	if b := ask("/robots.txt").Body.String(); b != was.Body.String() {
		t.Errorf("and is there again: %q", b)
	}
}

// What the app answers beside a trap may be another kind of answer than at its
// root, as JSON under /api: it is the app's all the same, and its headers of this
// moment go on the trap.
func TestATrapIsFreshWhereTheAppAnswersInItsOwnWay(t *testing.T) {
	hush(t)
	var n atomic.Int32
	_, ask := behindItsOwnEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(404)
			io.WriteString(w, "<h1>not found</h1>")
			return
		}
		i := n.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Request-Id", fmt.Sprintf("%08x", 0x10000000+i*7919))
		w.Header().Set("X-RateLimit-Remaining", fmt.Sprint(999-i))
		w.WriteHeader(404)
		io.WriteString(w, `{"error":"not found"}`)
	})
	ids, left := map[string]bool{}, map[string]bool{}
	for range 3 {
		h := ask("/api/internal/export").Header()
		ids[h.Get("X-Request-Id")], left[h.Get("X-Ratelimit-Remaining")] = true, true
	}
	if len(ids) != 3 || len(left) != 3 || ids[""] || left[""] {
		t.Errorf("three requests got the ids %v and %v left", ids, left)
	}
}

// Without a copy such an answer gives the request back, and is no copy.
func TestWithoutACopyALoginIsNone(t *testing.T) {
	said := hush(t)
	var login atomic.Bool
	g, ask := behindItsOwnEdge(t, func(w http.ResponseWriter, r *http.Request) {
		if login.Load() {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		http.NotFound(w, r)
	})
	login.Store(true)
	for range 2 {
		if w := ask("/robots.txt"); w.Header().Get(proxy.DeferHeader) == "" {
			t.Errorf("not given back: %d %q", w.Code, w.Body)
		}
	}
	if g.robotsKept.Load() != nil || strings.Count(said.text(), "there is no copy from before") != 1 {
		t.Errorf("kept %v, said %s", g.robotsKept.Load(), said.text())
	}
}

// The copy is asked for until there is one, before any client asks.
func TestKeepRobotsAsksUntilTheAppIsUp(t *testing.T) {
	hush(t)
	defer func(d time.Duration) { keepAgain = d }(keepAgain)
	keepAgain = time.Millisecond
	var n atomic.Int32
	n.Store(-1000)
	g, ask := behindItsOwnEdge(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path != "/robots.txt":
			http.NotFound(w, r)
		case n.Add(1) <= 3 && n.Load() > 0 || n.Load() > 100:
			w.WriteHeader(503)
		default:
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, appRobots)
		}
	})
	n.Store(0)
	g.KeepRobots(t.Context())
	if got := n.Load(); got != 5 {
		t.Errorf("asked %d times, want three refused and two to compare", got)
	}
	n.Store(100)
	if b := ask("/robots.txt").Body.String(); !strings.Contains(b, "/admin/") || !strings.Contains(b, "/backup/") {
		t.Errorf("limited from then on: %q", b)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	g.robotsKept.Store(nil)
	g.KeepRobots(ended) // ends with serve, the app still refusing
}
