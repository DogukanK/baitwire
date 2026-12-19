package guard

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

func TestTrapAnswersWearTheLearnedShape(t *testing.T) {
	app := staticApp(t)
	par := learned(t, app)
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "bare", Path: "/backup", Status: http.StatusMovedPermanently, Headers: map[string]string{"Location": "/backup/"}})
	h := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})

	// A redirect wears the app's headers but none of a file's.
	if rh := do(h, "10.0.0.1", "GET", "/backup", "").Header(); rh.Get("X-Powered-By") != "Express" || rh.Get("Etag") != "" || rh.Get("Last-Modified") != "" {
		t.Fatalf("redirect trap headers %v", rh)
	}

	file := do(h, "10.0.0.1", "GET", "/.env", "")
	fh := file.Header()
	if fh.Get("X-Frame-Options") != "SAMEORIGIN" || fh.Get("Accept-Ranges") != "bytes" || fh.Get("X-Powered-By") != "Express" {
		t.Fatalf("file trap headers %v", fh)
	}
	// Of the same deployment, and the client's own copy: its own date, a while before the app's own files'.
	if !ownDate(fh.Get("Last-Modified"), par.LastModified) || !etagNamesDate(fh.Get("Etag"), fh.Get("Last-Modified"), file.Body.Len()) {
		t.Fatalf("a file trap must look like a static file of the same deployment: %v", fh)
	}

	ep := do(h, "10.0.0.1", "GET", "/api/internal/export", "")
	eh := ep.Header()
	if eh.Get("X-Frame-Options") != "SAMEORIGIN" || eh.Get("Accept-Ranges") != "" || eh.Get("Last-Modified") != "" || eh.Get("Cache-Control") != "" {
		t.Fatalf("an endpoint answer is generated, not a static file: %v", eh)
	}
	if !regexp.MustCompile(`^W/"[0-9a-f]+-[A-Za-z0-9+/]{27}"$`).MatchString(eh.Get("Etag")) {
		t.Fatalf("endpoint etag %q", eh.Get("Etag"))
	}
}

// A trap takes as long as the app does at that moment, which no other
// client's requests can change. A blocked client's, for which the app is not
// asked, waits one of the app's recent times.
func TestATrapTakesAsLongAsTheApp(t *testing.T) {
	p, m := plainSetup(t)
	var slept []time.Duration
	var takes atomic.Int64
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(time.Duration(takes.Load()))
		http.NotFound(w, r)
	})
	g := New(app, Config{Plan: p, Minter: m, Alerts: io.Discard, Block: true, Sleep: func(_ context.Context, d time.Duration) { slept = append(slept, d) }})
	takes.Store(int64(60 * time.Millisecond))
	for range 5 {
		do(g, "10.0.0.2", "GET", "/slow", "") // another client's slow requests
	}
	for _, app := range []time.Duration{0, 40 * time.Millisecond} {
		takes.Store(int64(app))
		start := time.Now()
		if w := do(g, "10.0.0.1", "GET", "/.env", ""); w.Code != http.StatusOK {
			t.Fatalf("got %d", w.Code)
		}
		if took := time.Since(start); took < app || took > app+30*time.Millisecond {
			t.Errorf("the app takes %v, the trap took %v", app, took)
		}
	}
	if slept != nil {
		t.Fatalf("waited %v more", slept)
	}
	g.state.raise("10.0.0.1", Confirmed)
	do(g, "10.0.0.1", "GET", "/.env", "")
	if len(slept) != 1 || slept[0] < 60*time.Millisecond {
		t.Fatalf("a blocked client's trap waited %v, want one of the app's recent times", slept)
	}
}

// The trap answers as the app does beside it at that moment: a rate limit's
// count, the version since deployed, the CORS headers for the client's
// Origin, the cookie every answer sets. The app is asked for a made-up name
// in the trap's folder, as long as the trap's, and never for the trap.
func TestATrapTakesTheAppsValuesOfTheMoment(t *testing.T) {
	var left atomic.Int64
	left.Store(100)
	version := "1.4.0"
	var asked []string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.Method+" "+r.RequestURI+" "+r.Header.Get("Cookie")+r.Header.Get("Range"))
		h := w.Header()
		h.Set("RateLimit-Remaining", strconv.FormatInt(left.Add(-1), 10))
		h.Set("X-Version", version)
		h.Set("X-Old", "1")
		if version != "1.4.0" {
			h.Del("X-Old")
		}
		if o := r.Header.Get("Origin"); o != "" {
			h.Set("Access-Control-Allow-Origin", o)
		}
		if r.Header.Get("Cookie") == "" {
			h.Add("Set-Cookie", "visit="+r.URL.Path+"; Path=/")
		}
		if r.URL.Path == "/" {
			io.WriteString(w, "home")
			return
		}
		h.Add("Set-Cookie", "flash=404") // on errors alone
		http.NotFound(w, r)
	}))
	defer app.Close()
	par, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
	if err != nil {
		t.Fatal(err)
	}
	p, m := plainSetup(t)
	p.Headers = nil
	g := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
	version, asked = "1.5.0", nil
	h := do(g, "10.0.0.1", "GET", "/.env?v=1", "", "Origin", "https://app.example", "Range", "bytes=0-3").Header()
	if h.Get("RateLimit-Remaining") != strconv.FormatInt(left.Load(), 10) || h.Get("X-Version") != "1.5.0" || h["X-Old"] != nil ||
		!slices.Equal(h["Set-Cookie"], []string{"visit=/.env; Path=/"}) {
		t.Errorf("headers %v", h)
	}
	if h["Access-Control-Allow-Origin"] != nil {
		t.Errorf("another site's script may read the client's fake secrets: %v", h)
	}
	if h := do(g, "10.0.0.1", "GET", "/api/internal/export", "", "Origin", "https://app.example").Header(); h.Get("Access-Control-Allow-Origin") != "https://app.example" {
		t.Errorf("the lock holds no secret, and lacks the app's CORS header: %v", h)
	}
	if len(asked) != 2 || !regexp.MustCompile(`^GET /[a-z0-9]{4}\?v=1 $`).MatchString(asked[0]) {
		t.Errorf("the app was asked %q", asked)
	}
	if h := do(g, "10.0.0.1", "HEAD", "/.env", "", "Cookie", "visit=1").Header(); h["Set-Cookie"] != nil || !strings.HasPrefix(asked[2], "HEAD /") || !strings.HasSuffix(asked[2], " visit=1") {
		t.Errorf("with the cookie: headers %v, the app was asked %q", h, asked[2])
	}
}

// A client that closes its side once it has asked gets from a trap what it
// gets from the app: through a Go proxy, a 502.
func TestATrapAnswersAHalfClosedRequestAsTheAppDoes(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(50 * time.Millisecond)
		http.NotFound(w, r)
	}))
	defer app.Close()
	p, m := plainSetup(t)
	srv := httptest.NewServer(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard}))
	defer srv.Close()
	var got []string
	for _, path := range []string{"/nothing", "/.env"} {
		c, err := net.Dial("tcp", srv.Listener.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		io.WriteString(c, "GET "+path+" HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
		c.(*net.TCPConn).CloseWrite()
		b, _ := io.ReadAll(c)
		line, _, _ := strings.Cut(string(b), "\r\n")
		got = append(got, line)
	}
	if got[0] != got[1] {
		t.Errorf("the app's path %q, the trap %q", got[0], got[1])
	}
}

// Where the app would refuse any request of the client's, so it does one for
// a trap: past a rate limit, with headers too large, once it is down. A
// lock's own 401 and 403 are not the app's, nor is an answer it gave there
// when it was learned.
func TestATrapIsRefusedAsTheAppRefuses(t *testing.T) {
	status, asked := http.StatusNotFound, 0
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked++
		w.WriteHeader(status)
		io.WriteString(w, "app")
	})
	p, m := plainSetup(t)
	par := &Parity{NotFoundStatus: http.StatusNotFound, besideStatus: map[string]int{"/api/internal/export": http.StatusInternalServerError}}
	g := New(app, Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	for _, c := range []struct {
		app             int
		env, lock, open int
	}{
		{200, 200, 401, 200}, {302, 200, 401, 200}, {404, 200, 401, 200}, {401, 401, 401, 200}, {403, 403, 401, 200},
		{429, 429, 429, 429}, {431, 431, 431, 431}, {400, 400, 400, 400}, {503, 503, 503, 503}, {500, 500, 401, 200},
	} {
		status = c.app
		env, lock := do(g, "10.0.0.1", "GET", "/.env", "").Code, do(g, "10.0.0.1", "GET", "/api/internal/export", "").Code
		open := do(g, "10.0.0.1", "GET", "/api/internal/export", "", "Authorization", "Bearer "+tok).Code
		if env != c.env || lock != c.lock || open != c.open {
			t.Errorf("beside the app's %d: /.env %d, the lock %d, opened %d; want %d, %d, %d", c.app, env, lock, open, c.env, c.lock, c.open)
		}
		if w := do(g, "10.0.0.1", "GET", "/robots.txt", ""); (c.app >= 400 && c.app != 404) != (w.Body.String() == "app") {
			t.Errorf("the app answers robots.txt with %d; got %d %q", c.app, w.Code, w.Body)
		}
		if asked != 4 {
			t.Errorf("%d: the app was asked %d times for 4 requests", c.app, asked)
		}
		asked = 0
	}
}

// The refusal the client gets names the path it asked for, as the app's own
// does, also where the app writes it in a way only the app knows.
func TestARefusalNamesTheTrapsPath(t *testing.T) {
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "short", Path: "/a", Body: "x"})
	for name, write := range map[string]func(string) string{
		"as it is": func(path string) string { return "limit reached at " + path + "\n" },
		"as PHP":   func(path string) string { return `{"path":"` + strings.ReplaceAll(path, "/", `\/`) + `"}` },
		"too long": func(path string) string { return path + strings.Repeat(" ", maxRobots) },
	} {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body := write(r.URL.Path)
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.Header().Set("X-Path", r.URL.Path)
			w.WriteHeader(http.StatusTooManyRequests)
			io.WriteString(w, body)
		}))
		defer app.Close()
		g := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard})
		for _, path := range []string{"/.env", "/a", "/api/internal/export"} {
			w := do(g, "10.0.0.1", "GET", path, "")
			if want := write(path); w.Code != 429 || w.Body.String() != want || w.Header().Get("X-Path") != path || w.Header().Get("Content-Length") != strconv.Itoa(len(want)) {
				t.Errorf("%s, %s: %d %v %.80q", name, path, w.Code, w.Header(), w.Body)
			}
		}
	}
}

// pprof's CPU profile records for the seconds asked, 30 when none are, and
// answers only then; a client that leaves first gets nothing.
func TestAHeldTrapAnswersAfterTheSecondsAsked(t *testing.T) {
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "cpu", Path: "/debug/pprof/profile", ContentType: "application/octet-stream", Body: "--- profile\n", Gzip: true, Streamed: true, Seconds: 30})
	var slept []time.Duration
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Sleep: func(_ context.Context, d time.Duration) {
		if d >= time.Second {
			slept = append(slept, d)
		}
	}})
	for _, q := range []string{"", "?seconds=5", "?seconds=0", "?seconds=x", "?seconds=-2"} {
		if w := do(h, "10.0.0.1", "GET", "/debug/pprof/profile"+q, ""); w.Code != 200 || w.Body.Len() == 0 {
			t.Errorf("%s: %d", q, w.Code)
		}
	}
	if want := []time.Duration{30 * time.Second, 5 * time.Second, 30 * time.Second, 30 * time.Second, 30 * time.Second}; !slices.Equal(slept, want) {
		t.Errorf("held %v, want %v", slept, want)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	r := httptest.NewRequestWithContext(ctx, "GET", "/debug/pprof/profile", nil)
	r.RemoteAddr = "10.0.0.2:40000"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Body.Len() != 0 || w.Header().Get("Content-Disposition") != "" {
		t.Errorf("a client that left got %d %v", w.Body.Len(), w.Header())
	}
	if _, err := ParsePlan([]byte(`{"decoys":[{"id":"x","path":"/x","body":"x","seconds":-1}]}`)); err == nil {
		t.Error("negative seconds accepted")
	}
}

func TestAHeldTrapHoldsOneClientAtATime(t *testing.T) {
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "cpu", Path: "/debug/pprof/profile", ContentType: "application/octet-stream", Body: "--- profile\n",
		Headers: map[string]string{"Content-Disposition": `attachment; filename="profile"`}, Gzip: true, Streamed: true, Seconds: 30})
	holding := make(chan struct{}, 1)
	g := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Sleep: func(ctx context.Context, d time.Duration) {
		if d >= time.Second {
			holding <- struct{}{}
			<-ctx.Done()
		}
	}})
	srv := httptest.NewServer(g)
	defer srv.Close()

	ctx, leave := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() {
		r, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/debug/pprof/profile", nil)
		_, err := srv.Client().Do(r)
		first <- err
	}()
	<-holding
	wait, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	r := httptest.NewRequestWithContext(wait, "GET", "/debug/pprof/profile?seconds=5", nil)
	r.RemoteAddr = "10.0.0.2:40000"
	w := httptest.NewRecorder()
	g.ServeHTTP(w, r)
	if w.Code != 500 || w.Body.String() != "Could not enable CPU profiling: cpu profiling already in use\n" ||
		w.Header().Get("X-Go-Pprof") != "1" || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" ||
		w.Header().Get("Content-Disposition") != "" || w.Header().Get("Content-Length") != "" {
		t.Errorf("a second profile meanwhile got %d %v %q, want pprof's 500", w.Code, w.Header(), w.Body.String())
	}
	leave()
	<-first

	// The first client left, so the next one is held in its turn, until the
	// server shuts down. The server sees the client leave a little after the
	// client does, so until then the next one gets pprof's 500: ask again.
	second := make(chan error, 1)
	ask := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		r, _ := http.NewRequestWithContext(ctx, "GET", srv.URL+"/debug/pprof/profile", nil)
		resp, err := srv.Client().Do(r)
		if err == nil {
			resp.Body.Close()
		}
		second <- err
	}
	go ask()
	for held := false; !held; {
		select {
		case <-holding:
			held = true
		case <-second:
			time.Sleep(10 * time.Millisecond)
			go ask()
		case <-time.After(10 * time.Second):
			t.Fatal("the next client was never held")
		}
	}
	g.Shutdown()
	select {
	case err := <-second:
		if err == nil {
			t.Error("a hold cut by the shutdown was answered; the app's exit would drop it")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the shutdown did not end the hold")
	}
}

type stalled struct{}

func (stalled) Read([]byte) (int, error) { select {} }

func TestAFileTrapDoesNotWaitForABody(t *testing.T) {
	h, _, _, _ := setup(t)
	done := make(chan struct{})
	go func() {
		r := httptest.NewRequest("GET", "/.env", stalled{})
		r.RemoteAddr = "10.0.0.1:1"
		h.ServeHTTP(httptest.NewRecorder(), r)
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("a GET to a trap waits on a body that never comes")
	}
}

func TestAFileTrapAnswersConditionalAndRangeRequestsLikeAStaticServer(t *testing.T) {
	app := staticApp(t)
	par := learned(t, app)
	p, m := plainSetup(t)
	h := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
	full := do(h, "10.0.0.1", "GET", "/.env", "")
	if c := do(h, "10.0.0.1", "GET", "/.env", "", "If-None-Match", full.Header().Get("Etag")); c.Code != http.StatusNotModified || c.Body.Len() != 0 {
		t.Fatalf("If-None-Match with the trap's own tag: %d, %d bytes", c.Code, c.Body.Len())
	}
	if c := do(h, "10.0.0.1", "GET", "/.env", "", "Range", "bytes=0-3"); c.Code != http.StatusPartialContent || c.Body.String() != full.Body.String()[:4] {
		t.Fatalf("Range: %d %q", c.Code, c.Body.String())
	}
}

func TestHeadOnRobotsMatchesGet(t *testing.T) {
	h, _, _, _ := setup(t)
	get, head := do(h, "10.0.0.1", "GET", "/robots.txt", ""), do(h, "10.0.0.1", "HEAD", "/robots.txt", "")
	if head.Code != get.Code || head.Header().Get("Content-Length") != get.Header().Get("Content-Length") {
		t.Fatalf("GET %d %s, HEAD %d %s", get.Code, get.Header().Get("Content-Length"), head.Code, head.Header().Get("Content-Length"))
	}
}

// A trap waits about as long as the app takes to answer, counted to its
// headers: a large file or a client that reads slowly holds the end of the
// body, and timed to there, one client could slow every trap for all.
func TestAnAnswerIsTimedToItsHeaders(t *testing.T) {
	p, m := plainSetup(t)
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		time.Sleep(300 * time.Millisecond) // the body, slow to go out
		io.WriteString(w, "done")
	})
	g := New(app, Config{Plan: p, Minter: m, Alerts: io.Discard})
	do(g, "10.0.0.1", "GET", "/big.iso", "")
	g.latMu.Lock()
	defer g.latMu.Unlock()
	if g.latN != 1 || g.lat[0] > 100*time.Millisecond {
		t.Fatalf("kept %d times, the first %v; want one, under 100ms", g.latN, g.lat[0])
	}
}

// A trap waits as the app answers, but never longer than maxDelay, however
// slow the app has been.
func TestATrapNeverWaitsLongerThanMaxDelay(t *testing.T) {
	g, _, _, _ := setupWith(t, func(*Config) {})
	g.observe(time.Hour)
	if d := g.delay(); d != maxDelay {
		t.Fatalf("waits %v", d)
	}
}

func TestServesTrapFileWithTheAppsHeaders(t *testing.T) {
	h, up, alerts, m := setup(t)
	w := do(h, "10.0.0.1", "GET", "/.env", "")
	if w.Code != 200 || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || w.Header().Get("X-Powered-By") != "Express" {
		t.Fatalf("got %d with headers %v", w.Code, w.Header())
	}
	// Found in the lab: without a Date of its own, the server appends one
	// after the other headers, and that order sets a trap answer apart from
	// every answer the app gives.
	if w.Header().Get("Date") == "" {
		t.Fatal("a trap answer leaves the Date header to the server")
	}
	body := w.Body.String()
	hits := m.Find([]byte(body))
	if !strings.HasPrefix(body, "NODE_ENV=production\nADMIN_API_TOKEN=") || len(hits) != 2 || strings.Contains(body, "{{") {
		t.Fatalf("body %q with %d recognisable values, want the template filled with 2", body, len(hits))
	}
	if len(up.seen) != 0 {
		t.Fatalf("a trap request reached the app: %v", up.seen)
	}
	ev := alerts.events(t)
	if len(ev) != 1 || ev[0].Signal != "trap_hit" || ev[0].Decoy != "env" || ev[0].Client != "10.0.0.1" || ev[0].ClientKeyType != "ip" || ev[0].Path != "/.env" || len(ev[0].IDs) != 2 {
		t.Fatalf("alerts %+v", ev)
	}
	// The alert log is read by people and shipped to other systems: ids only.
	for _, hit := range hits {
		if strings.Contains(alerts.b.String(), hit.Value) {
			t.Fatal("the alert log contains a secret value, not just its id")
		}
	}
}

func TestTrapIsStablePerClientAndDiffersBetweenClients(t *testing.T) {
	h, _, _, _ := setup(t)
	a1, a2 := do(h, "10.0.0.1", "GET", "/.env", "").Body.String(), do(h, "10.0.0.1", "GET", "/.env", "").Body.String()
	b := do(h, "10.0.0.2", "GET", "/.env", "").Body.String()
	if a1 != a2 {
		t.Fatal("the same client saw two different files; a repeat request must not change the answer")
	}
	if a1 == b {
		t.Fatal("two clients saw the same secret values")
	}
	if head := do(h, "10.0.0.1", "HEAD", "/.env", ""); head.Code != 200 || head.Body.Len() != 0 || head.Header().Get("Content-Length") == "" {
		t.Fatalf("HEAD got %d with %d body bytes", head.Code, head.Body.Len())
	}
}

func TestOnlyTheExactPathAndReadMethodsAreTraps(t *testing.T) {
	h, up, alerts, _ := setup(t)
	for _, c := range []struct{ method, target string }{
		{"GET", "/.env/"}, {"GET", "//.env"}, {"GET", "/%2eenv"}, {"GET", "/.ENV"}, {"GET", "/.env.bak"},
		{"POST", "/.env"}, {"PUT", "/.env"}, {"DELETE", "/.env"}, {"OPTIONS", "/.env"},
	} {
		if w := do(h, "10.0.0.1", c.method, c.target, ""); !strings.HasPrefix(w.Body.String(), "app:") {
			t.Fatalf("%s %s was not left to the app: %d %q", c.method, c.target, w.Code, w.Body.String())
		}
	}
	if len(up.seen) != 9 || len(alerts.events(t)) != 0 {
		t.Fatalf("app saw %d of 9, alerts %+v", len(up.seen), alerts.events(t))
	}
}

func TestLockedEndpointOpensOnlyForItsOwnClientsSecret(t *testing.T) {
	h, up, alerts, m := setup(t)
	if w := do(h, "10.0.0.1", "GET", "/api/internal/export", ""); w.Code != 401 || w.Body.String() != `{"error":"unauthorized"}` || w.Header().Get("X-Powered-By") != "Express" {
		t.Fatalf("locked: got %d %q", w.Code, w.Body.String())
	}
	mine, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	theirs, _ := m.Mint(canary.Hex, "10.0.0.2", "", "ADMIN_API_TOKEN")
	if w := do(h, "10.0.0.1", "GET", "/api/internal/export", "", "Authorization", "Bearer "+theirs); w.Code != 401 {
		t.Fatalf("another client's secret opened the endpoint: %d", w.Code)
	}
	w := do(h, "10.0.0.1", "POST", "/api/internal/export", `{"token":"`+mine+`"}`)
	if w.Code != 200 || !strings.HasPrefix(w.Body.String(), `{"status":"ok","rows":3,"next":"`) || len(m.Find(w.Body.Bytes())) != 1 {
		t.Fatalf("own secret: got %d %q", w.Code, w.Body.String())
	}
	if len(up.seen) != 0 {
		t.Fatalf("the app saw trap requests: %v", up.seen)
	}
	var signals []string
	for _, e := range alerts.events(t) {
		signals = append(signals, e.Signal)
	}
	// Three requests: locked; another client's secret, which does not confirm; this client's own.
	if got, want := strings.Join(signals, ","), "trap_hit,foreign_secret,trap_hit,secret_reuse,trap_hit,trap_unlocked"; got != want {
		t.Fatalf("signals %s, want %s", got, want)
	}
}

func TestRobotsGetsTheBreadcrumbs(t *testing.T) {
	h, _, alerts, _ := setup(t)
	w := do(h, "10.0.0.1", "GET", "/robots.txt", "", "Accept-Encoding", "gzip")
	if w.Code != 200 || w.Body.String() != "User-agent: *\nDisallow: /ftp\nDisallow: /backup/\n" || !strings.HasPrefix(w.Header().Get("Content-Type"), "text/plain") {
		t.Fatalf("got %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	if len(alerts.events(t)) != 0 {
		t.Fatal("reading robots.txt is not a signal")
	}

	// An app without a robots.txt of its own still gets one.
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	bare := New(http.NotFoundHandler(), Config{Plan: p, Minter: m, Alerts: io.Discard})
	if w := do(bare, "10.0.0.1", "GET", "/robots.txt", ""); w.Code != 200 || w.Body.String() != "User-agent: *\nDisallow: /backup/\n" {
		t.Fatalf("no upstream robots: got %d %q", w.Code, w.Body.String())
	}
}

// The breadcrumbs go in a group every crawler reads: after the app's last
// group if that one is for all of them, else in a group of their own.
func TestRobotsBreadcrumbsReachEveryCrawler(t *testing.T) {
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	for file, want := range map[string]string{
		"User-agent: *\nDisallow: /admin\n\nUser-agent: GPTBot\nDisallow: /\n": "User-agent: *\nDisallow: /admin\n\nUser-agent: GPTBot\nDisallow: /\n\nUser-agent: *\nDisallow: /backup/\n",
		"User-agent: GPTBot\nUser-Agent: * # all\nAllow: /\n":                  "User-agent: GPTBot\nUser-Agent: * # all\nAllow: /\nDisallow: /backup/\n",
		"Sitemap: https://shop.example/sitemap.xml\n":                          "Sitemap: https://shop.example/sitemap.xml\n\nUser-agent: *\nDisallow: /backup/\n",
		"": "User-agent: *\nDisallow: /backup/\n",
	} {
		g := New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			io.WriteString(w, file)
		}), Config{Plan: p, Minter: m, Alerts: io.Discard})
		if w := do(g, "10.0.0.1", "GET", "/robots.txt", ""); w.Body.String() != want {
			t.Errorf("for %q got %q", file, w.Body.String())
		}
	}
}

// An app's robots.txt too large to hold is served as the app serves it,
// every rule kept, rather than replaced by a minimal one.
func TestALargeRobotsIsTheAppsOwn(t *testing.T) {
	file := "User-agent: *\nDisallow: /private/\n" + strings.Repeat("# a long comment\n", maxRobots/16)
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	g := New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.ServeContent(w, r, "robots.txt", time.Time{}, strings.NewReader(file))
	}), Config{Plan: p, Minter: m, Alerts: io.Discard})
	if w := do(g, "10.0.0.1", "GET", "/robots.txt", ""); w.Code != 200 || w.Body.String() != file {
		t.Fatalf("got %d, %d bytes", w.Code, w.Body.Len())
	}
	if w := do(g, "10.0.0.1", "HEAD", "/robots.txt", ""); w.Code != 200 || w.Body.Len() != 0 || w.Header().Get("Content-Length") != strconv.Itoa(len(file)) {
		t.Fatalf("HEAD: got %d %v", w.Code, w.Header())
	}
}

// A trap sends the headers its plan gives it, after the app's own, as Go's
// pprof pages add X-Content-Type-Options to whatever the app sends.
func TestATrapSendsItsOwnHeaders(t *testing.T) {
	g, _, _, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "pprof", Path: "/debug/pprof/cmdline", ContentType: "text/plain; charset=utf-8",
			Body: "/app/orders", Headers: map[string]string{"X-Content-Type-Options": "nosniff"}})
	})
	if got := do(g, "10.0.0.1", "GET", "/debug/pprof/cmdline", "").Header().Get("X-Content-Type-Options"); got != "nosniff" {
		t.Fatalf("X-Content-Type-Options is %q", got)
	}
	if got := do(g, "10.0.0.1", "GET", "/somewhere", "").Header().Get("X-Content-Type-Options"); got != "" {
		t.Fatalf("the app's own answer got the trap's header: %q", got)
	}
}

// A directory asked for without its slash is redirected to it, as Python's
// http.server and Go's file server do: an empty 301, with none of a file's
// headers, and still a trap read.
func TestARedirectTrapAnswersLikeAFileServer(t *testing.T) {
	g, _, alerts, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "bare", Path: "/backup", Status: http.StatusMovedPermanently, Headers: map[string]string{"Location": "/backup/"}})
	})
	w := do(g, "10.0.0.1", "GET", "/backup", "")
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "/backup/" || w.Body.Len() != 0 ||
		w.Header().Get("Content-Type") != "" || w.Header().Get("Content-Length") != "0" || w.Header().Get("Etag") != "" {
		t.Fatalf("got %d %v %q", w.Code, w.Header(), w.Body)
	}
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "trap_hit" {
		t.Fatalf("got %+v", ev)
	}
}

// A bearer-token API answers an unauthenticated request with an empty 401
// that names the scheme; the unlocked answer has neither.
func TestALockCanAnswerLikeABearerTokenAPI(t *testing.T) {
	g, _, _, m := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "jwt", Path: "/api/v2/export", ContentType: "application/json", Body: `{"ok":true}`,
			Requires: "API_TOKEN", LockedHeaders: map[string]string{"WWW-Authenticate": "Bearer"},
			RejectedHeaders: map[string]string{"WWW-Authenticate": `Bearer error="invalid_token"`}})
	})
	w := do(g, "10.0.0.1", "GET", "/api/v2/export", "")
	if w.Code != http.StatusUnauthorized || w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" || w.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatalf("locked: %d %v %q", w.Code, w.Header(), w.Body)
	}
	// A token that does not open it is refused as invalid; any other credential as none.
	for auth, want := range map[string]string{"Bearer abc123": `Bearer error="invalid_token"`, "bearer abc123": `Bearer error="invalid_token"`, "Bearer ": "Bearer", "Basic YTpi": "Bearer"} {
		if w := do(g, "10.0.0.1", "GET", "/api/v2/export", "", "Authorization", auth); w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != want {
			t.Errorf("%q: %d %v", auth, w.Code, w.Header())
		}
	}
	token, _ := m.Mint(canary.Hex, "10.0.0.1", "", "API_TOKEN")
	w = do(g, "10.0.0.1", "GET", "/api/v2/export", "", "Authorization", "Bearer "+token)
	if w.Code != http.StatusOK || w.Header().Get("WWW-Authenticate") != "" || w.Header().Get("Content-Type") != "application/json" {
		t.Fatalf("unlocked: %d %v", w.Code, w.Header())
	}
}

// A trap for one query answers that query alone; the path's own trap
// answers the rest, as pprof answers ?debug=2 apart from ?debug=1.
func TestATrapForOneQuery(t *testing.T) {
	g, _, _, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys,
			Decoy{ID: "g1", Path: "/debug/pprof/goroutine", ContentType: "text/plain", Body: "goroutine profile: total 6\n"},
			Decoy{ID: "g2", Path: "/debug/pprof/goroutine?debug=2", ContentType: "text/plain", Body: "goroutine 1 [chan receive]:\n"})
	})
	for target, want := range map[string]string{
		"/debug/pprof/goroutine?debug=2":     "goroutine 1",
		"/debug/pprof/goroutine?debug=1":     "goroutine profile",
		"/debug/pprof/goroutine":             "goroutine profile",
		"/debug/pprof/goroutine?debug=2&x=1": "goroutine profile",
	} {
		if got := do(g, "10.0.0.1", "GET", target, "").Body.String(); !strings.HasPrefix(got, want) {
			t.Errorf("%s: %q", target, got)
		}
	}
}

// Rails' token authentication answers in plain text whatever the endpoint
// answers once unlocked: the lock's own Content-Type wins on the 401.
func TestALockMayHaveItsOwnContentType(t *testing.T) {
	g, _, _, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "tok", Path: "/api/v1/export", ContentType: "application/json; charset=utf-8", Body: `{"ok":true}`,
			Requires: "API_TOKEN", LockedBody: "HTTP Token: Access denied.\n",
			LockedHeaders: map[string]string{"WWW-Authenticate": `Token realm="Application"`, "Content-Type": "text/plain; charset=utf-8"}})
	})
	w := do(g, "10.0.0.1", "GET", "/api/v1/export", "")
	if w.Code != http.StatusUnauthorized || w.Header().Get("Content-Type") != "text/plain; charset=utf-8" || w.Header().Get("WWW-Authenticate") != `Token realm="Application"` {
		t.Fatalf("%d %v", w.Code, w.Header())
	}
}

// A directory redirect keeps the request's query, as every file server's
// does; Go's names it, escaped, in its body too.
func TestARedirectKeepsTheQuery(t *testing.T) {
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys,
		Decoy{ID: "go", Path: "/backup", Status: 307, Headers: map[string]string{"Location": "/backup/"}, ContentType: "text/html; charset=utf-8", Body: "<a href=\"/backup/\">Temporary Redirect</a>.\n\n"},
		Decoy{ID: "py", Path: "/files", Status: 301, Headers: map[string]string{"Location": "/files/"}},
		Decoy{ID: "node", Path: "/static", Status: 301, Headers: map[string]string{"Location": "/static/"}, ContentType: "text/html; charset=UTF-8",
			Body: "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Redirecting</title>\n</head>\n<body>\n<pre>Redirecting to /static/</pre>\n</body>\n</html>\n"})
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard})
	w := do(h, "10.0.0.1", "GET", `/backup?x=1&y="<`, "")
	if w.Code != 307 || w.Header().Get("Location") != `/backup/?x=1&y="<` || w.Body.String() != "<a href=\"/backup/?x=1&amp;y=&#34;&lt;\">Temporary Redirect</a>.\n\n" ||
		w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
		t.Errorf("go: %v %q", w.Header(), w.Body)
	}
	if w := do(h, "10.0.0.1", "GET", "/files?a=b", ""); w.Code != 301 || w.Header().Get("Location") != "/files/?a=b" || w.Body.Len() != 0 {
		t.Errorf("py: %v %q", w.Header(), w.Body)
	}
	// serve-static's, as Express 4 and 5 send it.
	if w := do(h, "10.0.0.1", "GET", "/static?x=1&y=2", ""); w.Header().Get("Location") != "/static/?x=1&y=2" || !strings.Contains(w.Body.String(), "<pre>Redirecting to /static/?x=1&amp;y=2</pre>") ||
		w.Header().Get("Content-Length") != strconv.Itoa(w.Body.Len()) {
		t.Errorf("node: %v %q", w.Header(), w.Body)
	}
	if w := do(h, "10.0.0.1", "GET", "/backup", ""); w.Header().Get("Location") != "/backup/" || !strings.Contains(w.Body.String(), `href="/backup/"`) {
		t.Errorf("no query: %v %q", w.Header(), w.Body)
	}
	// Go's own mux is the reference for a query with bytes above ASCII; Python keeps them raw.
	mux := http.NewServeMux()
	mux.Handle("GET /backup/", http.NotFoundHandler())
	const target = "/backup?x=\xc3\xa9&y=<"
	real := httptest.NewRecorder()
	mux.ServeHTTP(real, httptest.NewRequest("GET", target, nil))
	if w := do(h, "10.0.0.1", "GET", target, ""); w.Code != real.Code || w.Header().Get("Location") != real.Header().Get("Location") || w.Body.String() != real.Body.String() {
		t.Errorf("go, not ASCII: %d %v %q, Go's mux %d %v %q", w.Code, w.Header(), w.Body, real.Code, real.Header(), real.Body)
	}
	if w := do(h, "10.0.0.1", "GET", "/files?x=\xc3\xa9", ""); w.Header().Get("Location") != "/files/?x=\xc3\xa9" {
		t.Errorf("py, not ASCII: %v", w.Header())
	}
}
