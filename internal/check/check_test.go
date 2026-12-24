package check

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// app is a small static-file app: two real files, and its index for every other path.
func app(t *testing.T, slow time.Duration) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		time.Sleep(slow)
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Powered-By", "Express")
		switch r.URL.Path {
		case "/robots.txt":
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "User-agent: *\n")
		case "/assets/app.js", "/backup/":
			io.WriteString(w, "real "+r.URL.Path)
		default:
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<html>index</html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func plan(t *testing.T, decoys, robots string) *guard.Plan {
	t.Helper()
	p, err := guard.ParsePlan([]byte(`{"robots_disallow":[` + robots + `],"decoys":[` + decoys + `]}`))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

const envDecoy = `{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"}`

func gates(t *testing.T, p *guard.Plan, up *httptest.Server) []Finding {
	t.Helper()
	u, _ := url.Parse(up.URL)
	f, err := Gates(context.Background(), p, u, up.Client())
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func has(fs []Finding, gate string) bool {
	for _, f := range fs {
		if f.Gate == gate {
			return true
		}
	}
	return false
}

func TestGatesPassOnACleanPlan(t *testing.T) {
	if f := gates(t, plan(t, envDecoy, `"/.env"`), app(t, 0)); len(f) != 0 {
		t.Fatalf("findings on a clean plan: %+v", f)
	}
}

func TestGateTrapOverRealPath(t *testing.T) {
	p := plan(t, envDecoy+`,{"id":"js","path":"/assets/app.js","content_type":"text/plain","body":"x"}`, "")
	if f := gates(t, p, app(t, 0)); !has(f, "G2") || len(f) != 1 || !strings.Contains(f[0].Detail, "/assets/app.js") {
		t.Fatalf("a trap that hides a real file must fail G2: %+v", f)
	}
}

func TestGateRobotsOverRealPath(t *testing.T) {
	if f := gates(t, plan(t, envDecoy, `"/backup/"`), app(t, 0)); !has(f, "G3") || len(f) != 1 {
		t.Fatalf("a robots entry over a real path must fail G3: %+v", f)
	}
}

// A path the app refuses is its own, though its answer reads as the one
// for a path it does not have: only the status differs.
func TestGateTrapOverAPathTheAppRefuses(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(up.Close)
	p := plan(t, envDecoy+`,{"id":"admin","path":"/admin","content_type":"text/plain","body":"x"}`, "")
	if f := gates(t, p, up); !has(f, "G2") || len(f) != 1 || !strings.Contains(f[0].Detail, "/admin") {
		t.Fatalf("a trap over a path the app refuses must fail G2: %+v", f)
	}
}

// A trap's path is written percent-encoded, as it is sent; the gates ask
// the app for that path, not for one with its % escaped again.
// Rails answers a path it does not have by its extension, where the client
// sends no Accept: an unknown /x.yml in YAML, an unknown /x with an empty
// page. A trap named database.yml is still no page of the app's.
func TestGatesKnowAnAppThatAnswersUnknownPathsByTheirExtension(t *testing.T) {
	rails := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/config/real.yml":
			io.WriteString(w, "production:\n  adapter: postgresql\n")
		case strings.HasSuffix(r.URL.Path, ".yml"):
			w.Header().Set("Content-Type", "application/yaml")
			w.WriteHeader(404)
			io.WriteString(w, "---\nstatus: 404\nerror: Not Found\n")
		case strings.HasSuffix(r.URL.Path, ".json"):
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			io.WriteString(w, `{"status":404,"error":"Not Found"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer rails.Close()
	yml := func(path string) string {
		return `{"id":"db","path":"` + path + `","content_type":"text/yaml","body":"password: {{hex DB_PASSWORD}}\n"}`
	}
	if f := gates(t, plan(t, envDecoy+","+yml("/config/database.yml"), ""), rails); len(f) != 0 {
		t.Errorf("a trap beside nothing of the app's: %v", f)
	}
	if f := gates(t, plan(t, yml("/config/real.yml"), ""), rails); len(f) != 1 || f[0].Gate != "G2" {
		t.Errorf("a trap over the app's own file: %v", f)
	}
}

func TestGatesAskForAnEncodedPathAsWritten(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/café/menu.json" { // the app's own page
			io.WriteString(w, `{"menu":[]}`)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(up.Close)
	if f := gates(t, plan(t, `{"id":"menu","path":"/caf%C3%A9/menu.json","content_type":"text/plain","body":"x"}`, `"/caf%C3%A9/"`), up); !has(f, "G2") {
		t.Fatalf("a trap on the app's own page passes: %v", f)
	}
	if f := gates(t, plan(t, `{"id":"old","path":"/old%20menu.json","content_type":"text/plain","body":"x"}`, ""), up); len(f) != 0 {
		t.Fatalf("a trap on no page of the app's fails: %v", f)
	}
}

// serve answers POST on a locked endpoint as well as GET. Express answers
// GET on a POST-only route with its plain 404, which tells nothing: the
// gates ask the lock's path with POST too.
func TestGatesSeeAPostOnlyRouteAtTheLock(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/api/internal/export" {
			io.WriteString(w, `{"queued":true}`)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<pre>Cannot "+r.Method+" "+r.URL.Path+"</pre>\n") // Express's
	}))
	t.Cleanup(up.Close)
	lock := `{"id":"export","path":"/api/internal/export","content_type":"application/json","body":"{}","requires":"OPS_TOKEN","locked_body":"{\"error\":\"unauthorized\"}"}`
	if f := gates(t, plan(t, lock, ""), up); !has(f, "G2") || !strings.Contains(f[0].Detail, "POST to trap /api/internal/export") {
		t.Fatalf("the app's POST /api/internal/export passes the gates: %v", f)
	}
	// A file trap answers only GET: a POST route there is the app's alone.
	file := `{"id":"x","path":"/api/internal/export","content_type":"text/plain","body":"x"}`
	if f := gates(t, plan(t, file, ""), up); len(f) != 0 {
		t.Fatalf("a file trap is held to POST: %v", f)
	}
}

func TestGatesNeedTheApp(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	if _, err := Gates(context.Background(), plan(t, envDecoy, ""), u, http.DefaultClient); err == nil {
		t.Fatal("gates passed without an app to check against")
	}
}

// served runs the real guard in front of up, as `serve --plan` does.
func served(t *testing.T, p *guard.Plan, up *httptest.Server, learn bool) *httptest.Server {
	t.Helper()
	u, _ := url.Parse(up.URL)
	m, _ := canary.New(bytes.Repeat([]byte{9}, 32))
	c := guard.Config{Plan: p, Minter: m, Alerts: io.Discard}
	if learn {
		par, err := guard.Learn(context.Background(), u, up.Client())
		if err != nil {
			t.Fatal(err)
		}
		if err := par.LearnPlan(context.Background(), u, up.Client(), p); err != nil { // as serve does
			t.Fatal(err)
		}
		if err := par.LearnCasing(context.Background(), u, nil, p); err != nil {
			t.Fatal(err)
		}
		c.Parity = par
	}
	srv := httptest.NewServer(guard.New(proxy.Forward(u), c))
	t.Cleanup(srv.Close)
	return srv
}

func fingerprint(t *testing.T, p *guard.Plan, srv *httptest.Server) []Finding {
	t.Helper()
	s, _ := url.Parse(srv.URL)
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse } // as the command's client
	f, err := Fingerprint(context.Background(), p, s, c)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestFingerprintPassesWithLearnedShape(t *testing.T) {
	up := app(t, 5*time.Millisecond)
	p := plan(t, envDecoy, "")
	if f := fingerprint(t, p, served(t, p, up, true)); len(f) != 0 {
		t.Fatalf("findings: %+v", f)
	}
}

// Header names have a spelling over HTTP/1.1, which Go's client hides: a
// trap's are read off the wire here beside the app's, through baitwire and
// from the app itself.
func TestATrapWritesHeaderNamesAsTheAppDoes(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h["ETag"], h["X-XSS-Protection"] = []string{`"5e1a2b3c-5"`}, []string{"0"} // a file server's, of five bytes
		h.Set("Last-Modified", "Mon, 02 Jan 2026 03:04:05 GMT")
		h.Set("Accept-Ranges", "bytes")
		if r.URL.Path != "/" {
			w.WriteHeader(http.StatusNotFound)
		}
		io.WriteString(w, "hello")
	}))
	defer up.Close()
	srv := served(t, plan(t, envDecoy, ""), up, true)
	names := func(addr, path string) string {
		t.Helper()
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n", path)
		var out []string
		for in := bufio.NewScanner(c); in.Scan() && in.Text() != ""; {
			if name, _, ok := strings.Cut(in.Text(), ": "); ok {
				out = append(out, name)
			}
		}
		slices.Sort(out)
		return strings.Join(out, " ")
	}
	app, through, trap := names(up.Listener.Addr().String(), "/"), names(srv.Listener.Addr().String(), "/"), names(srv.Listener.Addr().String(), "/.env")
	if !strings.Contains(app, "ETag") || through != app || trap != app {
		t.Errorf("the app writes      %s\nthrough baitwire    %s\nand a trap is sent  %s", app, through, trap)
	}
}

func TestAHeldTrapForAQueryIsNotWaitedOut(t *testing.T) {
	up := app(t, 5*time.Millisecond)
	p := plan(t, envDecoy, "")
	p.Decoys = append(p.Decoys, guard.Decoy{ID: "cpu", Path: "/debug/pprof/profile?debug=0", Body: "x", Seconds: 30})
	srv := served(t, p, up, true)
	s, _ := url.Parse(srv.URL)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Fingerprint(ctx, p, s, srv.Client()); err != nil {
		t.Fatalf("a hold the check can't shorten stopped it: %v", err)
	}
}

func TestFingerprintCatchesMissingAppHeaders(t *testing.T) {
	up := app(t, 0)
	p := plan(t, envDecoy, "")
	f := fingerprint(t, p, served(t, p, up, false))
	if !has(f, "F2") || !has(f, "F3") {
		t.Fatalf("a trap without the app's headers must fail F2 and F3 (X-Powered-By): %+v", f)
	}
}

// nginx and most CDNs put their own Server header on everything they pass
// on. Clients see it on the app's answers and the traps' alike, so it sets
// nothing apart.
func TestAProxysOwnServerHeaderIsNoFinding(t *testing.T) {
	up := app(t, 5*time.Millisecond)
	p := plan(t, envDecoy, "")
	inner, _ := url.Parse(served(t, p, up, true).URL)
	front := httptest.NewServer(&httputil.ReverseProxy{
		Rewrite:        func(r *httputil.ProxyRequest) { r.SetURL(inner) },
		ModifyResponse: func(r *http.Response) error { r.Header.Set("Server", "nginx"); return nil },
	})
	t.Cleanup(front.Close)
	if f := fingerprint(t, p, front); len(f) != 0 {
		t.Fatalf("findings behind a proxy that names itself: %+v", f)
	}
}

// next start puts Vary: Accept-Encoding on every answer of a type it
// compresses, a trap's too that comes through the app's own proxy.ts. Where
// the app's pages do not have it, it sets the trap apart.
func TestTheVaryOfAServerThatCompressesIsNoFinding(t *testing.T) {
	for _, c := range []struct {
		vary, by string
		clean    bool
	}{
		{"rsc, next-router-state-tree, Accept-Encoding", "Next.js", true},
		{"rsc, next-router-state-tree", "Next.js", false},
		// Another app may compress its pages and not its text: the trap has one more.
		{"Accept-Encoding", "Express", false},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/.env" {
				w.Header().Set("Vary", "Accept-Encoding")
				io.WriteString(w, "KEY=1")
				return
			}
			w.Header().Set("Vary", c.vary)
			w.Header().Set("X-Powered-By", c.by)
			if r.URL.Path != "/" {
				w.WriteHeader(http.StatusNotFound)
			}
			io.WriteString(w, "a page")
		}))
		f := fingerprint(t, plan(t, envDecoy, ""), srv)
		srv.Close()
		if has(f, "F2") == c.clean {
			t.Errorf("the app's pages have Vary %q, %s: %+v", c.vary, c.by, f)
		}
	}
}

// Where the app refuses every unknown path, as behind a login or where
// Django does not know the Host, a real route looks like none: the gates
// pass, and Hidden names what they could not judge.
func TestARefusalHidesRoutesFromTheGates(t *testing.T) {
	const under = `,{"id":"export","path":"/api/internal/export","content_type":"application/json","body":"{}"}`
	for status, hidden := range map[int]bool{401: true, 403: true, 302: true, 400: true, 421: true, 503: true, 404: false, 410: false, 200: false} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.HasPrefix(r.URL.Path, "/api/") { // only what is under /api/ is refused
				http.NotFound(w, r)
				return
			}
			if status == 302 {
				w.Header().Set("Location", "/login")
			}
			w.WriteHeader(status)
		}))
		u, _ := url.Parse(up.URL)
		c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
		got, err := Hidden(context.Background(), plan(t, envDecoy+under, `"/backup/","/api/private/"`), u, c)
		var want []string
		if hidden {
			want = []string{"/api/internal/export", "/api/private/"}
		}
		if err != nil || !slices.Equal(got, want) {
			t.Errorf("an API that answers unknown paths %d: hidden %v, %v; want %v", status, got, err, want)
		}
		up.Close()
	}
}

func TestFingerprintCatchesAnAnswerThatChanges(t *testing.T) {
	n := 0
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Powered-By", "Express")
		n++
		io.WriteString(w, strings.Repeat("x", n))
	}))
	defer fake.Close()
	if f := fingerprint(t, plan(t, envDecoy, ""), fake); !has(f, "F1") {
		t.Fatalf("a trap whose answer changes between identical requests must fail F1: %+v", f)
	}
	flaky := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { // the same body, now and then another status
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Powered-By", "Express")
		if n++; n%2 == 0 {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		io.WriteString(w, "x")
	}))
	defer flaky.Close()
	if f := fingerprint(t, plan(t, envDecoy, ""), flaky); !has(f, "F1") {
		t.Fatalf("a trap whose status changes between identical requests must fail F1: %+v", f)
	}
}

func TestFingerprintCatchesInstantTraps(t *testing.T) {
	t.Parallel() // it waits on purpose: the rest need not wait for it
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("X-Powered-By", "Express")
		if r.URL.Path != "/.env" {
			// The app is never this fast; the traps always are. F4 fires when
			// every trap answers in under half the app's fastest time, so the
			// margin is wide enough that a loaded machine cannot close it.
			time.Sleep(150 * time.Millisecond)
			w.Header().Set("Content-Type", "text/html")
		}
		io.WriteString(w, "x")
	}))
	defer fake.Close()
	if f := fingerprint(t, plan(t, envDecoy, ""), fake); !has(f, "F4") {
		t.Fatalf("traps that always answer faster than the app must fail F4: %+v", f)
	}
}

// apiApp answers unknown paths under /api/ with an error page that repeats
// the path, as Juice Shop does, and has one real and one protected endpoint there.
func apiApp(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/real":
			io.WriteString(w, `{"ok":true}`)
		case r.URL.Path == "/api/internal/locked":
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"error":"no token"}`)
		case strings.HasPrefix(r.URL.Path, "/api/"):
			w.WriteHeader(http.StatusInternalServerError)
			io.WriteString(w, "<h1>Error: Unexpected path: "+r.URL.Path+"</h1><pre>at /app/server.js:1 "+r.URL.Path+"</pre>")
		default:
			io.WriteString(w, "<html>index</html>")
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestGatesKnowTheAppsOwnErrorForUnknownPathsUnderAPrefix(t *testing.T) {
	p := plan(t, `{"id":"x","path":"/api/internal/export","content_type":"text/plain","body":"x"}`, `"/api/internal/"`)
	if f := gates(t, p, apiApp(t)); len(f) != 0 {
		t.Fatalf("an unknown path that gets the prefix's usual error is not a real path: %+v", f)
	}
	p = plan(t, `{"id":"x","path":"/api/real","content_type":"text/plain","body":"x"},{"id":"y","path":"/api/internal/locked","content_type":"text/plain","body":"x"}`, "")
	if f := gates(t, p, apiApp(t)); len(f) != 2 {
		t.Fatalf("a real endpoint and a protected one must both fail G2: %+v", f)
	}
}

// A header the plan gives a trap on purpose is not a difference to report.
func TestFingerprintAllowsATrapsOwnHeaders(t *testing.T) {
	up := app(t, 5*time.Millisecond)
	p := plan(t, envDecoy, "")
	p.Decoys[0].Headers = map[string]string{"X-Content-Type-Options": "nosniff"}
	if f := fingerprint(t, p, served(t, p, up, true)); len(f) != 0 {
		t.Fatalf("findings: %+v", f)
	}
}

// A redirect trap carries no file headers, as no server's redirect does,
// even where the app's not-found answer is a static file that has them.
func TestFingerprintAllowsARedirectWithoutFileHeaders(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Etag", `W/"12-18c2"`)
		w.Header().Set("Last-Modified", "Sat, 28 Nov 2026 22:33:21 GMT")
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html>index</html>")
	}))
	t.Cleanup(up.Close)
	p := plan(t, `{"id":"bare","path":"/backup","status":301,"headers":{"Location":"/backup/"},"content_type":"","body":""}`, "")
	if f := fingerprint(t, p, served(t, p, up, true)); len(f) != 0 {
		t.Fatalf("findings: %+v", f)
	}
}

// A redirect is still held to the headers every answer of the app has.
func TestFingerprintHoldsARedirectToTheAppsOtherHeaders(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Frame-Options", "SAMEORIGIN")
		w.Header().Set("Etag", `W/"12-18c2"`)
		io.WriteString(w, "<html>index</html>")
	}))
	t.Cleanup(up.Close)
	p := plan(t, `{"id":"bare","path":"/backup","status":301,"headers":{"Location":"/backup/"},"content_type":"","body":""}`, "")
	if f := fingerprint(t, p, served(t, p, up, false)); !has(f, "F2") {
		t.Fatalf("a redirect without the app's X-Frame-Options must fail F2: %+v", f)
	}
}

// A trap for one query is probed with that query, against a sibling asked
// the same, and the path the app repeats in its not-found page, as Fiber's
// "Cannot GET /path" does, is taken out with or without the query.
func TestGatesProbeAQueryTrapWithItsQuery(t *testing.T) {
	var queries []string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "Cannot GET "+r.URL.Path)
	}))
	t.Cleanup(up.Close)
	p := plan(t, `{"id":"g","path":"/debug/pprof/goroutine?debug=2","content_type":"text/plain","body":"goroutine 1 [running]:\n"}`, "")
	if f := gates(t, p, up); len(f) != 0 || len(queries) < 2 || !slices.Equal(queries[:2], []string{"debug=2", "debug=2"}) { // G2's two probes; G4's follow
		t.Fatalf("findings %+v, queries %q", f, queries)
	}
}

// An API behind an authentication filter refuses every path under it, each
// refusal with a timestamp of its own, as Spring Security's: a lock beside its
// routes is no route the app serves, but a route of its own still is.
func TestGatesPassALockWhereTheAppRefusesEveryPath(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/v1/invoices" {
			io.WriteString(w, "[]")
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, `{"timestamp":"`+time.Now().UTC().Format(time.RFC3339Nano)+`","status":401,"path":"`+r.URL.Path+`"}`)
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()
	lock := `{"id":"x","path":"/api/v1/internal/export","content_type":"application/json","body":"{}","requires":"T","locked_body":"{\"error\":\"no\"}"}`
	if f := gates(t, plan(t, lock, `"/api/v1/internal/"`), up); len(f) != 0 {
		t.Errorf("the lock: %v", f)
	}
	route := `{"id":"x","path":"/api/v1/invoices","content_type":"application/json","body":"{}"}`
	if f := gates(t, plan(t, route, ""), up); len(f) != 1 || f[0].Gate != "G2" {
		t.Errorf("a route of the app: %v", f)
	}
}

// springProblem answers as Spring Boot 3 does with problem details on: its
// 404 names the path twice, in detail without the slashes at its ends. Taken
// from crAPI's identity service.
func springProblem(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(http.StatusNotFound)
	fmt.Fprintf(w, `{"type":"about:blank","title":"Not Found","status":404,"detail":"No static resource %s.","instance":"%s"}`, strings.Trim(r.URL.Path, "/"), r.URL.Path)
}

// A trap or a robots entry is not taken for a path the app serves because the
// app names it twice, once without the slashes at its ends.
func TestGatesLeaveOutAPathNamedWithoutItsSlash(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(springProblem))
	defer up.Close()
	if f := gates(t, plan(t, `{"id":"x","path":"/actuator/env","content_type":"application/json","body":"{}"}`, `"/backup/"`), up); len(f) != 0 {
		t.Errorf("got %v", f)
	}
}

// A standalone Tomcat names the path in its error page with each slash
// written &#47;: neither a trap nor a robots entry is taken for the app's.
func TestGatesLeaveOutAPathAsTomcatWritesIt(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		esc := strings.NewReplacer("<", "&lt;", ">", "&gt;", "'", "&#39;", "&", "&amp;", `"`, "&quot;", "/", "&#47;")
		w.Header().Set("Content-Type", "text/html;charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, `<p><b>Message</b> The requested resource [`+esc.Replace(r.URL.EscapedPath())+`] is not available</p>`)
	}))
	defer up.Close()
	if f := gates(t, plan(t, `{"id":"x","path":"/actuator/env","content_type":"application/json","body":"{}"}`, `"/backup/"`), up); len(f) != 0 {
		t.Errorf("got %v", f)
	}
}

// An app whose not-found answer changes with every request, here by a
// request id, cannot have it copied: G4 says so before baitwire goes out.
func TestGatesTellWhenTheNotFoundAnswerCannotBeCopied(t *testing.T) {
	n := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, "not found, request %d", n*7919)
	}))
	defer up.Close()
	f := gates(t, plan(t, `{"id":"x","path":"/actuator/env","content_type":"application/json","body":"{}"}`, ""), up)
	if len(f) != 1 || f[0].Gate != "G4" {
		t.Errorf("got %v", f)
	}
}

// A not-found page that carries a nonce of letters, as a CSP nonce, differs
// on every request: a trap the app does not serve is still free, and only
// G4 speaks.
func TestGatesSeeThroughANonceInTheNotFoundPage(t *testing.T) {
	n := 0
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `<script nonce="%s">x</script>`, strings.Repeat(string(rune('a'+n%26)), 12))
	}))
	defer up.Close()
	f := gates(t, plan(t, `{"id":"x","path":"/.env","content_type":"text/plain","body":"A=1"}`, ""), up)
	if len(f) != 1 || f[0].Gate != "G4" {
		t.Errorf("got %v", f)
	}
}

// springContext answers as a Spring Boot app under the context path /api:
// Tomcat's page outside it, and inside it Spring's JSON 404, chunked, with
// Spring Security's headers and the Vary Spring puts on its errors.
func springContext(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/api/") {
		w.Header().Set("Content-Language", "en")
		w.Header().Set("Content-Type", "text/html;charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<!doctype html><title>HTTP Status 404 – Not Found</title>")
		return
	}
	for k, v := range map[string]string{"X-Frame-Options": "DENY", "Expires": "0", "Cache-Control": "no-cache, no-store, max-age=0, must-revalidate", "Content-Type": "application/json"} {
		w.Header().Set(k, v)
	}
	w.Header()["Vary"] = []string{"Origin", "Access-Control-Request-Method", "Access-Control-Request-Headers"}
	w.WriteHeader(http.StatusNotFound)
	w.(http.Flusher).Flush()
	io.WriteString(w, `{"status":404,"error":"Not Found","path":"`+r.URL.Path+`"}`)
}

// A trap under Spring's context path wears Spring's headers there, not
// Tomcat's from outside it: F2 tells when it does not, and a trap at the
// root still answers as the root does.
func TestFingerprintHoldsATrapToItsPartOfTheApp(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(springContext))
	t.Cleanup(up.Close)
	p := plan(t, `{"id":"actuator-env","path":"/api/actuator/env","content_type":"application/vnd.spring-boot.actuator.v3+json","body":"{}"},`+envDecoy, "")
	if f := fingerprint(t, p, served(t, p, up, true)); len(f) != 0 {
		t.Errorf("learned as serve learns: %+v", f)
	}
	u, _ := url.Parse(up.URL)
	par, err := guard.Learn(context.Background(), u, up.Client())
	if err != nil {
		t.Fatal(err)
	}
	m, _ := canary.New(bytes.Repeat([]byte{9}, 32))
	root := httptest.NewServer(guard.New(proxy.Forward(u), guard.Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(root.Close)
	f := fingerprint(t, p, root)
	if len(f) != 1 || f[0].Gate != "F2" || !strings.HasPrefix(f[0].Detail, "/api/actuator/env:") {
		t.Errorf("headers from the root only: %+v", f)
	}
}

// Without Spring Security the app under its context path has no header that
// tells it from Tomcat outside it: Standup on Spring Boot 4.2 under /shop
// answered / and /zzz with Tomcat's 404 (text/html;charset=utf-8,
// Content-Language: en) and /shop/actuator/zzz with a chunked JSON 404 with
// no header but its Content-Type. F2 asked its traps for that
// Content-Language, which Tomcat puts on its errors alone.
func TestFingerprintAsksNoTrapForTomcatsErrorLanguage(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if !strings.HasPrefix(r.URL.Path, "/shop/") {
			w.Header().Set("Content-Language", "en")
			w.Header().Set("Content-Type", "text/html;charset=utf-8")
		}
		w.WriteHeader(http.StatusNotFound)
		w.(http.Flusher).Flush()
		io.WriteString(w, "not found")
	}))
	t.Cleanup(up.Close)
	p := plan(t, `{"id":"actuator-env","path":"/shop/actuator/env","content_type":"application/vnd.spring-boot.actuator.v3+json","body":"{}"},`+envDecoy, "")
	if f := fingerprint(t, p, served(t, p, up, true)); len(f) != 0 {
		t.Errorf("learned as serve learns: %+v", f)
	}
}

// A cookie the app sets on every answer, as express-session does by default,
// is on a trap too; where baitwire has not learned the app, F6 says that it
// is missing.
func TestFingerprintCatchesACookieEveryAnswerHasButTraps(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.SetCookie(w, &http.Cookie{Name: "connect.sid", Value: "s%3A" + fmt.Sprint(time.Now().UnixNano()), Path: "/", HttpOnly: true})
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html>index</html>")
	}))
	t.Cleanup(up.Close)
	p := plan(t, envDecoy, "")
	if f := fingerprint(t, p, served(t, p, up, true)); len(f) != 0 {
		t.Errorf("learned: %+v", f)
	}
	if f := fingerprint(t, p, served(t, p, up, false)); !has(f, "F6") || has(f, "F2") || !strings.Contains(fmt.Sprint(f), "connect.sid") {
		t.Errorf("want F6 naming connect.sid, and no F2 for the same cookie: %+v", f)
	}
}

// An API with no page at "/" answers there with an error as well, so what
// its error handler adds is on everything baitwire learns from. A file would
// not have it, unless the app sends it with every answer.
func TestATrapLacksTheHeadersOfErrors(t *testing.T) {
	express := func(helmet bool) http.HandlerFunc { // finalhandler, with or without helmet before it
		return func(w http.ResponseWriter, r *http.Request) {
			h := w.Header()
			h.Set("X-Powered-By", "Express")
			h.Set("X-Content-Type-Options", "nosniff")
			if helmet {
				h.Set("X-Frame-Options", "SAMEORIGIN")
				h.Set("Referrer-Policy", "no-referrer")
			}
			h.Set("Content-Security-Policy", "default-src 'none'")
			h.Set("Content-Type", "text/html; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<pre>Cannot GET "+r.URL.Path+"</pre>")
		}
	}
	for name, c := range map[string]struct {
		app  http.HandlerFunc
		want string // X-Content-Type-Options of a trap
	}{
		"Express":             {express(false), ""},
		"Express with helmet": {express(true), "nosniff"},
		"Go":                  {http.NotFound, ""},
	} {
		up := httptest.NewServer(c.app)
		t.Cleanup(up.Close)
		p := plan(t, envDecoy, "")
		srv := served(t, p, up, true)
		res, err := srv.Client().Get(srv.URL + "/.env")
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if h := res.Header; h.Get("Content-Security-Policy") != "" || h.Get("X-Content-Type-Options") != c.want {
			t.Errorf("%s: %v", name, h)
		}
		if f := fingerprint(t, p, srv); len(f) != 0 {
			t.Errorf("%s: %+v", name, f)
		}
	}
}

// An app that compresses its pages, as compression() or nginx's gzip do,
// gets a trap page of the same type and size compressed too: serve learns
// at start what the app compresses. A serve that learned nothing sends the
// trap plain, and F5 says so.
func TestFingerprintCatchesCompressionTheTrapsLack(t *testing.T) {
	page := "<html>" + strings.Repeat("<p>catalog</p>", 100) + "</html>" // its every answer, compressed at 1.4 KB
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Vary", "Accept-Encoding")
		if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			io.WriteString(w, page)
			return
		}
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		io.WriteString(zw, page)
		zw.Close()
	}))
	t.Cleanup(up.Close)
	listing := `{"id":"backup","path":"/backup/","content_type":"text/html; charset=utf-8","body":"<html>` + strings.Repeat(`<a href=\"db-{{hex N}}.sql.gz\">db.sql.gz</a>`, 60) + `</html>"}`
	p := plan(t, listing, "")
	if f := fingerprint(t, p, served(t, p, up, false)); !has(f, "F5") {
		t.Fatalf("want F5 for an uncompressed trap page: %+v", f)
	}
	if f := fingerprint(t, p, served(t, p, up, true)); has(f, "F5") {
		t.Fatalf("F5 for a serve that learned what the app compresses: %+v", f)
	}
	// And the page a client gets is the trap's, compressed as the app's own.
	srv := served(t, p, up, true)
	req, _ := http.NewRequest("GET", srv.URL+"/backup/", nil)
	req.Header.Set("Accept-Encoding", browser)
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	zr, err := gzip.NewReader(res.Body)
	if err != nil || res.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("the trap page: %v, %v", res.Header, err)
	}
	if body, _ := io.ReadAll(zr); !strings.Contains(string(body), ".sql.gz") {
		t.Errorf("the trap page, inflated: %q", body)
	}
	small := plan(t, envDecoy, "") // a text file, of a type the app was never seen compressing
	if f := fingerprint(t, small, served(t, small, up, true)); has(f, "F5") {
		t.Fatalf("no F5 for a type the app was not seen compressing: %+v", f)
	}
}

// An answer sent chunked is compressed whatever its size, as Express's
// compression() and nginx's gzip_min_length have no length to weigh, so it
// says nothing of the size from which the app compresses; an identity
// coding is no compression at all. Neither raises F5.
func TestFingerprintLearnsNoCompressionFromAChunkedOrIdentityAnswer(t *testing.T) {
	apps := map[string]http.HandlerFunc{
		"chunked": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			var out io.Writer = w
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				w.Header().Set("Content-Encoding", "gzip")
				zw := gzip.NewWriter(w)
				defer zw.Close()
				out = zw
			}
			w.(http.Flusher).Flush() // headers out first: no Content-Length
			io.WriteString(out, "<html>index</html>")
		},
		"identity": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			w.Header().Set("Content-Encoding", "identity")
			io.WriteString(w, "<html>index</html>")
		},
	}
	listing := `{"id":"backup","path":"/backup/","content_type":"text/html; charset=utf-8","body":"<html>` + strings.Repeat(`<a href=\"db-{{hex N}}.sql.gz\">db.sql.gz</a>`, 60) + `</html>"}`
	for name, h := range apps {
		up := httptest.NewServer(h)
		t.Cleanup(up.Close)
		p := plan(t, listing, "")
		if f := fingerprint(t, p, served(t, p, up, true)); has(f, "F5") {
			t.Errorf("%s: no F5 wanted: %+v", name, f)
		}
	}
}

// A closed trap that answers a folder is a clash with the app where the app
// has anything there: at the folder, in it, or at what a client of the
// service asks for, whichever method it takes.
func TestGatesAskInsideAServicesFolder(t *testing.T) {
	plan, err := guard.ParsePlan([]byte(`{"decoys":[{"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"},
		{"id":"mcp","path":"/svc/tools/mcp","closed":true,"status":401,"content_type":"application/json","body":"{}"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for route, want := range map[string]string{"GET /other": "", "GET /svc/llm": "/svc/llm/*", "/svc/llm/": "/svc/llm/*", "GET /svc/llm/v1/models": "/svc/llm/*",
		"POST /svc/llm/{x}": "/svc/llm/*", "POST /svc/tools/mcp": "/svc/tools/mcp"} {
		mux := http.NewServeMux()
		mux.HandleFunc(route, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "the app's own") })
		up := httptest.NewServer(mux)
		f := gates(t, plan, up)
		up.Close()
		f = slices.DeleteFunc(f, func(f Finding) bool { return f.Gate != "G2" })
		if (want == "") != (len(f) == 0) || want != "" && (len(f) != 1 || !strings.Contains(f[0].Detail, " "+want+": ")) {
			t.Errorf("an app with %s: %+v", route, f)
		}
	}
}

// A trap with a value in its path is asked for with one, as a client would,
// and named as the plan has it.
func TestGatesAskForAPathWithAValue(t *testing.T) {
	lock := `{"id":"export","path":"/api/tenants/{tenant}/export","content_type":"application/json","body":"{}","requires":"KEY","locked_body":"{}"}`
	for _, served := range []bool{false, true} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.URL.Path, "{") {
				t.Errorf("the app was asked for %s", r.URL.Path)
			}
			if served && strings.HasPrefix(r.URL.Path, "/api/tenants/") && strings.HasSuffix(r.URL.Path, "/export") {
				io.WriteString(w, "the app's own export")
				return
			}
			http.NotFound(w, r)
		}))
		found := gates(t, plan(t, envDecoy+","+lock, ""), up)
		if !served && len(found) != 0 || served && (len(found) != 1 || !strings.Contains(found[0].Detail, "trap /api/tenants/{tenant}/export: the app answers it itself")) {
			t.Errorf("served %v: %+v", served, found)
		}
		u, _ := url.Parse(up.URL)
		if hidden, err := Hidden(context.Background(), plan(t, lock, ""), u, up.Client()); err != nil || len(hidden) != 0 {
			t.Errorf("hidden %v, %v", hidden, err)
		}
		up.Close()
	}
}

// An Ingress sends baitwire the whole folder that a value in a trap's path
// stands in, so a page of the app's at it or below it is a finding, also one
// that answers any name there alike.
func TestGatesWantTheFolderOfAValueForTheTrapAlone(t *testing.T) {
	lock := `{"id":"export","path":"/api/internal/tenants/{tenant}/export","content_type":"application/json","body":"{}","requires":"KEY","locked_body":"{}"}`
	const folder = "/api/internal/tenants"
	for name, c := range map[string]struct {
		has   func(path string) bool
		clash bool
	}{
		"nothing there":           {func(string) bool { return false }, false},
		"a page beside it":        {func(p string) bool { return p == "/api/internal/users" }, false},
		"a page at it":            {func(p string) bool { return p == folder }, true},
		"with a slash":            {func(p string) bool { return p == folder+"/" }, true},
		"a page for any name":     {func(p string) bool { return strings.HasPrefix(p, folder+"/") && strings.Count(p, "/") == 4 }, true},
		"a router that takes all": {func(p string) bool { return strings.HasPrefix(p, folder+"/") }, true},
		"the API's own router":    {func(p string) bool { return strings.HasPrefix(p, "/api/") }, false}, // it answers made-up folders so too
	} {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if c.has(r.URL.Path) {
				io.WriteString(w, "a page of the app's")
				return
			}
			http.NotFound(w, r)
		}))
		found := gates(t, plan(t, lock, ""), up)
		if (len(found) > 0) != c.clash || c.clash && (len(found) != 1 || found[0].Gate != "G2" || !strings.Contains(found[0].Detail, "must be the trap's alone")) {
			t.Errorf("%s: %+v", name, found)
		}
		up.Close()
	}
}
