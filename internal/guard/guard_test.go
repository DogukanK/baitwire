package guard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const testPlan = `{
  "headers": {"X-Powered-By": "Express", "Access-Control-Allow-Origin": "*"},
  "robots_disallow": ["/backup/"],
  "decoys": [
    {"id": "env", "path": "/.env", "content_type": "text/plain; charset=utf-8",
     "body": "NODE_ENV=production\nADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}\nAWS_ACCESS_KEY_ID={{aws AWS_KEY}}\n"},
    {"id": "export", "path": "/api/internal/export", "content_type": "application/json",
     "requires": "ADMIN_API_TOKEN", "locked_body": "{\"error\":\"unauthorized\"}",
     "body": "{\"status\":\"ok\",\"rows\":3,\"next\":\"{{hex EXPORT_CURSOR}}\"}"}
  ]
}`

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) events(t *testing.T) []Event {
	t.Helper()
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Event
	for _, line := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		if line == "" {
			continue
		}
		var e Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad alert line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

type upstream struct {
	mu      sync.Mutex
	seen    []string // "METHOD path"
	beside  []string // and for the names the guard makes up beside testPlan's traps
	bodies  [][32]byte
	headers []http.Header
}

var reMadeUp = regexp.MustCompile(`^/([a-z0-9]{4}|api/internal/[a-z0-9]{6})$`)

// through is the app at url as serve puts it behind a guard.
func through(t *testing.T, url string) http.Handler { return proxy.Forward(mustURL(t, url)) }

func (u *upstream) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	b, _ := io.ReadAll(r.Body)
	u.mu.Lock()
	if reMadeUp.MatchString(r.URL.Path) {
		u.beside = append(u.beside, r.Method+" "+r.URL.RequestURI())
		u.mu.Unlock()
		http.NotFound(w, r)
		return
	}
	u.seen = append(u.seen, r.Method+" "+r.URL.RequestURI())
	u.bodies = append(u.bodies, sha256.Sum256(b))
	u.headers = append(u.headers, r.Header.Clone())
	u.mu.Unlock()
	if r.URL.Path == "/robots.txt" {
		w.Header().Set("Content-Type", "text/plain; charset=UTF-8")
		io.WriteString(w, "User-agent: *\nDisallow: /ftp")
		return
	}
	w.Header().Set("X-From", "app")
	io.WriteString(w, "app:"+r.URL.Path)
}

func setup(t testing.TB) (http.Handler, *upstream, *syncBuf, *canary.Minter) {
	t.Helper()
	g, up, alerts, m := setupWith(t, func(*Config) {})
	return g, up, alerts, m
}

// setupWith is setup with the config edited first.
func setupWith(t testing.TB, edit func(*Config)) (*Guard, *upstream, *syncBuf, *canary.Minter) {
	t.Helper()
	p, err := ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	up, alerts := &upstream{}, &syncBuf{}
	c := Config{Plan: p, Minter: m, Alerts: alerts}
	edit(&c)
	return New(up, c), up, alerts, m
}

func do(h http.Handler, client, method, target, body string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.RemoteAddr = client + ":40000"
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestForwardsOrdinaryRequestsUntouched(t *testing.T) {
	h, up, alerts, _ := setup(t)
	w := do(h, "10.0.0.1", "POST", "/api/Users?x=1", "hello")
	if w.Code != 200 || w.Body.String() != "app:/api/Users" || w.Header().Get("X-From") != "app" {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
	if len(up.seen) != 1 || up.seen[0] != "POST /api/Users?x=1" || up.bodies[0] != sha256.Sum256([]byte("hello")) {
		t.Fatalf("upstream saw %v", up.seen)
	}
	if ev := alerts.events(t); len(ev) != 0 {
		t.Fatalf("an ordinary request raised %+v", ev)
	}
}

func plainSetup(t testing.TB) (*Plan, *canary.Minter) {
	t.Helper()
	p, err := ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return p, m
}

// staticApp answers every path like a single-page app's static server does.
func staticApp(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Cache-Control", "public, max-age=0")
		h.Set("Accept-Ranges", "bytes")
		h.Set("Etag", `W/"2700-1a2244aa368"`)
		h.Set("Last-Modified", "Sat, 28 Nov 2026 22:33:21 GMT")
		h.Set("Content-Type", "text/html; charset=UTF-8")
		h.Set("Set-Cookie", "sid="+r.URL.Path)
		io.WriteString(w, "<html>spa</html>")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// expressApp answers like Express's final handler: a 404 that repeats the
// method and path, with headers only its errors carry.
func expressApp(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		if r.URL.Path == "/" {
			io.WriteString(w, "home")
			return
		}
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(404)
		io.WriteString(w, "<pre>Cannot "+r.Method+" "+escapeHTML.Replace(r.URL.EscapedPath())+"</pre>\n")
	}))
	t.Cleanup(srv.Close)
	return srv
}

// captureLog collects the process log until the test ends, and returns what
// it holds so far. Other tests' webhook goroutines may still be logging.
func captureLog(t *testing.T) func() string {
	b := &syncBuf{}
	log.SetOutput(b)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return func() string {
		b.mu.Lock()
		defer b.mu.Unlock()
		return b.b.String()
	}
}

type failing struct{}

func (failing) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestALostAlertIsLoggedAndALongPathCut(t *testing.T) {
	logged := captureLog(t)
	p, m := plainSetup(t)
	do(New(&upstream{}, Config{Plan: p, Minter: m, Alerts: failing{}}), "10.0.0.1", "GET", "/.env", "")
	if text := logged(); !strings.Contains(text, "disk full") {
		t.Fatalf("a lost alert left no trace: %q", text)
	}

	alerts := &syncBuf{}
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: alerts})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(h, "10.0.0.1", "GET", "/"+strings.Repeat("a", 100_000)+"?t="+tok, "")
	do(h, "10.0.0.1", strings.Repeat("A", 100_000), "/?t="+tok, "") // a method is any token
	if ev := alerts.events(t); len(ev) != 2 || len(ev[0].Path) > 1024 || len(ev[1].Method) > 1024 {
		t.Fatalf("alert path is %d bytes, method %d", len(ev[0].Path), len(ev[len(ev)-1].Method))
	}
}

// A byte that is no text inside a shaped key in the path must not cost the
// alert for the fake secret sent beside it.
func TestABrokenKeyInThePathHidesNoAlert(t *testing.T) {
	p, m := plainSetup(t)
	var alerts bytes.Buffer
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: &alerts})
	key, _ := m.Mint(canary.OpenAI, "10.0.0.1", "", "OPENAI_API_KEY")
	tok, id := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	broken := key[:20] + "%FF" + key[21:]
	if w := do(h, "10.0.0.1", "GET", "/"+broken, "", "Authorization", "Bearer "+tok); w.Code != 200 {
		t.Errorf("status %d", w.Code)
	}
	if !strings.Contains(alerts.String(), `"secret_reuse"`) || !strings.Contains(alerts.String(), id) {
		t.Errorf("alerts: %s", alerts.String())
	}
}

// learned is the shape of app's answers, as serve learns it at start-up.
func learned(t *testing.T, app *httptest.Server) *Parity {
	t.Helper()
	par, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
	if err != nil {
		t.Fatal(err)
	}
	return par
}

func learnPlan(t *testing.T, par *Parity, app *httptest.Server, p *Plan) {
	t.Helper()
	if err := par.LearnPlan(context.Background(), mustURL(t, app.URL), app.Client(), p); err != nil {
		t.Fatal(err)
	}
}
