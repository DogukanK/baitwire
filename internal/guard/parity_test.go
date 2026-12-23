package guard

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

var reRequestID = regexp.MustCompile(`^[0-9a-z]{24}$`)

// fileSite answers its base page as a file, with the headers given, and
// every other path with notFound.
func fileSite(t *testing.T, notFound func(http.ResponseWriter), file map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx")
		w.Header().Set("X-Request-Id", randomName(24))
		if r.URL.Path != "/" {
			notFound(w)
			return
		}
		for k, v := range file {
			w.Header().Set(k, v)
		}
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html>index</html>") // 0x12 bytes
	}))
	t.Cleanup(srv.Close)
	return srv
}

// Where the base page is a file and the not-found page is not, file traps
// take the base page's file headers, its ETag remade for each trap's size
// and date, and answer a range as the file server would; so they do where
// the not-found page is a file too, a single-page app's index. A trap of
// fake secrets has a date of the client's own, a while before the base
// page's.
func TestFileTrapsWearTheBasePagesFileHeaders(t *testing.T) {
	const lm = "Sat, 28 Nov 2026 22:33:21 GMT"
	for _, c := range []struct {
		name     string
		notFound func(http.ResponseWriter)
		file     map[string]string
		etag     string // the base page's, in the shape the trap's takes
	}{
		{"nginx", func(w http.ResponseWriter) {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html>404 Not Found</html>")
		}, map[string]string{"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `"692a2341-12"`}, `"692a2341-12"`},
		{"nginx before a single-page app", func(w http.ResponseWriter) { // try_files ... /index.html: every path is the index
			for k, v := range map[string]string{"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `"692a2341-12"`, "Content-Type": "text/html"} {
				w.Header().Set(k, v)
			}
			io.WriteString(w, "<html>index</html>")
		}, map[string]string{"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `"692a2341-12"`}, `"692a2341-12"`},
		{"go file server", func(w http.ResponseWriter) { http.Error(w, "404 page not found", http.StatusNotFound) },
			map[string]string{"Last-Modified": lm, "Accept-Ranges": "bytes"}, ""},
		{"express with a 404 of its own", func(w http.ResponseWriter) {
			w.Header().Set("Etag", `W/"9-0gXL1ngzMqISxa6S1zx3F4wtLyg"`)
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "Not found")
		}, map[string]string{"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `W/"12-19acb5fa368"`, "Cache-Control": "public, max-age=0"}, `W/"12-19acb5fa368"`},
	} {
		app := fileSite(t, c.notFound, c.file)
		par := learned(t, app)
		p, m := plainSetup(t)
		p.Decoys = append(p.Decoys, Decoy{ID: "notes", Path: "/notes.txt", ContentType: "text/plain", Body: "no secrets\n"})
		h := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
		file := do(h, "10.0.0.1", "GET", "/.env", "")
		own, want := file.Header().Get("Last-Modified"), file.Header().Get("Etag")
		if fh := file.Header(); !ownDate(own, lm) || fh.Get("Accept-Ranges") != "bytes" || (want != "") != (c.etag != "") ||
			want != "" && (!etagNamesDate(want, own, file.Body.Len()) || strings.HasPrefix(want, "W/") != strings.HasPrefix(c.etag, "W/")) ||
			fh.Get("Cache-Control") != c.file["Cache-Control"] || fh.Get("Server") != "nginx" || fh.Get("X-Content-Type-Options") != "" {
			t.Errorf("%s: file trap headers %v", c.name, fh)
		}
		if id, again := file.Header().Get("X-Request-Id"), do(h, "10.0.0.1", "GET", "/.env", "").Header().Get("X-Request-Id"); !reRequestID.MatchString(id) || again == id {
			t.Errorf("%s: a request id the app changes on every answer is %q, then %q", c.name, id, again)
		}
		if r := do(h, "10.0.0.1", "GET", "/.env", "", "Range", "bytes=0-3"); r.Code != http.StatusPartialContent || r.Body.Len() != 4 {
			t.Errorf("%s: a range got %d, %d bytes", c.name, r.Code, r.Body.Len())
		}
		// The 304 of each: Last-Modified kept, Accept-Ranges only by serve-static, which sets it before it checks.
		// The client's copy of fake secrets earns one with its own ETag alone, so
		// where the app's files carry none, as Go's file server's do not, it goes
		// out whole; a file of no secrets earns one with its date too.
		ranges := map[bool]string{true: "bytes"}[strings.HasPrefix(c.etag, "W/")]
		notes := do(h, "10.0.0.1", "GET", "/notes.txt", "").Header().Get("Etag")
		for _, fresh := range []struct{ path, lm, etag, cond, by string }{{"/.env", own, want, "If-None-Match", want}, {"/notes.txt", lm, notes, "If-Modified-Since", lm}} {
			r := do(h, "10.0.0.1", "GET", fresh.path, "", fresh.cond, fresh.by, "If-Modified-Since", fresh.lm)
			if fresh.by == "" {
				if r.Code != http.StatusOK {
					t.Errorf("%s: %s with no ETag of its own got %d", c.name, fresh.path, r.Code)
				}
				continue
			}
			if r.Code != http.StatusNotModified || r.Header().Get("Last-Modified") != fresh.lm ||
				r.Header().Get("Accept-Ranges") != ranges || r.Header().Get("Etag") != fresh.etag || r.Header().Get("Content-Type") != "" {
				t.Errorf("%s: a fresh request for %s got %d %v", c.name, fresh.path, r.Code, r.Header())
			}
		}
		if eh := do(h, "10.0.0.1", "GET", "/api/internal/export", "").Header(); eh.Get("Last-Modified") != "" || eh.Get("Accept-Ranges") != "" || eh.Get("Cache-Control") != "" {
			t.Errorf("%s: an endpoint answer is generated, not a file: %v", c.name, eh)
		}
	}
}

func TestSizeIn(t *testing.T) {
	for etag, want := range map[string]string{
		`"692a2341-12"`:      `"692a2341-%x"`,
		`W/"12-19acb5fa368"`: `W/"%x-19acb5fa368"`,
		`"12-12"`:            "", // either side may be the size
		`"692a2341-13"`:      "",
		`"%d-12"`:            "",
		"":                   "",
	} {
		if got := sizeIn(etag, 0x12); got != want {
			t.Errorf("sizeIn(%s) = %q, want %q", etag, got, want)
		}
	}
}

// On a file server, robots.txt with the entries added is still one of its
// files: it keeps their headers, its ETag remade for its new size, and a
// client's range or condition is answered against it, not sent to the app.
func TestRobotsStaysAFile(t *testing.T) {
	mod := time.Date(2026, 11, 28, 22, 33, 21, 0, time.UTC)
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Etag", `"692a2341-1e"`)
		http.ServeContent(w, r, "", mod, strings.NewReader("User-agent: *\nDisallow: /admin")) // 0x1e bytes
	})
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	h := New(app, Config{Plan: p, Minter: m, Alerts: io.Discard})
	body := "User-agent: *\nDisallow: /backup/\nDisallow: /admin\n"
	w := do(h, "10.0.0.1", "GET", "/robots.txt", "")
	lm, etag := mod.Format(http.TimeFormat), fmt.Sprintf(`"692a2341-%x"`, len(body))
	if wh := w.Header(); w.Body.String() != body || wh.Get("Last-Modified") != lm || wh.Get("Accept-Ranges") != "bytes" || wh.Get("Etag") != etag {
		t.Fatalf("%q %v", w.Body, wh)
	}
	if r := do(h, "10.0.0.1", "GET", "/robots.txt", "", "Range", "bytes=0-3"); r.Code != http.StatusPartialContent || r.Body.String() != "User" {
		t.Fatalf("a range got %d %q", r.Code, r.Body)
	}
	if r := do(h, "10.0.0.1", "GET", "/robots.txt", "", "If-Modified-Since", lm); r.Code != http.StatusNotModified {
		t.Fatalf("If-Modified-Since got %d %q", r.Code, r.Body)
	}
	if r := do(h, "10.0.0.1", "GET", "/robots.txt", "", "If-None-Match", `"692a2341-1e"`); r.Code != http.StatusOK || r.Body.String() != body {
		t.Fatalf("the app's old tag got %d %q", r.Code, r.Body)
	}
	if r := do(h, "10.0.0.1", "HEAD", "/robots.txt", ""); r.Body.Len() != 0 || r.Header().Get("Content-Length") != fmt.Sprint(len(body)) {
		t.Fatalf("HEAD got %q %v", r.Body, r.Header())
	}
}

// On a file server with no robots.txt, the one made up is one of its files,
// as a file trap is: the file headers, an ETag of its size, and ranges.
func TestAMadeUpRobotsIsAFileOnAFileServer(t *testing.T) {
	const lm = "Sat, 28 Nov 2026 22:33:21 GMT"
	app := fileSite(t, func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html>404 Not Found</html>")
	}, map[string]string{"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `"692a2341-12"`})
	par := learned(t, app)
	p, m := plainSetup(t)
	h := New(app.Config.Handler, Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
	w := do(h, "10.0.0.1", "GET", "/robots.txt", "")
	if wh := w.Header(); w.Code != 200 || wh.Get("Last-Modified") != lm || wh.Get("Accept-Ranges") != "bytes" || wh.Get("Etag") != fmt.Sprintf(`"692a2341-%x"`, w.Body.Len()) {
		t.Fatalf("%d %q %v", w.Code, w.Body, wh)
	}
	if r := do(h, "10.0.0.1", "GET", "/robots.txt", "", "Range", "bytes=0-3"); r.Code != http.StatusPartialContent || r.Body.String() != "User" {
		t.Fatalf("a range got %d %q", r.Code, r.Body)
	}
}

// Express answers a GET that names the ETag res.send would give with a 304
// and no body; so does a trap answer in its style. A request that asks for
// no cache, or names another tag, gets the answer.
func TestATrapAnswersAFreshRequestAsExpressDoes(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		w.Header().Set("Etag", `W/"9-0gXL1ngzMqISxa6S1zx3F4wtLyg"`)
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "Not found")
	}))
	defer app.Close()
	par := learned(t, app)
	p, m := plainSetup(t)
	h := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
	first := do(h, "10.0.0.1", "GET", "/.env", "")
	etag := first.Header().Get("Etag")
	if first.Code != 200 || !reHashETag.MatchString(etag) {
		t.Fatalf("%d %v", first.Code, first.Header())
	}
	for _, method := range []string{"GET", "HEAD"} {
		w := do(h, "10.0.0.1", method, "/.env", "", "If-None-Match", `"x", `+etag)
		if wh := w.Header(); w.Code != 304 || w.Body.Len() != 0 || wh.Get("Etag") != etag || wh.Get("Content-Type") != "" || wh.Get("Content-Length") != "" || wh.Get("X-Powered-By") != "Express" {
			t.Fatalf("%s: %d %q %v", method, w.Code, w.Body, wh)
		}
	}
	for _, again := range [][]string{{"If-None-Match", `W/"9-0gXL1ngzMqISxa6S1zx3F4wtLyg"`}, {"If-None-Match", etag, "Cache-Control", "no-cache"}} {
		if w := do(h, "10.0.0.1", "GET", "/.env", "", again...); w.Code != 200 || w.Body.String() != first.Body.String() {
			t.Fatalf("%v: %d %q", again, w.Code, w.Body)
		}
	}
}

// A robots.txt the app makes itself, with Express's ETag of its body, gets
// that ETag of the edited body.
func TestRobotsKeepsAHashETagTrue(t *testing.T) {
	const own = "User-agent: *"
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.Header().Set("Etag", hashETag([]byte(own)))
		io.WriteString(w, own)
	})
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	w := do(New(app, Config{Plan: p, Minter: m, Alerts: io.Discard}), "10.0.0.1", "GET", "/robots.txt", "")
	if got, want := w.Header().Get("Etag"), hashETag(w.Body.Bytes()); got != want || !reHashETag.MatchString(got) {
		t.Fatalf("ETag %s, want %s", got, want)
	}
}

// A header every answer of the app carries with a value of its own, as
// Rails sends X-Request-Id and X-Runtime, gets a value of its own on every
// trap answer, in the same form: the UUID's dashes and version stay, as does
// the runtime's leading 0.0. So it does when the two not-found answers
// happen to share a value, as two quick runtimes may: the base page's
// differs.
func TestTrapsGetARequestIDOfTheirOwn(t *testing.T) {
	ids := []string{"5f0c6a7e-2b1d-4c3e-9a8b-7d6e5f4a3b2c", "e1d2c3b4-a5f6-4e7d-8c9b-0a1b2c3d4e5f", "0a9b8c7d-6e5f-4a3b-b2c1-d0e9f8a7b6c5"}
	for _, runtimes := range [][]string{{"0.012345", "0.003987", "0.041002"}, {"0.003987", "0.003987", "0.041002"}} {
		var n int
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("X-Request-Id", ids[n%3])
			w.Header().Set("X-Runtime", runtimes[n%3])
			n++
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html>The page you were looking for doesn't exist.</html>")
		}))
		par, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
		app.Close()
		if err != nil {
			t.Fatal(err)
		}
		p, m := plainSetup(t)
		h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par, Block: true, Sleep: func(context.Context, time.Duration) {}})
		h.state.raise("10.0.0.1", Confirmed) // the app is not asked for a blocked client
		reID := regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[0-9a-f]{4}-[0-9a-f]{12}$`)
		seen := map[string]bool{}
		for _, path := range []string{"/.env", "/.env", "/api/internal/export"} {
			wh := do(h, "10.0.0.1", "GET", path, "").Header()
			id, rt := wh.Get("X-Request-Id"), wh.Get("X-Runtime")
			if !reID.MatchString(id) || seen[id] || !regexp.MustCompile(`^0\.0\d{5}$`).MatchString(rt) {
				t.Fatalf("runtimes %v, %s: X-Request-Id %q, X-Runtime %q", runtimes, path, id, rt)
			}
			seen[id] = true
		}
	}
}

func TestShapeOf(t *testing.T) {
	for _, c := range []struct {
		seen []string
		ok   bool
	}{
		{[]string{"0.012345", "0.003987"}, true},
		{[]string{"0.012345", "10.003987"}, false}, // lengths differ
		{[]string{"abc", "abc"}, false},            // nothing changes
		{[]string{"a b", "a-b"}, false},            // no class for a space and a dash
		{[]string{"", ""}, false},
	} {
		if _, ok := shapeOf(c.seen); ok != c.ok {
			t.Errorf("shapeOf(%q) ok = %v", c.seen, ok)
		}
	}
	for seen, want := range map[[2]string]string{
		{"req-AB12", "req-CD34"}: "0123456789ABCDEF",
		{"req-XB12", "req-KD3Z"}: "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
		{"req-xb12", "req-Kd3z"}: "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ",
	} {
		sh, _ := shapeOf(seen[:])
		if v := sh.value(); sh.from != want || !strings.HasPrefix(v, "req-") || strings.Trim(v[4:], want) != "" {
			t.Errorf("shapeOf(%q) draws from %q, made %q", seen, sh.from, v)
		}
	}
}

// A gzip trap is a file to download, compressed as Go's pprof compresses a
// profile, with this client's fake secrets inside.
func TestAGzipTrapIsAFileToDownload(t *testing.T) {
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "heap", Path: "/debug/pprof/heap", ContentType: "application/octet-stream", Gzip: true,
		Body: "heap profile: 0: 0 [0: 0] @ heap/1048576\n# token {{hex API_TOKEN}}\n", Headers: map[string]string{"Content-Disposition": `attachment; filename="heap"`}})
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard})
	w := do(h, "10.0.0.1", "GET", "/debug/pprof/heap", "")
	token, _ := m.Mint(canary.Hex, "10.0.0.1", "", "API_TOKEN")
	want := "heap profile: 0: 0 [0: 0] @ heap/1048576\n# token " + token + "\n"
	zr, err := gzip.NewReader(bytes.NewReader(w.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(zr)
	if string(got) != want || w.Body.String() != gzipped(want) || w.Header().Get("Content-Length") != fmt.Sprint(w.Body.Len()) ||
		w.Header().Get("Content-Type") != "application/octet-stream" || w.Body.Bytes()[8] != 4 { // XFL 4: compressed at the best speed
		t.Fatalf("%v %q", w.Header(), got)
	}
}

// A streamed trap is written as Go's pprof writes a profile: no length of its
// own, so a long one goes out chunked and a HEAD gets no length at all, and
// none of the file headers a file server would add.
func TestAStreamedTrapHasNoLengthOfItsOwn(t *testing.T) {
	app := fileSite(t, func(w http.ResponseWriter) { http.Error(w, "404 page not found", http.StatusNotFound) },
		map[string]string{"Last-Modified": "Sat, 28 Nov 2026 22:33:21 GMT", "Accept-Ranges": "bytes"})
	par := learned(t, app)
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys,
		Decoy{ID: "long", Path: "/debug/pprof/goroutine", ContentType: "text/plain; charset=utf-8", Streamed: true, Body: strings.Repeat("goroutine 1 [running]:\n", 200)},
		Decoy{ID: "short", Path: "/debug/pprof/cmdline", ContentType: "text/plain; charset=utf-8", Streamed: true, Body: "/app/server"})
	srv := httptest.NewServer(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	for _, c := range []struct {
		method, path string
		length       int64
	}{{"GET", "/debug/pprof/goroutine", -1}, {"HEAD", "/debug/pprof/goroutine", -1}, {"GET", "/debug/pprof/cmdline", 11},
		{"HEAD", "/debug/pprof/cmdline", 11}} { // Go's server counts a short body it eats for HEAD, as for pprof's own
		req, _ := http.NewRequest(c.method, srv.URL+c.path, nil)
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		chunked := len(res.TransferEncoding) == 1 && res.TransferEncoding[0] == "chunked"
		if res.StatusCode != 200 || res.ContentLength != c.length || chunked != (c.method == "GET" && c.length < 0) ||
			res.Header.Get("Last-Modified") != "" || res.Header.Get("Accept-Ranges") != "" || res.Header.Get("Etag") != "" ||
			(c.method == "GET" && len(body) != map[string]int{"/debug/pprof/goroutine": 4600, "/debug/pprof/cmdline": 11}[c.path]) {
			t.Errorf("%s %s: %d %d %v %v (%d bytes)", c.method, c.path, res.StatusCode, res.ContentLength, res.TransferEncoding, res.Header, len(body))
		}
	}
}

// A trap the plan dates and gives Accept-Ranges answers a range and
// If-Modified-Since as the file server it copies, whatever the app is.
func TestADatedTrapAnswersAsAFile(t *testing.T) {
	const lm = "Sun, 29 Nov 2026 23:24:07 GMT"
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "cfg", Path: "/backup/config.yaml", ContentType: "text/plain; charset=utf-8", Body: "a: b\n",
		Headers: map[string]string{"Last-Modified": lm, "Accept-Ranges": "bytes"}})
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard})
	if w := do(h, "10.0.0.1", "GET", "/backup/config.yaml", "", "Range", "bytes=0-1"); w.Code != 206 || w.Body.String() != "a:" || w.Header().Get("Content-Range") != "bytes 0-1/5" {
		t.Errorf("range: %d %v %q", w.Code, w.Header(), w.Body)
	}
	if w := do(h, "10.0.0.1", "GET", "/backup/config.yaml", "", "If-Modified-Since", lm); w.Code != 304 {
		t.Errorf("If-Modified-Since: %d %v", w.Code, w.Header())
	}
}

// springAPI answers as a Spring Boot API behind Spring Security does: every
// path under /api/ refused without credentials, with the security headers
// and a JSON body flushed out chunked; Tomcat's own page outside the context.
// It keeps the bodies posted to it.
func springAPI(posted *[]string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Language", "en")
			w.Header().Set("Content-Type", "text/html;charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<!doctype html><title>HTTP Status 404 – Not Found</title>")
			return
		}
		b, _ := io.ReadAll(r.Body)
		*posted = append(*posted, string(b))
		for k, v := range map[string]string{"X-Frame-Options": "DENY", "Expires": "0", "Cache-Control": "no-cache, no-store, max-age=0, must-revalidate", "Content-Type": "application/json"} {
			w.Header().Set(k, v)
		}
		if r.Header.Get("Authorization") == "Basic dXNlcjpwdw==" {
			w.WriteHeader(http.StatusOK)
		} else {
			w.Header().Set("WWW-Authenticate", `Basic realm="Realm"`)
			w.Header().Set("Set-Cookie", "JSESSIONID="+randomName(24)+"; Path=/api; HttpOnly")
			w.WriteHeader(http.StatusUnauthorized)
		}
		w.(http.Flusher).Flush()
		fmt.Fprintf(w, `{"status":%d,"path":%q}`, map[bool]int{true: 200, false: 401}[r.Header.Get("Authorization") == "Basic dXNlcjpwdw=="], r.URL.Path)
	}
}

// A lock with no body, as Spring Security and ASP.NET Core refuse a missing
// bearer token, answers with Content-Length: 0 as they do, though the app's
// JSON beside it goes out chunked.
func TestAnEmptyRefusalHasNoChunks(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if strings.HasPrefix(r.URL.Path, "/api/") { // Spring Security's headers, and the JSON flushed
			w.Header().Set("X-Frame-Options", "DENY")
			w.(http.Flusher).Flush()
		}
		io.WriteString(w, `{"status":200}`)
	})
	direct := httptest.NewServer(app)
	t.Cleanup(direct.Close)
	par := learned(t, direct)
	p, m := plainSetup(t)
	for i := range p.Decoys {
		if p.Decoys[i].Requires != "" {
			p.Decoys[i].LockedBody, p.Decoys[i].LockedHeaders = "", map[string]string{"WWW-Authenticate": "Bearer"}
		}
	}
	if err := par.LearnPlan(context.Background(), mustURL(t, direct.URL), direct.Client(), p); err != nil || par.nearTrap("/api/internal/export") == nil || !par.nearTrap("/api/internal/export").chunked {
		t.Fatalf("the app's JSON beside the lock is not seen as chunked: %v", err)
	}
	srv := httptest.NewServer(New(through(t, direct.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	res, err := srv.Client().Get(srv.URL + "/api/internal/export")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 || res.ContentLength != 0 || len(res.TransferEncoding) != 0 || res.Header.Get("Www-Authenticate") != "Bearer" {
		t.Fatalf("%d %d %v %v", res.StatusCode, res.ContentLength, res.TransferEncoding, res.Header)
	}
}

// Where the app refuses the paths beside a lock itself, a missing or wrong
// token gets the app's own refusal, and the fake token an answer that wears
// the headers of the app's answers there, chunked as they are.
func TestALockTheAppGuardsLeavesItsRefusalsToTheApp(t *testing.T) {
	var posted []string
	app := springAPI(&posted)
	direct := httptest.NewServer(app)
	t.Cleanup(direct.Close)
	par := learned(t, direct)
	p, m := plainSetup(t)
	if err := par.LearnPlan(context.Background(), mustURL(t, direct.URL), direct.Client(), p); err != nil || par.nearTrap("/api/internal/export") == nil || !par.nearTrap("/api/internal/export").refuses {
		t.Fatalf("the lock is not seen as guarded: %v", err)
	}
	srv := httptest.NewServer(New(through(t, direct.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	get := func(method, auth, body string) (*http.Response, string) {
		req, _ := http.NewRequest(method, srv.URL+"/api/internal/export", strings.NewReader(body))
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(b)
	}
	for _, auth := range []string{"", "Bearer abc123"} {
		res, body := get("GET", auth, "")
		if res.StatusCode != 401 || res.Header.Get("Www-Authenticate") != `Basic realm="Realm"` || body != `{"status":401,"path":"/api/internal/export"}` {
			t.Errorf("%q: not the app's refusal: %d %v %q", auth, res.StatusCode, res.Header, body)
		}
	}
	if res, _ := get("POST", "", "payload=1"); res.StatusCode != 401 || posted[len(posted)-1] != "payload=1" {
		t.Errorf("the app did not get the posted body whole: %d %q", res.StatusCode, posted)
	}
	token, _ := m.Mint(canary.Hex, "127.0.0.1", "", "ADMIN_API_TOKEN")
	res, body := get("GET", "Bearer "+token, "")
	if res.StatusCode != 200 || !strings.HasPrefix(body, `{"status":"ok"`) || res.Header.Get("X-Frame-Options") != "DENY" || res.Header.Get("Expires") != "0" ||
		res.Header.Get("Content-Language") != "" || res.Header.Get("Www-Authenticate") != "" || res.Header.Get("Set-Cookie") != "" ||
		res.ContentLength != -1 || len(res.TransferEncoding) != 1 {
		t.Errorf("opened: %d %v %v %q", res.StatusCode, res.TransferEncoding, res.Header, body)
	}
	// A client the guard blocks gets nothing from the app: here its first
	// trap read makes it a suspect, so its second gets the plan's refusal.
	srv = httptest.NewServer(New(through(t, direct.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par, Block: true, BlockSuspects: true}))
	t.Cleanup(srv.Close)
	if res, body := get("GET", "", ""); res.StatusCode != 401 || body != `{"status":401,"path":"/api/internal/export"}` {
		t.Errorf("first read: %d %q", res.StatusCode, body)
	}
	if res, body := get("GET", "", ""); res.StatusCode != 401 || body != `{"error":"unauthorized"}` {
		t.Errorf("blocked: %d %q", res.StatusCode, body)
	}
}

// A listing is a page, not a file: it answers a range whole, even where
// every answer of the app says Accept-Ranges.
func TestAListingAnswersARangeWhole(t *testing.T) {
	p, m := plainSetup(t)
	p.Headers = map[string]string{"Accept-Ranges": "bytes"}
	p.Decoys = append(p.Decoys, Decoy{ID: "listing", Path: "/backup/", Page: true, Chunked: true, ContentType: "text/html", Body: "<ul><li>config.json</li></ul>"})
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard})
	if w := do(h, "10.0.0.1", "GET", "/backup/", "", "Range", "bytes=0-3"); w.Code != http.StatusOK || w.Body.String() != "<ul><li>config.json</li></ul>" {
		t.Fatalf("got %d %q", w.Code, w.Body)
	}
}

// Spring Boot's error body carries the time of each answer. The two answers
// Learn compares differ there, yet are the same answer: the time is learned
// as the app writes it, and a trap's not-found answer carries its own. A date
// that is not the time of the answer, as a build date, stays as it is.
func TestLearnTakesATimestampForTheTimeOfTheAnswer(t *testing.T) {
	for _, c := range []struct {
		layout string
		zone   *time.Location
		static string
	}{
		{"2006-01-02T15:04:05.000-07:00", time.UTC, ""},                     // Spring Boot's
		{"2006-01-02T15:04:05.000000Z07:00", time.UTC, ""},                  // RFC 3339, microseconds
		{"2006-01-02T15:04:05", time.FixedZone("", 3*3600), ""},             // no offset: the app's own zone
		{"2006-01-02T15:04:05.000-07:00", time.UTC, "2020-01-01T00:00:00Z"}, // and a build date beside it
		{"2006-01-02T15:04:05", time.UTC, "2020-01-01T00:00:00"},            // one with no offset either
	} {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprintf(w, `{"timestamp":"%s","status":404,"error":"Not Found","path":%q,"built":%q}`, time.Now().In(c.zone).Format(c.layout), r.URL.Path, c.static)
			time.Sleep(2 * time.Millisecond)
		}))
		par, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
		app.Close()
		if err != nil || !par.WritesTime() {
			t.Fatalf("%s: %v", c.layout, err)
		}
		var got struct{ Timestamp, Path, Built string }
		if err := json.Unmarshal(par.notFound("GET", "/x", ""), &got); err != nil {
			t.Fatalf("%s: %v in %q", c.layout, err, par.notFound("GET", "/x", ""))
		}
		at, err := time.ParseInLocation(c.layout, got.Timestamp, c.zone)
		if err != nil || time.Since(at).Abs() > 2*time.Second || got.Path != "/x" || got.Built != c.static {
			t.Fatalf("%s: got %+v, %v", c.layout, got, err)
		}
	}
}

// TestMain gives the tests a host zone with daylight saving, which
// TestStampedKeepsTheOffsetNotTheHostsZone needs. It is set here, before
// any test has started a goroutine: time.Now reads time.Local, so a test
// that changed it while a timer of an earlier test was still due raced
// with that timer.
func TestMain(m *testing.M) {
	if london, err := time.LoadLocation("Europe/London"); err == nil {
		time.Local = london
	}
	os.Exit(m.Run())
}

// A time written with the offset of the host's own zone is kept at that
// offset: Go's parser hands back the host's zone then, which would move the
// offset an hour at its next daylight saving change, where the app's stays.
func TestStampedKeepsTheOffsetNotTheHostsZone(t *testing.T) {
	london := time.Local
	if london.String() != "Europe/London" {
		t.Skip("no zone data for Europe/London on this host: see TestMain")
	}
	const layout = "2006-01-02T15:04:05.000-07:00"
	now := time.Now().In(london)
	_, _, zone, ok := stamped([]byte(`{"timestamp":"`+now.Format(layout)+`"}`), []byte(`{"timestamp":"`+now.Add(5*time.Millisecond).Format(layout)+`"}`))
	_, off := now.Zone()
	if _, later := now.AddDate(0, 6, 0).In(zone).Zone(); !ok || later != off {
		t.Fatalf("ok %v, offset %d now and %d in six months", ok, off, later)
	}
}

// An app that writes the time to the second may answer both probes in one
// second. Asked again a second later, its time has moved: it is learned as
// the time of the answer all the same.
func TestLearnAsksAgainWhenTheTimeHasNotMovedYet(t *testing.T) {
	var asked atomic.Int32
	first := time.Now().UTC()
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at := first
		if asked.Add(1) > 2 {
			at = time.Now().UTC()
		}
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"timestamp":%q}`, at.Format("2006-01-02T15:04:05Z"))
	}))
	defer app.Close()
	par, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
	if err != nil || par.stampLayout == "" {
		t.Fatalf("%v, learned %q", err, par.NotFoundBody)
	}
}

// Two answers that write the same time are left as they are: a time that
// does not move, as an app's start time, is not the time of the answer.
func TestLearnKeepsATimeThatDoesNotMove(t *testing.T) {
	started := time.Now().UTC().Format("2006-01-02T15:04:05Z")
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"error":"not found","started":%q}`, started)
	}))
	defer app.Close()
	par, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
	if err != nil || par.stampLayout != "" {
		t.Fatalf("%v, learned a time of the answer in %q", err, par.NotFoundBody)
	}
}

// Spring Boot 3's problem detail names the path twice, once without the
// slashes at its ends, as crAPI's identity service answers: both are put back
// in for each request.
func TestLearnCopiesASpringProblemDetail(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(http.StatusNotFound)
		fmt.Fprintf(w, `{"type":"about:blank","title":"Not Found","status":404,"detail":"No static resource %s.","instance":"%s"}`, strings.Trim(r.URL.Path, "/"), r.URL.Path)
	}))
	defer app.Close()
	par, err := Learn(context.Background(), mustURL(t, app.URL+"/identity/api/auth"), app.Client())
	if err != nil {
		t.Fatal(err)
	}
	want := `{"type":"about:blank","title":"Not Found","status":404,"detail":"No static resource identity/api/auth/.git/config.","instance":"/identity/api/auth/.git/config"}`
	if got := par.notFound("GET", "/identity/api/auth/.git/config", ""); string(got) != want {
		t.Fatalf("got %s", got)
	}
	want = `{"type":"about:blank","title":"Not Found","status":404,"detail":"No static resource identity/api/auth/backup.","instance":"/identity/api/auth/backup/"}`
	if got := par.notFound("GET", "/identity/api/auth/backup/", ""); string(got) != want {
		t.Fatalf("got %s", got)
	}
}

// A trap's path is written as it is sent; the app is asked beside it at that
// same path, not at the path encoded once more.
func TestLearnPlanAsksBesideAnEncodedPath(t *testing.T) {
	var asked []string
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.EscapedPath())
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, _ := plainSetup(t)
	p.Decoys = []Decoy{{ID: "a", Path: "/old%20files/a.txt", ContentType: "text/plain", Body: "x"}}
	asked = nil
	if err := par.LearnPlan(context.Background(), mustURL(t, app.URL), app.Client(), p); err != nil || len(asked) != 1 || !strings.HasPrefix(asked[0], "/old%20files/") {
		t.Fatalf("%v, asked %v", err, asked)
	}
}

// A blocked client gets the app's not-found answer as the app sends it: its
// own headers, and none of the file headers the base page has.
func TestABlockedClientGetsTheAppsOwn404(t *testing.T) {
	app := fileSite(t, func(w http.ResponseWriter) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<pre>Cannot GET</pre>")
	}, map[string]string{"Last-Modified": "Sat, 28 Nov 2026 22:33:21 GMT", "Accept-Ranges": "bytes", "Etag": `W/"12-19acb5fa368"`})
	par := learned(t, app)
	p, m := plainSetup(t)
	g := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par, Block: true, Sleep: func(context.Context, time.Duration) {}})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/x", "", "Authorization", "Bearer "+tok)
	h := do(g, "10.0.0.1", "GET", "/nope", "").Header()
	if h.Get("Content-Security-Policy") == "" || h.Get("X-Content-Type-Options") != "nosniff" || h.Get("Etag")+h.Get("Last-Modified")+h.Get("Accept-Ranges") != "" {
		t.Fatalf("got %v", h)
	}
}

// An app that answers beside the lock as it answers any unknown path leaves
// the lock to the plan.
func TestALockTheAppDoesNotGuardIsThePlans(t *testing.T) {
	app := fileSite(t, func(w http.ResponseWriter) { http.Error(w, "404 page not found", http.StatusNotFound) }, nil)
	par := learned(t, app)
	p, _ := plainSetup(t)
	if err := par.LearnPlan(context.Background(), mustURL(t, app.URL), app.Client(), p); err != nil || par.near != nil {
		t.Fatalf("%v %v", err, par.near)
	}
}

// Under Spring's context path a trap wears Spring's headers, less the Vary
// Spring puts on its errors alone, and its JSON goes out chunked as Spring's
// does; at the root it wears none of Spring's, nor the Content-Language Tomcat
// puts on its error page alone.
func TestATrapWearsTheHeadersOfItsPartOfTheApp(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Language", "en")
			http.Error(w, "<!doctype html><title>HTTP Status 404</title>", http.StatusNotFound)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Expires", "0")
		w.Header().Set("Content-Type", "application/json")
		w.Header()["Vary"] = []string{"Origin"}
		w.WriteHeader(http.StatusNotFound)
		w.(http.Flusher).Flush()
		io.WriteString(w, `{"status":404}`)
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "actuator-env", Path: "/api/actuator/env", ContentType: "application/vnd.spring-boot.actuator.v3+json", Body: `{"activeProfiles":["prod"]}`})
	learnPlan(t, par, app, p)
	srv := httptest.NewServer(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	res, err := srv.Client().Get(srv.URL + "/api/actuator/env")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if h := res.Header; h.Get("X-Frame-Options") != "DENY" || h.Get("Expires") != "0" || h.Get("Vary") != "" || h.Get("Content-Language") != "" || res.ContentLength != -1 {
		t.Errorf("under the context path: %d %v", res.ContentLength, h)
	}
	res, err = srv.Client().Get(srv.URL + "/.env")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if h := res.Header; h.Get("Content-Language") != "" || h.Get("X-Frame-Options") != "" || res.ContentLength < 0 {
		t.Errorf("at the root: %d %v", res.ContentLength, h)
	}
}

// tomcatOutside answers as Standup on Spring Boot 4.2 did under the context
// path /shop, without Spring Security, asked on 2026-12-23:
//
//	/ and /zzz         404, Content-Type: text/html;charset=utf-8, Content-Language: en, Content-Length: 431
//	/shop              302, Location: /shop/, chunked, no Content-Language: Tomcat's own answer, too
//	/shop/             200, Content-Type: application/json, Content-Length: 110
//	/shop/actuator/zzz 404, Content-Type: application/json, chunked
func tomcatOutside(w http.ResponseWriter, r *http.Request) {
	if !strings.HasPrefix(r.URL.Path, "/shop/") {
		tomcatPage(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusNotFound)
	w.(http.Flusher).Flush()
	io.WriteString(w, `{"status":404,"error":"Not Found"}`)
}

// Where the app's base page is an error of Tomcat's too, its
// Content-Language is still the error's alone. No trap wears it: not in the
// app, whose answers have no other header to tell the two parts apart by,
// not outside it, and not for a blocked client, whose trap is answered as
// learned. The 404 a blocked client gets keeps it, as Tomcat's own does.
func TestNoTrapWearsTomcatsErrorLanguage(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(tomcatOutside))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "actuator-env", Path: "/shop/actuator/env", ContentType: "application/vnd.spring-boot.actuator.v3+json", Body: `{"activeProfiles":["prod"]}`})
	learnPlan(t, par, app, p)
	g := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par, Block: true, Sleep: func(context.Context, time.Duration) {}})
	traps := func(who string) {
		t.Helper()
		for _, at := range []string{"/shop/actuator/env", "/.env"} {
			if got := do(g, "10.0.0.1", "GET", at, ""); got.Code != http.StatusOK || got.Header().Get("Content-Language") != "" {
				t.Errorf("%s, %s: %d %v", who, at, got.Code, got.Header())
			}
		}
	}
	traps("not blocked")
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/x", "", "Authorization", "Bearer "+tok)
	traps("blocked")
	if got := do(g, "10.0.0.1", "GET", "/nope", ""); got.Code != http.StatusNotFound || got.Header().Get("Content-Language") != "en" {
		t.Errorf("a blocked client's 404: %d %v", got.Code, got.Header())
	}
}

// An app that answers in the client's language says so on every answer, its
// errors too: Django's LocaleMiddleware sends Content-Language with Vary:
// Accept-Language. Where its base page is an error, a trap still wears both.
func TestATrapWearsTheLanguageOfALocalizedApp(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Language", "de")
		w.Header().Set("Vary", "Accept-Language, Cookie")
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<h1>Not Found</h1>")
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, m := plainSetup(t)
	learnPlan(t, par, app, p)
	g := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par, Sleep: func(context.Context, time.Duration) {}})
	if got := do(g, "10.0.0.1", "GET", "/.env", ""); got.Code != http.StatusOK || got.Header().Get("Content-Language") != "de" || !strings.Contains(got.Header().Get("Vary"), "Accept-Language") {
		t.Errorf("/.env: %d %v", got.Code, got.Header())
	}
}

// Spring Boot 4 sends its actuator's env with a length, though the app's own
// 404 beside it is chunked and has other headers than the root: there a trap
// that says length has one, and one that does not is chunked as the 404.
func TestATrapWithALengthIsNotChunkedAsTheAppBesideIt(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/shop/") {
			w.Header().Set("Content-Type", "application/json")
		} else {
			w.Header().Set("X-Outside", "tomcat")
		}
		w.WriteHeader(http.StatusNotFound)
		w.(http.Flusher).Flush()
		io.WriteString(w, `{"status":404}`)
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, err := ParsePlan([]byte(`{"decoys":[
		{"id":"env","path":"/shop/actuator/env","content_type":"application/json","body":"{\"a\":1}","length":true},
		{"id":"mappings","path":"/shop/actuator/mappings","content_type":"application/json","body":"{\"a\":1}"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	_, m := plainSetup(t)
	learnPlan(t, par, app, p)
	srv := httptest.NewServer(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	for at, want := range map[string]int64{"/shop/actuator/env": 7, "/shop/actuator/mappings": -1} {
		for _, method := range []string{"GET", "HEAD"} {
			req, _ := http.NewRequest(method, srv.URL+at, nil)
			res, err := srv.Client().Do(req)
			if err != nil {
				t.Fatal(err)
			}
			res.Body.Close()
			if res.ContentLength != want {
				t.Errorf("%s %s has length %d, want %d", method, at, res.ContentLength, want)
			}
		}
	}
	for _, with := range []string{"chunked", "streamed"} {
		if _, err := ParsePlan([]byte(`{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","length":true,"` + with + `":true}]}`)); err == nil {
			t.Errorf("a trap with a length that is %s", with)
		}
	}
}

// Behind an Express middleware that refuses every /api path with res.json,
// whose answers all carry an ETag of their body, the opened lock carries one
// of its own body too.
func TestAnOpenedLockBesideExpressCarriesExpresssETag(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			body := `{"error":"unauthorized"}`
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Etag", hashETag([]byte(body)))
			w.WriteHeader(http.StatusUnauthorized)
			io.WriteString(w, body)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "Cannot GET "+r.URL.Path)
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, m := plainSetup(t)
	learnPlan(t, par, app, p)
	token, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	w := do(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}), "10.0.0.1", "GET", "/api/internal/export", "", "Authorization", "Bearer "+token)
	if w.Code != 200 || w.Header().Get("Etag") != hashETag(w.Body.Bytes()) || w.Header().Get("X-Powered-By") != "Express" {
		t.Errorf("%d %v", w.Code, w.Header())
	}
}

// An app that fails beside a trap while baitwire learns says nothing of how
// it answers there: the trap keeps the root's headers.
func TestAFailingAnswerBesideATrapIsNotLearned(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Retry-After", "30")
			http.Error(w, "upstream unavailable", http.StatusServiceUnavailable)
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, _ := plainSetup(t)
	p.Decoys = append(p.Decoys, Decoy{ID: "api-env", Path: "/api/env", Body: "{}"})
	learnPlan(t, par, app, p)
	if b := par.nearTrap("/api/env"); b != nil {
		t.Errorf("learned a 503: %v", b.header)
	}
}

// Express's res.json carries an ETag of its body and its res.redirect none:
// a redirect trap where the app's answers carry one carries none.
func TestARedirectBesideExpressCarriesNoETag(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Powered-By", "Express")
		if strings.HasPrefix(r.URL.Path, "/api/") {
			body := `{"error":"not found"}`
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Etag", hashETag([]byte(body)))
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, body)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "Cannot GET "+r.URL.Path)
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys,
		Decoy{ID: "api-docs", Path: "/api/docs", Status: 301, Headers: map[string]string{"Location": "/api/docs/"}},
		Decoy{ID: "api-config", Path: "/api/config", ContentType: "application/json; charset=utf-8", Body: `{"debug":false}`})
	learnPlan(t, par, app, p)
	srv := httptest.NewServer(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for path, etag := range map[string]bool{"/api/docs?v=1": false, "/api/config": true} {
		res, err := c.Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if got := res.Header.Get("Etag") != ""; got != etag {
			t.Errorf("%s: %d Etag %q", path, res.StatusCode, res.Header.Get("Etag"))
		}
	}
}

// Behind a proxy that sends /api to another service, the root's X-Request-Id
// is not on the answers there, nor on a trap there; the plan's own headers
// stay on every trap.
func TestATrapLacksWhatItsPartOfTheAppLacks(t *testing.T) {
	var n atomic.Int64
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "gunicorn")
		if r.URL.Path != "/app" && !strings.HasPrefix(r.URL.Path, "/app/") {
			t.Errorf("asked %s, outside the app", r.URL.Path)
		}
		if strings.HasPrefix(r.URL.Path, "/app/api/") {
			w.Header().Set("Server", "Kestrel")
			http.NotFound(w, r)
			return
		}
		w.Header().Set("X-Request-Id", strconv.FormatInt(n.Add(1)*7919, 16))
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	up := mustURL(t, app.URL+"/app")
	par, err := Learn(context.Background(), up, app.Client())
	if err != nil {
		t.Fatal(err)
	}
	p, m := plainSetup(t)
	p.Headers = map[string]string{"Server": "nginx"}
	p.Decoys = append(p.Decoys, Decoy{ID: "api-env", Path: "/api/env", Body: "{}"}, Decoy{ID: "index", Path: "/", Body: "<!doctype html>"})
	if err := par.LearnPlan(context.Background(), up, app.Client(), p); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(New(through(t, app.URL+"/app"), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	for path, id := range map[string]bool{"/api/env": false, "/.env": true} {
		res, err := srv.Client().Get(srv.URL + path)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if h := res.Header; (h.Get("X-Request-Id") != "") != id || h.Get("Server") != "nginx" {
			t.Errorf("%s: %v", path, h)
		}
	}
}

// serve-index writes its listing whole, with neither a file's headers nor an
// ETag; the file it lists names in its ETag the mtime its Last-Modified gives.
func TestAListingIsAPageAndADatedFileKeepsItsDate(t *testing.T) {
	app := fileSite(t, func(w http.ResponseWriter) {
		w.Header().Set("Content-Security-Policy", "default-src 'none'")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<pre>Cannot GET</pre>")
	}, map[string]string{"Last-Modified": "Sat, 28 Nov 2026 22:33:21 GMT", "Accept-Ranges": "bytes", "Etag": `W/"12-19acb5fa368"`, "Cache-Control": "public, max-age=0"})
	par := learned(t, app)
	p, m := plainSetup(t)
	const dated = "Fri, 09 Oct 2026 15:39:37 GMT"
	p.Decoys = append(p.Decoys,
		Decoy{ID: "listing", Path: "/backup/", Page: true, ContentType: "text/html; charset=utf-8", Body: "<ul><li>config.json</li></ul>"},
		Decoy{ID: "config", Path: "/backup/config.json", Headers: map[string]string{"Last-Modified": dated}, ContentType: "application/json; charset=UTF-8", Body: `{"a":1}`})
	h := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
	if lh := do(h, "10.0.0.1", "GET", "/backup/", "").Header(); lh.Get("Etag")+lh.Get("Last-Modified")+lh.Get("Accept-Ranges")+lh.Get("Cache-Control") != "" || lh.Get("Content-Length") == "" {
		t.Errorf("listing: %v", lh)
	}
	mod, _ := http.ParseTime(dated)
	c := do(h, "10.0.0.1", "GET", "/backup/config.json", "")
	// The ETag's mtime has the milliseconds Last-Modified drops, its own, the same on every request.
	var ms int64
	if ch := c.Header(); ch.Get("Last-Modified") != dated || fmt.Sprint(fmt.Sscanf(ch.Get("Etag"), `W/"7-%x"`, &ms)) != "1 <nil>" ||
		ms-mod.UnixMilli() < 0 || ms-mod.UnixMilli() > 999 || ms == mod.UnixMilli() || do(h, "10.0.0.1", "GET", "/backup/config.json", "").Header().Get("Etag") != ch.Get("Etag") {
		t.Errorf("file: %v", ch)
	}
	if r := do(h, "10.0.0.1", "GET", "/backup/config.json", "", "If-None-Match", c.Header().Get("Etag")); r.Code != http.StatusNotModified {
		t.Errorf("its own ETag got %d", r.Code)
	}
}

// Before nginx, the backup traps answer as its autoindex does: the listing
// chunked with no validators and no length on HEAD, the file dated by the
// plan with nginx's ETag of that date, and its pages naming the version its
// Server header names.
func TestBackupTrapsAnswerAsNginx(t *testing.T) {
	const lm = "Mon, 19 Oct 2026 02:29:50 GMT"
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "nginx/1.29.8")
		if r.URL.Path != "/" {
			w.Header().Set("Content-Type", "text/html")
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "<html>404 Not Found</html>")
			return
		}
		w.Header().Set("Content-Type", "text/html")
		w.Header().Set("Last-Modified", "Sat, 28 Nov 2026 22:33:21 GMT")
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Etag", `"692a2341-12"`)
		io.WriteString(w, "<html>index</html>")
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, m := plainSetup(t)
	p.Decoys = append(p.Decoys,
		Decoy{ID: "dir", Path: "/backup", Status: 301, ContentType: "text/html", Headers: map[string]string{"Location": "/backup/"},
			Body: "<html>\r\n<hr><center>nginx</center>\r\n</html>\r\n"},
		Decoy{ID: "list", Path: "/backup/", Page: true, Chunked: true, ContentType: "text/html", Body: "<html>Index of /backup/</html>\r\n"},
		Decoy{ID: "env", Path: "/backup/env.backup", ContentType: "application/octet-stream", Body: "APP_KEY=x\n", Headers: map[string]string{"Last-Modified": lm}})
	srv := httptest.NewServer(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(srv.Close)
	c := srv.Client()
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	get := func(method, path string) (*http.Response, string) {
		req, _ := http.NewRequest(method, srv.URL+path, nil)
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		res.Body.Close()
		return res, string(body)
	}
	for _, method := range []string{"GET", "HEAD"} {
		res, body := get(method, "/backup/")
		chunked := len(res.TransferEncoding) == 1 && res.TransferEncoding[0] == "chunked"
		if res.StatusCode != 200 || res.ContentLength != -1 || chunked != (method == "GET") || (method == "GET") != (body != "") ||
			res.Header.Get("Etag") != "" || res.Header.Get("Last-Modified") != "" || res.Header.Get("Accept-Ranges") != "" {
			t.Errorf("%s listing: %d %d %v %v", method, res.StatusCode, res.ContentLength, res.TransferEncoding, res.Header)
		}
	}
	if res, body := get("GET", "/backup/env.backup"); res.Header.Get("Last-Modified") != lm || res.Header.Get("Etag") != `"6ad5809e-a"` || body != "APP_KEY=x\n" {
		t.Errorf("file: %v %q", res.Header, body)
	}
	if res, body := get("GET", "/backup?x=1"); res.StatusCode != 301 || !strings.Contains(body, "<center>nginx/1.29.8</center>") || res.ContentLength != int64(len(body)) {
		t.Errorf("redirect: %d %v %q", res.StatusCode, res.Header, body)
	}
}

// A time is the time of the answer only where each answer has exactly one
// that is now: not one some zones away, not two, not one in a single answer.
func TestStampedTakesOnlyOneTimeOfEachAnswer(t *testing.T) {
	now := time.Now().UTC()
	at := func(t time.Time, layout string) string { return t.Format(layout) }
	fresh := `{"at":"` + at(now, "2006-01-02T15:04:05Z") + `"}`
	if _, _, _, ok := stamped([]byte(fresh), []byte(fresh)); !ok {
		t.Fatal("the time of the answer is not taken")
	}
	for name, c := range map[string][2]string{
		"a time no zone puts at now": {`{"at":"` + at(now.Add(20*time.Hour), "2006-01-02T15:04:05") + `"}`, `{"at":"` + at(now.Add(20*time.Hour), "2006-01-02T15:04:05") + `"}`},
		"two times that are now":     {`{"a":"` + at(now, time.RFC3339) + `","b":"` + at(now, time.RFC3339) + `"}`, `{"a":"` + at(now, time.RFC3339) + `","b":"` + at(now, time.RFC3339) + `"}`},
		"a time in one answer only":  {fresh, `{"at":"none"}`},
	} {
		if _, _, _, ok := stamped([]byte(c[0]), []byte(c[1])); ok {
			t.Errorf("%s: taken as the time of the answer", name)
		}
	}
}

// learnFrom learns an app whose base page is base and whose nth not-found
// answer is notFound(w, n).
func learnFrom(t *testing.T, notFound func(w http.ResponseWriter, n int), base func(w http.ResponseWriter)) (*Parity, error) {
	t.Helper()
	var n atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			base(w)
			return
		}
		notFound(w, int(n.Add(1)))
	}))
	t.Cleanup(app.Close)
	return Learn(context.Background(), mustURL(t, app.URL), app.Client())
}

// Learn takes from the two not-found answers only what they agree on, and
// a file's headers only from an answer that shows them all.
func TestLearnTakesOnlyWhatBothAnswersAgreeOn(t *testing.T) {
	const lm = "Sat, 28 Nov 2026 22:33:21 GMT"
	page := func(w http.ResponseWriter) { io.WriteString(w, "<html>index</html>") }
	notFound := func(h map[string]string) func(http.ResponseWriter, int) {
		return func(w http.ResponseWriter, n int) {
			for k, v := range h {
				w.Header().Set(k, strings.ReplaceAll(v, "%n", strconv.Itoa(n)))
			}
			w.WriteHeader(http.StatusNotFound)
			io.WriteString(w, "not found")
		}
	}
	if _, err := learnFrom(t, func(w http.ResponseWriter, n int) { w.WriteHeader(404 + 6*(n-1)); io.WriteString(w, "gone") }, page); !errors.Is(err, ErrUnstable) {
		t.Errorf("a 404 and a 410: got %v", err)
	}
	for _, c := range []struct {
		name     string
		notFound map[string]string
		base     func(http.ResponseWriter)
		check    func(*Parity) bool
	}{
		{"Last-Modified of each answer", map[string]string{"Last-Modified": "Sat, 28 Nov 2026 22:33:2%n GMT"}, page,
			func(p *Parity) bool { return p.LastModified == "" }},
		{"size-mtime ETag with no Last-Modified", map[string]string{"Etag": `W/"9-19acb5fa368"`}, page,
			func(p *Parity) bool { return p.ETagStyle == "size-hash" }},
		{"size-mtime ETag of each answer", map[string]string{"Etag": `W/"9-19acb5fa36%n"`, "Last-Modified": lm}, page,
			func(p *Parity) bool { return p.ETagStyle == "size-hash" }},
		{"a file with no Accept-Ranges", map[string]string{"Etag": `"abc"`, "Last-Modified": lm}, page,
			func(p *Parity) bool { return p.files == nil }},
		{"a file whose ETag changes", map[string]string{"Etag": `"abc%n"`, "Last-Modified": lm, "Accept-Ranges": "bytes"}, page,
			func(p *Parity) bool { return p.files == nil }},
		{"a base page with no Accept-Ranges", nil, func(w http.ResponseWriter) { w.Header().Set("Last-Modified", lm); page(w) },
			func(p *Parity) bool { return p.files == nil && p.LastModified == "" }},
	} {
		p, err := learnFrom(t, notFound(c.notFound), c.base)
		if err != nil || !c.check(p) {
			t.Errorf("%s: learned %+v, %v", c.name, p, err)
		}
	}
}

// A blocked client's 404 is the app's, made for its own request: a request
// id and ETag of its own, and no cookie the learned 404 was given.
func TestABlockedClientsAnswerIsNoCopyOfTheLearnedOne(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Request-Id", randomName(24))
		if r.URL.Path == "/" {
			io.WriteString(w, "<html>index</html>")
			return
		}
		body := []byte("Cannot GET " + r.URL.Path)
		w.Header().Set("Set-Cookie", "sid="+randomName(24))
		w.Header().Set("Etag", hashETag(body))
		w.WriteHeader(http.StatusNotFound)
		w.Write(body)
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	p, m := plainSetup(t)
	g := New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par, Block: true, Sleep: func(context.Context, time.Duration) {}})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/x", "", "Authorization", "Bearer "+tok)
	a, b := do(g, "10.0.0.1", "GET", "/nope", ""), do(g, "10.0.0.1", "GET", "/nope", "")
	if a.Body.String() != "Cannot GET /nope" || a.Header().Get("Etag") != hashETag(a.Body.Bytes()) || a.Header().Get("Set-Cookie") != "" ||
		!reRequestID.MatchString(a.Header().Get("X-Request-Id")) || a.Header().Get("X-Request-Id") == b.Header().Get("X-Request-Id") {
		t.Fatalf("got %q %v, then %v", a.Body.String(), a.Header(), b.Header())
	}
}

// Beside a trap, a refusal is the lock's only where the trap has one, 401
// or 403; a busy answer says nothing; and JSON goes out chunked only for a
// trap that is JSON.
func TestLearnPlanReadsEachAnswerBesideATrap(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch dir, _, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/"); dir {
		case "admin":
			http.Error(w, "unauthorized", http.StatusUnauthorized)
		case "api":
			http.Error(w, "forbidden", http.StatusForbidden)
		case "busy":
			w.Header().Set("Retry-After", "30")
			http.Error(w, "slow down", http.StatusTooManyRequests)
		case "data":
			w.Header().Set("X-App", "data")
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			w.(http.Flusher).Flush()
			io.WriteString(w, `{"error":"not found"}`)
		default:
			http.Error(w, "404 page not found", http.StatusNotFound)
		}
	}))
	t.Cleanup(app.Close)
	par := learned(t, app)
	plan := &Plan{Decoys: []Decoy{
		{Path: "/admin/.env", ContentType: "text/plain"},
		{Path: "/api/export", Requires: "API_TOKEN", ContentType: "application/json"},
		{Path: "/busy/.env", ContentType: "text/plain"},
		{Path: "/data/.env", ContentType: "text/plain"},
		{Path: "/data/export", ContentType: "application/json"},
	}}
	learnPlan(t, par, app, plan)
	if b := par.nearTrap("/admin/.env"); b != nil {
		t.Errorf("a 401 beside a trap with no lock is the lock's: %+v", b)
	}
	if b := par.nearTrap("/api/export"); b == nil || !b.refuses {
		t.Errorf("a 403 beside a lock is not the lock's: %+v", b)
	}
	if b := par.nearTrap("/busy/.env"); b != nil {
		t.Errorf("learned a 429: %+v", b)
	}
	if b, j := par.nearTrap("/data/.env"), par.nearTrap("/data/export"); b == nil || b.chunked || j == nil || !j.chunked {
		t.Errorf("chunked: a text trap %+v, a JSON trap %+v", b, j)
	}
}

// ownDate says whether a trap's date is one a client's own copy may have:
// up to 2^20 seconds, some 12 days, before the date it is drawn from.
func ownDate(date, from string) bool {
	d, err := http.ParseTime(date)
	f, err2 := http.ParseTime(from)
	return err == nil && err2 == nil && !d.After(f) && f.Sub(d) < 1<<20*time.Second
}

// etagNamesDate says whether a file's ETag names its size and the date its
// Last-Modified gives, as the file server it copies writes it: nginx's
// "mtime-size", Apache's "size-µs" and serve-static's W/"size-ms".
func etagNamesDate(etag, date string, size int) bool {
	mod, err := http.ParseTime(date)
	var a, b int64
	if n, _ := fmt.Sscanf(etag, `W/"%x-%x"`, &a, &b); err != nil || n == 2 {
		return err == nil && a == int64(size) && b/1000 == mod.Unix()
	}
	if n, _ := fmt.Sscanf(etag, `"%x-%x"`, &a, &b); n == 2 {
		return b == int64(size) && a == mod.Unix() || a == int64(size) && b/1_000_000 == mod.Unix()
	}
	return false
}

// A trap of fake secrets is each client's own copy, and so is its ETag: a
// shared cache in front that asks whether one client's copy is still
// current on another client's behalf gets the second one's file, while each
// client gets a 304 for its own ETag. A date or "*" names any client's
// copy, so neither earns a 304, nor a range. Each validator keeps its file
// server's shape; a trap with no secrets keeps one set for everyone.
func TestNoClientIsToldAnotherClientsCopyIsCurrent(t *testing.T) {
	const lm, dated = "Sat, 28 Nov 2026 22:33:21 GMT", "Fri, 09 Oct 2026 15:39:37 GMT"
	nginx404 := func(w http.ResponseWriter) {
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html>404 Not Found</html>")
	}
	apps := map[string]map[string]string{
		"nginx":        {"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `"692a2341-12"`},
		"apache":       {"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `"12-62ec0a3d58a40"`},
		"go":           {"Last-Modified": lm, "Accept-Ranges": "bytes"},
		"serve-static": {"Last-Modified": lm, "Accept-Ranges": "bytes", "Etag": `W/"12-19acb5fa368"`, "Cache-Control": "public, max-age=0"},
	}
	for app, file := range apps {
		site := fileSite(t, nginx404, file)
		par := learned(t, site)
		p, m := plainSetup(t)
		p.Decoys = append(p.Decoys,
			Decoy{ID: "dated", Path: "/backup/a.env", ContentType: "text/plain", Body: "APP_KEY={{hex APP_KEY}}\n", Headers: map[string]string{"Last-Modified": dated}},
			Decoy{ID: "plain", Path: "/backup/c.txt", ContentType: "text/plain", Body: "no secrets\n", Headers: map[string]string{"Last-Modified": dated}})
		h := New(through(t, site.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
		for path, from := range map[string]string{"/.env": lm, "/backup/a.env": dated} {
			a, b := do(h, "10.0.0.1", "GET", path, ""), do(h, "10.0.0.2", "GET", path, "")
			ah, bh := a.Header(), b.Header()
			mine, date := ah.Get("Etag"), ah.Get("Last-Modified")
			if again := do(h, "10.0.0.1", "GET", path, "").Header(); again.Get("Etag") != mine || again.Get("Last-Modified") != date {
				t.Errorf("%s %s: a client's validators change: %v, then %v", app, path, ah, again)
			}
			if (mine != "") != (file["Etag"] != "") || mine != "" && !etagNamesDate(mine, date, a.Body.Len()) || !ownDate(date, from) || date == from {
				t.Errorf("%s %s: validators %v", app, path, ah)
			}
			if date == bh.Get("Last-Modified") || mine != "" && mine == bh.Get("Etag") {
				t.Errorf("%s %s: two clients share validators: %v and %v", app, path, ah, bh)
			}
			for _, cond := range [][]string{
				{"If-None-Match", mine},
				{"If-None-Match", mine, "If-Modified-Since", date}, // as a cache asks
				{"If-Modified-Since", date},
				{"If-Modified-Since", time.Now().UTC().Format(http.TimeFormat)},
				{"If-None-Match", "*"},
			} {
				if w := do(h, "10.0.0.2", "GET", path, "", cond...); w.Code != http.StatusOK || w.Body.String() != b.Body.String() {
					t.Errorf("%s %s: client B, asking with %q, got %d", app, path, cond, w.Code)
				}
				if w := do(h, "10.0.0.1", "GET", path, "", cond...); (w.Code == http.StatusNotModified) != (cond[0] == "If-None-Match" && cond[1] == mine && mine != "") {
					t.Errorf("%s %s: client A, asking with %q, got %d", app, path, cond, w.Code)
				}
			}
			if w := do(h, "10.0.0.1", "GET", path, "", "If-None-Match", `"x", `+mine); mine != "" && w.Code != http.StatusNotModified {
				t.Errorf("%s %s: client A, naming its own ETag among others, got %d", app, path, w.Code)
			}
			if w := do(h, "10.0.0.2", "GET", path, "", "Range", "bytes=0-3", "If-Range", date); w.Code != http.StatusOK || w.Body.String() != b.Body.String() {
				t.Errorf("%s %s: a range if A's copy is current got %d %q", app, path, w.Code, w.Body)
			}
			if w := do(h, "10.0.0.1", "GET", path, "", "Range", "bytes=0-3", "If-Range", mine); strings.HasPrefix(mine, `"`) && w.Code != http.StatusPartialContent {
				t.Errorf("%s %s: a range if the client's own copy is current got %d", app, path, w.Code)
			}
		}
		// A trap with no secrets is the same file for everyone, and its date is its own validator.
		a, b := do(h, "10.0.0.1", "GET", "/backup/c.txt", "").Header(), do(h, "10.0.0.2", "GET", "/backup/c.txt", "").Header()
		if a.Get("Last-Modified") != dated || a.Get("Etag") != b.Get("Etag") || b.Get("Last-Modified") != dated {
			t.Errorf("%s: a trap with no secrets: %v and %v", app, a, b)
		}
		if w := do(h, "10.0.0.2", "GET", "/backup/c.txt", "", "If-Modified-Since", dated); w.Code != http.StatusNotModified {
			t.Errorf("%s: a trap with no secrets, asked with its date, got %d", app, w.Code)
		}
	}
}

// A listing shows each client its own date of a file of fake secrets, as
// serve-index and nginx's autoindex show it, so the file's date, and with
// it nginx's ETag, can be each client's own however finely the listing
// shows it. A file with no secrets keeps its date for everyone.
func TestAListingShowsEachClientItsOwnCopysDate(t *testing.T) {
	const dated = "Fri, 09 Oct 2026 15:39:37 GMT"
	mod, _ := http.ParseTime(dated)
	files := func(file map[string]string) func(*testing.T) *httptest.Server {
		return func(t *testing.T) *httptest.Server {
			return fileSite(t, func(w http.ResponseWriter) {
				w.Header().Set("Content-Type", "text/html")
				w.WriteHeader(http.StatusNotFound)
				io.WriteString(w, "<html>404 Not Found</html>")
			}, file)
		}
	}
	serveIndex := func(n, date string) string {
		return `<li><a href="/backup/` + n + `" class="" title="` + n + `"><span class="name">` + n + `</span><span class="size">42</span><span class="date">` + date + `</span></a></li>`
	}
	for name, c := range map[string]struct {
		app    func(*testing.T) *httptest.Server
		layout string
		entry  func(name, date string) string
	}{
		"serve-index": {staticApp, "1/2/2006 3:04:05 PM", serveIndex},
		"nginx's autoindex": {files(map[string]string{"Last-Modified": "Sat, 28 Nov 2026 22:33:21 GMT", "Accept-Ranges": "bytes", "Etag": `"692a2341-12"`}), "02-Jan-2006 15:04", func(n, date string) string {
			return `<a href="` + n + `">` + n + `</a>    ` + date + "    42\r\n"
		}},
		// No ETag: the date is all a cache could ask with, and it earns no 304.
		"serve-index before Go's file server": {files(map[string]string{"Last-Modified": "Sat, 28 Nov 2026 22:33:21 GMT", "Accept-Ranges": "bytes"}), "1/2/2006 3:04:05 PM", serveIndex},
	} {
		site := c.app(t)
		par := learned(t, site)
		files := []string{"config.json", "old.json", "notes.txt"}
		listing := ""
		for _, f := range files {
			listing += c.entry(f, mod.Format(c.layout))
		}
		p, m := plainSetup(t)
		p.Decoys = append(p.Decoys,
			Decoy{ID: "listing", Path: "/backup/", Page: true, ContentType: "text/html", Body: listing},
			Decoy{ID: "config", Path: "/backup/config.json", ContentType: "application/json", Body: `{"key":"{{hex KEY}}"}`, Headers: map[string]string{"Last-Modified": dated}},
			Decoy{ID: "old", Path: "/backup/old.json", ContentType: "application/json", Body: `{"key":"{{hex OLD_KEY}}"}`, Headers: map[string]string{"Last-Modified": dated}},
			Decoy{ID: "notes", Path: "/backup/notes.txt", ContentType: "text/plain", Body: "no secrets\n", Headers: map[string]string{"Last-Modified": dated}})
		h := New(through(t, site.URL), Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par})
		shown := map[string]string{}
		for _, client := range []string{"10.0.0.1", "10.0.0.2"} {
			want := ""
			for _, f := range files {
				date, _ := http.ParseTime(do(h, client, "GET", "/backup/"+f, "").Header().Get("Last-Modified"))
				if mine := f != "notes.txt"; mine == date.Equal(mod) {
					t.Errorf("%s: %s is dated %s for %s", name, f, date, client)
				}
				want += c.entry(f, date.Format(c.layout))
			}
			if got := do(h, client, "GET", "/backup/", "").Body.String(); got != want {
				t.Errorf("%s: %s is shown\n%s\nwant\n%s", name, client, got, want)
			}
			shown[client] = want
		}
		if shown["10.0.0.1"] == shown["10.0.0.2"] {
			t.Errorf("%s: two clients are shown the same dates", name)
		}
		a := do(h, "10.0.0.1", "GET", "/backup/config.json", "").Header()
		if b := do(h, "10.0.0.2", "GET", "/backup/config.json", "").Header(); a.Get("Etag") != "" && a.Get("Etag") == b.Get("Etag") {
			t.Errorf("%s: two clients share an ETag: %v and %v", name, a, b)
		}
		asked := []string{"If-None-Match", a.Get("Etag"), "If-Modified-Since", a.Get("Last-Modified")}
		if w := do(h, "10.0.0.2", "GET", "/backup/config.json", "", asked...); w.Code != http.StatusOK {
			t.Errorf("%s: client B, asking as a cache does with A's validators, got %d", name, w.Code)
		}
		if w := do(h, "10.0.0.1", "GET", "/backup/config.json", "", asked...); (w.Code == http.StatusNotModified) != (a.Get("Etag") != "") {
			t.Errorf("%s: client A, asking with its own, got %d", name, w.Code)
		}
	}
}

func TestLearnCapturesTheAppsNotFoundShape(t *testing.T) {
	app := staticApp(t)
	p, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"X-Frame-Options", "Cache-Control", "Accept-Ranges"} {
		if p.Ambient.Get(k) == "" {
			t.Fatalf("%s was not learned: %v", k, p.Ambient)
		}
	}
	for _, k := range []string{"Date", "Etag", "Last-Modified", "Content-Type", "Content-Length", "Set-Cookie"} {
		if _, ok := p.Ambient[k]; ok {
			t.Fatalf("%s belongs to one answer, not to every answer: %v", k, p.Ambient)
		}
	}
	if p.LastModified != "Sat, 28 Nov 2026 22:33:21 GMT" || p.ETagStyle != "size-mtime" || p.NotFoundStatus != 200 {
		t.Fatalf("got %+v", p)
	}
}

// A not-found page that repeats the request is copied with the request put
// back in, and a blocked client gets exactly what the app would have sent.
func TestLearnCopiesANotFoundPageThatRepeatsTheRequest(t *testing.T) {
	app := expressApp(t)
	p, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
	if err != nil {
		t.Fatal(err)
	}
	if p.Ambient.Get("X-Powered-By") != "Express" || p.Ambient.Get("Content-Security-Policy") != "" {
		t.Fatalf("only headers the base page carries too are the app's own, got %v", p.Ambient)
	}
	g, _, _, m := setupWith(t, func(c *Config) {
		blocking(c)
		c.Parity = p
	})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	got := do(g, "10.0.0.1", "POST", "/api/it's&me?q=<x>&y='1'", "{}", "Authorization", "Bearer "+tok)
	res, err := app.Client().Post(app.URL+"/api/it's&me?q=<x>&y='1'", "application/json", strings.NewReader("{}"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if got.Code != res.StatusCode || got.Body.String() != string(want) {
		t.Fatalf("blocked answer %d %q, the app's own %d %q", got.Code, got.Body, res.StatusCode, want)
	}
}

// NestJS and Fastify repeat the whole URL, query and all, in a JSON 404,
// Fastify with a colon after the method: a blocked client gets what the app
// would have sent, whatever the method and query.
func TestLearnCopiesANotFoundAnswerThatRepeatsTheURL(t *testing.T) {
	for name, message := range map[string]func(r *http.Request) string{
		"nest":    func(r *http.Request) string { return "Cannot " + r.Method + " " + r.URL.RequestURI() },
		"fastify": func(r *http.Request) string { return "Route " + r.Method + ":" + r.URL.RequestURI() + " not found" },
	} {
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusNotFound)
			e := json.NewEncoder(w)
			e.SetEscapeHTML(false) // as JSON.stringify
			e.Encode(map[string]any{"message": message(r), "error": "Not Found", "statusCode": 404})
		}))
		t.Cleanup(app.Close)
		p, err := Learn(context.Background(), mustURL(t, app.URL), app.Client())
		if err != nil {
			t.Fatal(name, err)
		}
		g, _, _, m := setupWith(t, func(c *Config) {
			blocking(c)
			c.Parity = p
		})
		tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
		for _, target := range []string{"/api/login", `/api/login?next="/home"&a=<b>`} {
			got := do(g, "10.0.0.1", "POST", target, "{}", "Authorization", "Bearer "+tok)
			res, err := app.Client().Post(app.URL+target, "application/json", strings.NewReader("{}"))
			if err != nil {
				t.Fatal(err)
			}
			want, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if got.Code != res.StatusCode || got.Body.String() != string(want) {
				t.Errorf("%s: blocked answer %d %q, the app's own %d %q", name, got.Code, got.Body, res.StatusCode, want)
			}
		}
	}
}

// tomcatPage answers as a standalone Tomcat's file servlet and error page:
// the message names the path with each slash written &#47;.
func tomcatPage(w http.ResponseWriter, r *http.Request) {
	esc := strings.NewReplacer("<", "&lt;", ">", "&gt;", "'", "&#39;", "&", "&amp;", `"`, "&quot;", "/", "&#47;") // Tomcat's Escape.htmlElementContent
	w.Header().Set("Content-Type", "text/html;charset=utf-8")
	w.Header().Set("Content-Language", "en")
	w.WriteHeader(http.StatusNotFound)
	io.WriteString(w, `<!doctype html><html lang="en"><head><title>HTTP Status 404 – Not Found</title></head><body><h1>HTTP Status 404 – Not Found</h1><hr class="line" /><p><b>Type</b> Status Report</p><p><b>Message</b> The requested resource [`+esc.Replace(r.URL.EscapedPath())+`] is not available</p><p><b>Description</b> The origin server did not find a current representation for the target resource or is not willing to disclose that one exists.</p><hr class="line" /><h3>Apache Tomcat/10.1.34</h3></body></html>`)
}

// A Tomcat error page is copied with the path put back in as Tomcat writes
// it, and a blocked client gets exactly what the app would have sent.
func TestLearnCopiesTomcatsErrorPage(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(tomcatPage))
	t.Cleanup(app.Close)
	p, err := Learn(context.Background(), mustURL(t, app.URL+"/shop"), app.Client())
	if err != nil {
		t.Fatal(err)
	}
	g, _, _, m := setupWith(t, func(c *Config) {
		blocking(c)
		c.Parity = p
	})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	got := do(g, "10.0.0.1", "GET", "/api/it's&me", "", "Authorization", "Bearer "+tok)
	res, err := app.Client().Get(app.URL + "/shop/api/it's&me")
	if err != nil {
		t.Fatal(err)
	}
	want, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if got.Code != res.StatusCode || got.Body.String() != string(want) {
		t.Fatalf("blocked answer %d %q, the app's own %d %q", got.Code, got.Body, res.StatusCode, want)
	}
}

func TestLearnRefusesANotFoundPageThatChanges(t *testing.T) {
	n := 0
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n++
		w.WriteHeader(404)
		fmt.Fprintf(w, "request %d", n)
	}))
	defer app.Close()
	if _, err := Learn(context.Background(), mustURL(t, app.URL), app.Client()); !errors.Is(err, ErrUnstable) {
		t.Fatalf("got %v, want ErrUnstable", err)
	}
}

func TestLearnFailsWhenTheAppIsDown(t *testing.T) {
	app := staticApp(t)
	u := mustURL(t, app.URL)
	app.Close()
	if _, err := Learn(context.Background(), u, http.DefaultClient); err == nil || errors.Is(err, ErrUnstable) {
		t.Fatalf("got %v, want a connection error", err)
	}
}

func TestLearnDoesNotCopyAServerError(t *testing.T) {
	for _, code := range []int{http.StatusServiceUnavailable, http.StatusTooManyRequests} { // not ready, or a rate limit
		app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Server", "gateway")
			http.Error(w, "try later", code)
		}))
		if _, err := Learn(context.Background(), mustURL(t, app.URL), app.Client()); err == nil || errors.Is(err, ErrUnstable) {
			t.Errorf("%d: got %v, want an error worth retrying", code, err)
		}
		app.Close()
	}
}
