package guard

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// squeezingApp is an app that compresses as told. Its base page is HTML of
// 1.4 KB, its not-found answer HTML of 150 bytes, its robots.txt text of
// 60 bytes; every other path is not found.
type squeezingApp struct {
	types         []string // the media types it compresses
	min           int      // from this size on
	length        bool     // compressed with a Content-Length, where nginx and compression() send chunked
	weakens       bool     // a strong ETag goes out weak, and Accept-Ranges is dropped, as nginx's gzip does
	os            byte     // the system its gzip header names
	noRobots      bool
	headToo       bool      // a HEAD's answer says it is compressed, as nginx's does; compression() leaves a HEAD alone
	fullSame      bool      // its 304 keeps Vary, which nginx's and compression()'s leave out
	fast          bool      // it compresses at the fastest setting, which the gzip header says
	best          bool      // or at the slowest
	noLength      bool      // its plain answers have no Content-Length either: sent chunked
	varyOnly      bool      // it writes Vary on its compressed answers alone
	suffix        bool      // a compressed answer's ETag ends in -gzip, in its quotes, as Caddy's encode and Apache's mod_deflate write it
	takesSuffixed bool      // and a request for gzip that names that ETag gets the file's 304, as from Caddy; Apache sends the file
	caddyTag      bool      // its ETag is Caddy's: the mtime in nanoseconds and the size, in base 36
	sized         bool      // it writes Vary on the answers of a type and size it compresses, asked for gzip or not, and on no other: nginx's gzip_vary
	parts         bool      // asked for a part, it sends the part, plain, also to a client that takes gzip: Caddy's way, where nginx's gzip sends the whole file
	bare          bool      // and that part has no Accept-Ranges, as nginx's has none
	noVia         bool      // a request with a Via header gets nothing compressed: nginx's gzip_proxied off
	mark          uint32    // the time its gzip header names: zero with most, a fixed mark with Caddy's compressor
	ticking       bool      // or another with every answer, as a clock's
	cors          bool      // Vary names Origin too, and its 304 keeps that and drops Accept-Encoding, as cors() with compression() does
	dropsTag      bool      // a compressed answer has no ETag
	always        bool      // it compresses whatever the request says
	failing       bool      // a request for gzip gets an error, compressed
	broken        bool      // every answer is an error
	pad           int       // every body is this much longer
	picks         string    // the codings besides gzip it sends a client that offers one, the first it offers of these: "br" as compression() 1.8, "zstd" as Caddy's bare encode
	oddEnding     bool      // what it writes at the end of their ETag is no coding's name
	picksElse     bool      // a client that offers one gets a not-found answer
	brWindow      int       // the window its Brotli names, as its log: 22 from Node's encoder
	zstdLike      zstdFrame // the header of its zstd frames: Caddy's stream with a window, no size and a checksum
	noBaseTag     bool      // its base page has no ETag, its other files do
	plainErrors   bool      // its error pages go out plain whatever their size: Apache's
	softMissing   bool      // a path it does not have gets its not-found page with 200
}

// picked is the coding besides gzip the app sends r, if any.
func (a squeezingApp) picked(r *http.Request) string {
	for _, c := range strings.Fields(a.picks) {
		if strings.Contains(r.Header.Get("Accept-Encoding"), c) {
			return c
		}
	}
	return ""
}

// ticks counts the answers of an app whose gzip header names the time.
var ticks atomic.Uint32

func (a squeezingApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	status, kind, body := http.StatusNotFound, "text/html; charset=utf-8", "<html><head><title>404 Not Found</title></head><body><center><h1>404 Not Found</h1></center><hr><center>shop</center></body></html>\n"
	switch {
	case r.URL.Path == "/":
		status, body = http.StatusOK, "<html>"+strings.Repeat("<p>catalog</p>", 100)+"</html>"
	case r.URL.Path == "/robots.txt" && !a.noRobots:
		status, kind, body = http.StatusOK, "text/plain; charset=utf-8", "User-agent: *\nDisallow: /cart\nDisallow: /checkout\nAllow: /\n\n"
	case strings.HasPrefix(r.URL.Path, "/sized/"):
		n, _ := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/sized/"))
		status, body = http.StatusOK, strings.Repeat("y", n)
	}
	if a.softMissing && status == http.StatusNotFound {
		status = http.StatusOK
	}
	body += strings.Repeat(" ", a.pad)
	asksGzip := strings.Contains(r.Header.Get("Accept-Encoding"), "gzip")
	if a.broken || a.failing && asksGzip {
		status = http.StatusServiceUnavailable
	}
	vary := "Accept-Encoding"
	if a.cors {
		vary = "Origin, Accept-Encoding"
	}
	h := w.Header()
	h.Set("Content-Type", kind)
	if !a.varyOnly && !a.sized {
		h.Set("Vary", vary)
	}
	if status == http.StatusOK {
		h.Set("Etag", fmt.Sprintf(`"%x-%x"`, 0x6761a2b0, len(body)))
		if a.noBaseTag && r.URL.Path == "/" {
			h.Del("Etag")
		} else if a.caddyTag {
			h.Set("Etag", `"`+strconv.FormatInt(int64(0x6761a2b0)*1e9+123456789, 36)+"-"+strconv.FormatInt(int64(len(body)), 36)+`"`)
		}
		h.Set("Last-Modified", "Tue, 17 Dec 2024 16:00:48 GMT")
		h.Set("Accept-Ranges", "bytes")
		tag := strings.TrimPrefix(r.Header.Get("If-None-Match"), "W/")
		if a.takesSuffixed && asksGzip {
			tag = strings.Replace(tag, `-gzip"`, `"`, 1)
			if coding := a.picked(r); coding != "" {
				tag = strings.Replace(tag, `-`+coding+`"`, `"`, 1)
			}
		}
		if tag != "" && tag == h.Get("Etag") {
			h.Del("Content-Type")
			if a.cors {
				h.Set("Vary", "Origin")
			} else if !a.fullSame {
				h.Del("Vary")
			}
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if a.parts && r.Header.Get("Range") == "bytes=0-0,2-2" {
			// Two parts in one answer, as a file server sends them.
			two := fmt.Sprintf("--edge\r\nContent-Type: %s\r\nContent-Range: bytes 0-0/%d\r\n\r\n%s\r\n--edge\r\nContent-Type: %s\r\nContent-Range: bytes 2-2/%d\r\n\r\n%s\r\n--edge--\r\n", kind, len(body), body[:1], kind, len(body), body[2:3])
			h.Set("Content-Type", "multipart/byteranges; boundary=edge")
			h.Set("Content-Length", strconv.Itoa(len(two)))
			if a.bare {
				h.Del("Accept-Ranges")
			}
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, two)
			return
		}
		if a.parts && r.Header.Get("Range") == "bytes=0-0" {
			h.Set("Content-Range", fmt.Sprintf("bytes 0-0/%d", len(body)))
			h.Set("Content-Length", "1")
			if a.bare {
				h.Del("Accept-Ranges")
			}
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, body[:1])
			return
		}
	}
	packs := false
	for _, t := range a.types {
		packs = packs || strings.HasPrefix(kind, t)
	}
	if a.sized && packs && len(body) >= a.min && status != http.StatusServiceUnavailable {
		h.Set("Vary", vary)
	}
	if a.always {
		asksGzip = true
	}
	if !packs || len(body) < a.min || !asksGzip || a.plainErrors && status != http.StatusOK || r.Method == http.MethodHead && !a.headToo || a.noVia && r.Header.Get("Via") != "" {
		if !a.noLength {
			h.Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(status)
		if a.noLength {
			w.(http.Flusher).Flush()
		}
		io.WriteString(w, body)
		return
	}
	if coding := a.picked(r); coding != "" {
		packed := storedBrotli([]byte(body), a.brWindow)
		if coding == "zstd" {
			packed = storedZstd([]byte(body), a.zstdLike)
		}
		h.Set("Content-Encoding", coding)
		h.Set("Vary", vary)
		if tag := h.Get("Etag"); a.suffix && tag != "" {
			end := "-" + coding
			if a.oddEnding {
				end = "+" + coding
			}
			h.Set("Etag", strings.TrimSuffix(tag, `"`)+end+`"`)
		}
		if a.picksElse {
			status = http.StatusNotFound
		}
		w.WriteHeader(status)
		w.(http.Flusher).Flush()
		w.Write(packed)
		return
	}
	var packed bytes.Buffer
	level := gzip.DefaultCompression
	if a.fast {
		level = gzip.BestSpeed
	} else if a.best {
		level = gzip.BestCompression
	}
	zw, _ := gzip.NewWriterLevel(&packed, level)
	zw.OS = a.os
	if a.ticking {
		zw.ModTime = time.Unix(int64(1700000000+ticks.Add(1)), 0)
	} else if a.mark != 0 {
		zw.ModTime = time.Unix(int64(a.mark), 0)
	}
	io.WriteString(zw, body)
	zw.Close()
	h.Set("Content-Encoding", "gzip")
	h.Set("Vary", vary)
	if tag := h.Get("Etag"); a.suffix && tag != "" {
		h.Set("Etag", strings.TrimSuffix(tag, `"`)+`-gzip"`)
	}
	if a.dropsTag {
		h.Del("Etag")
	}
	if a.weakens && h.Get("Etag") != "" {
		h.Set("Etag", "W/"+h.Get("Etag"))
		h.Del("Accept-Ranges")
	}
	if a.length {
		h.Set("Content-Length", strconv.Itoa(packed.Len()))
	}
	w.WriteHeader(status)
	if !a.length {
		w.(http.Flusher).Flush()
	}
	w.Write(packed.Bytes())
}

const squeezePlan = `{
  "robots_disallow": ["/backup/"],
  "decoys": [
    {"id": "env", "path": "/.env", "content_type": "text/plain; charset=utf-8",
     "body": "NODE_ENV=production\nADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}\nAWS_ACCESS_KEY_ID={{aws AWS_KEY}}\n"},
    {"id": "listing", "path": "/backup/", "content_type": "text/html; charset=utf-8", "page": true,
     "body": "<html><head><title>Index of /backup/</title></head><body><h1>Index of /backup/</h1><hr><pre><a href=\"../\">../</a>\n<a href=\"db-{{hex DUMP}}.sql\">db.sql</a>   17-Dec-2024 16:00   48213\n</pre><hr></body></html>\n"},
    {"id": "old", "path": "/old/admin.html", "content_type": "text/html; charset=utf-8",
     "body": "<html><head><title>Admin</title></head><body><form method=\"post\" action=\"/old/login\"><input name=\"user\"><input name=\"token\" value=\"{{hex OLD_ADMIN}}\"><button>Sign in</button></form><p>Moved to the new console in 2023.</p></body></html>\n"},
    {"id": "short", "path": "/backup/x", "content_type": "text/html; charset=utf-8", "page": true, "body": "<p>{{hex X}}</p>"},
    {"id": "api", "path": "/api/internal/export", "content_type": "application/json",
     "requires": "ADMIN_API_TOKEN", "locked_body": "{\"error\":\"unauthorized\"}",
     "body": "{\"status\":\"ok\",\"next\":\"{{hex EXPORT_CURSOR}}\"}"},
    {"id": "dump", "path": "/backup/db.sql.gz", "content_type": "application/gzip", "gzip": true, "body": "-- dump {{hex DUMPED}}\n"}
  ]
}`

// squeezed is a guard in front of app, which it has learned, as a server.
func squeezedFront(t *testing.T, app http.Handler, edit func(*Config)) (front *httptest.Server, par *Parity) {
	t.Helper()
	return squeezedFrontOf(t, app, edit, squeezePlan)
}

// squeezedFrontOf is squeezedFront with a plan of its own.
func squeezedFrontOf(t *testing.T, app http.Handler, edit func(*Config), plan string) (front *httptest.Server, par *Parity) {
	t.Helper()
	up := httptest.NewServer(app)
	t.Cleanup(up.Close)
	p, err := ParsePlan([]byte(plan))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	// As serve's own client asks: with no compression of its asking.
	asks := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	par, err = Learn(context.Background(), mustURL(t, up.URL), asks)
	if err != nil {
		t.Fatal(err)
	}
	if err := par.LearnPlan(context.Background(), mustURL(t, up.URL), asks, p); err != nil {
		t.Fatal(err)
	}
	c := Config{Plan: p, Minter: m, Alerts: io.Discard, Parity: par}
	if edit != nil {
		edit(&c)
	}
	g := New(proxy.Forward(mustURL(t, up.URL)), c)
	// A test that needs a second client names it in X-Test-Client.
	front = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if from := r.Header.Get("X-Test-Client"); from != "" {
			r.RemoteAddr = from + ":40000"
			r.Header.Del("X-Test-Client")
		}
		g.ServeHTTP(w, r)
	}))
	t.Cleanup(front.Close)
	return front, par
}

// fetched is an answer as it was sent: Go's client is told not to ask for
// gzip itself, nor to take it off.
type fetched struct {
	*http.Response
	raw []byte
}

func (f fetched) text(t *testing.T) string {
	t.Helper()
	if f.Header.Get("Content-Encoding") != "gzip" {
		return string(f.raw)
	}
	zr, err := gzip.NewReader(bytes.NewReader(f.raw))
	if err != nil {
		t.Fatalf("no gzip under Content-Encoding: gzip: %v", err)
	}
	b, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func fetchAs(t *testing.T, method, url string, hdr ...string) fetched {
	t.Helper()
	req, err := http.NewRequest(method, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return fetched{res, raw}
}

// A trap of a type and size the app compresses comes compressed to a
// client that takes gzip, with what compression does to the app's own
// headers, and plain to one that does not. One of a type the app was not
// seen to compress, or shorter than what it compressed, stays plain.
func TestATrapIsCompressedAsTheAppCompressesItsOwn(t *testing.T) {
	front, _ := squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, weakens: true, os: 3}, nil)
	own := fetchAs(t, "GET", front.URL+"/", "Accept-Encoding", "gzip, deflate, br")
	if own.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("the app's own page is not compressed: %v", own.Header)
	}

	trap := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip, deflate, br")
	if trap.StatusCode != 200 || trap.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("the trap page: %d %v", trap.StatusCode, trap.Header)
	}
	if body := trap.text(t); !strings.Contains(body, "Index of /backup/") || !regexp.MustCompile(`db-[0-9a-f]{8,}\.sql`).MatchString(body) {
		t.Errorf("the trap's body, inflated: %q", body)
	}
	// As the app's compressed page: chunked, with its Vary, and its gzip
	// header's two bytes that name the compressor.
	if trap.ContentLength != -1 || trap.Header.Get("Content-Length") != "" {
		t.Errorf("a compressed trap with a length (%d), where the app's has none", trap.ContentLength)
	}
	if got, want := trap.Header.Get("Vary"), own.Header.Get("Vary"); got != want {
		t.Errorf("Vary %q, the app's %q", got, want)
	}
	if !bytes.Equal(trap.raw[:4], own.raw[:4]) || trap.raw[8] != own.raw[8] || trap.raw[9] != own.raw[9] || trap.raw[9] != 3 {
		t.Errorf("gzip header % x, the app's % x", trap.raw[:10], own.raw[:10])
	}

	for name, hdr := range map[string][]string{
		"no Accept-Encoding": nil,
		"identity":           {"Accept-Encoding", "identity"},
		"gzip refused":       {"Accept-Encoding", "gzip;q=0, br"},
		"another coding":     {"Accept-Encoding", "br, zstd"},
	} {
		plain := fetchAs(t, "GET", front.URL+"/backup/", hdr...)
		if plain.Header.Get("Content-Encoding") != "" || !strings.Contains(string(plain.raw), "Index of /backup/") || plain.ContentLength != int64(len(plain.raw)) {
			t.Errorf("%s: %v, %d bytes with length %d", name, plain.Header, len(plain.raw), plain.ContentLength)
		}
	}
	// Other ways to write the header that do take gzip.
	for _, v := range []string{"gzip", "GZIP", "br;q=1.0, gzip;q=0.8", "deflate,gzip ; q=0.001"} {
		if a := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", v); a.Header.Get("Content-Encoding") != "gzip" {
			t.Errorf("Accept-Encoding %q: not compressed", v)
		}
	}

	for name, path := range map[string]string{
		"a type the app was not seen to compress": "/.env",
		"shorter than what it compressed":         "/backup/x",
	} {
		a := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", "gzip")
		if a.StatusCode != 200 || a.Header.Get("Content-Encoding") != "" || a.ContentLength != int64(len(a.raw)) {
			t.Errorf("%s: %d %v", name, a.StatusCode, a.Header)
		}
	}
	// A file that is gzip itself is sent as the file it is.
	dump := fetchAs(t, "GET", front.URL+"/backup/db.sql.gz", "Accept-Encoding", "gzip")
	if dump.Header.Get("Content-Encoding") != "" || len(dump.raw) < 2 || dump.raw[0] != 0x1f || dump.raw[1] != 0x8b {
		t.Errorf("the gzip file: %v % x", dump.Header, dump.raw[:min(len(dump.raw), 4)])
	}
}

// A HEAD gets the headers its GET would have, and no body, where the
// app's own HEAD does: nginx's. Express's compression() leaves a HEAD's
// answer as the plain one, and so does the trap there.
func TestAHeadOfACompressedTrapHasItsHeaders(t *testing.T) {
	front, _ := squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, os: 3}, nil)
	own := fetchAs(t, "HEAD", front.URL+"/", "Accept-Encoding", "gzip")
	trapHead := fetchAs(t, "HEAD", front.URL+"/backup/", "Accept-Encoding", "gzip")
	trapGet := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip")
	if own.Header.Get("Content-Encoding") != "" || trapHead.Header.Get("Content-Encoding") != "" || trapHead.Header.Get("Content-Length") == "" || trapGet.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("where the app leaves a HEAD plain: its own %v, the trap's HEAD %v, the trap's GET %v", own.Header, trapHead.Header, trapGet.Header)
	}
	if trapHead.Header.Get("Content-Length") != strconv.Itoa(len(trapGet.text(t))) {
		t.Errorf("the plain HEAD's length %s, the body's %d", trapHead.Header.Get("Content-Length"), len(trapGet.text(t)))
	}

	front, _ = squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, os: 3, headToo: true}, nil)
	get := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip")
	head := fetchAs(t, "HEAD", front.URL+"/backup/", "Accept-Encoding", "gzip")
	if head.StatusCode != 200 || len(head.raw) != 0 {
		t.Fatalf("HEAD: %d, %d bytes", head.StatusCode, len(head.raw))
	}
	for _, k := range []string{"Content-Encoding", "Vary", "Content-Type", "Content-Length"} {
		if head.Header.Get(k) != get.Header.Get(k) {
			t.Errorf("%s: HEAD %q, GET %q", k, head.Header.Get(k), get.Header.Get(k))
		}
	}
	if get.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("the GET is not compressed: %v", get.Header)
	}
	// A trap that is sent chunked, as the listing nginx builds, has no
	// Content-Length to say its size to a HEAD: it is compressed all the same.
	front, _ = squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, os: 3, headToo: true}, func(c *Config) {
		for i := range c.Plan.Decoys {
			if c.Plan.Decoys[i].ID == "listing" {
				c.Plan.Decoys[i].Chunked = true
			}
		}
	})
	get = fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip")
	head = fetchAs(t, "HEAD", front.URL+"/backup/", "Accept-Encoding", "gzip")
	if get.Header.Get("Content-Encoding") != "gzip" || head.Header.Get("Content-Encoding") != "gzip" || head.Header.Get("Content-Length") != "" || len(head.raw) != 0 {
		t.Errorf("a chunked trap: GET %v, HEAD %v", get.Header, head.Header)
	}
	// And its HEAD without gzip is as it was: no length, and nothing held.
	if plain := fetchAs(t, "HEAD", front.URL+"/backup/"); plain.Header.Get("Content-Encoding") != "" || plain.Header.Get("Content-Length") != "" {
		t.Errorf("a chunked trap's plain HEAD: %v", plain.Header)
	}
}

// What compression does to a file's headers at the app is done to a file
// trap's: nginx sends a strong ETag weak and takes Accept-Ranges off. A
// request for a part of the file is answered plain, as before.
func TestACompressedFileTrapHasTheHeadersOfACompressedFile(t *testing.T) {
	app := squeezingApp{types: []string{"text/plain", "text/html"}, min: 20, weakens: true, os: 3}
	front, _ := squeezedFront(t, app, nil)
	plain := fetchAs(t, "GET", front.URL+"/.env")
	if plain.Header.Get("Etag") == "" || strings.HasPrefix(plain.Header.Get("Etag"), "W/") || plain.Header.Get("Accept-Ranges") != "bytes" {
		t.Fatalf("the trap as a file of the app's: %v", plain.Header)
	}
	packed := fetchAs(t, "GET", front.URL+"/.env", "Accept-Encoding", "gzip")
	if packed.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("not compressed: %v", packed.Header)
	}
	if got, want := packed.Header.Get("Etag"), "W/"+plain.Header.Get("Etag"); got != want {
		t.Errorf("ETag %q, want the plain one weak: %q", got, want)
	}
	if packed.Header.Get("Accept-Ranges") != "" {
		t.Errorf("Accept-Ranges %q on a compressed file", packed.Header.Get("Accept-Ranges"))
	}
	if packed.text(t) != string(plain.raw) {
		t.Errorf("inflated %q, plain %q", packed.text(t), plain.raw)
	}
	// A part of the file: nginx's gzip sends the whole file compressed
	// whatever part was asked for, and so does the trap. Without gzip the
	// part is sent, as before.
	part := fetchAs(t, "GET", front.URL+"/.env", "Accept-Encoding", "gzip", "Range", "bytes=0-7")
	if part.StatusCode != 200 || part.Header.Get("Content-Encoding") != "gzip" || part.Header.Get("Content-Range") != "" || part.text(t) != string(plain.raw) {
		t.Errorf("a part, with gzip: %d %v", part.StatusCode, part.Header)
	}
	part = fetchAs(t, "GET", front.URL+"/.env", "Range", "bytes=0-7")
	if part.StatusCode != 206 || part.Header.Get("Content-Encoding") != "" || string(part.raw) != string(plain.raw[:8]) {
		t.Errorf("a part, without: %d %v %q", part.StatusCode, part.Header, part.raw)
	}
	// And a copy the client has is still a copy it has.
	if same := fetchAs(t, "GET", front.URL+"/.env", "Accept-Encoding", "gzip", "If-None-Match", packed.Header.Get("Etag")); same.StatusCode != 304 || len(same.raw) != 0 {
		t.Errorf("If-None-Match with the compressed copy's ETag: %d", same.StatusCode)
	}
	// The lock's refusal is no answer nginx compresses.
	locked := fetchAs(t, "GET", front.URL+"/api/internal/export", "Accept-Encoding", "gzip")
	if locked.StatusCode != 401 || locked.Header.Get("Content-Encoding") != "" {
		t.Errorf("the refusal: %d %v", locked.StatusCode, locked.Header)
	}
}

// An app that compresses with a length gets a trap with the length of its
// compressed body.
func TestACompressedTrapHasALengthWhereTheAppsHasOne(t *testing.T) {
	front, _ := squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, length: true, os: 11}, nil)
	trap := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip")
	if trap.Header.Get("Content-Encoding") != "gzip" || trap.Header.Get("Content-Length") != strconv.Itoa(len(trap.raw)) || len(trap.TransferEncoding) != 0 {
		t.Errorf("%v, %d bytes, transfer %v", trap.Header, len(trap.raw), trap.TransferEncoding)
	}
	if trap.raw[9] != 11 { // the system this app's gzip names
		t.Errorf("gzip header % x", trap.raw[:10])
	}
}

// robots.txt, which serve asks the app for plain to add to it, goes out
// compressed again where the app compresses it; and a blocked client's
// not-found answer, which serve writes itself, as the app's own does.
func TestRobotsAndTheBlockedAnswerAreCompressedAsTheApps(t *testing.T) {
	app := squeezingApp{types: []string{"text/plain", "text/html"}, min: 20, os: 3}
	front, _ := squeezedFront(t, app, func(c *Config) { c.Block = true; c.BlockSuspects = true })
	robots := fetchAs(t, "GET", front.URL+"/robots.txt", "Accept-Encoding", "gzip")
	if robots.Header.Get("Content-Encoding") != "gzip" || !strings.Contains(robots.text(t), "Disallow: /cart") || !strings.Contains(robots.text(t), "Disallow: /backup/") {
		t.Errorf("robots.txt: %v %q", robots.Header, robots.text(t))
	}
	if plain := fetchAs(t, "GET", front.URL+"/robots.txt"); plain.Header.Get("Content-Encoding") != "" || !strings.Contains(string(plain.raw), "Disallow: /backup/") {
		t.Errorf("robots.txt for a client that takes no gzip: %v", plain.Header)
	}

	missing := fetchAs(t, "GET", front.URL+"/nothing-here", "Accept-Encoding", "gzip") // the app's own, before any signal
	if missing.StatusCode != 404 || missing.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("the app's not-found answer: %d %v", missing.StatusCode, missing.Header)
	}
	fetchAs(t, "GET", front.URL+"/.env") // a trap read: a suspect, and blocked
	blocked := fetchAs(t, "GET", front.URL+"/nothing-here", "Accept-Encoding", "gzip")
	if blocked.StatusCode != 404 || blocked.Header.Get("Content-Encoding") != "gzip" || blocked.text(t) != missing.text(t) {
		t.Errorf("the blocked client's answer: %d %v %q, the app's %q", blocked.StatusCode, blocked.Header, blocked.text(t), missing.text(t))
	}
	if blocked.ContentLength != missing.ContentLength || blocked.Header.Get("Vary") != missing.Header.Get("Vary") {
		t.Errorf("length %d and Vary %q, the app's %d and %q", blocked.ContentLength, blocked.Header.Get("Vary"), missing.ContentLength, missing.Header.Get("Vary"))
	}
	if plain := fetchAs(t, "GET", front.URL+"/nothing-here"); plain.Header.Get("Content-Encoding") != "" || string(plain.raw) != missing.text(t) {
		t.Errorf("the blocked client's answer without gzip: %v", plain.Header)
	}
}

// Where the app compresses nothing, nothing of serve's own is compressed,
// whatever the client asks for, and no answer is held back.
func TestNothingIsCompressedWhereTheAppCompressesNothing(t *testing.T) {
	front, par := squeezedFront(t, squeezingApp{}, nil)
	if len(par.Compresses()) != 0 {
		t.Fatalf("learned %v of an app that compresses nothing", par.Compresses())
	}
	for _, path := range []string{"/backup/", "/.env", "/robots.txt"} {
		a := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", "gzip, deflate, br")
		if a.StatusCode != 200 || a.Header.Get("Content-Encoding") != "" || a.ContentLength != int64(len(a.raw)) {
			t.Errorf("%s: %d %v", path, a.StatusCode, a.Header)
		}
	}
	w, sent := par.squeezing(httptest.NewRecorder(), httptest.NewRequest("GET", "/", nil))
	if _, held := w.(*squeezer); held {
		t.Error("an answer is held back where nothing can come of it")
	}
	sent()
}

// What is learned: per type, from the smallest answer that came compressed.
func TestLearnsFromWhatSizeTheAppCompresses(t *testing.T) {
	_, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 100, os: 3}, nil)
	html := par.squeeze["text/html"]
	if html == nil || html.from != 132 || html.chunked || !html.noLength || html.os != 3 {
		t.Errorf("text/html: %+v", html) // the not-found page, 132 bytes, is the smallest that came compressed
	}
	if par.squeeze["text/plain"] != nil {
		t.Errorf("text/plain, of which only 60 bytes were seen, under what the app compresses: %+v", par.squeeze["text/plain"])
	}
}

// The app's 304 leaves Vary out, as nginx's and compression()'s do: so
// does a trap's, and robots.txt's, with gzip asked for and without. Where
// the app's 304 keeps it, so does the trap's.
func TestANotModifiedTrapLeavesOutWhatTheAppsLeavesOut(t *testing.T) {
	for _, full := range []bool{false, true} {
		front, _ := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, weakens: true, os: 3, headToo: true, fullSame: full}, nil)
		for _, path := range []string{"/", "/.env", "/robots.txt"} {
			for _, coding := range []string{"identity", "gzip"} {
				first := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", coding)
				if first.StatusCode != 200 || first.Header.Get("Vary") == "" || first.Header.Get("Etag") == "" {
					t.Fatalf("%s, %s: %d %v", path, coding, first.StatusCode, first.Header)
				}
				same := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", coding, "If-None-Match", first.Header.Get("Etag"))
				if same.StatusCode != 304 || len(same.raw) != 0 {
					t.Fatalf("%s, %s: asked again with its ETag, %d", path, coding, same.StatusCode)
				}
				if got := same.Header.Get("Vary") != ""; got != full {
					t.Errorf("the app's 304 has Vary: %v; %s with %s: %v", full, path, coding, same.Header)
				}
			}
		}
	}
}

// Which requests take gzip: those nginx's gzip would answer compressed,
// the strictest reader of the servers the traps were compared with. Where
// servers differ, the trap is plain, as every trap was before.
func TestTakesGzipReadsAcceptEncoding(t *testing.T) {
	for value, want := range map[string]bool{
		"gzip": true, "GZIP": true, "gzip, deflate, br, zstd": true, "br;q=1.0, gzip;q=0.8": true, "deflate,gzip": true, " gzip ; q=0.001": true,
		"gzip;q=1": true, "gzip;q=1.000": true, "gzip;Q=0.5": true, "gzip;q=1.": true, "gzip; q=0.5 ": true,
		"": false, "identity": false, "br, zstd": false, "gzip;q=0": false, "gzip; q=0.0": false, "deflate, gzip;Q=0": false, "gzipped": false, "*": false,
		"x-gzip": false, "gzip;q=1.5": false, "gzip;q=0.0001": false, "gzip;q=1.001": false, "gzip;q=2": false, "gzip;q=": false, "gzip;q=.5": false,
		"gzip;q=0.5x": false, "gzip;q =0.5": false, "gzip;level=9": false, "gzip;q=-1": false, "gzip;q=0.000": false, "gzip;q=10": false,
	} {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header.Set("Accept-Encoding", value)
		if got := takesGzip(r); got != want {
			t.Errorf("Accept-Encoding: %s takes gzip: %v, want %v", value, got, want)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.Header["Accept-Encoding"] = []string{"br", "gzip"} // on two lines: nginx reads the first
	if takesGzip(r) {
		t.Error("gzip on a second Accept-Encoding line is taken")
	}
	r.Header["Accept-Encoding"] = []string{"gzip", "br"}
	if !takesGzip(r) {
		t.Error("gzip on the first Accept-Encoding line is not taken")
	}
	if r.Header.Del("Accept-Encoding"); takesGzip(r) {
		t.Error("no Accept-Encoding takes gzip")
	}
}

// What is left as it is though its type and size are ones the app
// compresses: an answer of another status than the three nginx compresses,
// a file that is gzip itself, and an answer the plan already gives a coding.
func TestWhatIsNotCompressedThoughTheAppCompressesItsType(t *testing.T) {
	long := strings.Repeat("0123456789abcdef", 40)
	front, _ := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, os: 3}, func(c *Config) {
		more, err := ParsePlan([]byte(`{"decoys": [
		  {"id": "locked", "path": "/admin/export", "content_type": "text/html; charset=utf-8", "requires": "ADMIN_API_TOKEN",
		   "locked_body": "<html><body><h1>401</h1><p>` + long + `</p></body></html>", "body": "<p>{{hex EXPORT}}</p>"},
		  {"id": "profile", "path": "/debug/profile", "content_type": "text/plain; charset=utf-8", "gzip": true, "body": "samples {{hex PROFILE}} ` + long + `"},
		  {"id": "coded", "path": "/static/app.js.br", "content_type": "text/plain; charset=utf-8", "headers": {"Content-Encoding": "br"}, "body": "{{hex CODED}} ` + long + `"},
		  {"id": "stream", "path": "/debug/stream", "content_type": "text/plain; charset=utf-8", "streamed": true, "body": "{{hex STREAM}} ` + long + `"},
		  {"id": "held", "path": "/debug/hold", "content_type": "text/plain; charset=utf-8", "seconds": 1, "body": "{{hex HELD}} ` + long + `"},
		  {"id": "plain", "path": "/notes.txt", "content_type": "text/plain; charset=utf-8", "body": "{{hex NOTES}} ` + long + `"}
		]}`))
		if err != nil {
			t.Fatal(err)
		}
		c.Plan.Decoys = append(c.Plan.Decoys, more.Decoys...)
	})
	if got := fetchAs(t, "GET", front.URL+"/notes.txt", "Accept-Encoding", "gzip"); got.StatusCode != 200 || got.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("a text trap beside them is not compressed, so this test shows nothing: %d %v", got.StatusCode, got.Header)
	}
	if got := fetchAs(t, "GET", front.URL+"/admin/export", "Accept-Encoding", "gzip"); got.StatusCode != 401 || got.Header.Get("Content-Encoding") != "" || len(got.raw) < 600 {
		t.Errorf("the lock's refusal: %d %v, %d bytes", got.StatusCode, got.Header, len(got.raw))
	}
	// An answer written as it goes, or held, is sent as it is written.
	for _, path := range []string{"/debug/stream", "/debug/hold"} {
		if got := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", "gzip"); got.StatusCode != 200 || got.Header.Get("Content-Encoding") != "" || !strings.Contains(string(got.raw), long) {
			t.Errorf("%s: %d %v", path, got.StatusCode, got.Header)
		}
	}
	profile := fetchAs(t, "GET", front.URL+"/debug/profile", "Accept-Encoding", "gzip")
	if profile.StatusCode != 200 || profile.Header.Get("Content-Encoding") != "" {
		t.Errorf("a file that is gzip itself: %d %v", profile.StatusCode, profile.Header)
	}
	if zr, err := gzip.NewReader(bytes.NewReader(profile.raw)); err != nil {
		t.Errorf("the file is not gzip: %v", err)
	} else if b, _ := io.ReadAll(zr); !strings.HasPrefix(string(b), "samples ") {
		t.Errorf("the file, inflated once, is not its text: %q", b[:min(len(b), 40)])
	}
	if got := fetchAs(t, "GET", front.URL+"/static/app.js.br", "Accept-Encoding", "gzip"); got.StatusCode != 200 || got.Header.Get("Content-Encoding") != "br" || !strings.Contains(string(got.raw), long) {
		t.Errorf("an answer the plan gives a coding: %d %v", got.StatusCode, got.Header)
	}
}

// An app that sends its answers without a length compresses them whatever
// their size: a trap sent the same way is compressed, however short, and
// one with a length is not, since no answer with a length was seen
// compressed.
func TestAChunkedTrapIsCompressedWhereTheAppsChunkedAnswersAre(t *testing.T) {
	front, par := squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 0, os: 3, noLength: true}, func(c *Config) {
		for i := range c.Plan.Decoys {
			if c.Plan.Decoys[i].ID == "short" {
				c.Plan.Decoys[i].Chunked = true
			}
		}
	})
	if z := par.squeeze["text/html"]; z == nil || !z.chunked || z.from != -1 {
		t.Fatalf("learned %+v", z)
	}
	if got := fetchAs(t, "GET", front.URL+"/backup/x", "Accept-Encoding", "gzip"); got.Header.Get("Content-Encoding") != "gzip" || !strings.HasPrefix(got.text(t), "<p>") {
		t.Errorf("a short trap sent chunked: %v", got.Header)
	}
	if got := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip"); got.Header.Get("Content-Encoding") != "" || got.Header.Get("Content-Length") == "" {
		t.Errorf("a trap with a length: %v", got.Header)
	}
}

// The compressed answer's own Vary and the setting its gzip header names
// are the app's: a Vary the app writes on compressed answers alone is on
// the compressed trap and not on the plain one.
func TestACompressedTrapHasTheAppsVaryAndSetting(t *testing.T) {
	front, _ := squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, os: 3, varyOnly: true, fast: true}, nil)
	own := fetchAs(t, "GET", front.URL+"/", "Accept-Encoding", "gzip")
	packed := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip")
	plain := fetchAs(t, "GET", front.URL+"/backup/")
	if own.Header.Get("Vary") != "Accept-Encoding" || packed.Header.Get("Vary") != "Accept-Encoding" || plain.Header.Get("Vary") != "" {
		t.Errorf("Vary: the app's compressed page %q, the compressed trap %q, the plain trap %q", own.Header.Get("Vary"), packed.Header.Get("Vary"), plain.Header.Get("Vary"))
	}
	if len(own.raw) < 10 || len(packed.raw) < 10 || own.raw[8] != 4 || packed.raw[8] != own.raw[8] || packed.raw[9] != own.raw[9] {
		t.Errorf("gzip header: the app's % x, the trap's % x", own.raw[:min(len(own.raw), 10)], packed.raw[:min(len(packed.raw), 10)])
	}
	// And at the slowest setting, and the usual one, the header says so.
	front, _ = squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, os: 3, best: true}, nil)
	if packed = fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip"); len(packed.raw) < 10 || packed.raw[8] != 2 {
		t.Errorf("gzip header at the slowest setting: % x", packed.raw[:min(len(packed.raw), 10)])
	}
	front, _ = squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 100, os: 3}, nil)
	if packed = fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip"); len(packed.raw) < 10 || packed.raw[8] != 0 {
		t.Errorf("gzip header at the usual setting: % x", packed.raw[:min(len(packed.raw), 10)])
	}
}

// A file trap of the base page's type is compressed as the base page is,
// though the app's not-found answer is of that type too and has neither an
// ETag nor ranges to show: what one answer cannot show, it does not unsay.
func TestAFileTrapIsCompressedAsTheAppsFileThoughItsNotFoundAnswerIsCompressedToo(t *testing.T) {
	front, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, weakens: true, os: 3, headToo: true}, nil)
	if z := par.squeeze["text/html"]; z == nil || !z.weakens || !z.dropsRanges || !z.whole || z.dropsETag || z.from > 200 {
		t.Fatalf("learned of text/html: %+v", z)
	}
	own := fetchAs(t, "GET", front.URL+"/", "Accept-Encoding", "gzip")
	plain := fetchAs(t, "GET", front.URL+"/old/admin.html")
	packed := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "gzip")
	if !strings.HasPrefix(own.Header.Get("Etag"), `W/"`) || own.Header.Get("Accept-Ranges") != "" {
		t.Fatalf("the app's own page, compressed: %v", own.Header)
	}
	if plain.Header.Get("Etag") == "" || plain.Header.Get("Accept-Ranges") != "bytes" {
		t.Fatalf("the trap, plain: %v", plain.Header)
	}
	if packed.Header.Get("Content-Encoding") != "gzip" || packed.Header.Get("Etag") != "W/"+plain.Header.Get("Etag") || packed.Header.Get("Accept-Ranges") != "" {
		t.Errorf("the trap, compressed: %v", packed.Header)
	}
	part := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "gzip", "Range", "bytes=0-9", "If-Range", plain.Header.Get("Etag"))
	if part.StatusCode != 200 || part.Header.Get("Content-Encoding") != "gzip" || part.text(t) != string(plain.raw) {
		t.Errorf("a part of it, with gzip: %d %v", part.StatusCode, part.Header)
	}
}

// Asked for a part of a file with gzip, Caddy sends the part, plain, where
// nginx sends the whole file compressed. The trap does as the app was seen
// to do, and Accept-Ranges gone from a compressed answer does not say which.
func TestAPartOfAFileIsSentAsTheAppSendsIt(t *testing.T) {
	front, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, weakens: true, os: 3, parts: true}, nil)
	if z := par.squeeze["text/plain"]; z == nil || !z.dropsRanges || z.whole {
		t.Fatalf("learned of text/plain: %+v", z)
	}
	plain := fetchAs(t, "GET", front.URL+"/.env")
	if packed := fetchAs(t, "GET", front.URL+"/.env", "Accept-Encoding", "gzip"); packed.Header.Get("Content-Encoding") != "gzip" || packed.Header.Get("Accept-Ranges") != "" {
		t.Fatalf("the whole file, with gzip: %v", packed.Header)
	}
	part := fetchAs(t, "GET", front.URL+"/.env", "Accept-Encoding", "gzip", "Range", "bytes=0-9")
	if part.StatusCode != 206 || part.Header.Get("Content-Encoding") != "" || part.Header.Get("Content-Range") != fmt.Sprintf("bytes 0-9/%d", len(plain.raw)) || string(part.raw) != string(plain.raw[:10]) {
		t.Errorf("a part, with gzip: %d %v %q", part.StatusCode, part.Header, part.raw)
	}
}

// nginx's answer with a part of a file has no Accept-Ranges, where the
// whole file's has it; Caddy's and serve-static's parts keep it. The
// trap's part has what the app's had.
func TestAPartOfAFileSaysItTakesRangesOnlyWhereTheAppsDoes(t *testing.T) {
	for _, bare := range []bool{true, false} {
		front, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, weakens: true, os: 3, parts: true, bare: bare, fullSame: true}, nil)
		if len(par.unchanged) != 0 {
			t.Fatalf("learned of the 304, which this app sends with every header: %v", par.unchanged)
		}
		if par.barePart != bare {
			t.Fatalf("the app's part has no Accept-Ranges: %v, learned %v", bare, par.barePart)
		}
		for _, path := range []string{"/.env", "/old/admin.html"} {
			if whole := fetchAs(t, "GET", front.URL+path); whole.StatusCode != 200 || whole.Header.Get("Accept-Ranges") != "bytes" {
				t.Fatalf("%s whole: %d %v", path, whole.StatusCode, whole.Header)
			}
			for _, ranges := range []string{"bytes=0-9", "bytes=0-3,8-11"} {
				part := fetchAs(t, "GET", front.URL+path, "Range", ranges)
				if part.StatusCode != 206 {
					t.Fatalf("%s, %s: %d", path, ranges, part.StatusCode)
				}
				if got := part.Header.Get("Accept-Ranges") == ""; got != bare {
					t.Errorf("the app's part has no Accept-Ranges: %v; %s asked for %s has %q", bare, path, ranges, part.Header.Get("Accept-Ranges"))
				}
			}
		}
	}
}

// nginx's gzip leaves a request that came through a proxy plain, unless it
// is told otherwise, and knows such a request by its Via header. The trap
// does the same where the app was seen to.
func TestARequestThroughAProxyGetsItsTrapAsTheAppWouldSendIt(t *testing.T) {
	for _, noVia := range []bool{true, false} {
		front, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, os: 3, noVia: noVia}, nil)
		if par.plainVia != noVia {
			t.Fatalf("the app leaves a request with Via plain: %v, learned %v", noVia, par.plainVia)
		}
		for _, path := range []string{"/", "/.env", "/robots.txt", "/" + randomName(12)} {
			direct := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", "gzip")
			through := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", "gzip", "Via", "1.1 google")
			if direct.Header.Get("Content-Encoding") != "gzip" {
				t.Errorf("%s asked directly: %v", path, direct.Header)
			}
			if got := through.Header.Get("Content-Encoding") == "gzip"; got == noVia {
				t.Errorf("the app leaves a request with Via plain: %v; %s with Via: %v", noVia, path, through.Header)
			}
		}
	}
}

// The time in the gzip header is the app's where it is a mark, the same on
// every answer, as Caddy's compressor writes one. A clock's time is not
// copied: it stays zero, as most compressors leave it.
func TestACompressedTrapHasTheTimeMarkOfTheAppsCompressor(t *testing.T) {
	for name, c := range map[string]struct {
		app  squeezingApp
		want []byte
	}{
		"a mark":  {squeezingApp{types: []string{"text/"}, min: 20, os: 255, mark: 0x886e0900}, []byte{0x00, 0x09, 0x6e, 0x88}},
		"zero":    {squeezingApp{types: []string{"text/"}, min: 20, os: 3}, []byte{0, 0, 0, 0}},
		"a clock": {squeezingApp{types: []string{"text/"}, min: 20, os: 3, ticking: true}, []byte{0, 0, 0, 0}},
	} {
		front, _ := squeezedFront(t, c.app, nil)
		for _, path := range []string{"/.env", "/old/admin.html", "/robots.txt"} {
			got := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", "gzip")
			if len(got.raw) < 10 || !bytes.Equal(got.raw[4:8], c.want) || got.raw[9] != c.app.os {
				t.Errorf("%s, %s: gzip header % x", name, path, got.raw[:min(len(got.raw), 10)])
			}
		}
	}
}

// With cors() beside compression(), every answer of the app's has Vary:
// Origin, Accept-Encoding, and its 304 has Vary: Origin. So has the trap's.
func TestANotModifiedTrapHasTheVaryOfTheAppsNotModifiedAnswer(t *testing.T) {
	front, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, weakens: true, os: 3, cors: true}, nil)
	if got := par.unchanged["Vary"]; len(got) != 1 || got[0] != "Origin" {
		t.Fatalf("learned of the 304: %v", par.unchanged)
	}
	for _, path := range []string{"/", "/.env", "/old/admin.html", "/robots.txt"} {
		for _, coding := range []string{"identity", "gzip"} {
			first := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", coding)
			if first.StatusCode != 200 || first.Header.Get("Vary") != "Origin, Accept-Encoding" {
				t.Fatalf("%s, %s: %d %v", path, coding, first.StatusCode, first.Header)
			}
			same := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", coding, "If-None-Match", first.Header.Get("Etag"))
			if same.StatusCode != 304 || len(same.Header.Values("Vary")) != 1 || same.Header.Get("Vary") != "Origin" {
				t.Errorf("%s, %s: asked again with its ETag: %d, Vary %q", path, coding, same.StatusCode, same.Header.Values("Vary"))
			}
		}
	}
}

// What serve does not learn from: an app that compresses whatever the
// request says, an error, an answer of another status once gzip is asked
// for, and a body over 1 MiB. And an app that stalls holds the start no
// longer than squeezeWait.
func TestCompressionIsNotLearnedFromWhatShowsNothing(t *testing.T) {
	asks := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	for name, app := range map[string]squeezingApp{
		"always compressed":    {types: []string{"text/"}, min: 20, os: 3, always: true},
		"every answer a 503":   {types: []string{"text/"}, min: 20, os: 3, broken: true},
		"a 503 once gzip asks": {types: []string{"text/"}, min: 20, os: 3, failing: true},
		"bodies over 1 MiB":    {types: []string{"text/"}, min: 20, os: 3, pad: 1 << 20},
	} {
		up := httptest.NewServer(app)
		p := &Parity{Ambient: http.Header{}}
		p.LearnCompression(context.Background(), mustURL(t, up.URL), asks)
		if len(p.squeeze) != 0 || p.CompressionCut() {
			t.Errorf("%s: learned %v, cut short %v", name, p.Compresses(), p.CompressionCut())
		}
		up.Close()
	}
	// The same app, well: learned, and not cut short.
	up := httptest.NewServer(squeezingApp{types: []string{"text/"}, min: 20, os: 3})
	defer up.Close()
	p := &Parity{Ambient: http.Header{}}
	if p.LearnCompression(context.Background(), mustURL(t, up.URL), asks); len(p.squeeze) != 2 || p.CompressionCut() {
		t.Errorf("a well app: learned %v, cut short %v", p.Compresses(), p.CompressionCut())
	}

	release := make(chan struct{})
	stalls := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			select {
			case <-release:
			case <-r.Context().Done():
			}
			return
		}
		squeezingApp{}.ServeHTTP(w, r)
	}))
	defer stalls.Close()
	defer close(release)
	defer func(d time.Duration) { squeezeWait = d }(squeezeWait)
	squeezeWait = 300 * time.Millisecond
	p, start := &Parity{Ambient: http.Header{}}, time.Now()
	p.LearnCompression(context.Background(), mustURL(t, stalls.URL), asks)
	if took := time.Since(start); len(p.squeeze) != 0 || !p.CompressionCut() || took > 3*time.Second {
		t.Errorf("an app that stalls on gzip: learned %v, cut short %v, after %s", p.Compresses(), p.CompressionCut(), took)
	}
}

// The answers one by one, as serve's own handlers write them: which
// statuses are compressed, and what becomes of an ETag and a length.
func TestTheHeldAnswerIsSentAsLearned(t *testing.T) {
	body := strings.Repeat("<p>stock</p>", 40)
	send := func(z squeezed, method string, status int, tag string, setLength bool) *httptest.ResponseRecorder {
		t.Helper()
		p := &Parity{squeeze: map[string]*squeezed{"text/html": &z}}
		r := httptest.NewRequest(method, "/x", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		w, sent := p.squeezing(rec, r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		if tag != "" {
			w.Header().Set("Etag", tag)
		}
		if setLength {
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(status)
		if method != http.MethodHead {
			io.WriteString(w, body)
		}
		sent()
		return rec
	}
	nginx := squeezed{from: 20, head: true, noLength: true, weakens: true, level: gzip.DefaultCompression, os: 3}
	for status, want := range map[int]bool{200: true, 403: true, 404: true, 201: false, 206: false, 401: false, 410: false, 500: false, 503: false} {
		rec := send(nginx, "GET", status, "", true)
		if got := rec.Header().Get("Content-Encoding") == "gzip"; got != want || rec.Code != status {
			t.Errorf("status %d: compressed %v, want %v (sent %d)", status, got, want, rec.Code)
		}
		if !want && (rec.Body.String() != body || rec.Header().Get("Content-Length") != strconv.Itoa(len(body))) {
			t.Errorf("status %d, left plain: %d bytes, Content-Length %q", status, rec.Body.Len(), rec.Header().Get("Content-Length"))
		}
	}
	// An ETag: made weak once, left alone if it is weak, gone where the app's is gone.
	if got := send(nginx, "GET", 200, `"a1-b2"`, true).Header().Get("Etag"); got != `W/"a1-b2"` {
		t.Errorf("a strong ETag: %q", got)
	}
	if got := send(nginx, "GET", 200, `W/"a1-b2"`, true).Header().Get("Etag"); got != `W/"a1-b2"` {
		t.Errorf("a weak ETag: %q", got)
	}
	drops := nginx
	drops.weakens, drops.dropsETag = false, true
	if rec := send(drops, "GET", 200, `"a1-b2"`, true); rec.Header().Get("Content-Encoding") != "gzip" || len(rec.Header().Values("Etag")) != 0 {
		t.Errorf("an ETag where the app's is gone: %v", rec.Header())
	}
	// A length: the compressed body's where the app sends one, and none on
	// a HEAD, whose body was never written to compress.
	sized := squeezed{from: 20, head: true, level: gzip.DefaultCompression, os: 3}
	got := send(sized, "GET", 200, "", true)
	if n, _ := strconv.Atoi(got.Header().Get("Content-Length")); n != got.Body.Len() || n == 0 || n >= len(body) {
		t.Errorf("GET where the app sends a length: Content-Length %q for %d bytes", got.Header().Get("Content-Length"), got.Body.Len())
	}
	head := send(sized, "HEAD", 200, "", true)
	if head.Header().Get("Content-Encoding") != "gzip" || len(head.Header().Values("Content-Length")) != 0 || head.Body.Len() != 0 {
		t.Errorf("HEAD where the app sends a length: %v, %d bytes", head.Header(), head.Body.Len())
	}
	if head = send(nginx, "HEAD", 200, "", true); head.Header().Get("Content-Encoding") != "gzip" || len(head.Header().Values("Content-Length")) != 0 {
		t.Errorf("HEAD where the app sends none: %v", head.Header())
	}
}

// A deadline set on the held answer reaches the connection's own writer.
func TestTheHeldAnswerPassesDeadlinesOn(t *testing.T) {
	var took error
	front := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := &Parity{squeeze: map[string]*squeezed{"text/html": {from: 0}}}
		held, sent := p.squeezing(w, r)
		defer sent()
		took = http.NewResponseController(held).SetWriteDeadline(time.Now().Add(time.Minute))
		io.WriteString(held, "ok")
	}))
	defer front.Close()
	if got := fetchAs(t, "GET", front.URL, "Accept-Encoding", "gzip"); string(got.raw) != "ok" || took != nil {
		t.Errorf("answer %q, setting a deadline through the held answer: %v", got.raw, took)
	}
}

// Behind nginx with gzip_vary a file too small to compress has no Vary,
// asked for gzip or not, and one large enough has it either way: so has a
// trap of its size. Behind Caddy and compression(), which name
// Accept-Encoding on small answers too, a small trap keeps it.
func TestASmallTrapHasTheVaryOfTheAppsSmallFile(t *testing.T) {
	plan := strings.Replace(squeezePlan, `"decoys": [`, `"decoys": [
    {"id": "catalog", "path": "/old/catalog.html", "content_type": "text/html; charset=utf-8",
     "body": "<html>`+strings.Repeat("<p>an old item</p>", 120)+`<p>{{hex CATALOG}}</p></html>"},
    {"id": "named", "path": "/old/named.txt", "content_type": "text/plain", "headers": {"Vary": "Accept-Encoding"}, "body": "a file whose plan names its Vary"},`, 1)
	withPlan := func(c *Config) {
		var err error
		if c.Plan, err = ParsePlan([]byte(plan)); err != nil {
			t.Fatal(err)
		}
	}
	front, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 200, sized: true, os: 3}, withPlan)
	if !par.varySized {
		t.Fatalf("not learned that Vary comes with compression alone: %+v", par.squeeze)
	}
	for path, want := range map[string]bool{"/old/catalog.html": true, "/old/admin.html": false, "/.env": false, "/old/named.txt": true} {
		for _, coding := range []string{"gzip", "identity"} {
			got := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", coding)
			if got.StatusCode != 200 || (got.Header.Get("Vary") == "Accept-Encoding") != want || !want && got.Header.Get("Vary") != "" {
				t.Errorf("%s, asked for %s: %d, Vary %q, want one: %v", path, coding, got.StatusCode, got.Header.Get("Vary"), want)
			}
		}
	}
	// Caddy and compression() name it on every answer: a small trap keeps it.
	for _, app := range []squeezingApp{{types: []string{"text/"}, min: 200, os: 3}, {types: []string{"text/"}, min: 200, os: 3, cors: true}} {
		front, par := squeezedFront(t, app, withPlan)
		if par.varySized {
			t.Errorf("cors %v: learned that Vary comes with compression alone", app.cors)
		}
		if got := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "gzip"); !strings.Contains(got.Header.Get("Vary"), "Accept-Encoding") {
			t.Errorf("cors %v: a small trap's Vary %q", app.cors, got.Header.Get("Vary"))
		}
	}
	// With Origin beside it, Origin stays.
	h := http.Header{"Vary": {"Origin, Accept-Encoding", "accept-encoding"}, "Content-Type": {"text/plain"}}
	par.sizedVary(h, http.StatusOK, 10, true)
	if got := h.Values("Vary"); len(got) != 1 || got[0] != "Origin" {
		t.Errorf("Vary of Origin and Accept-Encoding, small: %q", got)
	}
	// One of the app's own answers that passes plain with Accept-Encoding
	// in its Vary, at a size the app compresses, says nothing: nginx with
	// gzip_disable answers a client it leaves out so.
	pass := func(size int) {
		r := httptest.NewRequest("GET", "/page", nil)
		r.Header.Set("Accept-Encoding", "gzip, deflate")
		w, done := par.learning(httptest.NewRecorder(), r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Vary", "Accept-Encoding")
		w.Header().Set("Content-Length", strconv.Itoa(size))
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, strings.Repeat("x", size))
		done()
	}
	pass(5000)
	if !par.varySized {
		t.Errorf("a large plain answer with Vary took the rule back")
	}
	pass(100)
	if par.varySized {
		t.Errorf("a small plain answer with Vary did not take the rule back")
	}
	// A small one takes the rule back: a small trap keeps its Vary again.
	r := httptest.NewRequest("GET", "/api/small", nil)
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	w, done := par.learning(httptest.NewRecorder(), r)
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Vary", "Accept-Encoding")
	w.Header().Set("Content-Length", "9")
	w.WriteHeader(http.StatusOK)
	io.WriteString(w, `{"k":"v"}`)
	done()
	h = http.Header{"Vary": {"Accept-Encoding"}, "Content-Type": {"text/html"}}
	par.sizedVary(h, http.StatusOK, 10, true)
	if h.Get("Vary") != "Accept-Encoding" {
		t.Errorf("after a plain answer with Vary passed: %q", h.Get("Vary"))
	}
}

// Caddy's encode and Apache's mod_deflate write -gzip at the end of a
// compressed answer's ETag: so does a compressed trap. Asked for gzip
// with that ETag, Caddy sends the file's 304 and Apache the file again:
// so does the trap, as the app was seen to at start.
func TestACompressedTrapsETagEndsAsTheAppsDoes(t *testing.T) {
	for _, takes := range []bool{true, false} {
		front, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, os: 3, suffix: true, takesSuffixed: takes}, nil)
		if par.tagSuffix != "-gzip" || par.suffixMatches != takes {
			t.Fatalf("Caddy's way %v: learned %q, matches %v", takes, par.tagSuffix, par.suffixMatches)
		}
		packed := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "gzip")
		plain := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "identity")
		tag := plain.Header.Get("Etag")
		if packed.Header.Get("Content-Encoding") != "gzip" || tag == "" || packed.Header.Get("Etag") != strings.TrimSuffix(tag, `"`)+`-gzip"` {
			t.Fatalf("Caddy's way %v: the compressed trap's ETag %q, the plain one's %q", takes, packed.Header.Get("Etag"), tag)
		}
		want := http.StatusOK
		if takes {
			want = http.StatusNotModified
		}
		for _, inm := range []string{packed.Header.Get("Etag"), "W/" + packed.Header.Get("Etag"), `"other", ` + packed.Header.Get("Etag")} {
			if got := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "gzip", "If-None-Match", inm); got.StatusCode != want {
				t.Errorf("Caddy's way %v: asked for gzip with %s: %d", takes, inm, got.StatusCode)
			}
			if got := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "identity", "If-None-Match", inm); got.StatusCode != http.StatusOK {
				t.Errorf("Caddy's way %v: asked plain with %s: %d", takes, inm, got.StatusCode)
			}
		}
		if got := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "gzip", "If-None-Match", tag); got.StatusCode != http.StatusNotModified {
			t.Errorf("Caddy's way %v: asked for gzip with the plain ETag: %d", takes, got.StatusCode)
		}
		// robots.txt, edited and compressed again, the same.
		robots := fetchAs(t, "GET", front.URL+"/robots.txt", "Accept-Encoding", "gzip")
		if rt := robots.Header.Get("Etag"); robots.Header.Get("Content-Encoding") != "gzip" || !strings.HasSuffix(rt, `-gzip"`) {
			t.Errorf("Caddy's way %v: robots.txt compressed, ETag %q", takes, rt)
		} else if got := fetchAs(t, "GET", front.URL+"/robots.txt", "Accept-Encoding", "gzip", "If-None-Match", rt); got.StatusCode != want {
			t.Errorf("Caddy's way %v: robots.txt asked for gzip with %s: %d", takes, rt, got.StatusCode)
		}
		// A weak ETag: Caddy's encode leaves it as it is, Apache's
		// mod_deflate writes its ending.
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		rec := httptest.NewRecorder()
		w, sent := par.squeezing(rec, r)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Etag", `W/"abc"`)
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, strings.Repeat("<p>weak</p>", 200))
		sent()
		weak := `W/"abc-gzip"`
		if takes {
			weak = `W/"abc"`
		}
		if got := rec.Header().Get("Etag"); rec.Header().Get("Content-Encoding") != "gzip" || got != weak {
			t.Errorf("Caddy's way %v: a weak ETag compressed: %q, want %q", takes, got, weak)
		}
	}
	// An app that writes nothing at the end learns nothing, and a request
	// that names such an ETag is left as it is.
	_, par := squeezedFront(t, squeezingApp{types: []string{"text/"}, min: 20, os: 3}, nil)
	if par.tagSuffix != "" || par.suffixMatches {
		t.Errorf("an app with no suffix: %q, %v", par.tagSuffix, par.suffixMatches)
	}
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("If-None-Match", `"a-b-gzip"`)
	if got := par.unsuffixed(r); got.Header.Get("If-None-Match") != `"a-b-gzip"` {
		t.Errorf("unsuffixed with no suffix learned: %q", got.Header.Get("If-None-Match"))
	}
}

// Behind Caddy a file trap has an ETag of Caddy's form: of its own date
// and size, the date in nanoseconds, both in base 36.
func TestAFileTrapBehindCaddyHasCaddysETag(t *testing.T) {
	front, par := squeezedFront(t, squeezingApp{types: []string{"text/html"}, min: 20, os: 3, caddyTag: true}, nil)
	if par.fileETag == nil {
		t.Fatal("no ETag learned for the app's files")
	}
	if got, want := par.fileETag(make([]byte, 100)), `"`+strconv.FormatInt(int64(0x6761a2b0)*1e9+123456789, 36)+`-2s"`; got != want {
		t.Errorf("a file of 100 bytes: %q, want %q", got, want)
	}
	// One of that form whose size is not the file's is no Caddy ETag.
	if f := etagLike(`"d6e3njfr1w5c-334"`, 100); f != nil {
		t.Errorf("an ETag of another size was taken: %q", f(make([]byte, 100)))
	}
	got := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "identity")
	m := reCaddyETag.FindStringSubmatch(got.Header.Get("Etag"))
	if m == nil || m[2] != strconv.FormatInt(int64(len(got.raw)), 36) {
		t.Fatalf("the trap's ETag %q for %d bytes", got.Header.Get("Etag"), len(got.raw))
	}
	ns, _ := strconv.ParseInt(m[1], 36, 64)
	mod, err := http.ParseTime(got.Header.Get("Last-Modified"))
	if err != nil || time.Unix(0, ns).Unix() != mod.Unix() || ns%1000 == 0 { // to the nanosecond, as a file's mtime is
		t.Errorf("the ETag's date %v, Last-Modified %q", time.Unix(0, ns).UTC(), got.Header.Get("Last-Modified"))
	}
	if again := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "identity", "If-None-Match", got.Header.Get("Etag")); again.StatusCode != http.StatusNotModified {
		t.Errorf("asked again with it: %d", again.StatusCode)
	}
	// A trap with the plan's date and no copy of its own has a fraction of
	// whole milliseconds: its nanoseconds are not all zero either.
	at := time.Unix(0x6761a2b0, 0)
	seen := map[int64]bool{}
	for k := int64(0); k < 1000; k++ {
		m := reCaddyETag.FindStringSubmatch(caddyTag(at, k*1000, 100))
		ns, _ := strconv.ParseInt(m[1], 36, 64)
		if ns%1000 == 0 || ns/1000 != at.Unix()*1e6+k*1000 || m[2] != "2s" {
			t.Fatalf("frac %d ms: %s", k, caddyTag(at, k*1000, 100))
		}
		seen[ns%1000] = true
	}
	if len(seen) < 500 { // a file's nanoseconds are any
		t.Errorf("the traps' nanoseconds take %d values of 1000", len(seen))
	}
	if one := caddyTag(at, 123456, 100); one != `"`+strconv.FormatInt(at.Unix()*1e9+123456*1000+1+123456%997, 36)+`-2s"` || one == caddyTag(at, 123457, 100) {
		t.Errorf("a copy's ETag is not its own: %s", caddyTag(at, 123456, 100))
	}
}

// unstore reads what storedBrotli and storedZstd write, and nothing else.
func unstore(t *testing.T, coding string, b []byte) []byte {
	t.Helper()
	var out []byte
	switch coding {
	case "br":
		pos := 0
		bit := func(k int) int {
			v := 0
			for i := range k {
				v |= int(b[(pos+i)/8]>>((pos+i)%8)&1) << i
			}
			pos += k
			return v
		}
		if bit(1) == 1 && bit(3) == 0 {
			bit(3)
		}
		for bit(1) == 0 {
			bit(2)
			m := bit(16) + 1
			bit(1)
			pos = (pos + 7) / 8 * 8
			out = append(out, b[pos/8:pos/8+m]...)
			pos += 8 * m
		}
	case "zstd":
		d, at := b[4], 5
		single := d&0x20 != 0
		if !single {
			at++
		}
		at += map[byte]int{0: 0, 1: 2, 2: 4, 3: 8}[d>>6]
		if d>>6 == 0 && single {
			at++
		}
		for {
			h := int(b[at]) | int(b[at+1])<<8 | int(b[at+2])<<16
			out = append(out, b[at+3:at+3+h>>3]...)
			at += 3 + h>>3
			if h&1 == 1 {
				break
			}
		}
		if d&4 != 0 {
			at += 4
		}
		if at != len(b) {
			t.Fatalf("zstd: %d bytes after the frame", len(b)-at)
		}
	default:
		t.Fatalf("no such coding %q", coding)
	}
	return out
}

const (
	chromeOffer  = "gzip, deflate, br, zstd"
	firefoxOffer = "gzip, deflate, br"
)

// An app that gives a browser Brotli or zstd: a trap goes out in that
// coding to a client that offers it, stored, and in gzip to one that does
// not.
func TestABrowserGetsATrapInTheAppsCoding(t *testing.T) {
	for _, c := range []struct {
		name      string
		app       squeezingApp
		picks     []string
		chrome    string
		firefox   string
		tagEnding string
	}{
		{"compression() 1.8", squeezingApp{types: []string{"text/"}, min: 20, os: 3, picks: "br"}, []string{"br"}, "br", "br", ""},
		{"Caddy's bare encode", squeezingApp{types: []string{"text/"}, min: 20, os: 255, picks: "zstd", suffix: true, takesSuffixed: true, zstdLike: zstdFrame{known: true, window: (20 - 10) << 3, noSize: true, checksum: true}}, []string{"zstd"}, "zstd", "gzip", "-zstd"},
		{"Caddy, its base page with no ETag", squeezingApp{types: []string{"text/"}, min: 20, os: 255, picks: "zstd", suffix: true, takesSuffixed: true, noBaseTag: true}, []string{"zstd"}, "zstd", "gzip", "-zstd"},
		{"nginx's brotli module", squeezingApp{types: []string{"text/"}, min: 20, os: 3, picks: "br", brWindow: 19}, []string{"br"}, "br", "br", ""},
		{"nginx's gzip", squeezingApp{types: []string{"text/"}, min: 20, os: 3}, nil, "gzip", "gzip", ""},
		{"zstd before br", squeezingApp{types: []string{"text/"}, min: 20, os: 3, picks: "zstd br"}, []string{"br", "zstd"}, "zstd", "br", ""},
		{"Apache's mod_brotli", squeezingApp{types: []string{"text/"}, min: 20, os: 3, picks: "br", suffix: true}, []string{"br"}, "br", "br", "-br"},
		{"an ending that is no coding's", squeezingApp{types: []string{"text/"}, min: 20, os: 3, picks: "br", suffix: true, oddEnding: true}, []string{"br"}, "br", "br", ""},
		{"another page to a browser", squeezingApp{types: []string{"text/"}, min: 20, os: 3, picks: "br", picksElse: true}, nil, "gzip", "gzip", ""},
	} {
		front, par := squeezedFront(t, c.app, nil)
		if picks := par.BrowserCodings(); !slices.Equal(picks, c.picks) || par.tagSuffixes[c.chrome] != c.tagEnding {
			t.Errorf("%s: learned %v, ending %q", c.name, par.BrowserCodings(), par.tagSuffixes[c.chrome])
		}
		plain := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", "identity")
		for _, ask := range []struct{ offer, want string }{
			{chromeOffer, c.chrome},
			{firefoxOffer, c.firefox},
			{"gzip, deflate", "gzip"},
			{"gzip, deflate, br;q=0, zstd;q=0", "gzip"},
			{"identity", ""},
		} {
			got := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", ask.offer)
			if coding := got.Header.Get("Content-Encoding"); coding != ask.want {
				t.Errorf("%s, asked with %q: %q, want %q", c.name, ask.offer, coding, ask.want)
				continue
			}
			if ask.want != "br" && ask.want != "zstd" {
				continue
			}
			if body := unstore(t, ask.want, got.raw); !bytes.Equal(body, plain.raw) {
				t.Errorf("%s, %s: the body is not the trap's", c.name, ask.want)
			}
			// Its stream's header is the app's own.
			own := fetchAs(t, "GET", front.URL+"/", "Accept-Encoding", ask.offer)
			if ask.want == "br" && brotliWindow(own.raw) != brotliWindow(got.raw) || ask.want == "zstd" && readZstdFrame(own.raw) != readZstdFrame(got.raw) {
				t.Errorf("%s, %s: the stream begins % x, the app's % x", c.name, ask.want, got.raw[:6], own.raw[:6])
			}
			if got.Header.Get("Content-Length") != "" && got.Header.Get("Content-Length") != strconv.Itoa(len(got.raw)) {
				t.Errorf("%s, %s: Content-Length %s for %d bytes", c.name, ask.want, got.Header.Get("Content-Length"), len(got.raw))
			}
			tag := got.Header.Get("Etag")
			if plain.Header.Get("Etag") == "" {
				continue
			}
			if want := strings.TrimSuffix(plain.Header.Get("Etag"), `"`) + c.tagEnding + `"`; tag != want {
				t.Errorf("%s, %s: ETag %q, want %q", c.name, ask.want, tag, want)
			}
			if c.tagEnding != "" {
				want := http.StatusOK // Apache sends the file
				if c.app.takesSuffixed {
					want = http.StatusNotModified
				}
				if again := fetchAs(t, "GET", front.URL+"/old/admin.html", "Accept-Encoding", ask.offer, "If-None-Match", tag); again.StatusCode != want {
					t.Errorf("%s: asked again with %s: %d", c.name, tag, again.StatusCode)
				}
			}
			// What the tools read, where they are installed.
			tool := map[string]string{"br": "brotli", "zstd": "zstd"}[ask.want]
			if path, err := exec.LookPath(tool); err == nil {
				cmd := exec.Command(path, "-d", "-c")
				cmd.Stdin = bytes.NewReader(got.raw)
				if out, err := cmd.Output(); err != nil || !bytes.Equal(out, plain.raw) {
					t.Errorf("%s: %s cannot read it: %v", c.name, tool, err)
				}
			}
		}
	}
}

// An app that compresses nothing is not asked as a browser asks.
func TestAnAppThatCompressesNothingIsNotAskedAsABrowser(t *testing.T) {
	var asked atomic.Int64
	app := squeezingApp{picks: "br zstd"}
	squeezedFront(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept-Encoding"), "br") {
			asked.Add(1)
		}
		app.ServeHTTP(w, r)
	}), nil)
	if asked.Load() != 0 {
		t.Errorf("asked %d times", asked.Load())
	}
}

func TestWeights(t *testing.T) {
	for _, c := range []struct {
		lines  []string
		coding string
		want   float64
	}{
		{[]string{chromeOffer}, "zstd", 1},
		{[]string{chromeOffer}, "br", 1},
		{[]string{firefoxOffer}, "zstd", 0},
		{[]string{"gzip", "br"}, "br", 1},
		{[]string{"BR"}, "br", 1},
		{[]string{"brotli"}, "br", 0},
		{[]string{"br;q=0"}, "br", 0},
		{[]string{"br; q=0.000"}, "br", 0},
		{[]string{"br;q=0.5"}, "br", 0.5},
		{[]string{"br ;q=1"}, "br", 1},
		{[]string{"br;q=2"}, "br", 0},
		{[]string{"br;level=1"}, "br", 0},
		{nil, "br", 0},
	} {
		if got := weight(c.lines, c.coding); got != c.want {
			t.Errorf("%q weighs %s %v, want %v", c.lines, c.coding, got, c.want)
		}
	}
}

// The coding a trap goes out in, as Caddy and compression() choose it:
// by the client's weights, then zstd, br, gzip; Caddy reads the first
// line of Accept-Encoding, Node all of them.
func TestTheCodingByTheClientsWeights(t *testing.T) {
	for _, c := range []struct {
		picks []string
		lines []string
		want  string
	}{
		{[]string{"br"}, []string{"gzip, br;q=0.5"}, "gzip"},
		{[]string{"br"}, []string{"gzip;q=0.5, br"}, "br"},
		{[]string{"br"}, []string{"br;q=0, gzip"}, "gzip"},
		{[]string{"br"}, []string{"gzip, br"}, "br"},
		{[]string{"br"}, []string{"gzip", "br"}, "br"},
		{[]string{"br"}, []string{"br, deflate"}, "br"},
		{[]string{"br"}, []string{"deflate"}, ""},
		{[]string{"br"}, []string{"deflate", "gzip"}, "gzip"},
		{[]string{"zstd"}, []string{"deflate", "gzip"}, ""},
		{[]string{"zstd"}, []string{"gzip", "zstd"}, "gzip"},
		{[]string{"zstd"}, []string{"gzip, zstd;q=0.1"}, "gzip"},
		{[]string{"zstd"}, []string{"zstd, gzip"}, "zstd"},
		{[]string{"zstd"}, []string{"br, zstd;q=0.9"}, "zstd"},
		{[]string{"zstd"}, []string{firefoxOffer}, "gzip"},
		{nil, []string{chromeOffer}, "gzip"},
		{nil, []string{"br"}, ""},
		{[]string{"br", "zstd"}, []string{chromeOffer}, "zstd"},
		{[]string{"br", "zstd"}, []string{"br;q=1, zstd;q=0.9"}, "br"},
	} {
		p := &Parity{}
		for _, k := range c.picks {
			if p.picks == nil {
				p.picks = map[string]bool{}
			}
			p.picks[k] = true
		}
		r := httptest.NewRequest("GET", "/", nil)
		for _, l := range c.lines {
			r.Header.Add("Accept-Encoding", l)
		}
		if got := p.coding(r); got != c.want {
			t.Errorf("picks %v, asked with %q: %q, want %q", c.picks, c.lines, got, c.want)
		}
	}
}

// sizedPlan has HTML traps of these sizes, at /n<size>.html.
func sizedPlan(sizes ...int) string {
	var decoys []string
	for _, n := range sizes {
		decoys = append(decoys, fmt.Sprintf(`{"id": "n%d", "path": "/n%d.html", "content_type": "text/html; charset=utf-8", "body": %q}`, n, n, strings.Repeat("x", n)))
	}
	return `{"decoys": [` + strings.Join(decoys, ", ") + `]}`
}

// Where the app's compressor is one whose default start is known, a trap
// is compressed from there, below the smallest answer that serve saw
// compressed; and not where an answer said the app's is set otherwise.
func TestATrapIsCompressedFromWhereTheAppsCompressorStarts(t *testing.T) {
	caddy := squeezingApp{types: []string{"text/"}, os: 3, suffix: true, takesSuffixed: true}
	apache := squeezingApp{types: []string{"text/"}, os: 3, suffix: true, length: true}
	nginx := squeezingApp{types: []string{"text/"}, os: 3, headToo: true, weakens: true}
	express := squeezingApp{types: []string{"text/"}, os: 3}
	with := func(a squeezingApp, min int) squeezingApp { a.min = min; return a }
	for _, c := range []struct {
		name   string
		app    squeezingApp
		start  int    // where a trap is compressed from
		by     string // the compressor taken, "" for none
		probes []int
	}{
		// The base page, 1413 bytes, came compressed; the not-found
		// page, 132, plain.
		{"Caddy's encode", with(caddy, 513), 513, "Caddy's encode", []int{512, 513, 700}},
		{"compression()", with(express, 1024), 1024, "Express's compression()", []int{700, 1023, 1024, 1300}},
		// The not-found page came compressed: the smallest seen is 132.
		{"mod_deflate", with(apache, 69), 69, "Apache's mod_deflate", []int{68, 69, 100}},
		// Its error page left plain says nothing of where it starts.
		{"mod_deflate, its error page plain", func() squeezingApp { a := with(apache, 69); a.plainErrors = true; return a }(), 69, "Apache's mod_deflate", []int{68, 69, 100, 1300}},
		// nginx's default is often set otherwise: from the smallest seen.
		{"nginx's gzip", with(nginx, 20), 132, "", []int{20, 131, 132}},
		// Set otherwise, below the default: the not-found page shows it.
		{"Caddy from 100", with(caddy, 100), 132, "", []int{99, 131, 132}},
		// Above the not-found page and below the default: nothing shows
		// it, and a trap goes the default's way, as it went the base
		// page's before.
		{"compression() from 600", with(express, 600), 1024, "Express's compression()", []int{700, 1024}},
		// Signs of no compressor known: from the smallest seen.
		{"another", with(squeezingApp{types: []string{"text/"}, os: 3, headToo: true}, 513), 1413, "", []int{700, 1412, 1413}},
		// Set above the default, and an answer of 200 at start shows it:
		// the not-found page, 1082 bytes with the padding, came plain.
		{"compression() from 1200, a page of 1082 plain", func() squeezingApp { a := with(express, 1200); a.softMissing, a.pad = true, 950; return a }(), 2363, "", []int{1100, 2362, 2363}},
		{"another that drops the ETag", with(squeezingApp{types: []string{"text/"}, os: 3, dropsTag: true}, 513), 1413, "", []int{1100, 1413}},
	} {
		front, par := squeezedFrontOf(t, c.app, nil, sizedPlan(c.probes...))
		if from, by := par.CompressesFrom(); by != c.by || by != "" && from != c.start {
			t.Errorf("%s: taken for %q from %d", c.name, by, from)
		}
		// An answer of another status goes as before: Apache's error
		// pages are plain.
		if z := par.squeeze["text/html"]; c.by != "" && (z == nil || packs(z, http.StatusNotFound, 1000, true) != (z.from >= 0 && 1000 >= z.from)) {
			t.Errorf("%s: a not-found answer of 1000 bytes: %+v", c.name, z)
		}
		for _, n := range c.probes {
			got := fetchAs(t, "GET", front.URL+fmt.Sprintf("/n%d.html", n), "Accept-Encoding", "gzip")
			if packed := got.Header.Get("Content-Encoding") == "gzip"; packed != (n >= c.start) {
				t.Errorf("%s: a trap of %d bytes compressed %v", c.name, n, packed)
			}
		}
	}
	// An answer of the app's as large as the default that passes plain
	// says the app's is set otherwise: from then on a trap goes as before.
	front, par := squeezedFrontOf(t, with(express, 1100), nil, sizedPlan(1050))
	if from, _ := par.CompressesFrom(); from != 1024 {
		t.Fatalf("compression() from 1100: taken from %d", from)
	}
	if got := fetchAs(t, "GET", front.URL+"/n1050.html", "Accept-Encoding", "gzip"); got.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("before: %v", got.Header)
	}
	// From a client that asked for no trap: a flagged one's answers teach nothing.
	if own := fetchAs(t, "GET", front.URL+"/sized/1024", "Accept-Encoding", "gzip", "X-Test-Client", "192.0.2.9"); own.Header.Get("Content-Encoding") != "" || own.Header.Get("Content-Length") != "1024" {
		t.Fatalf("the app's own: %d %v", own.StatusCode, own.Header)
	}
	if got := fetchAs(t, "GET", front.URL+"/n1050.html", "Accept-Encoding", "gzip"); got.Header.Get("Content-Encoding") != "" {
		t.Errorf("after an answer of 1024 bytes passed plain: %v", got.Header)
	}
	if from, _ := par.CompressesFrom(); from != 0 {
		t.Errorf("after: taken from %d", from)
	}
}

// A type first seen compressed in passing is compressed from the
// compressor's default too, where its answer was no smaller and none as
// large of it went out plain.
func TestATypeSeenInPassingIsCompressedFromWhereTheCompressorStarts(t *testing.T) {
	jsonOf := func(sizes ...int) func(*Config) {
		return func(c *Config) {
			var decoys []string
			for _, n := range sizes {
				decoys = append(decoys, fmt.Sprintf(`{"id": "j%d", "path": "/j%d.json", "content_type": "application/json", "body": %q}`, n, n, `{"k":"`+strings.Repeat("v", n-8)+`"}`))
			}
			more, err := ParsePlan([]byte(`{"decoys": [` + strings.Join(decoys, ", ") + `]}`))
			if err != nil {
				t.Fatal(err)
			}
			c.Plan.Decoys = append(c.Plan.Decoys, more.Decoys...)
		}
	}
	packed := func(front string, n int) bool {
		a := fetchAs(t, "GET", fmt.Sprintf("%s/j%d.json", front, n), "Accept-Encoding", "gzip", "X-Test-Client", "203.0.113.200")
		return a.Header.Get("Content-Encoding") == "gzip"
	}
	express := squeezingApp{types: []string{"text/"}, os: 3, min: 1024}
	// The app's JSON of 1500 bytes passes compressed: from 1024.
	front, _ := squeezedFront(t, apiApp{squeezingApp: express, jsonMin: 1024}, jsonOf(1000, 1100))
	fetchAs(t, "GET", front.URL+"/api/1500", "Accept-Encoding", "gzip", "X-Test-Client", "192.0.2.9")
	if packed(front.URL, 1000) || !packed(front.URL, 1100) {
		t.Errorf("from 1024: 1000 bytes %v, 1100 %v", packed(front.URL, 1000), packed(front.URL, 1100))
	}
	// One of 1100 passed plain before: from the smallest seen, 1500.
	front, _ = squeezedFront(t, apiApp{squeezingApp: express, jsonMin: 1200}, jsonOf(1300, 1500))
	fetchAs(t, "GET", front.URL+"/api/1100", "Accept-Encoding", "gzip", "X-Test-Client", "192.0.2.9")
	fetchAs(t, "GET", front.URL+"/api/1500", "Accept-Encoding", "gzip", "X-Test-Client", "192.0.2.9")
	if packed(front.URL, 1300) || !packed(front.URL, 1500) {
		t.Errorf("after 1100 bytes plain: 1300 bytes %v, 1500 %v", packed(front.URL, 1300), packed(front.URL, 1500))
	}
}
