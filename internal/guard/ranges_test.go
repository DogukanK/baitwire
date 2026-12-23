package guard

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"maps"
	"mime"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/textproto"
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

// fileApp is a file server with a page at "/" and a text file at
// "/notes.txt", which answers a Range as one of three servers does: "go"
// as Go's own file code, which Caddy uses; "nginx"; "static" as
// serve-static. What it does with each Range was read off the three
// themselves; it is written here apart from the code under test.
type fileApp struct {
	style string
	notes *atomic.Int64 // the size of /notes.txt
	plain bool          // the page is no file: no Accept-Ranges
	asked *atomic.Int64 // requests with a Range
	parts string        // how it writes an answer of several parts: "nginx", "apache", or Go's for ""
}

// nginxBoundary counts the answers of several parts of the fake nginx.
var nginxBoundary atomic.Int64

// asWritten writes an answer of several parts that Go's code wrote in rec
// as nginx or Apache writes one, from what they were seen to write: a
// blank line first; nginx a boundary of 20 digits that counts up and
// Content-Type first, Apache one of 16 hex digits that stays, and
// "Content-type" and "Content-range".
func asWritten(style string, rec *httptest.ResponseRecorder, w http.ResponseWriter) {
	maps.Copy(w.Header(), rec.Header())
	ct := rec.Header().Get("Content-Type")
	if rec.Code != http.StatusPartialContent || !strings.HasPrefix(ct, "multipart/byteranges") {
		w.WriteHeader(rec.Code)
		w.Write(rec.Body.Bytes())
		return
	}
	r := multipart.NewReader(rec.Body, strings.TrimPrefix(ct, "multipart/byteranges; boundary="))
	b, typeName, rangeName := fmt.Sprintf("%020d", nginxBoundary.Add(1)), "Content-Type", "Content-Range"
	if style == "apache" {
		b, typeName, rangeName = "6235d64604181672", "Content-type", "Content-range"
	}
	var out bytes.Buffer
	for {
		p, err := r.NextRawPart()
		if err != nil {
			break
		}
		data, _ := io.ReadAll(p)
		fmt.Fprintf(&out, "\r\n--%s\r\n%s: %s\r\n%s: %s\r\n\r\n", b, typeName, p.Header.Get("Content-Type"), rangeName, p.Header.Get("Content-Range"))
		out.Write(data)
	}
	fmt.Fprintf(&out, "\r\n--%s--\r\n", b)
	w.Header().Set("Content-Type", "multipart/byteranges; boundary="+b)
	w.Header().Set("Content-Length", strconv.Itoa(out.Len()))
	w.WriteHeader(rec.Code)
	w.Write(out.Bytes())
}

var fileTime = time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC)

var rePart = regexp.MustCompile(`^(\d*)-(\d*)$`)

// parts reads the parts of a Range strictly: numbers and a dash. ok is
// false for anything else.
func strictParts(list string) (parts [][2]string, ok bool) {
	for _, f := range strings.Split(list, ",") {
		m := rePart.FindStringSubmatch(strings.TrimSpace(f))
		if m == nil || m[1] == "" && m[2] == "" || len(m[1]) > 18 || len(m[2]) > 18 {
			return nil, false
		}
		parts = append(parts, [2]string{m[1], m[2]})
	}
	return parts, true
}

// within is the parts that lie in a file of size bytes, as first and last
// byte. long says more of the last bytes than the file has are the whole
// file, as nginx reads them; serve-static passes over such a part.
func within(parts [][2]string, size int, long bool) (in [][2]int) {
	for _, p := range parts {
		a, _ := strconv.Atoi(p[0])
		b, _ := strconv.Atoi(p[1])
		switch {
		case p[0] == "":
			a, b = size-b, size-1
			if long && a < 0 {
				a = 0
			}
		case p[1] == "" || b > size-1:
			b = size - 1
		}
		if a < 0 || a > b {
			continue
		}
		in = append(in, [2]int{a, b})
	}
	return in
}

func (a fileApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Server", "files/"+a.style)
	var body, kind string
	switch r.URL.Path {
	case "/":
		body, kind = "<html><head><title>Shop</title></head><body>"+strings.Repeat("<p>item</p>", 60)+"</body></html>\n", "text/html"
	case "/notes.txt":
		body, kind = strings.Repeat("n", int(a.notes.Load())), "text/plain"
	default:
		h.Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html><body><h1>404 Not Found</h1></body></html>\n")
		return
	}
	h.Set("Content-Type", kind)
	if a.plain {
		io.WriteString(w, body)
		return
	}
	size := len(body)
	h.Set("Etag", fmt.Sprintf(`"%x-%x"`, fileTime.Unix(), size))
	if a.style == "static" {
		h.Set("Cache-Control", "public, max-age=0")
	}
	send := func(rng string) {
		r = r.Clone(r.Context())
		r.Header.Del("Range")
		if rng != "" {
			r.Header.Set("Range", rng)
		}
		h.Set("Accept-Ranges", "bytes")
		if a.parts == "" || !strings.Contains(rng, ",") {
			http.ServeContent(w, r, "", fileTime, strings.NewReader(body))
			return
		}
		head := r.Method == http.MethodHead
		g := r.Clone(r.Context())
		g.Method = http.MethodGet
		rec := httptest.NewRecorder()
		maps.Copy(rec.Header(), h)
		http.ServeContent(rec, g, "", fileTime, strings.NewReader(body))
		asWritten(a.parts, rec, headless{w, head})
	}
	refuse := func() {
		page := "<html>\r\n<head><title>416 Requested Range Not Satisfiable</title></head>\r\n<body>\r\n<center><h1>416 Requested Range Not Satisfiable</h1></center>\r\n</body>\r\n</html>\r\n"
		h.Set("Content-Type", "text/html")
		if a.style == "static" {
			page = "<!DOCTYPE html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<title>Error</title>\n</head>\n<body>\n<pre>Range Not Satisfiable</pre>\n</body>\n</html>\n"
			h.Set("Content-Type", "text/html; charset=utf-8")
			h.Set("Content-Security-Policy", "default-src 'none'")
			h.Set("X-Content-Type-Options", "nosniff")
			h.Set("Accept-Ranges", "bytes")
			h.Set("Last-Modified", fileTime.Format(http.TimeFormat))
		} else {
			h.Del("Etag")
		}
		h.Set("Content-Range", fmt.Sprintf("bytes */%d", size))
		h.Set("Content-Length", strconv.Itoa(len(page)))
		if a.style == "apache" {
			// Apache sends its refusal in chunks, with no length.
			page = "<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>416 Requested Range Not Satisfiable</title>\n</head><body>\n<h1>Requested Range Not Satisfiable</h1>\n</body></html>\n"
			h.Set("Content-Type", "text/html; charset=iso-8859-1")
			h.Del("Content-Length")
			w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
			w.(http.Flusher).Flush()
			if r.Method != http.MethodHead {
				io.WriteString(w, page)
			}
			return
		}
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
		if r.Method != http.MethodHead {
			io.WriteString(w, page)
		}
	}
	rng := r.Header.Get("Range")
	if rng != "" && a.asked != nil {
		a.asked.Add(1)
	}
	if rng == "" || a.style == "go" {
		send(rng)
		return
	}
	const b = "bytes="
	written := func(in [][2]int) string {
		var list []string
		for _, p := range in {
			list = append(list, fmt.Sprintf("%d-%d", p[0], p[1]))
		}
		return b + strings.Join(list, ",")
	}
	switch a.style {
	case "nginx":
		if len(rng) < len(b) || !strings.EqualFold(rng[:len(b)], b) {
			send("")
			return
		}
		if strings.TrimSpace(rng[len(b):]) == "" {
			send("")
			return
		}
		parts, ok := strictParts(rng[len(b):])
		if !ok {
			refuse()
			return
		}
		in := within(parts, size, true)
		sum := 0
		for _, p := range in {
			sum += p[1] - p[0] + 1
		}
		switch {
		case len(in) == 0:
			refuse()
		case len(in) > 1 && (sum > size || sum+256*len(in) > size+4096):
			send("")
		default:
			send(written(in))
		}
	case "apache":
		// As Apache 2.4.72 was seen to: the whole file for a Range with
		// a space or a sign in it, for one it cannot read, and for one
		// with a reversed part or the last no bytes anywhere in it;
		// nothing between two commas is passed over.
		if len(rng) < len(b) || !strings.EqualFold(rng[:len(b)], b) || strings.ContainsAny(rng[len(b):], " \t+") {
			send("")
			return
		}
		var fields []string
		for f := range strings.SplitSeq(rng[len(b):], ",") {
			if f != "" {
				fields = append(fields, f)
			}
		}
		parts, ok := strictParts(strings.Join(fields, ","))
		if !ok || len(fields) == 0 {
			send("")
			return
		}
		for _, p := range parts {
			a, _ := strconv.Atoi(p[0])
			z, _ := strconv.Atoi(p[1])
			if p[0] == "" && z == 0 || p[0] != "" && p[1] != "" && a > z {
				send("")
				return
			}
		}
		in := within(parts, size, true)
		if len(in) == 0 {
			refuse()
			return
		}
		send(written(in))
	case "static":
		parts, ok := strictParts(strings.TrimPrefix(rng, b))
		if !strings.HasPrefix(rng, b) || !ok {
			send("")
			return
		}
		in := within(parts, size, false)
		if len(in) == 0 {
			refuse()
			return
		}
		slices.SortFunc(in, func(x, y [2]int) int { return x[0] - y[0] })
		one := in[0]
		for _, p := range in[1:] {
			if p[0] > one[1]+1 {
				send("")
				return
			}
			one[1] = max(one[1], p[1])
		}
		send(written([][2]int{one}))
	}
}

// rangedFront is serve in front of a fileApp, with a file trap at
// /todo.txt, and the app's own /notes.txt made the trap's size.
func rangedFront(t *testing.T, app fileApp) (front, up *httptest.Server, par *Parity, size int) {
	t.Helper()
	app.notes = new(atomic.Int64)
	app.notes.Store(100)
	up = httptest.NewServer(app)
	t.Cleanup(up.Close)
	plan, err := ParsePlan([]byte(`{"decoys": [{"id": "todo", "path": "/todo.txt", "content_type": "text/plain", "body": "todo\n\nDEPLOY_TOKEN={{hex DEPLOY_TOKEN}}\n` + strings.Repeat("- call the courier before Friday\\n", 40) + `"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	asks := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	par, err = Learn(context.Background(), mustURL(t, up.URL), asks)
	if err != nil {
		t.Fatal(err)
	}
	front = httptest.NewServer(New(proxy.Forward(mustURL(t, up.URL)), Config{Plan: plan, Minter: m, Alerts: io.Discard, Parity: par}))
	t.Cleanup(front.Close)
	whole := fetchAs(t, "GET", front.URL+"/todo.txt")
	if whole.StatusCode != 200 || !strings.Contains(string(whole.raw), "DEPLOY_TOKEN=") {
		t.Fatalf("the trap: %d %q", whole.StatusCode, whole.raw)
	}
	app.notes.Store(int64(len(whole.raw)))
	return front, up, par, len(whole.raw)
}

// shapeOfAnswer is what a client can compare of two answers to a Range:
// the status, the headers but for the values that are each file's own,
// and of the body its length, and its text where it is a refusal.
func shapeOfAnswer(a fetched) string {
	var lines []string
	for k, v := range a.Header {
		switch k {
		case "Date":
			continue
		case "Etag", "Last-Modified":
			v = []string{"its own"}
		case "Content-Type":
			v = []string{regexp.MustCompile(`boundary=\S+`).ReplaceAllString(v[0], "boundary=B")}
		}
		lines = append(lines, k+": "+strings.Join(v, ", "))
	}
	slices.Sort(lines)
	body := fmt.Sprintf("%d bytes", len(a.raw))
	if a.StatusCode == http.StatusRequestedRangeNotSatisfiable {
		body = string(a.raw)
	}
	if _, params, _ := mime.ParseMediaType(a.Header.Get("Content-Type")); params["boundary"] != "" {
		// As written, with the boundary's digits and each part's bytes
		// left out: nginx's counts up.
		b := params["boundary"]
		body = strings.ReplaceAll(string(a.raw), b, regexp.MustCompile(`[0-9a-f]`).ReplaceAllString(b, "x"))
		body = regexp.MustCompile(`(?s)(\r\n\r\n).*?(\r\n--)`).ReplaceAllString(body, "${1}<its bytes>${2}")
	}
	return fmt.Sprintf("%d\n%s\n%s", a.StatusCode, strings.Join(lines, "\n"), body)
}

// A file trap answers a Range as the app's own file of its size does,
// behind each of three file servers: the part, the parts, the whole file,
// or that server's refusal.
func TestAFileTrapAnswersARangeAsTheAppsFileDoes(t *testing.T) {
	for _, app := range []fileApp{{style: "go"}, {style: "nginx", parts: "nginx"}, {style: "static"}, {style: "nginx"}, {style: "nginx", parts: "apache"}} {
		style := app.style + " " + app.parts
		front, up, par, size := rangedFront(t, app)
		if par.ranges == nil || par.ranges[rangePast] == nil || par.ranges[rangePast].status != 416 {
			t.Fatalf("%s: what was learned: %+v", style, par.ranges)
		}
		if par.joinsParts != (app.style == "static") || par.costlyParts != (app.style == "nginx") {
			t.Errorf("%s: joins parts %v, counts them as nginx does %v", style, par.joinsParts, par.costlyParts)
		}
		n := strconv.Itoa
		many := func(k int) string {
			var list []string
			for i := range k {
				list = append(list, n(2*i)+"-"+n(2*i))
			}
			return "bytes=" + strings.Join(list, ",")
		}
		for _, rng := range []string{
			"bytes=0-0", "bytes=0-", "bytes=10-19", "bytes=" + n(size-1) + "-", "bytes=10-999999", "bytes=-7", "bytes=-" + n(size), "bytes= 0-5", "bytes=0-5 ", "bytes=000-005",
			"bytes=999999-", "bytes=999999-1000005", "bytes=" + n(size) + "-", "bytes=999999-,888888-",
			"bytes=9-3", "bytes=-0", "bytes=-999999", "bytes=-" + n(size+1),
			"bytes=-", "bytes=abc-def", "bytes=0-4,abc", "bytes=-5-10", "bytes=5",
			"items=0-5", "0-5", "bytes = 0 - 5", "BYTES=0-5", "Bytes=0-5", "Bytes=999999-", "BYTES=9-3",
			"bytes=0-4,10-14", "bytes=10-14,0-4", "bytes=0-4, 10-14", "bytes=0-0,2-2,4-4", "bytes=0-4,999999-",
			"bytes=0-9,5-14", "bytes=0-4,5-9", "bytes=0-4,0-4", "bytes=0-,0-", "bytes=0-4,0-", "bytes=0-900,100-1000",
			"bytes=0-4,-0", "bytes=-0,-0", "bytes=0-4,,10-14", "bytes=0-4,", "bytes=+0-5", "bytes=", "bytes= ", "bytes=,",
			many(8), many(40), many((size + 4096) / 257), many((size+4096)/257 + 1),
			"bytes=999999-,", "bytes=0-4,9-3", "bytes=9-3,0-4", "bytes=9-3,5-4", "bytes=0-4,9-3,6-7", "bytes=0-4,9-3,5-7", "bytes=999999-,9-3",
			"bytes=0-4,a-b", "bytes=a-b,0-4", "bytes=a-b,c-d", "bytes=0-4,x", "bytes=0-4,-", "bytes=0-4,--1", "bytes=0-4,9-x", "bytes=0-4,a-b,9-3",
			"bytes=0-4,,9-3", "bytes=0-4,,a-b", "bytes=-0,9-3", "bytes=-5,9-3", "bytes=-999999,9-3",
			"bytes=-999999,0-4", "bytes=0-4,-999999",
			"bytes=-0,999999-", "bytes=999999-,-0", "bytes=-5,999999-", "bytes=-999999,999999-", "bytes=-" + n(size) + ",0-4", "bytes=0-4,-" + n(size), "bytes=-" + n(size) + ",999999-",
			"bytes=-0,9-3", "bytes=-0,a-b", "bytes=-0,,0-4", "bytes=-0,0-4,9-3", "bytes=-0,-0,9-3", "bytes=-999999,0-4,9-3", "bytes=-999999,-999999",
			"bytes=" + strings.Repeat("999999-,", 200) + "-0,0-4", "bytes=" + strings.Repeat("999999-,", 200) + "-0", "bytes=" + strings.Repeat(",", 250) + "0-4", "bytes=" + strings.Repeat(",", 250),
			"bytes=" + strings.Repeat("0-0,", 300) + "0-0", "bytes=" + strings.Repeat("0-4,", 199) + "9-3", "bytes=" + strings.Repeat("a-b,", 250) + "0-4",
			"bytes=" + strings.Repeat("0-0,", 199) + "2-2", "bytes=" + strings.Repeat("0-0,", 200) + "2-2",
			"bytes=" + strings.Repeat("999999-,", 200) + "999999-", "bytes=" + strings.Repeat("999999-,", 200) + "0-4",
			"bytes=" + strings.Repeat("999999-,", 199) + "0-4,9-3", "bytes=" + strings.Repeat("999999-,", 200) + "0-4,6-7",
			"bytes=" + strings.Repeat("0-0,", 200) + "1-1", "bytes=" + strings.Repeat("9-3,", 200) + "9-3", "bytes=" + strings.Repeat("9-3,", 200) + "0-4",
		} {
			for _, method := range []string{"GET", "HEAD"} {
				own := shapeOfAnswer(fetchAs(t, method, up.URL+"/notes.txt", "Range", rng))
				trap := shapeOfAnswer(fetchAs(t, method, front.URL+"/todo.txt", "Range", rng))
				if own != trap {
					t.Errorf("%s, %s with Range %q:\nthe app's file:\n%s\nthe trap:\n%s", style, method, rng, own, trap)
				}
			}
		}
		// The parts are the trap's own bytes.
		whole := fetchAs(t, "GET", front.URL+"/todo.txt")
		if part := fetchAs(t, "GET", front.URL+"/todo.txt", "Range", "bytes=6-17"); part.StatusCode != 206 || string(part.raw) != string(whole.raw[6:18]) {
			t.Errorf("%s: bytes 6 to 17: %d %q, of %q", style, part.StatusCode, part.raw, whole.raw[:20])
		}
		// A condition comes before the range: a copy that is current is
		// not refused for the part asked of it, and a part asked of
		// another copy is the whole file.
		tag := whole.Header.Get("Etag")
		if tag == "" {
			t.Fatalf("%s: the trap has no ETag: %v", style, whole.Header)
		}
		if a := fetchAs(t, "GET", front.URL+"/todo.txt", "Range", "bytes=999999-", "If-None-Match", tag); a.StatusCode != 304 || len(a.raw) != 0 {
			t.Errorf("%s: a range past the end of a current copy: %d %q", style, a.StatusCode, a.raw)
		}
		if a := fetchAs(t, "GET", front.URL+"/todo.txt", "Range", "bytes=999999-", "If-Range", `"another"`); a.StatusCode != 200 || len(a.raw) != size {
			t.Errorf("%s: a range past the end of another copy: %d, %d bytes", style, a.StatusCode, len(a.raw))
		}
	}
}

// Behind nginx the refusal is nginx's page, without the file's ETag and
// date; behind serve-static it is Express's, which keeps them: the trap's
// own, and its own size in Content-Range.
func TestARefusedRangeIsTheAppsOwnRefusal(t *testing.T) {
	front, _, _, size := rangedFront(t, fileApp{style: "nginx"})
	whole := fetchAs(t, "GET", front.URL+"/todo.txt")
	if whole.Header.Get("Etag") == "" || whole.Header.Get("Last-Modified") == "" || whole.Header.Get("Accept-Ranges") != "bytes" {
		t.Fatalf("behind nginx, the whole trap: %v", whole.Header)
	}
	a := fetchAs(t, "GET", front.URL+"/todo.txt", "Range", "bytes=999999-")
	if a.StatusCode != 416 || !strings.Contains(string(a.raw), "<center><h1>416 Requested Range Not Satisfiable</h1></center>") || a.Header.Get("Content-Type") != "text/html" {
		t.Errorf("behind nginx: %d %v %q", a.StatusCode, a.Header, a.raw)
	}
	if a.Header.Get("Content-Range") != "bytes */"+strconv.Itoa(size) || a.ContentLength != int64(len(a.raw)) {
		t.Errorf("behind nginx: Content-Range %q for a trap of %d bytes, Content-Length %d for %d", a.Header.Get("Content-Range"), size, a.ContentLength, len(a.raw))
	}
	for _, k := range []string{"Etag", "Last-Modified", "Accept-Ranges", "X-Content-Type-Options"} {
		if a.Header.Get(k) != "" {
			t.Errorf("behind nginx: the refusal has %s: %q", k, a.Header.Get(k))
		}
	}
	if a.Header.Get("Server") != "files/nginx" {
		t.Errorf("behind nginx: Server %q", a.Header.Get("Server"))
	}
	if strings.Contains(string(a.raw), "invalid range") {
		t.Errorf("Go's own line of text went out: %q", a.raw)
	}
	if head := fetchAs(t, "HEAD", front.URL+"/todo.txt", "Range", "bytes=999999-"); head.StatusCode != 416 || len(head.raw) != 0 || head.ContentLength != int64(len(a.raw)) {
		t.Errorf("behind nginx, a HEAD: %d, %d bytes, Content-Length %d", head.StatusCode, len(head.raw), head.ContentLength)
	}

	front, _, _, size = rangedFront(t, fileApp{style: "static"})
	whole = fetchAs(t, "GET", front.URL+"/todo.txt")
	a = fetchAs(t, "GET", front.URL+"/todo.txt", "Range", "bytes=999999-")
	if a.StatusCode != 416 || !strings.Contains(string(a.raw), "<pre>Range Not Satisfiable</pre>") || a.Header.Get("Content-Security-Policy") != "default-src 'none'" || a.Header.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("behind serve-static: %d %v %q", a.StatusCode, a.Header, a.raw)
	}
	if a.Header.Get("Etag") != whole.Header.Get("Etag") || a.Header.Get("Etag") == "" || a.Header.Get("Last-Modified") != whole.Header.Get("Last-Modified") || a.Header.Get("Accept-Ranges") != "bytes" || a.Header.Get("Cache-Control") != whole.Header.Get("Cache-Control") {
		t.Errorf("behind serve-static, the refusal: %v\nthe whole trap: %v", a.Header, whole.Header)
	}
	if a.Header.Get("Content-Range") != "bytes */"+strconv.Itoa(size) {
		t.Errorf("behind serve-static: Content-Range %q for a trap of %d bytes", a.Header.Get("Content-Range"), size)
	}
}

// A refusal that the app sent at start had headers of that one answer:
// a cookie, an age, a request's id. None of them goes out with a trap's
// refusal, nor a header of the trap's own that the app's refusal has not.
func TestARefusalCarriesNothingOfTheOneAskedAtStart(t *testing.T) {
	refusal := &ranged{status: 416, body: []byte("no such range\n"), header: http.Header{
		"Content-Type": {"text/html"}, "Content-Range": {"bytes */700"}, "Content-Length": {"14"}, "Server": {"shop"},
		"Set-Cookie": {"session=of-the-probe"}, "X-Request-Id": {"req-0000"}, "Age": {"3"}, "Expires": {"soon"}, "Location": {"/elsewhere"},
		"Etag": {`"the-base-pages"`}, "Last-Modified": {"long ago"}, "X-Frame-Options": {"DENY"}, "Vary": {"Origin"},
	}}
	par := &Parity{
		ranges:    map[string]*ranged{rangePast: refusal, rangeUnread: {status: 200}, rangeLoose: {status: 206}},
		rangeBase: http.Header{"Server": {"shop"}, "Etag": {`"the-base-pages"`}, "Accept-Ranges": {"bytes"}, "Vary": {"Accept-Encoding"}},
		varying:   map[string]shape{"X-Request-Id": {}},
	}
	serve := func(rng string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", "/todo.txt", nil)
		r.Header.Set("Range", rng)
		rec := httptest.NewRecorder()
		h := rec.Header()
		h.Set("Content-Type", "text/plain")
		h.Set("Etag", `"the-traps-own"`)
		h.Set("Last-Modified", fileTime.Format(http.TimeFormat))
		h.Set("Accept-Ranges", "bytes")
		h.Set("Server", "shop")
		h.Set("X-Request-Id", "req-9999")
		h.Set("Vary", "Accept-Encoding")
		h.Set("Cache-Control", "private") // the plan's, for this trap
		h.Set("Content-Disposition", "attachment")
		par.serveFile(rec, r, "a file of some bytes")
		return rec
	}
	rec := serve("bytes=999999-")
	if rec.Code != 416 || rec.Body.String() != "no such range\n" {
		t.Fatalf("%d %q", rec.Code, rec.Body.String())
	}
	want := map[string]string{
		"Content-Type": "text/html", "Content-Range": "bytes */20", "Content-Length": "14", "Server": "shop",
		"Etag": `"the-traps-own"`, "Last-Modified": fileTime.Format(http.TimeFormat), "X-Request-Id": "req-9999", "X-Frame-Options": "DENY", "Vary": "Origin",
	}
	for k, v := range want {
		if got := rec.Header().Get(k); got != v {
			t.Errorf("%s: %q, want %q", k, got, v)
		}
	}
	for k := range rec.Header() {
		if _, ok := want[k]; !ok {
			t.Errorf("the refusal has %s: %q", k, rec.Header().Get(k))
		}
	}
	// What the app sent whole, a trap sends whole; and where the app was
	// seen to send a part of a kind that Go's code refuses for this file,
	// the refusal is the app's all the same.
	if rec := serve("bytes=a-b"); rec.Code != 200 || rec.Body.String() != "a file of some bytes" || rec.Header().Get("Content-Range") != "" {
		t.Errorf("a range the app answered whole: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	if rec := serve("bytes=999999-,"); rec.Code != 416 || rec.Body.String() != "no such range\n" {
		t.Errorf("a list past the end: %d %q", rec.Code, rec.Body.String())
	}
	// A HEAD's refusal has no body, whatever writer it is written to.
	r := httptest.NewRequest("HEAD", "/todo.txt", nil)
	r.Header.Set("Range", "bytes=999999-")
	head := httptest.NewRecorder()
	head.Header().Set("Content-Type", "text/plain")
	par.serveFile(head, r, "a file of some bytes")
	if head.Code != 416 || head.Body.Len() != 0 || head.Header().Get("Content-Length") != "14" {
		t.Errorf("a HEAD: %d %q, Content-Length %q", head.Code, head.Body.String(), head.Header().Get("Content-Length"))
	}
	// An answer at start that was no refusal is never written as one.
	par.ranges = map[string]*ranged{rangePast: {status: 200}, rangeLoose: {status: 206}}
	if rec := serve("bytes=a-b"); rec.Code != 416 || !strings.Contains(rec.Body.String(), "invalid range") || rec.Header().Get("Content-Type") == "" {
		t.Errorf("with no refusal seen: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}
	// Parts that make nothing are not asked of Go's code as a part.
	par.ranges, par.joinsParts = map[string]*ranged{rangePast: refusal}, true
	if rec := serve("bytes=-0,-0"); rec.Code == 416 && strings.Contains(rec.Body.String(), "invalid range") {
		t.Errorf("two parts of no bytes: %d %q", rec.Code, rec.Body.String())
	}
}

// Where the app's page is no file that takes ranges, or the app does not
// answer in time, nothing is learned and a trap answers as before.
func TestWhereNoRangeWasLearned(t *testing.T) {
	asked := new(atomic.Int64)
	_, _, par, _ := rangedFront(t, fileApp{style: "nginx", plain: true, asked: asked})
	if par.ranges != nil || asked.Load() != 0 || par.RangesCut() {
		t.Errorf("a page that is no file: %+v, %d requests with a Range, cut %v", par.ranges, asked.Load(), par.RangesCut())
	}
	// A Parity that learned nothing refuses as Go's code does.
	var none *Parity
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("Range", "bytes=999999-")
	rec := httptest.NewRecorder()
	rec.Header().Set("Last-Modified", fileTime.Format(http.TimeFormat))
	none.serveFile(rec, r, "a file of some bytes")
	if rec.Code != 416 || !strings.Contains(rec.Body.String(), "invalid range") {
		t.Errorf("with nothing learned: %d %q", rec.Code, rec.Body.String())
	}
	// An app that stalls on the questions: none of it is kept.
	was := rangeWait
	rangeWait = 2 * time.Second // room for the first, plain request on a loaded machine; the stall below outlasts it
	t.Cleanup(func() { rangeWait = was })
	var n atomic.Int64
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" && n.Add(1) > 3 {
			select {
			case <-r.Context().Done():
			case <-time.After(30 * time.Second):
			}
			return
		}
		fileApp{style: "nginx", notes: new(atomic.Int64)}.ServeHTTP(w, r)
	}))
	defer slow.Close()
	p := &Parity{}
	p.LearnRanges(context.Background(), mustURL(t, slow.URL), slow.Client())
	if p.ranges != nil || p.costlyParts || p.joinsParts || !p.RangesCut() {
		t.Errorf("after an app that stalled: %+v, cut %v", p.ranges, p.RangesCut())
	}
	rangeWait = was // the rest counts requests, not time: a loaded machine must not cut them short
	// One question that gets no answer, and none of the answers is kept.
	for lost := 1; lost <= 16; lost++ {
		var n atomic.Int64
		deaf := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if n.Add(1) == int64(lost) {
				panic(http.ErrAbortHandler)
			}
			fileApp{style: "nginx", notes: new(atomic.Int64)}.ServeHTTP(w, r)
		}))
		p := &Parity{}
		p.LearnRanges(context.Background(), mustURL(t, deaf.URL), &http.Client{Transport: &http.Transport{DisableKeepAlives: true}})
		deaf.Close()
		if p.ranges != nil || p.costlyParts || p.joinsParts || p.RangesCut() != (lost > 1) || n.Load() != int64(lost) {
			t.Errorf("request %d unanswered: learned %+v, cut %v, after %d requests", lost, p.ranges, p.RangesCut(), n.Load())
		}
	}
	// With every answer: sixteen requests.
	n.Store(0)
	all := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n.Add(1)
		fileApp{style: "nginx", notes: new(atomic.Int64)}.ServeHTTP(w, r)
	}))
	defer all.Close()
	p = &Parity{}
	p.LearnRanges(context.Background(), mustURL(t, all.URL), all.Client())
	if p.ranges == nil || n.Load() != 16 || p.RangesCut() || !p.readsLong {
		t.Errorf("an app that answers: %+v after %d requests", p.ranges, n.Load())
	}
}

// An answer at start that is none of the three a kind is known by is
// kept as nothing: a whole file of another size, one part where two were
// asked for, a part beside the one passed over that is not that part. A
// trap then answers such a Range as Go's code does. And a page sent
// without its length is not asked at all: what came may not be all of it.
func TestWhatTheAppDidThatIsNoKnownAnswer(t *testing.T) {
	page := strings.Repeat("<p>item</p>", 60)
	odd := map[string]func(w http.ResponseWriter){
		"items=0-0": func(w http.ResponseWriter) { io.WriteString(w, "no such unit") },
		"bytes=0-0,2-2": func(w http.ResponseWriter) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-0/%d", len(page)))
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, page[:1])
		},
		"bytes=0-0,a-b": func(w http.ResponseWriter) {
			w.Header().Set("Content-Range", fmt.Sprintf("bytes 0-1/%d", len(page)))
			w.WriteHeader(http.StatusPartialContent)
			io.WriteString(w, page[:2])
		},
	}
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		if do := odd[r.Header.Get("Range")]; do != nil {
			do(w)
			return
		}
		w.Header().Set("Accept-Ranges", "bytes")
		http.ServeContent(w, r, "", fileTime, strings.NewReader(page))
	}))
	defer app.Close()
	p := &Parity{}
	p.LearnRanges(context.Background(), mustURL(t, app.URL), app.Client())
	if p.ranges == nil || p.ranges[rangePast] == nil {
		t.Fatalf("learned: %+v", p.ranges)
	}
	for _, kind := range []string{rangeUnit, rangeParts, rangeAmongUnread} {
		if did := p.ranges[kind]; did != nil {
			t.Errorf("%s: kept as %d", kind, did.status)
		}
	}
	// Go's code refuses a list with a part it cannot read: so does the trap.
	r := httptest.NewRequest("GET", "/todo.txt", nil)
	r.Header.Set("Range", "bytes=0-4,a-b")
	rec := httptest.NewRecorder()
	p.serveFile(rec, r, "a file of some bytes")
	if rec.Code != http.StatusRequestedRangeNotSatisfiable {
		t.Errorf("a part beside one that cannot be read: %d %q", rec.Code, rec.Body.String())
	}

	var asked atomic.Int64
	chunked := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			asked.Add(1)
		}
		w.Header().Set("Accept-Ranges", "bytes")
		w.Header().Set("Content-Type", "text/html")
		w.(http.Flusher).Flush() // no length: sent in chunks
		io.WriteString(w, page)
	}))
	defer chunked.Close()
	p = &Parity{}
	p.LearnRanges(context.Background(), mustURL(t, chunked.URL), chunked.Client())
	if p.ranges != nil || asked.Load() != 0 || p.RangesCut() {
		t.Errorf("a page without its length: %+v, %d asked with a Range, cut %v", p.ranges, asked.Load(), p.RangesCut())
	}
}

// What a server that was not one of the three would have a trap do, where
// it was seen to answer otherwise than they do.
func TestRangesOfAServerNotSeenBefore(t *testing.T) {
	size := 100
	none := "bytes=100-"
	past := &ranged{status: 416, header: http.Header{"Content-Type": {"text/html"}}, body: []byte("past")}
	reversed := &ranged{status: 416, header: http.Header{"Content-Type": {"text/html"}}, body: []byte("reversed")}
	for _, c := range []struct {
		name      string
		par       *Parity
		rng, want string // want: the Range Go's code is asked, "" for none
		refusal   *ranged
	}{
		// It passes over a part that ends before it starts, answers the
		// last no bytes, and refuses a reversed part alone: the last no
		// bytes is what Go's code is asked for, and not refused as reversed.
		{"the last no bytes beside a reversed part", &Parity{ranges: map[string]*ranged{rangeAmongReversed: {status: 206}, rangeNothing: {status: 206}, rangeReversed: reversed, rangePast: past}},
			"bytes=-0,9-3", "bytes=-0", past},
		// It reads a long list and was not seen to refuse a part past the
		// end: a list with nothing in the file is still no part of it.
		{"a long list of nothing in the file", &Parity{readsLong: true, ranges: map[string]*ranged{}},
			"bytes=" + strings.Repeat("999999-,", 250) + "999999-", none, nil},
		// It was seen to refuse a part past the end: a Range that Go's code
		// refuses is refused in its words.
		{"what Go's code refuses", &Parity{ranges: map[string]*ranged{rangePast: past}},
			"bytes=a-b", "bytes=a-b", past},
		// It was not seen to pass over a part beside others: Go's code
		// refuses the list.
		{"a reversed part not seen", &Parity{ranges: map[string]*ranged{rangePast: past}},
			"bytes=0-4,9-3", "bytes=0-4,9-3", past},
	} {
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header.Set("Range", c.rng)
		got, refusal := c.par.ranging(r, size)
		if got.Header.Get("Range") != c.want || refusal != c.refusal {
			t.Errorf("%s: Go's code is asked %q with the refusal %+v, want %q with %+v", c.name, got.Header.Get("Range"), refusal, c.want, c.refusal)
		}
	}
}

func TestRangeKinds(t *testing.T) {
	for _, c := range []struct {
		h     string
		kind  string
		parts string
	}{
		{"bytes=0-0", "", "0+1"},
		{"bytes=0-", "", "0+100"},
		{"bytes=90-200", "", "90+10"},
		{"bytes=-7", "", "93+7"},
		{"bytes=-100", "", "0+100"},
		{"bytes= 0-5", "", "0+6"},
		{"bytes=100-", rangePast, ""},
		{"bytes=500-600", rangePast, ""},
		{"bytes=500-,600-", rangePast, ""},
		{"bytes=500-3", rangePast, ""}, // past the end before it is reversed, as Go's code reads it
		{"bytes=9-3", rangeReversed, ""},
		{"bytes=0-4,9-3", rangeAmongReversed, "0+5"},
		{"bytes=9-3,5-4", rangeAmongReversed, ""},
		{"bytes=0-4,,9-3", rangeLoose, "0+5"},
		{"bytes=0-4,a-b,9-3", rangeAmongUnread, "0+5"},
		{"bytes=-0", rangeNothing, "100+0"},
		{"bytes=-101", rangeLong, "0+100"},
		{"bytes=-", rangeUnread, ""},
		{"bytes=", "", ""},
		{"bytes= ", "", ""},
		{"bytes=,", rangeLoose, ""},
		{"bytes=a-b", rangeUnread, ""},
		{"bytes=5", rangeUnread, ""},
		{"bytes=-5-10", rangeUnread, ""},
		{"bytes=0-4,abc", rangeAmongUnread, "0+5"},
		{"bytes=0-99999999999999999999999", rangeUnread, ""},
		{"items=0-5", rangeUnit, ""},
		{"0-5", rangeUnit, ""},
		{"byte", rangeUnit, ""},
		{"bytes = 0-5", rangeUnit, ""},
		{"BYTES=0-5", rangeCase, ""},
		{"Bytes=", rangeCase, ""},
		{"bytes=0-4,10-14", rangeParts, "0+5 10+5"},
		{"bytes=0-4,500-", "", "0+5"}, // one part in the file: every server sends it
		{"bytes=0-4,-0", rangeParts, "0+5 100+0"},
		{"bytes=0-4,-200", rangeParts, "0+5 0+100"},
		{"bytes=0-4,", rangeLoose, "0+5"},
		{"bytes=0-4,,10-14", rangeLoose, "0+5 10+5"},
		{"bytes=+0-5", rangeLoose, "0+6"},
		{"bytes=0-+5", rangeLoose, "0+6"},
		{"bytes=" + strings.Repeat("0-0,", 199) + "0-0", rangeParts, strings.TrimSuffix(strings.Repeat("0+1 ", 200), " ")},
		{"bytes=" + strings.Repeat("0-0,", 200) + "0-0", "", ""}, // more than Go's code reads: no Range to it
		{"bytes=" + strings.Repeat("a,", 200) + "b", "", ""},
	} {
		kind, parts := rangeKind(c.h, 100)
		var got []string
		for _, p := range parts {
			got = append(got, fmt.Sprintf("%d+%d", p.start, p.length))
		}
		if kind != c.kind || strings.Join(got, " ") != c.parts {
			t.Errorf("rangeKind(%q) = %q %v, want %q %q", c.h, kind, got, c.kind, c.parts)
		}
	}
	for _, c := range []struct {
		parts []piece
		one   piece
		ok    bool
	}{
		{[]piece{{start: 0, length: 5}, {start: 5, length: 5}}, piece{start: 0, length: 10}, true},
		{[]piece{{start: 5, length: 5}, {start: 0, length: 5}}, piece{start: 0, length: 10}, true},
		{[]piece{{start: 0, length: 10}, {start: 2, length: 3}}, piece{start: 0, length: 10}, true},
		{[]piece{{start: 0, length: 5}, {start: 3, length: 10}, {start: 13, length: 1}}, piece{start: 0, length: 14}, true},
		{[]piece{{start: 0, length: 5}, {start: 6, length: 5}}, piece{}, false},
	} {
		if one, ok := joined(c.parts); one != c.one || ok != c.ok {
			t.Errorf("joined(%v) = %v %v", c.parts, one, ok)
		}
	}
}

// headless writes no body for a HEAD.
type headless struct {
	http.ResponseWriter
	head bool
}

func (h headless) Write(b []byte) (int, error) {
	if h.head {
		return len(b), nil
	}
	return h.ResponseWriter.Write(b)
}

// The boundary of a trap's answer of several parts: nginx's counts up with
// each answer, Apache's stays the app's, Go's is new each time. An answer
// that is not one of those forms is left as Go writes it.
func TestTheBoundaryOfAnAnswerOfParts(t *testing.T) {
	boundary := func(front string) string {
		a := fetchAs(t, "GET", front+"/todo.txt", "Range", "bytes=0-4,10-14")
		_, params, _ := mime.ParseMediaType(a.Header.Get("Content-Type"))
		return params["boundary"]
	}
	front, _, par, _ := rangedFront(t, fileApp{style: "nginx", parts: "nginx"})
	if par.partsForm == nil || par.partsForm.count == nil || par.partsForm.width != 20 {
		t.Fatalf("nginx's form: %+v", par.partsForm)
	}
	one, two := boundary(front.URL), boundary(front.URL)
	a, _ := strconv.ParseUint(one, 10, 64)
	b, _ := strconv.ParseUint(two, 10, 64)
	if len(one) != 20 || b != a+1 {
		t.Errorf("nginx: %s, then %s", one, two)
	}
	front, _, _, _ = rangedFront(t, fileApp{style: "nginx", parts: "apache"})
	if one, two := boundary(front.URL), boundary(front.URL); one != "6235d64604181672" || two != one {
		t.Errorf("Apache: %s, then %s", one, two)
	}
	front, _, par, _ = rangedFront(t, fileApp{style: "go"})
	if one, two := boundary(front.URL), boundary(front.URL); par.partsForm != nil || len(one) != 60 || one == two {
		t.Errorf("Go's: %+v, %s, then %s", par.partsForm, one, two)
	}
	for _, c := range []struct{ name, ct, body string }{
		{"no boundary", "multipart/byteranges", "\r\n--1\r\nContent-Type: a\r\nContent-Range: b\r\n\r\nx\r\n--1--\r\n"},
		{"a boundary of no form known", "multipart/byteranges; boundary=zz-top", "\r\n--zz-top\r\nContent-Type: a\r\nContent-Range: b\r\n\r\nx\r\n--zz-top--\r\n"},
		{"text before the first boundary", "multipart/byteranges; boundary=00000000000000000001", "hello\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Range: bytes 0-0/9\r\n\r\nx\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Range: bytes 2-2/9\r\n\r\ny\r\n--00000000000000000001--\r\n"},
		{"three part headers", "multipart/byteranges; boundary=00000000000000000001", "\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Range: bytes 0-0/9\r\nX: y\r\n\r\nx\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Range: bytes 2-2/9\r\nX: y\r\n\r\ny\r\n--00000000000000000001--\r\n"},
		{"a header of another name", "multipart/byteranges; boundary=00000000000000000001", "\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Length: 1\r\n\r\nx\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Length: 1\r\n\r\ny\r\n--00000000000000000001--\r\n"},
		{"one name twice", "multipart/byteranges; boundary=00000000000000000001", "\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Type: a\r\n\r\nx\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Type: a\r\n\r\ny\r\n--00000000000000000001--\r\n"},
		{"one part", "multipart/byteranges; boundary=00000000000000000001", "\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Range: bytes 0-0/9\r\n\r\nx\r\n--00000000000000000001--\r\n"},
		{"another end", "multipart/byteranges; boundary=00000000000000000001", "\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Range: bytes 0-0/9\r\n\r\nx\r\n--00000000000000000001\r\nContent-Type: a\r\nContent-Range: bytes 2-2/9\r\n\r\ny\r\n--00000000000000000001--\r\nbye"},
	} {
		if f := learnPartsForm(c.ct, []byte(c.body)); f != nil {
			t.Errorf("%s: learned %+v", c.name, f)
		}
	}
	nginx := "\r\n--00000000000000000007\r\nContent-Type: a\r\nContent-Range: bytes 0-0/9\r\n\r\nx\r\n--00000000000000000007\r\nContent-Type: a\r\nContent-Range: bytes 2-2/9\r\n\r\ny\r\n--00000000000000000007--\r\n"
	if f := learnPartsForm("multipart/byteranges; boundary=00000000000000000007", []byte(nginx)); f == nil || f.next() != "00000000000000000008" || f.lead != "\r\n" || f.tail != "\r\n" || !slices.Equal(f.names, []string{"Content-Type", "Content-Range"}) {
		t.Errorf("nginx's: %+v", f)
	}
	// One that ends at the last boundary writes nothing after it.
	if f := learnPartsForm("multipart/byteranges; boundary=00000000000000000007", []byte(strings.TrimSuffix(nginx, "\r\n"))); f == nil || f.tail != "" || strings.HasSuffix(string(f.write("1", []filePart{{header: textproto.MIMEHeader{}, data: []byte("x")}})), "\n") {
		t.Errorf("a form with no end after its last boundary: %+v", f)
	}
}

// A file trap behind Apache answers a Range as Apache does where Apache
// differs from the others: the whole file for a space or a sign in it,
// and for the last no bytes among other parts; its refusal in chunks.
func TestAFileTrapAnswersARangeAsApacheDoes(t *testing.T) {
	front, up, par, size := rangedFront(t, fileApp{style: "apache", parts: "apache"})
	if par.ranges == nil || par.ranges[rangeSpaced] == nil || par.ranges[rangeSpaced].status != 200 || par.ranges[rangePast] == nil || !par.ranges[rangePast].chunked {
		t.Fatalf("what was learned: %+v", par.ranges)
	}
	n := strconv.Itoa
	for _, rng := range []string{
		"bytes=0-4", "bytes= 0-4", "bytes=0- 4", "bytes=\t0-4", "bytes=+0-4", "bytes=0-+4", "bytes=0-4, 10-14", "bytes=0-4,+10-14", "BYTES= 0-4", "bytes=0-4 ",
		"bytes=-0", "bytes=0-4,-0", "bytes=-0,0-4", "bytes=-0,-0", "bytes=0-4,10-14,-0", "bytes=" + n(size+10) + "-,-0", "bytes=-5,-0",
		"bytes=" + n(size+10) + "-", "bytes=" + n(size+10) + "-," + n(size+20) + "-", "bytes=0-4,10-14", "bytes=0-4,,10-14", "bytes=0-0,",
		"bytes=1-0", "bytes=0-4,9-3", "bytes=a-b", "bytes=0-4,a-b", "items=0-4", "Bytes=0-4", "bytes=-" + n(size+5), "bytes=0-4,-" + n(size+5) + ",10-14",
	} {
		for _, method := range []string{"GET", "HEAD"} {
			own := fetchAs(t, method, up.URL+"/notes.txt", "Range", rng)
			trap := fetchAs(t, method, front.URL+"/todo.txt", "Range", rng)
			if a, b := shapeOfAnswer(own), shapeOfAnswer(trap); a != b {
				t.Errorf("%s with Range %q:\nthe app's file:\n%s\nthe trap:\n%s", method, rng, a, b)
			}
			if own.StatusCode == 416 && (len(own.TransferEncoding) == 0) != (len(trap.TransferEncoding) == 0) {
				t.Errorf("%s with Range %q: in chunks: the app's %v, the trap's %v", method, rng, own.TransferEncoding, trap.TransferEncoding)
			}
		}
	}
}
