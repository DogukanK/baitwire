package guard

import (
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"
)

// apiApp is squeezingApp with an API beside its pages: JSON at /api/N of N
// bytes, with a length, and at /api/stream/N without one. It compresses
// JSON of jsonMin bytes and more, and JSON without a length whatever its
// size, as nginx and Express's compression() do.
type apiApp struct {
	squeezingApp
	jsonMin int
	kind    string // of the API's answers, JSON if empty
	header  [2]string
	asked   func(*http.Request)
}

func (a apiApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rest, ok := strings.CutPrefix(r.URL.Path, "/api/")
	if !ok || rest == "internal/export" {
		a.squeezingApp.ServeHTTP(w, r)
		return
	}
	if a.asked != nil {
		a.asked(r)
	}
	rest, stream := strings.CutPrefix(rest, "stream/")
	n, err := strconv.Atoi(rest)
	if err != nil || n < 12 {
		http.NotFound(w, r)
		return
	}
	body := `{"items":"` + strings.Repeat("x", n-12) + `"}`
	h := w.Header()
	h.Set("Content-Type", "application/json; charset=utf-8")
	if a.kind != "" {
		h.Set("Content-Type", a.kind)
	}
	h.Set("Vary", "Accept-Encoding, Origin")
	if a.header[0] != "" {
		h.Set(a.header[0], a.header[1])
	}
	status := http.StatusOK
	if strings.HasSuffix(r.URL.RawQuery, "missing") {
		status = http.StatusNotFound
	}
	if !strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") || r.Method == http.MethodHead || !stream && n < a.jsonMin || a.header[0] == "Cache-Control" {
		if !stream {
			h.Set("Content-Length", strconv.Itoa(len(body)))
		}
		w.WriteHeader(status)
		if stream {
			w.(http.Flusher).Flush()
		}
		io.WriteString(w, body)
		return
	}
	var packed bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&packed, gzip.BestSpeed)
	zw.OS = 7
	io.WriteString(zw, body)
	zw.Close()
	h.Set("Content-Encoding", "gzip")
	if r.URL.RawQuery == "br" {
		h.Set("Content-Encoding", "br")
	}
	w.WriteHeader(status)
	w.(http.Flusher).Flush()
	if r.URL.RawQuery == "cut" {
		w.Write(packed.Bytes()[:packed.Len()/2])
		panic(http.ErrAbortHandler)
	}
	if r.URL.RawQuery == "twice" {
		w.Write(packed.Bytes())
	}
	w.Write(packed.Bytes())
}

// jsonTraps adds JSON traps to the plan: one of 30 bytes, one of 200, and
// one sent without a length.
func jsonTraps(t *testing.T) func(*Config) {
	return func(c *Config) {
		more, err := ParsePlan([]byte(`{"decoys": [
		  {"id": "tiny", "path": "/tiny.json", "content_type": "application/json", "body": "{\"k\":\"{{hex TINY}}\"}"},
		  {"id": "conf", "path": "/config.json", "content_type": "application/json", "body": "{\"k\":\"{{hex CONF}}\",\"pad\":\"` + strings.Repeat("p", 160) + `\"}"},
		  {"id": "feed", "path": "/feed.json", "content_type": "application/json", "chunked": true, "body": "{\"k\":\"{{hex FEED}}\"}"}
		]}`))
		if err != nil {
			t.Fatal(err)
		}
		c.Plan.Decoys = append(c.Plan.Decoys, more.Decoys...)
	}
}

// packedAt says which of the JSON traps come compressed to a client that
// takes gzip, as "tiny conf feed" or a part of that.
func packedAt(t *testing.T, front string) string {
	t.Helper()
	var got []string
	for _, name := range []string{"tiny", "conf", "feed"} {
		path := map[string]string{"tiny": "/tiny.json", "conf": "/config.json", "feed": "/feed.json"}[name]
		a := fetchAs(t, "GET", front+path, "Accept-Encoding", "gzip", "X-Test-Client", "203.0.113.200")
		if a.StatusCode != 200 || !strings.Contains(a.text(t), `{"k":"`) {
			t.Fatalf("%s: %d %q", path, a.StatusCode, a.raw)
		}
		if a.Header.Get("Content-Encoding") == "gzip" {
			got = append(got, name)
		}
	}
	return strings.Join(got, " ")
}

// A trap of a media type serve did not meet at start is compressed once
// one of the app's own answers of that type passed compressed, from the
// size that passed, and the size falls as smaller ones pass.
func TestATrapFollowsWhatTheAppsOwnAnswersShow(t *testing.T) {
	front, par := squeezedFront(t, apiApp{squeezingApp: squeezingApp{types: []string{"text/html"}, min: 100, weakens: true, os: 3, headToo: true}, jsonMin: 20}, jsonTraps(t))
	if got := strings.Join(par.Compresses(), " "); got != "text/html" {
		t.Fatalf("at start: %q", got)
	}
	if got := packedAt(t, front.URL); got != "" {
		t.Fatalf("JSON traps compressed before the app's JSON was seen: %q", got)
	}
	own := fetchAs(t, "GET", front.URL+"/api/1000", "Accept-Encoding", "gzip, deflate, br")
	if own.Header.Get("Content-Encoding") != "gzip" || len(own.text(t)) != 1000 {
		t.Fatalf("the app's own JSON: %v, %d bytes", own.Header, len(own.text(t)))
	}
	if got := strings.Join(par.Compresses(), " "); got != "application/json text/html" {
		t.Errorf("after an answer of 1000 bytes: %q", got)
	}
	if got := packedAt(t, front.URL); got != "" {
		t.Errorf("traps smaller than what passed are compressed: %q", got)
	}
	fetchAs(t, "GET", front.URL+"/api/150", "Accept-Encoding", "gzip")
	if got := packedAt(t, front.URL); got != "conf" {
		t.Errorf("after an answer of 150 bytes: %q", got)
	}
	fetchAs(t, "GET", front.URL+"/api/25", "Accept-Encoding", "gzip")
	if got := packedAt(t, front.URL); got != "tiny conf feed" {
		t.Errorf("after an answer of 25 bytes: %q", got)
	}
	// A larger one changes nothing.
	fetchAs(t, "GET", front.URL+"/api/5000", "Accept-Encoding", "gzip")
	if got := packedAt(t, front.URL); got != "tiny conf feed" {
		t.Errorf("after a larger answer: %q", got)
	}

	// The trap goes out as that answer did: no length, its Vary, and the
	// two bytes of the gzip header that name the compressor. What an
	// answer alone does not show is as for the type asked about at start:
	// a HEAD says it is compressed too.
	trap := fetchAs(t, "GET", front.URL+"/config.json", "Accept-Encoding", "gzip")
	if trap.ContentLength != -1 || trap.Header.Get("Vary") != own.Header.Get("Vary") || trap.raw[8] != own.raw[8] || trap.raw[9] != 7 {
		t.Errorf("the trap: length %d, Vary %q, gzip header % x; the app's: Vary %q, % x", trap.ContentLength, trap.Header.Get("Vary"), trap.raw[:10], own.Header.Get("Vary"), own.raw[:10])
	}
	if head := fetchAs(t, "HEAD", front.URL+"/config.json", "Accept-Encoding", "gzip"); head.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("a HEAD of the trap: %v", head.Header)
	}
	html, js := *par.squeeze["text/html"], *par.squeeze["application/json"]
	if !html.asked || !html.head || !html.weakens || !html.dropsRanges || !html.whole {
		t.Fatalf("the type asked about at start: %+v", html)
	}
	if js.asked || js.head != html.head || js.weakens != html.weakens || js.dropsETag != html.dropsETag || js.dropsRanges != html.dropsRanges || js.whole != html.whole || !js.stamp.Equal(html.stamp) {
		t.Errorf("the type seen in passing: %+v\nthe one asked about: %+v", js, html)
	}
	if js.from != -1 || js.seen != 25 {
		t.Errorf("where it starts: %+v", js)
	}
	// And plain to a client that takes none.
	if plain := fetchAs(t, "GET", front.URL+"/config.json"); plain.Header.Get("Content-Encoding") != "" {
		t.Errorf("without Accept-Encoding: %v", plain.Header)
	}
}

// An answer that went out plain with a length says where the app does not
// compress: a smaller one that came compressed had no length. Then a trap
// with a length stays plain and one without is compressed, in whichever
// order the two were seen.
func TestAPlainAnswerSaysWhereTheAppDoesNotCompress(t *testing.T) {
	for _, order := range [][]string{{"/api/400", "/api/stream/25"}, {"/api/stream/25", "/api/400"}} {
		front, _ := squeezedFront(t, apiApp{squeezingApp: squeezingApp{types: []string{"text/html"}, min: 100, os: 3}, jsonMin: 1000}, jsonTraps(t))
		for i, path := range order {
			a := fetchAs(t, "GET", front.URL+path, "Accept-Encoding", "gzip")
			if coded := a.Header.Get("Content-Encoding") == "gzip"; coded != strings.Contains(path, "stream") {
				t.Fatalf("%s: %v", path, a.Header)
			}
			if got := packedAt(t, front.URL); i == 0 && path == "/api/stream/25" && got != "tiny conf feed" {
				// Until the plain one passes, the small one is all that is known.
				t.Errorf("%v, after %s alone: %q", order, path, got)
			}
		}
		if got := packedAt(t, front.URL); got != "feed" {
			t.Errorf("%v: %q", order, got)
		}
		// A larger answer that comes compressed with a length is where the app starts.
		fetchAs(t, "GET", front.URL+"/api/1500", "Accept-Encoding", "gzip")
		if got := packedAt(t, front.URL); got != "feed" {
			t.Errorf("%v, after one of 1500 bytes: %q", order, got)
		}
		// And a plain one no smaller than what was taken for the start
		// takes that back: the answer seen compressed had no length.
		front, par := squeezedFront(t, apiApp{squeezingApp: squeezingApp{types: []string{"text/html"}, min: 100, os: 3}, jsonMin: 100}, jsonTraps(t))
		fetchAs(t, "GET", front.URL+"/api/150", "Accept-Encoding", "gzip")
		if got := packedAt(t, front.URL); got != "conf" {
			t.Fatalf("after one of 150 bytes: %q", got)
		}
		par.passedPlain("application/json", 180)
		if got := packedAt(t, front.URL); got != "feed" {
			t.Errorf("after a plain one of 180 bytes: %q", got)
		}
		fetchAs(t, "GET", front.URL+"/api/170", "Accept-Encoding", "gzip")
		if got := packedAt(t, front.URL); got != "feed" {
			t.Errorf("a compressed one below the plain one moved the start: %q", got)
		}
		fetchAs(t, "GET", front.URL+"/api/190", "Accept-Encoding", "gzip")
		if got := packedAt(t, front.URL); got != "conf feed" {
			t.Errorf("after a compressed one above the plain one: %q", got)
		}
	}
}

// Only the app's answer to a plain request teaches, and only a whole one
// to an ordinary client. Nothing a client sends makes more of it.
func TestWhatTeachesNothingAboutCompression(t *testing.T) {
	var reached int
	app := apiApp{squeezingApp: squeezingApp{types: []string{"text/html"}, min: 100, os: 3}, jsonMin: 20, asked: func(*http.Request) { reached++ }}
	front, par := squeezedFront(t, app, jsonTraps(t))
	cases := [][]string{
		{"no Accept-Encoding", "GET", "/api/100"},
		{"gzip refused", "GET", "/api/100", "Accept-Encoding", "gzip;q=0, br"},
		{"gzip with a weight", "GET", "/api/100", "Accept-Encoding", "gzip;q=0.5, br"},
		{"gzip beside identity", "GET", "/api/100", "Accept-Encoding", "gzip, identity"},
		{"gzip beside any", "GET", "/api/100", "Accept-Encoding", "gzip, *"},
		{"gzip on a second line", "GET", "/api/100", "Accept-Encoding", "br", "Accept-Encoding", "gzip"},
		{"gzip on the first of two lines", "GET", "/api/100", "Accept-Encoding", "gzip", "Accept-Encoding", "br"},
		{"gzip under another name", "GET", "/api/100", "Accept-Encoding", "br", "X-Accept-Encoding", "gzip"},
		{"x-gzip", "GET", "/api/100", "Accept-Encoding", "x-gzip"},
		{"told to leave it plain", "GET", "/api/100", "Accept-Encoding", "gzip", "X-No-Compression", "1"},
		{"a HEAD", "HEAD", "/api/100", "Accept-Encoding", "gzip"},
		{"a POST", "POST", "/api/100", "Accept-Encoding", "gzip"},
		{"a part", "GET", "/api/100", "Accept-Encoding", "gzip", "Range", "bytes=0-9"},
		{"through another proxy", "GET", "/api/100", "Accept-Encoding", "gzip", "Via", "1.1 cache"},
		{"not found", "GET", "/api/100?missing", "Accept-Encoding", "gzip"},
		{"another coding", "GET", "/api/100?br", "Accept-Encoding", "gzip"},
		{"an answer cut short", "GET", "/api/100?cut", "Accept-Encoding", "gzip"},
		{"two gzip streams", "GET", "/api/100?twice", "Accept-Encoding", "gzip"},
		{"too small to be gzip", "GET", "/api/12", "Accept-Encoding", "identity"},
		{"a client's own encoding", "GET", "/api/100", "Accept-Encoding", "identity", "Content-Encoding", "gzip"},
	}
	for _, req := range cases {
		r, err := http.NewRequest(req[1], front.URL+req[2], nil)
		if err != nil {
			t.Fatal(err)
		}
		for i := 3; i+1 < len(req); i += 2 {
			r.Header.Add(req[i], req[i+1])
		}
		if res, err := (&http.Client{Transport: &http.Transport{DisableCompression: true}}).Do(r); err == nil {
			io.Copy(io.Discard, res.Body)
			res.Body.Close()
		}
		if got := strings.Join(par.Compresses(), " "); got != "text/html" {
			t.Fatalf("%s taught %q", req[0], got)
		}
		if len(par.plainTo) != 0 {
			t.Fatalf("%s: %v", req[0], par.plainTo)
		}
		if par.measuring.Load() != 0 {
			t.Fatalf("%s: an answer is still held to be measured after it ended", req[0])
		}
	}
	if reached < len(cases)-1 {
		t.Fatalf("only %d of the %d requests reached the app's API", reached, len(cases))
	}
	// A client above normal teaches nothing either: it reads a trap, and
	// then asks for what would teach.
	fetchAs(t, "GET", front.URL+"/.env", "Accept-Encoding", "gzip")
	fetchAs(t, "GET", front.URL+"/api/100", "Accept-Encoding", "gzip")
	if got := strings.Join(par.Compresses(), " "); got != "text/html" {
		t.Errorf("a suspect taught %q", got)
	}
	// And the same request from an ordinary client does teach: the table
	// above tests something.
	fetchAs(t, "GET", front.URL+"/api/100", "Accept-Encoding", "gzip, deflate, br, zstd", "X-Test-Client", "198.51.100.44")
	if got := strings.Join(par.Compresses(), " "); got != "application/json text/html" {
		t.Errorf("an ordinary client's request taught %q", got)
	}
}

// A plain answer that says why it is plain, or has no length, says nothing
// of sizes.
func TestAPlainAnswerWithAReasonOfItsOwnSaysNothing(t *testing.T) {
	par := &Parity{}
	pass := func(header ...string) {
		rec := httptest.NewRecorder()
		w, done := par.learning(rec, httptest.NewRequest("GET", "/api/x", nil))
		if w == http.ResponseWriter(rec) {
			r := httptest.NewRequest("GET", "/api/x", nil)
			r.Header.Set("Accept-Encoding", "gzip")
			w, done = par.learning(rec, r)
		}
		w.Header().Set("Content-Type", "application/json")
		for i := 0; i+1 < len(header); i += 2 {
			w.Header().Set(header[i], header[i+1])
		}
		io.WriteString(w, strings.Repeat("x", 300))
		done()
	}
	pass("Content-Length", "300", "Cache-Control", "public, No-Transform")
	pass()
	pass("Content-Length", "0")
	if len(par.plainTo) != 0 {
		t.Errorf("%v", par.plainTo)
	}
	pass("Content-Length", "300")
	if par.plainTo["application/json"] != 300 {
		t.Errorf("a plain answer with a length: %v", par.plainTo)
	}
}

// What is kept is bounded: so many media types, one answer measured at a
// time, and of an answer no more than could tell something new.
func TestLearningKeepsLittle(t *testing.T) {
	packed := func(n int) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		io.WriteString(zw, strings.Repeat("x", n))
		zw.Close()
		return b.Bytes()
	}
	pass := func(par *Parity, kind string, body []byte) (kept int, learned string) {
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w, done := par.learning(httptest.NewRecorder(), r)
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Content-Encoding", "gzip")
		for len(body) > 0 { // in pieces, as a proxy copies
			n := min(len(body), 4096)
			w.Write(body[:n])
			body = body[n:]
			kept = max(kept, w.(*learner).packed.Len())
		}
		return kept, done()
	}
	par := &Parity{}
	for i := range learnKinds + 5 {
		kind := fmt.Sprintf("application/x-%d", i)
		if _, got := pass(par, kind, packed(100)); (got == kind) != (i < learnKinds) {
			t.Fatalf("type %d: learned %q", i, got)
		}
	}
	if len(par.squeeze) != learnKinds {
		t.Errorf("%d types kept", len(par.squeeze))
	}
	for i := range 3 * learnKinds {
		par.passedPlain(fmt.Sprintf("text/x-%d", i), 10)
	}
	if len(par.plainTo) != 2*learnKinds {
		t.Errorf("%d plain sizes kept", len(par.plainTo))
	}
	// A type whose start is known: an answer is kept only while it could
	// be smaller than that.
	if kept, _ := pass(par, "application/x-0", packed(1<<20)); kept > 100+64 {
		t.Errorf("%d bytes kept of an answer larger than the smallest seen", kept)
	}
	// An unknown one: up to learnMax, and one that is larger teaches nothing.
	fresh := &Parity{}
	noise := make([]byte, learnMax+learnMax/4) // which no compressor makes smaller
	rand.Read(noise)
	var big bytes.Buffer
	zw := gzip.NewWriter(&big)
	zw.Write(noise)
	zw.Close()
	if big.Len() <= learnMax {
		t.Fatalf("the large answer is %d bytes compressed", big.Len())
	}
	if kept, got := pass(fresh, "application/json", big.Bytes()); kept > learnMax || got != "" || len(fresh.squeeze) != 0 {
		t.Errorf("%d bytes kept, learned %q", kept, got)
	}
	// One answer at a time: while one is measured, another passes unread.
	r := httptest.NewRequest("GET", "/x", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	first, done := fresh.learning(httptest.NewRecorder(), r)
	first.Header().Set("Content-Type", "application/json")
	first.Header().Set("Content-Encoding", "gzip")
	first.WriteHeader(200)
	if kept, got := pass(fresh, "application/json", packed(100)); kept != 0 || got != "" {
		t.Errorf("a second answer beside it: %d bytes kept, learned %q", kept, got)
	}
	first.Write(packed(200))
	if got := done(); got != "application/json" || fresh.squeeze["application/json"].seen != 200 {
		t.Errorf("the first: %q, %+v", got, fresh.squeeze["application/json"])
	}
	if _, got := pass(fresh, "application/json", packed(100)); got != "" || fresh.squeeze["application/json"].seen != 100 {
		t.Errorf("one after it: %q, %+v", got, fresh.squeeze["application/json"])
	}
	// A short answer is longer compressed than plain: one of 15 bytes is
	// still read where the smallest seen had 20.
	short := &Parity{}
	pass(short, "application/json", packed(20))
	if len(packed(15)) <= 20 {
		t.Fatalf("15 bytes compress to %d", len(packed(15)))
	}
	if pass(short, "application/json", packed(15)); short.squeeze["application/json"].seen != 15 {
		t.Errorf("after 20 bytes and 15: %+v", short.squeeze["application/json"])
	}
	// One that holds the place too long loses it: the next answer is
	// measured, and the slow one teaches nothing when it ends.
	slow := &Parity{}
	held, doneSlow := slow.learning(httptest.NewRecorder(), r)
	held.Header().Set("Content-Type", "application/json")
	held.Header().Set("Content-Encoding", "gzip")
	held.WriteHeader(200)
	half := packed(300)
	held.Write(half[:10])
	if _, got := pass(slow, "text/css", packed(100)); got != "" {
		t.Fatalf("an answer beside one that has just begun: %q", got)
	}
	was := learnHold
	learnHold = 0
	t.Cleanup(func() { learnHold = was })
	if _, got := pass(slow, "text/css", packed(100)); got != "text/css" {
		t.Errorf("an answer beside one that has held the place too long: %q", got)
	}
	held.Write(half[10:])
	if got := doneSlow(); got != "" || slow.squeeze["application/json"] != nil || held.(*learner).packed.Len() != 0 {
		t.Errorf("the slow one: %q, %+v, %d bytes still kept", got, slow.squeeze["application/json"], held.(*learner).packed.Len())
	}
	if slow.measuring.Load() != 0 {
		t.Error("the place is still taken")
	}
	learnHold = was
	// An answer that grows past what is kept gives the place up at once,
	// not when the client has read it all.
	long := &Parity{}
	lw, _ := long.learning(httptest.NewRecorder(), r)
	lw.Header().Set("Content-Type", "application/json")
	lw.Header().Set("Content-Encoding", "gzip")
	lw.Write(big.Bytes())
	if long.measuring.Load() != 0 {
		t.Error("an answer too large to be measured still holds the place")
	}
	// What is not gzip under the name teaches nothing, nor an answer that
	// inflates to more than is measured.
	if _, got := pass(&Parity{}, "application/json", []byte(strings.Repeat("not gzip at all ", 4))); got != "" {
		t.Errorf("not gzip: %q", got)
	}
	if _, got := pass(&Parity{}, "application/json", packed(learnPlain+1)); got != "" {
		t.Errorf("an answer of more than %d bytes inflated: %q", learnPlain, got)
	}
}

// Traps are read while the app's answers teach: nothing is read half
// written.
func TestTrapsAreServedWhileTheAppsAnswersTeach(t *testing.T) {
	front, _ := squeezedFront(t, apiApp{squeezingApp: squeezingApp{types: []string{"text/html"}, min: 100, os: 3}, jsonMin: 20}, jsonTraps(t))
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range 20 {
				if i%2 == 0 {
					fetchAs(t, "GET", fmt.Sprintf("%s/api/%d", front.URL, 2000-(i*20+j)*10), "Accept-Encoding", "gzip")
				} else if a := fetchAs(t, "GET", front.URL+"/config.json", "Accept-Encoding", "gzip", "X-Test-Client", "198.51.100.7"); a.StatusCode != 200 || !strings.Contains(a.text(t), `"pad"`) {
					t.Errorf("the trap: %d %q", a.StatusCode, a.raw)
				}
			}
		}()
	}
	wg.Wait()
}

// What serve asked at start it knows with the answer's length, and asked
// as no client can make it ask: a plain answer that passes takes none of
// it back, only what was seen in passing.
func TestAPlainAnswerLeavesWhatWasAskedAtStart(t *testing.T) {
	front, par := squeezedFront(t, apiApp{squeezingApp: squeezingApp{types: []string{"text/html"}, min: 100, os: 3}}, func(c *Config) {
		for i := range c.Plan.Decoys {
			if c.Plan.Decoys[i].ID == "short" {
				c.Plan.Decoys[i].Chunked = true
			}
		}
	})
	z := par.squeeze["text/html"]
	if z == nil || !z.asked || z.seen != 0 || z.from <= 0 || z.chunked {
		t.Fatalf("at start: %+v", z)
	}
	if got := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip", "X-Test-Client", "203.0.113.200"); got.Header.Get("Content-Encoding") != "gzip" {
		t.Fatalf("the listing is not compressed: %v", got.Header)
	}
	start := z.from
	par.passedPlain("text/html", start+5000)
	if z.from != start || z.chunked {
		t.Errorf("after a plain answer larger than that: %+v", z)
	}
	if got := fetchAs(t, "GET", front.URL+"/backup/", "Accept-Encoding", "gzip", "X-Test-Client", "203.0.113.200"); got.StatusCode != 200 || got.Header.Get("Content-Encoding") != "gzip" {
		t.Errorf("the listing after it: %d %v", got.StatusCode, got.Header)
	}
	// A smaller plain answer says nothing new.
	par.passedPlain("text/html", 10)
	if par.plainTo["text/html"] != start+5000 {
		t.Errorf("%v, where the largest plain one had %d bytes", par.plainTo, start+5000)
	}

	// A small answer seen compressed in passing lowers the start; a plain
	// one above it takes that back, and leaves what was asked.
	par = &Parity{squeeze: map[string]*squeezed{"text/html": {asked: true, from: 2000}}}
	par.passedPacked("text/html", 50, true, nil, make([]byte, 10))
	if z := par.squeeze["text/html"]; z.from != 2000 || z.seen != 50 || z.chunked {
		t.Fatalf("after a compressed answer of 50 bytes: %+v", z)
	}
	par.passedPlain("text/html", 100)
	if z := par.squeeze["text/html"]; z.from != 2000 || z.seen != 0 || !z.chunked {
		t.Errorf("after a plain one of 100 bytes: %+v", z)
	}
	s := &squeezer{ResponseWriter: httptest.NewRecorder(), p: par, r: httptest.NewRequest("GET", "/x", nil)}
	s.Header().Set("Content-Type", "text/html")
	if s.fits(200, 2000, true) == nil || s.fits(200, 1999, true) != nil || s.fits(200, 60, false) == nil {
		t.Errorf("2000 bytes with a length: %v; 1999: %v; 60 without: %v", s.fits(200, 2000, true) != nil, s.fits(200, 1999, true) != nil, s.fits(200, 60, false) != nil)
	}
}

// A request teaches only if it asks for gzip as a browser does.
func TestWhichRequestsAskPlainly(t *testing.T) {
	for _, c := range []struct {
		lines []string
		want  bool
	}{
		{[]string{"gzip"}, true},
		{[]string{"gzip, deflate, br, zstd"}, true},
		{[]string{"br,GZIP"}, true},
		{[]string{" deflate , gzip "}, true},
		{nil, false},
		{[]string{""}, false},
		{[]string{"br"}, false},
		{[]string{"gzip;q=1"}, false},
		{[]string{"gzip, br;q=0.5"}, false},
		{[]string{"gzip, identity"}, false},
		{[]string{"gzip, *"}, false},
		{[]string{"gzip,"}, false},
		{[]string{"gzip deflate"}, false},
		{[]string{"x-gzip"}, false},
		{[]string{"gzip", "br"}, false},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		for _, l := range c.lines {
			r.Header.Add("Accept-Encoding", l)
		}
		if got := asksPlainly(r); got != c.want {
			t.Errorf("Accept-Encoding %q: %v", c.lines, got)
		}
	}
	r := httptest.NewRequest("GET", "/", nil)
	r.Header.Set("Accept-Encoding", "gzip")
	r.Header.Set("X-No-Compression", "")
	if asksPlainly(r) {
		t.Error("with X-No-Compression, empty")
	}
}

// What is kept of an answer, and what a plain answer takes back, in the
// cases the tests above do not reach through a proxy.
func TestWhatOneAnswerSaysAndTakesBack(t *testing.T) {
	const kind = "text/css"
	packed := func(body []byte) []byte {
		var b bytes.Buffer
		zw := gzip.NewWriter(&b)
		zw.Write(body)
		zw.Close()
		return b.Bytes()
	}
	pass := func(par *Parity, body []byte) string {
		r := httptest.NewRequest("GET", "/x", nil)
		r.Header.Set("Accept-Encoding", "gzip")
		w, done := par.learning(httptest.NewRecorder(), r)
		w.Header().Set("Content-Type", kind)
		w.Header().Set("Content-Encoding", "gzip")
		w.Write(body)
		return done()
	}
	// An answer that ends before its gzip stream does was cut on the way:
	// what it had until then is not its size.
	noise := make([]byte, 6000)
	rand.Read(noise)
	whole := packed(noise)
	for name, cut := range map[string][]byte{"in its data": whole[:len(whole)/2], "before its sum": whole[:len(whole)-8], "in its sum": whole[:len(whole)-3]} {
		par := &Parity{}
		if got := pass(par, cut); got != "" || len(par.squeeze) != 0 || par.measuring.Load() != 0 {
			t.Errorf("an answer cut %s: learned %q, %+v", name, got, par.squeeze[kind])
		}
	}
	par := &Parity{}
	if got := pass(par, whole); got != kind || par.squeeze[kind].seen != 6000 {
		t.Fatalf("the whole answer: learned %q, %+v", got, par.squeeze[kind])
	}
	// A plain answer smaller than the smallest seen compressed says
	// nothing against it: the app starts somewhere between the two.
	par.passedPlain(kind, 300)
	if z := par.squeeze[kind]; z.seen != 6000 || z.chunked {
		t.Errorf("after a smaller plain answer: %+v", z)
	}
	// One no smaller does: the compressed one had no length.
	par.passedPlain(kind, 6000)
	if z := par.squeeze[kind]; z.seen != 0 || !z.chunked || z.from != -1 {
		t.Errorf("after a plain answer of the same size: %+v", z)
	}
	// And a smaller plain answer after a larger does not lower what is
	// known to go out plain.
	par.passedPlain(kind, 200)
	if par.plainTo[kind] != 6000 {
		t.Errorf("plain up to %d", par.plainTo[kind])
	}
	// How much of an answer is worth keeping: a little more than the
	// smallest known compressed, asked at start or seen in passing.
	for _, c := range []struct {
		from, seen, want int
	}{
		{-1, 0, learnMax}, {1000, 0, 1064}, {-1, 500, 564}, {1000, 500, 564}, {400, 500, 464}, {learnMax, 0, learnMax},
	} {
		p := &Parity{squeeze: map[string]*squeezed{kind: {from: c.from, seen: c.seen}}}
		if got := p.worth(kind); got != c.want {
			t.Errorf("asked from %d, seen from %d: %d bytes are worth keeping, want %d", c.from, c.seen, got, c.want)
		}
	}
	if got := (&Parity{}).worth(kind); got != learnMax {
		t.Errorf("a type not seen: %d", got)
	}
}
