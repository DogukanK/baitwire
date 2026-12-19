package guard

import (
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

func TestReuseIsRaisedEvenWhenTheAnswerFails(t *testing.T) {
	p, m := plainSetup(t)
	alerts := &syncBuf{}
	abort := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }) // the client went away mid-answer
	h := New(abort, Config{Plan: p, Minter: m, Alerts: alerts})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	func() {
		defer func() { recover() }()
		do(h, "10.0.0.1", "GET", "/big-download", "", "Authorization", "Bearer "+tok)
	}()
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" {
		t.Fatalf("got %+v", ev)
	}
}

func TestABadEscapeDoesNotHideASecret(t *testing.T) {
	h, _, alerts, m := setup(t)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(h, "10.0.0.1", "GET", "/search?k%3D"+tok+"&x=%", "")
	tok2, _ := m.Mint(canary.Hex, "10.0.0.2", "", "ADMIN_API_TOKEN")
	do(h, "10.0.0.2", "POST", "/form", "k%3D"+tok2+"&discount=100%")
	if ev := alerts.events(t); len(ev) != 2 || ev[0].Signal != "secret_reuse" || ev[1].Signal != "secret_reuse" {
		t.Fatalf("got %+v", ev)
	}
}

// The readings of Basic credentials that only lenient servers take read no
// more than those servers take in a header, and none is made twice, so a
// long header costs the search at most scanMax/4 bytes more for each.
func TestBasicReadingsOnlyLenientServersTakeAreBounded(t *testing.T) {
	read := basicReadings(" QUJD=-" + strings.Repeat("QUJD", 1<<18))
	if len(read) != 3 || string(read[0]) != "ABC" {
		t.Fatalf("%d readings, the first %.8q", len(read), read[0])
	}
	for _, r := range read[1:] {
		if len(r) > scanMax/4*3/4 || len(r) < scanMax/8 {
			t.Errorf("a reading of %d bytes", len(r))
		}
	}
}

// A client's own secret, sent in any form its app reads, is found.
func TestBasicAuthIsReadAsServersReadIt(t *testing.T) {
	h, _, alerts, m := setup(t)
	creds := func(client string) string {
		tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		return "admin:" + tok // 38 bytes, so padded base64 ends in =
	}
	cases := map[string]func(string) []string{
		"unpadded": func(c string) []string {
			return []string{"Basic " + strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(c)), "=")}
		},
		"url":        func(c string) []string { return []string{"Basic " + base64.URLEncoding.EncodeToString([]byte(c))} },
		"two spaces": func(c string) []string { return []string{"Basic  " + base64.StdEncoding.EncodeToString([]byte(c))} },
		"lower case": func(c string) []string { return []string{"basic " + base64.StdEncoding.EncodeToString([]byte(c))} },
		"second one": func(c string) []string {
			return []string{"Bearer x", "Basic " + base64.StdEncoding.EncodeToString([]byte(c))}
		},
		"as standard": func(c string) []string { return []string{"Basic " + base64.StdEncoding.EncodeToString([]byte(c))} },
		// Rails splits the scheme off at any whitespace and ASP.NET at a tab too;
		// Rails, PHP, Python and .NET skip whitespace inside the credentials.
		"a tab": func(c string) []string { return []string{"Basic\t" + base64.StdEncoding.EncodeToString([]byte(c))} },
		"spaces inside": func(c string) []string {
			s := base64.StdEncoding.EncodeToString([]byte(c))
			return []string{"Basic " + s[:8] + " " + s[8:20] + "\t" + s[20:]}
		},
		// Each of these is found in one reading alone. Ruby, Python and Node stop
		// at the padding; read on, "0" would make a 33rd hex digit.
		"more after the padding": func(c string) []string {
			return []string{"Basic " + base64.StdEncoding.EncodeToString([]byte(c)) + "0AAA"}
		},
		// Ruby, Python and PHP skip "=" where a group starts, PHP anywhere.
		"padding inside": func(c string) []string {
			s := base64.StdEncoding.EncodeToString([]byte(c))
			return []string{"Basic " + s[:8] + "=" + s[8:]}
		},
		// Node reads the URL alphabet: "???" is Pz8_ in it.
		"the URL alphabet's own": func(c string) []string {
			return []string{"Basic " + base64.URLEncoding.EncodeToString([]byte("???"+c))}
		},
		// Ruby, Python and PHP drop "-" and "_".
		"a dash inside": func(c string) []string {
			s := base64.StdEncoding.EncodeToString([]byte(c))
			return []string{"Basic " + s[:8] + "-" + s[8:20] + "_" + s[20:]}
		},
	}
	i := 0
	for name, auth := range cases {
		i++
		client := fmt.Sprintf("10.0.1.%d", i)
		r := httptest.NewRequest("GET", "/api/me", nil)
		r.RemoteAddr = client + ":40000"
		for _, v := range auth(creds(client)) {
			r.Header.Add("Authorization", v)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if ev := alerts.events(t); len(ev) != i || ev[i-1].Signal != "secret_reuse" || ev[i-1].Client != client {
			t.Fatalf("%s: got %+v", name, ev)
		}
	}
}

func TestASecretInTheHostHeaderIsFound(t *testing.T) {
	h, _, alerts, m := setup(t)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.1:40000"
	r.Host = tok + ".shop.test"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" {
		t.Fatalf("got %+v", ev)
	}
}

// Express's body-parser, Rails and others inflate a gzip or deflate body
// before reading it, so its secret is searched for as the app will see it.
func TestACompressedBodyIsSearchedInflated(t *testing.T) {
	h, up, alerts, m := setup(t)
	for i, enc := range []string{"gzip", "deflate"} {
		client := fmt.Sprintf("10.0.0.%d", i+1)
		tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		plain := `{"items":[` + strings.Repeat(`{"sku":"AB-1234","qty":2},`, 60) + `{"token":"` + tok + `"}]}`
		var b bytes.Buffer
		var w io.WriteCloser = gzip.NewWriter(&b)
		if enc == "deflate" {
			w = zlib.NewWriter(&b)
		}
		io.WriteString(w, plain)
		w.Close()
		if bytes.Contains(b.Bytes(), []byte(tok)) {
			t.Fatal("the token is stored as is; the test needs it compressed")
		}
		r := httptest.NewRequest("POST", "/api/orders", bytes.NewReader(b.Bytes()))
		r.RemoteAddr = client + ":40000"
		r.Header.Set("Content-Encoding", enc)
		h.ServeHTTP(httptest.NewRecorder(), r)
		if ev := alerts.events(t); len(ev) != i+1 || ev[i].Signal != "secret_reuse" {
			t.Fatalf("%s: got %+v", enc, ev)
		}
		if up.bodies[i] != sha256.Sum256(b.Bytes()) {
			t.Fatalf("%s: the app must get the body as sent", enc)
		}
	}
}

// Most apps read a body as sent and never inflate it, so declaring an
// encoding that does not open, or ends early, must not hide it.
func TestADeclaredEncodingDoesNotHideTheBodyAsSent(t *testing.T) {
	h, _, alerts, m := setup(t)
	var empty, emptyGz bytes.Buffer
	zw := zlib.NewWriter(&empty)
	zw.Close()
	gw := gzip.NewWriter(&emptyGz)
	gw.Close()
	bodies := []struct{ enc, prefix string }{
		{"deflate", "x^"}, // a zlib header, then no valid stream
		{"gzip", "\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"}, // a gzip header, then no valid stream
		{"deflate", empty.String()},                          // a whole empty stream, then the form
		{"gzip", emptyGz.String()},                           // the same in gzip
	}
	for i, b := range bodies {
		client := fmt.Sprintf("10.0.3.%d", i+1)
		tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		r := httptest.NewRequest("POST", "/api/x", strings.NewReader(b.prefix+"&token="+tok))
		r.RemoteAddr = client + ":40000"
		r.Header.Set("Content-Encoding", b.enc)
		h.ServeHTTP(httptest.NewRecorder(), r)
		if ev := alerts.events(t); len(ev) != i+1 || ev[i].Signal != "secret_reuse" {
			t.Fatalf("%s body %d: got %+v", b.enc, i, ev)
		}
	}
	// A whole stream, the form in its header's name, which a parser of the
	// bytes as sent splits out at its "&".
	tok, _ := m.Mint(canary.Hex, "10.0.3.9", "", "ADMIN_API_TOKEN")
	r := httptest.NewRequest("POST", "/api/x", strings.NewReader(gzipNamed("&token="+tok+"&")))
	r.RemoteAddr = "10.0.3.9:40000"
	r.Header.Set("Content-Encoding", "gzip")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if ev := alerts.events(t); len(ev) != len(bodies)+1 {
		t.Fatalf("a form in the gzip header's name: got %+v", ev)
	}
}

// A kilobyte of gzip can inflate to a megabyte of crafted tokens: what is
// inflated is held to a multiple of what was sent.
func TestInflatingIsBoundedByTheBodySent(t *testing.T) {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Write(bytes.Repeat([]byte("A"), scanMax))
	w.Close()
	if got := inflated("gzip", b.Bytes()); len(got) > 64<<10 {
		t.Fatalf("%d bytes sent inflated to %d", b.Len(), len(got))
	}
}

// A blocked client's body is searched as if it had gone to the app,
// inflated too.
func TestABlockedClientsCompressedBodyIsSearched(t *testing.T) {
	h, _, alerts, m := setupWith(t, func(c *Config) { c.Block, c.BlockSuspects = true, true })
	do(h, "10.0.0.1", "GET", "/.env", "")
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	io.WriteString(w, `{"items":[`+strings.Repeat(`{"sku":"AB-1234","qty":2},`, 60)+`{"token":"`+tok+`"}]}`)
	w.Close()
	r := httptest.NewRequest("POST", "/api/orders", bytes.NewReader(b.Bytes()))
	r.RemoteAddr = "10.0.0.1:40000"
	r.Header.Set("Content-Encoding", "gzip")
	h.ServeHTTP(httptest.NewRecorder(), r)
	if ev := alerts.events(t); len(ev) != 2 || ev[1].Signal != "secret_reuse" || ev[1].Level != "confirmed" {
		t.Fatalf("got %+v", ev)
	}
}

// gzipNamed is an empty gzip stream whose header names a file name,
// which the bytes as sent hold as text.
func gzipNamed(name string) string {
	var b bytes.Buffer
	w := gzip.NewWriter(&b)
	w.Name = name
	w.Close()
	return b.String()
}

// The copy of a body's start that is searched costs about twice the body,
// not append's five times, and a snapshot taken while the app still reads
// keeps what it saw: a MiB body sent by many clients at once should not
// cost the proxy six MiB each.
func TestTheBodyCopyIsCheap(t *testing.T) {
	body := bytes.Repeat([]byte("abcdefgh"), scanMax/8+512)
	c := &capture{ReadCloser: io.NopCloser(bytes.NewReader(body)), search: func() {}, room: &room{}}
	c.room.give(scanMax)
	start, chunk := make([]byte, 3*scanMax/4), make([]byte, 4<<10) // doubling the start would pass scanMax
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	if _, err := io.ReadFull(c, start); err != nil {
		t.Fatal(err)
	}
	first, _ := c.held()
	if _, err := io.CopyBuffer(struct{ io.Writer }{io.Discard}, struct{ io.Reader }{c}, chunk); err != nil { // the app's reads, through this buffer only
		t.Fatal(err)
	}
	all, _ := c.held()
	runtime.ReadMemStats(&after)
	if !bytes.Equal(first, body[:len(start)]) || !bytes.Equal(all, body[:scanMax]) {
		t.Fatalf("kept %d and %d bytes, not the body's start", len(first), len(all))
	}
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 2*scanMax {
		t.Fatalf("keeping a %d-byte start took %d bytes", scanMax, spent)
	}
}

// Uploads that stall before their end hold a bounded amount of memory
// between them, and give it back once they are over.
func TestStalledUploadsShareABoundedRoom(t *testing.T) {
	g, _, _, _ := setupWith(t, func(*Config) {})
	const uploads, shared = 40, 4 << 20
	g.room.left.Store(shared)
	var open []*bodySearch
	held := 0
	for i := range uploads {
		r := httptest.NewRequest("POST", "/upload", nil)
		r.Body = io.NopCloser(strings.NewReader(strings.Repeat("stalled ", scanMax/8)))
		s := g.watch(fmt.Sprintf("10.0.0.%d", i), r, nil)
		if n, err := io.CopyN(io.Discard, r.Body, scanMax-1024); err != nil {
			t.Fatalf("the app got %d bytes: %v", n, err)
		}
		buf, _ := s.c.held()
		held += cap(buf)
		open = append(open, s)
	}
	if most := shared + uploads*window; held > most || g.room.left.Load() < 0 {
		t.Fatalf("%d stalled uploads hold %d bytes, want at most %d", uploads, held, most)
	}
	for _, s := range open {
		s.end()
	}
	if left := g.room.left.Load(); left != shared {
		t.Fatalf("after the uploads there is room for %d bytes, want %d", left, shared)
	}
}

// With no room for a whole body its copy is searched a window at a time, so
// filling the room hides no secret: not one that a window's end cuts in two
// either. Each is still raised once.
func TestABodyIsSearchedInWindowsWhenThereIsNoRoom(t *testing.T) {
	for name, edit := range map[string]func(*Config){"on its way to the app": func(*Config) {}, "blocked client": blocking} {
		g, _, alerts, m := setupWith(t, edit)
		g.room.left.Store(0)
		at := []int{0, window - overlap, window - 40, window - 1, window, 2*window - overlap - 20, scanMax / 2, scanMax - 32}
		for i, pos := range at {
			client := fmt.Sprintf("10.0.0.%d", i+1)
			if name == "blocked client" {
				tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
				do(g, client, "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
			}
			cur, id := m.Mint(canary.Hex, client, "", "EXPORT_CURSOR")
			do(g, client, "POST", "/api/v2/upload", strings.Repeat("z", pos)+cur+strings.Repeat("z", scanMax-pos-len(cur)))
			raised := 0
			for _, e := range alerts.events(t) {
				if slices.Contains(e.IDs, id) {
					raised++
				}
			}
			if raised != 1 {
				t.Errorf("%s: a secret at byte %d was raised %d times", name, pos, raised)
			}
		}
		if left := g.room.left.Load(); left != 0 {
			t.Errorf("%s: the room counts %d bytes", name, left)
		}
	}
}

// Only a body's start is inflated: a stream that starts where a later
// window does would otherwise be inflated for each, to a MiB every time.
func TestOnlyTheFirstWindowIsInflated(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(*Config) {})
	g.room.left.Store(0)
	tok, id := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	body := func(at int) string {
		zipped := gzipped(strings.Repeat("the same words again ", 50) + tok) // enough that the token is not left as it is
		if strings.Contains(zipped, tok) {
			t.Fatal("the token shows in the compressed stream")
		}
		return strings.Repeat("z", at) + zipped + strings.Repeat("z", 2*window-at-len(zipped))
	}
	do(g, "10.0.0.1", "POST", "/upload", body(window-overlap), "Content-Encoding", "gzip")
	if ev := alerts.events(t); len(ev) != 0 {
		t.Fatalf("a stream inside the body was inflated: %+v", ev)
	}
	do(g, "10.0.0.1", "POST", "/upload", body(0), "Content-Encoding", "gzip")
	if ev := alerts.events(t); len(ev) != 1 || !slices.Equal(ev[0].IDs, []string{id}) {
		t.Fatalf("the body's own stream was not inflated: %+v", ev)
	}
}

// Alerts go to a log shipper and a chat channel, so they name a secret by
// its id, also where a client puts one in the path.
func TestAnAlertsPathHoldsNoSecret(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(*Config) {})
	own, ownID := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	key, keyID := m.Mint(canary.AWSKeyID, "10.0.0.9", "", "AWS_KEY")
	do(g, "10.0.0.1", "GET", "/api/verify/"+strings.ToUpper(own)+"/"+key+"/x", "")
	ev := alerts.events(t)
	if len(ev) != 2 {
		t.Fatalf("got %+v", ev)
	}
	for _, e := range ev {
		if want := "/api/verify/[" + ownID + "]/[" + keyID + "]/x"; e.Path != want {
			t.Errorf("%s: path %q, want %q", e.Signal, e.Path, want)
		}
	}
}

// Where baitwire reads a body itself, for the trap's locked endpoint and for
// a blocked client, it searches the first scanMax bytes and no more: the
// rest is never held.
func TestABodyIsSearchedToItsLimit(t *testing.T) {
	for name, edit := range map[string]func(*Config){
		"locked endpoint": func(c *Config) {
			c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "export", Path: "/api/v2/export", ContentType: "application/json", Body: `{"ok":true}`, Requires: "API_TOKEN"})
		},
		"blocked client": blocking,
	} {
		g, _, alerts, m := setupWith(t, edit)
		for i, past := range []int{0, 1} {
			client := fmt.Sprintf("10.0.0.%d", i+1)
			tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
			do(g, client, "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
			cur, id := m.Mint(canary.Hex, client, "", "EXPORT_CURSOR")
			do(g, client, "POST", "/api/v2/export", strings.Repeat("z", scanMax-len(cur)+past)+cur)
			found := false
			for _, e := range alerts.events(t) {
				found = found || slices.Contains(e.IDs, id)
			}
			if found != (past == 0) {
				t.Errorf("%s: a secret ending %d bytes past the limit: found %v", name, past, found)
			}
		}
	}
}

// A secret in a body is raised once the app has read the body, before it
// answers: a stream, a long poll or a client that reads slowly must not hold
// the alert, and the block, back for as long as the answer lasts.
func TestABodySecretIsRaisedOnceTheAppHasReadIt(t *testing.T) {
	done := make(chan struct{})
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body)
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "data: hello\n\n")
		http.NewResponseController(w).Flush()
		<-done
	})
	p, m := plainSetup(t)
	alerts := &syncBuf{}
	g := New(app, Config{Plan: p, Minter: m, Alerts: alerts, Block: true, Sleep: func(context.Context, time.Duration) {}})
	srv := httptest.NewServer(g)
	defer srv.Close()
	defer close(done) // before Close, which waits for the handler
	tok, id := m.Mint(canary.Hex, "127.0.0.1", "", "ADMIN_API_TOKEN")
	res, err := srv.Client().Post(srv.URL+"/api/events", "application/json", strings.NewReader(`{"token":"`+tok+`"}`))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" || !slices.Equal(ev[0].IDs, []string{id}) {
		t.Fatalf("with the answer under way the alerts are %+v", ev)
	}
	if res, err := srv.Client().Get(srv.URL + "/api/Users"); err != nil || res.StatusCode != http.StatusNotFound {
		t.Fatalf("the client's next request got %v %v, want the block's 404", res.StatusCode, err)
	}
}

// An app may answer before it has read the whole body, as one that streams
// an upload back does. Then what it has read is searched when it starts to
// answer, and what it reads after that when it is done, each secret raised
// once.
func TestABodySecretIsRaisedWhenTheAnswerStartsAndWhatCameLaterAtTheEnd(t *testing.T) {
	p, m := plainSetup(t)
	hexTok, hexID := m.Mint(canary.Hex, "127.0.0.1", "", "ADMIN_API_TOKEN")
	awsKey, awsID := m.Mint(canary.AWSKeyID, "127.0.0.1", "", "AWS_KEY")
	first := `{"token":"` + hexTok + `"}` + "\n"
	second := `{"token":"` + hexTok + `","key":"` + awsKey + `"}` + "\n"
	more, once := make(chan struct{}), sync.Once{}
	goOn := func() { once.Do(func() { close(more) }) }
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex() // Go's server would otherwise drop the rest of the body at the answer
		io.ReadFull(r.Body, make([]byte, len(first)))
		w.WriteHeader(http.StatusOK)
		http.NewResponseController(w).Flush()
		<-more
		io.ReadFull(r.Body, make([]byte, len(second))) // and no further: the body has not ended
	})
	alerts := &syncBuf{}
	srv := httptest.NewServer(New(app, Config{Plan: p, Minter: m, Alerts: alerts}))
	defer srv.Close()
	defer goOn() // before Close, which waits for the handler
	body, send := io.Pipe()
	defer send.Close()
	go io.WriteString(send, first)
	res, err := srv.Client().Post(srv.URL+"/api/upload", "application/json", body)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if ev := alerts.events(t); len(ev) != 1 || !slices.Equal(ev[0].IDs, []string{hexID}) {
		t.Fatalf("once the answer started the alerts are %+v", ev)
	}
	go io.WriteString(send, second)
	goOn()
	deadline := time.Now().Add(5 * time.Second)
	for len(alerts.events(t)) < 2 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // and nothing raised twice after
	if ev := alerts.events(t); len(ev) != 2 || !slices.Equal(ev[1].IDs, []string{awsID}) || ev[1].Signal != "secret_reuse" {
		t.Fatalf("at the end the alerts are %+v", ev)
	}
}

func TestReturningSecretRaisesAlertWhereverItIs(t *testing.T) {
	_, _, _, m := setup(t)
	tok, id := m.Mint(canary.Hex, "10.0.0.9", "", "ADMIN_API_TOKEN")
	for name, send := range map[string]func(h http.Handler) *httptest.ResponseRecorder{
		"query": func(h http.Handler) *httptest.ResponseRecorder {
			return do(h, "10.0.0.9", "GET", "/rest/x?token="+tok, "")
		},
		"header": func(h http.Handler) *httptest.ResponseRecorder {
			return do(h, "10.0.0.9", "GET", "/rest/x", "", "Authorization", "Bearer "+tok)
		},
		"cookie": func(h http.Handler) *httptest.ResponseRecorder {
			return do(h, "10.0.0.9", "GET", "/rest/x", "", "Cookie", "token="+tok)
		},
		"basic": func(h http.Handler) *httptest.ResponseRecorder {
			r := httptest.NewRequest("GET", "/rest/x", nil)
			r.RemoteAddr = "10.0.0.9:1"
			r.SetBasicAuth("admin", tok)
			w := httptest.NewRecorder()
			h.ServeHTTP(w, r)
			return w
		},
		"json body": func(h http.Handler) *httptest.ResponseRecorder {
			return do(h, "10.0.0.9", "POST", "/rest/x", `{"password":"`+tok+`"}`)
		},
		"form body behind an escape": func(h http.Handler) *httptest.ResponseRecorder {
			return do(h, "10.0.0.9", "POST", "/rest/x", "url=postgres%3A%2F%2Fapp%3A"+tok+"%40db")
		},
		"query behind an escape": func(h http.Handler) *httptest.ResponseRecorder {
			return do(h, "10.0.0.9", "GET", "/rest/x?u=app%3A"+tok, "")
		},
	} {
		h, up, alerts, _ := setup(t)
		w := send(h)
		if w.Body.String() != "app:/rest/x" || len(up.seen) != 1 {
			t.Fatalf("%s: the request was not forwarded as usual: %d %q", name, w.Code, w.Body.String())
		}
		ev := alerts.events(t)
		if len(ev) != 1 || ev[0].Signal != "secret_reuse" || ev[0].Client != "10.0.0.9" || len(ev[0].IDs) != 1 || ev[0].IDs[0] != id {
			t.Fatalf("%s: alerts %+v, want one reuse alert with id %s", name, ev, id)
		}
	}
}

func TestLargeBodyReachesTheAppWhole(t *testing.T) {
	h, up, alerts, m := setup(t)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	big := make([]byte, 8<<20)
	rand.Read(big)
	copy(big[2<<20:], " "+tok+" ") // beyond what is scanned
	r := httptest.NewRequest("POST", "/upload", bytes.NewReader(big))
	r.RemoteAddr = "10.0.0.1:1"
	h.ServeHTTP(httptest.NewRecorder(), r)
	if len(up.bodies) != 1 || up.bodies[0] != sha256.Sum256(big) {
		t.Fatal("the upload did not reach the app byte for byte")
	}
	if ev := alerts.events(t); len(ev) != 0 {
		t.Fatalf("a secret 2 MiB into a body was found; only the first MiB is scanned: %+v", ev)
	}
}
