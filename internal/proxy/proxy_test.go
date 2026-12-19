package proxy

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"reflect"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

func mustURL(t *testing.T, s string) *url.URL {
	t.Helper()
	u, err := url.Parse(s)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func entries(t *testing.T, log string) []Entry {
	t.Helper()
	var out []Entry
	for _, line := range strings.Split(strings.TrimSpace(log), "\n") {
		if line == "" {
			continue
		}
		var e Entry
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("bad log line %q: %v", line, err)
		}
		out = append(out, e)
	}
	return out
}

func TestForwardsRequestUnchanged(t *testing.T) {
	type seen struct{ method, path, query, body, host string }
	got := make(chan seen, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- seen{r.Method, r.URL.Path, r.URL.RawQuery, string(b), r.Host}
	}))
	defer up.Close()
	px := httptest.NewServer(New(mustURL(t, up.URL), io.Discard))
	defer px.Close()

	resp, err := http.Post(px.URL+"/a/b?x=1", "text/plain", strings.NewReader("hi"))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	want := seen{"POST", "/a/b", "x=1", "hi", strings.TrimPrefix(px.URL, "http://")}
	if g := <-got; g != want {
		t.Fatalf("upstream saw %+v, want %+v", g, want)
	}
}

func TestResponseAddsNoHeaders(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Up", "1")
		io.WriteString(w, "ok")
	}))
	defer up.Close()
	px := httptest.NewServer(New(mustURL(t, up.URL), io.Discard))
	defer px.Close()

	names := func(u string) []string {
		resp, err := http.Get(u)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var keys []string
		for k := range resp.Header {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		return keys
	}
	direct, via := names(up.URL+"/"), names(px.URL+"/")
	if !reflect.DeepEqual(direct, via) {
		t.Fatalf("header names differ: direct %v, via proxy %v", direct, via)
	}
	for _, k := range via {
		if k == "Via" || k == "Server" {
			t.Fatalf("proxy response carries %s header", k)
		}
	}
}

// A client that asks for no compression gets the app's plain answer, as it
// would directly: the proxy adds no Accept-Encoding of its own, so it never
// hands over a decompressed body under the compressed answer's headers.
func TestForwardAsksForNoCompressionOfItsOwn(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Etag", `W/"gzipped"`)
			zw := gzip.NewWriter(w)
			io.WriteString(zw, "plain text")
			zw.Close()
			return
		}
		w.Header().Set("Etag", `"plain"`)
		io.WriteString(w, "plain text")
	}))
	defer up.Close()
	px := httptest.NewServer(New(mustURL(t, up.URL), io.Discard))
	defer px.Close()
	c := &http.Client{Transport: &http.Transport{DisableCompression: true}} // as curl without --compressed
	res, err := c.Get(px.URL + "/robots.txt")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if res.Header.Get("Etag") != `"plain"` || string(body) != "plain text" || res.ContentLength != int64(len(body)) {
		t.Fatalf("got %v, %q", res.Header, body)
	}
}

// Requests that come together again and again share the connections of the
// first time. Opening one for nearly each request runs a busy machine out of
// ports.
func TestKeepsItsConnectionsToTheApp(t *testing.T) {
	const together, rounds = 20, 6
	var opened atomic.Int64
	var arrived sync.WaitGroup
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		arrived.Done()
		arrived.Wait() // until the whole round is here
		io.WriteString(w, "ok")
	}))
	app.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			opened.Add(1)
		}
	}
	app.Start()
	defer app.Close()
	u, _ := url.Parse(app.URL)
	h := Forward(u)
	for range rounds {
		arrived.Add(together)
		var done sync.WaitGroup
		for range together {
			done.Go(func() {
				rec := httptest.NewRecorder()
				h.ServeHTTP(rec, httptest.NewRequest("GET", "http://shop.example/", nil))
				if rec.Code != 200 || rec.Body.String() != "ok" {
					t.Errorf("answer %d %q", rec.Code, rec.Body.String())
				}
			})
		}
		done.Wait()
	}
	if n := opened.Load(); n > 2*together { // a few more than one round's: a connection is free again just after its answer ends
		t.Fatalf("%d requests, %d at a time, opened %d connections", together*rounds, together, n)
	}
}

func TestAccessLogOneLinePerRequest(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusNotFound) // body is "nope\n", 5 bytes
	}))
	defer up.Close()
	log := &syncBuf{}
	px := httptest.NewServer(New(mustURL(t, up.URL), log))

	for i := 0; i < 3; i++ {
		req, _ := http.NewRequest("GET", px.URL+"/x?q=1", nil)
		req.Header.Set("User-Agent", "probe/1")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	px.Close() // waits for handlers, so every log line is written

	es := entries(t, log.String())
	if len(es) != 3 {
		t.Fatalf("got %d log lines, want 3", len(es))
	}
	for _, e := range es {
		if e.Method != "GET" || e.Path != "/x" || e.Query != "q=*" || e.Status != 404 || e.Bytes != 5 || e.UA != "probe/1" || e.Client != "127.0.0.1" || e.TS.IsZero() {
			t.Fatalf("unexpected entry %+v", e)
		}
	}
}

// down is an app that is not there. The port of a server closed for the purpose
// could be another test's by the time it is asked.
const down = "http://127.0.0.1:1"

func TestUpstreamDownReturns502(t *testing.T) {
	log := &syncBuf{}
	px := httptest.NewServer(New(mustURL(t, down), log))

	resp, err := http.Get(px.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	px.Close()

	if resp.StatusCode != http.StatusBadGateway || len(body) != 0 {
		t.Fatalf("got status %d body %q, want 502 with empty body", resp.StatusCode, body)
	}
	es := entries(t, log.String())
	if len(es) != 1 || es[0].Status != http.StatusBadGateway {
		t.Fatalf("log entries %+v, want one with status 502", es)
	}
}

func TestUpgradeAndStreamPassThrough(t *testing.T) {
	t.Run("upgrade", func(t *testing.T) {
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
				http.Error(w, "no upgrade", http.StatusBadRequest)
				return
			}
			conn, brw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer conn.Close()
			brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			brw.Flush()
			line, _ := brw.ReadString('\n')
			brw.WriteString("echo:" + line)
			brw.Flush()
		}))
		defer up.Close()
		log := &syncBuf{}
		px := httptest.NewServer(New(mustURL(t, up.URL), log))

		conn, err := net.Dial("tcp", strings.TrimPrefix(px.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("got status %d, want 101", resp.StatusCode)
		}
		io.WriteString(conn, "ping\n")
		got, err := br.ReadString('\n')
		if err != nil || got != "echo:ping\n" {
			t.Fatalf("got %q, %v; want the upstream's echo over the upgraded connection", got, err)
		}
		conn.Close()
		px.Close()

		// A hijacked connection is no longer tracked by the test server, so
		// Close does not wait for its handler; give the log line a moment.
		var es []Entry
		for end := time.Now().Add(3 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
			if es = entries(t, log.String()); len(es) > 0 {
				break
			}
		}
		if len(es) != 1 || es[0].Status != http.StatusSwitchingProtocols {
			t.Fatalf("log entries %+v, want one with status 101", es)
		}
	})

	t.Run("stream", func(t *testing.T) {
		release := make(chan struct{})
		var once sync.Once
		unblock := func() { once.Do(func() { close(release) }) }
		defer unblock()
		up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "data: one\n\n")
			w.(http.Flusher).Flush()
			<-release
			io.WriteString(w, "data: two\n\n")
		}))
		defer up.Close()
		px := httptest.NewServer(New(mustURL(t, up.URL), io.Discard))
		defer px.Close()

		resp, err := http.Get(px.URL + "/events")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		br := bufio.NewReader(resp.Body)
		first := make(chan string, 1)
		go func() {
			s, _ := br.ReadString('\n')
			first <- s
		}()
		select {
		case s := <-first:
			if s != "data: one\n" {
				t.Fatalf("first chunk %q", s)
			}
		case <-time.After(3 * time.Second):
			t.Fatal("first chunk was held back until the upstream finished")
		}
		unblock()
		rest, _ := io.ReadAll(br)
		if !strings.Contains(string(rest), "data: two") {
			t.Fatalf("rest of stream %q", rest)
		}
	})
}

func TestLoggedRecordsAnyHandler(t *testing.T) {
	log := &syncBuf{}
	srv := httptest.NewServer(Logged(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/locked" {
			w.WriteHeader(http.StatusUnauthorized)
		}
		io.WriteString(w, "no") // without WriteHeader this is a 200
	}), log, false))
	for _, p := range []string{"/locked", "/open", "/head"} {
		method := "GET"
		if p == "/head" {
			method = "HEAD" // the handler writes a body the server doesn't send
		}
		req, _ := http.NewRequest(method, srv.URL+p, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	srv.Close()

	es := entries(t, log.String())
	if len(es) != 3 || es[0].Path != "/locked" || es[0].Status != 401 || es[0].Bytes != 2 || es[1].Status != 200 || es[2].Bytes != 0 {
		t.Fatalf("entries %+v, want a 401 and a 200 with 2 bytes each, and a HEAD with none", es)
	}
}

// An answer cut off midway still gets its line. ReverseProxy aborts the
// handler with a panic when the app's body ends early or the client goes
// away; the line written after the handler returned was lost with it, so a
// client could read most of a file and leave no trace by closing early.
func TestAccessLogKeepsAnAbortedAnswer(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, buf, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Error(err)
			return
		}
		defer conn.Close()
		// A length the body never reaches, as Juice Shop's /ftp listing sends.
		buf.WriteString("HTTP/1.1 200 OK\r\nContent-Length: 20\r\nConnection: close\r\n\r\nshort")
		buf.Flush()
	}))
	defer up.Close()
	log := &syncBuf{}
	px := httptest.NewServer(New(mustURL(t, up.URL), log))
	resp, err := http.Get(px.URL + "/ftp")
	if err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	px.Close()

	es := entries(t, log.String())
	if len(es) != 1 || es[0].Path != "/ftp" || es[0].Status != 200 || es[0].Bytes != 5 || !es[0].Aborted {
		t.Fatalf("entries %+v, want one aborted 200 for /ftp with the 5 bytes sent", es)
	}

	log = &syncBuf{}
	srv := httptest.NewServer(Logged(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, "ok")
	}), log, false))
	if resp, err := http.Get(srv.URL + "/whole"); err == nil {
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	srv.Close()
	if es := entries(t, log.String()); len(es) != 1 || es[0].Aborted || strings.Contains(log.String(), "aborted") {
		t.Fatalf("a whole answer is not marked: %s", log.String())
	}
}

// Only a WebSocket is upgraded. Over any other protocol, h2c above all, the
// requests after the switch would reach the app with no trap, no search and
// no block; the app gets the request without the upgrade and answers it.
func TestOnlyAWebSocketIsUpgraded(t *testing.T) {
	var got []string
	var mu sync.Mutex
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		got = append(got, r.Header.Get("Upgrade"))
		mu.Unlock()
		io.WriteString(w, "plain")
	}))
	defer up.Close()
	px := httptest.NewServer(New(mustURL(t, up.URL), io.Discard))
	defer px.Close()
	for _, proto := range []string{"h2c", "TLS/1.0", "websocket"} {
		req, _ := http.NewRequest("GET", px.URL+"/", nil)
		req.Header.Set("Connection", "Upgrade, HTTP2-Settings")
		req.Header.Set("Upgrade", proto)
		req.Header.Set("HTTP2-Settings", "AAMAAABkAARAAAAAAAIAAAAA")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"", "", "websocket"}; !slices.Equal(got, want) {
		t.Fatalf("the app saw Upgrade %q, want %q", got, want)
	}
}

// The access log keeps at most 1 KiB of a path, query, method or User-Agent,
// as the alert log does, and writes < as <, not as a six-byte escape: a
// request of 1 MB must not write a line of 6 MB.
func TestAccessLogCutsLongFields(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	log := &syncBuf{}
	px := httptest.NewServer(New(mustURL(t, up.URL), log))
	req, _ := http.NewRequest("GET", px.URL+"/"+strings.Repeat("a", 5000)+"?"+strings.Repeat("b=1&", 2000), nil)
	req.Header.Set("User-Agent", strings.Repeat("<", 5000))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	px.Close()
	if n := len(log.String()); n > 4*1024+512 {
		t.Fatalf("a log line of %d bytes", n)
	}
	e := entries(t, log.String())[0]
	if len(e.Path) != 1024 || len(e.Query) != 1024 || e.UA != strings.Repeat("<", 1024) {
		t.Fatalf("path %d, query %d, UA %d bytes", len(e.Path), len(e.Query), len(e.UA))
	}
}

// A query's values stay out of the access log: a reset token or a signed
// URL's signature would otherwise go wherever the logs go. The names stay,
// and so does the fact that there was a value.
func TestAccessLogKeepsQueryNamesNotValues(t *testing.T) {
	for in, want := range map[string]string{
		"":                                "",
		"q=1":                             "q=*",
		"token=s3cr3t&page=2":             "token=*&page=*",
		"empty=&set=x":                    "*&set=*", // a name with no value may be a token: see the next two
		"dXNlcjo0MjpzZWNyZXQ=":            "*",       // base64 with one pad
		"dG9rZW4tb2YtdXNlcg==":            "*",       // and with two
		"a=1&dG9rZW4tb2YtdXNlcg==&b=2":    "a=*&*&b=*",
		"k3x9resetword":                   "*", // no name: the word may be the token
		"a=1&bare&b=2":                    "a=*&*&b=*",
		"a=1&&b=2&":                       "a=*&&b=*&",
		"sig=a=b=c":                       "sig=*", // a value may hold =
		"=nameless":                       "=*",
		"redirect=https://x.example/?t=1": "redirect=*",
		"a%3Db=1&c=%26d":                  "a%3Db=*&c=*", // nothing is decoded
	} {
		if got := names(in); got != want {
			t.Errorf("names(%q) = %q, want %q", in, got, want)
		}
	}
	if got := names(strings.Repeat("n=v&", 100000)); len(got) > maxLogField+8 || strings.Contains(got, "v") {
		t.Errorf("a long query kept %d bytes: %.40q", len(got), got)
	}

	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	for _, keep := range []bool{false, true} {
		log := &syncBuf{}
		px := httptest.NewServer(Logged(Forward(mustURL(t, up.URL)), log, keep))
		resp, err := http.Get(px.URL + "/reset?token=s3cr3t-of-a-user&next=/home")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		px.Close()
		if has := strings.Contains(log.String(), "s3cr3t-of-a-user"); has != keep {
			t.Errorf("queryValues %v: the log holds the token: %v; %s", keep, has, log.String())
		}
		if e := entries(t, log.String())[0]; !keep && e.Query != "token=*&next=*" {
			t.Errorf("query logged as %q", e.Query)
		}
	}
}

// New is the plain pass-through: forward everything, log everything.
func New(upstream *url.URL, accessLog io.Writer) http.Handler {
	return Logged(Forward(upstream), accessLog, false)
}

// The app gets the target as the client wrote it. Go's proxy drops what it
// cannot parse of a query and sorts the rest, and writes a path with an
// unusual character in it anew, where a%2Fb becomes a/b.
func TestTheTargetReachesTheAppAsSent(t *testing.T) {
	got := make(chan string, 1)
	app := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.RequestURI }))
	defer app.Close()
	for base, want := range map[string]string{"": "", "/": "", "/v1": "/v1", "/v1/": "/v1"} {
		px := httptest.NewServer(New(mustURL(t, app.URL+base), io.Discard))
		for _, target := range []string{
			"/", "/a/b?x=1", "/a?", "/search?q=a;b&page=2", "/search?discount=100%&page=2", "/search?z=1&a=2&x=%zz",
			"/files/a%2Fb", "/files/a%2Fb|c", `/files/a%2Fb"<c>?d=%2F`, "/caf\xc3\xa9%2F", "/a/../b//c", "//a%2Fb",
		} {
			c, err := net.Dial("tcp", px.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}
			io.WriteString(c, "GET "+target+" HTTP/1.1\r\nHost: shop.example\r\nConnection: close\r\n\r\n")
			select {
			case g := <-got:
				if g != want+target {
					t.Errorf("upstream path %q: sent %q, the app got %q", base, target, g)
				}
			case <-time.After(5 * time.Second):
				t.Errorf("upstream path %q: %q did not reach the app", base, target)
			}
			io.Copy(io.Discard, c) // a client that leaves before its answer can have the next one's request sent twice
			c.Close()
		}
		px.Close()
	}
}

// A target sent over HTTP/2 may hold a space. Written as it is into an
// HTTP/1 request line it would end the target there, and the app could take
// another path than the guard saw.
func TestASpaceInTheTargetIsEscaped(t *testing.T) {
	got := make(chan string, 1)
	app := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.RequestURI }))
	defer app.Close()
	px := httptest.NewUnstartedServer(New(mustURL(t, app.URL), io.Discard))
	px.EnableHTTP2 = true
	px.StartTLS()
	defer px.Close()
	for target, want := range map[string]string{
		"/.env HTTP/1.1|x": "/.env%20HTTP/1.1|x",
		"/a b":             "/a%20b",
		"/a?q=b HTTP/1.1":  "/a?q=b%20HTTP/1.1",
	} {
		req, _ := http.NewRequest("GET", px.URL, nil)
		req.URL.Opaque = target // sent as it is
		res, err := px.Client().Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.ProtoMajor != 2 || res.StatusCode != 200 {
			t.Errorf("%q: %s %s", target, res.Proto, res.Status)
			continue
		}
		if g := <-got; g != want {
			t.Errorf("%q reached the app as %q, want %q", target, g, want)
		}
	}
}

// An app may start its answer while it still reads the upload, as one that
// reports progress does; the rest of the upload must still reach it.
func TestAnUploadGoesOnAfterTheAnswerStarts(t *testing.T) {
	const size = 20_000
	read := make(chan int, 1)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).EnableFullDuplex()
		io.ReadFull(r.Body, make([]byte, 4000))
		io.WriteString(w, "got the start\n")
		http.NewResponseController(w).Flush()
		n, _ := io.Copy(io.Discard, r.Body)
		read <- 4000 + int(n)
	}))
	defer app.Close()
	px := httptest.NewServer(New(mustURL(t, app.URL), io.Discard))
	defer px.Close()
	c, err := net.Dial("tcp", px.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	io.WriteString(c, "POST /upload HTTP/1.1\r\nHost: shop.example\r\nContent-Length: 20000\r\n\r\n"+strings.Repeat("x", 4000))
	if line, err := bufio.NewReader(c).ReadString('\n'); err != nil || !strings.Contains(line, "200") {
		t.Fatalf("got %q, %v", line, err)
	}
	io.WriteString(c, strings.Repeat("x", size-4000))
	select {
	case n := <-read:
		if n != size {
			t.Fatalf("the app read %d of %d bytes", n, size)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the rest of the upload did not reach the app")
	}
}

// An app closes a connection it has not heard from for a few seconds, and a
// POST sent on it just then fails: Go sends only requests without a body
// again. So the proxy lets go of it first.
func TestAnIdleConnectionIsClosedBeforeTheAppClosesIt(t *testing.T) {
	if d := Transport.IdleConnTimeout; d <= 0 || d >= 2*time.Second { // gunicorn's 2 seconds are the shortest default of the stacks scan knows
		t.Fatalf("idle connections to the app are kept %v", d)
	}
}

// NTLM signs in a connection, not a request. A connection that carried such
// a sign-in must not carry another client's request after it.
func TestASignedInConnectionIsNotShared(t *testing.T) {
	type connKey struct{}
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user := r.Context().Value(connKey{}).(*atomic.Value)
		if a := r.Header.Get("Authorization"); a != "" {
			user.Store(a)
		}
		if u, _ := user.Load().(string); u != "" {
			io.WriteString(w, "signed in with "+u)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	app.Config.ConnContext = func(ctx context.Context, _ net.Conn) context.Context {
		return context.WithValue(ctx, connKey{}, &atomic.Value{})
	}
	app.Start()
	defer app.Close()
	h := Forward(mustURL(t, app.URL))
	for _, auth := range []string{"NTLM TlRMTVNTUAAD", "Negotiate YII", "negotiate YII"} {
		alice := httptest.NewRequest("GET", "http://shop.example/", nil)
		alice.Header.Set("Authorization", auth)
		h.ServeHTTP(httptest.NewRecorder(), alice)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "http://shop.example/", nil))
		if rec.Code != http.StatusUnauthorized {
			t.Errorf("after %q a client without credentials got %d %q", auth, rec.Code, rec.Body)
		}
	}
}

// PHP, WSGI and Rack read X_Forwarded_For as X-Forwarded-For, so a client's
// own does not reach the app under that spelling either.
func TestForwardedHeadersWithUnderscoresAreDropped(t *testing.T) {
	got := make(chan http.Header, 1)
	app := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got <- r.Header }))
	defer app.Close()
	px := httptest.NewServer(New(mustURL(t, app.URL), io.Discard))
	defer px.Close()
	req, _ := http.NewRequest("GET", px.URL+"/", nil)
	for _, k := range []string{"X_Forwarded_For", "x_forwarded_host", "X-Forwarded_Proto", "X_Api_Key"} {
		req.Header[k] = []string{"mine"}
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	var mine []string
	for k, v := range <-got {
		if slices.Contains(v, "mine") {
			mine = append(mine, strings.ToLower(k))
		}
	}
	if !slices.Equal(mine, []string{"x_api_key"}) {
		t.Fatalf("of the client's headers the app got %v, want only x_api_key", mine)
	}
}

// The app is asked directly, whatever proxy the environment names for other
// traffic: it would get every visitor's cookies.
func TestTheAppIsAskedWithoutTheEnvironmentsProxy(t *testing.T) {
	if Transport.Proxy != nil {
		t.Fatal("requests to the app take the environment's HTTP_PROXY")
	}
}

// Why the app gave no answer is in the process log, once for many alike.
func TestAnAppThatIsDownIsLogged(t *testing.T) {
	h := Forward(mustURL(t, down))
	out := &syncBuf{}
	log.SetOutput(out)
	defer log.SetOutput(os.Stderr)
	for range 50 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", "http://shop.example/", nil))
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("got %d", rec.Code)
		}
	}
	if s := out.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "connection refused") {
		t.Fatalf("logged %q", s)
	}
	gone, leave := context.WithCancel(context.Background())
	leave()
	out = &syncBuf{}
	log.SetOutput(out)
	Forward(mustURL(t, down)).ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", "http://shop.example/", nil).WithContext(gone))
	if s := out.String(); s != "" {
		t.Fatalf("a client that went away was logged as the app's failure: %q", s)
	}
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// Go's transport can fail one client's request because another client went
// away. A read is then sent again; a write, which the app may have had, and
// the request of a client that did go away are not.
func TestAnotherClientsLeavingFailsNoRead(t *testing.T) {
	gone, leave := context.WithCancel(context.Background())
	leave()
	for name, c := range map[string]struct {
		ctx          context.Context
		method, body string
		fails, asked int
		ok           bool
	}{
		"a read":                  {context.Background(), "GET", "", 1, 2, true},
		"a read, again and again": {context.Background(), "HEAD", "", 9, 3, false},
		"a write":                 {context.Background(), "POST", "x", 1, 1, false},
		"a write without a body":  {context.Background(), "DELETE", "", 1, 1, false},
		"a client that left":      {gone, "GET", "", 1, 1, false},
	} {
		asked, r := 0, httptest.NewRequest(c.method, "http://shop.example/", nil)
		if c.body != "" {
			r = httptest.NewRequest(c.method, "http://shop.example/", strings.NewReader(c.body))
		}
		_, err := again{roundTrip(func(*http.Request) (*http.Response, error) {
			if asked++; asked <= c.fails {
				return nil, context.Canceled
			}
			return &http.Response{StatusCode: 200}, nil
		})}.RoundTrip(r.WithContext(c.ctx))
		if asked != c.asked || (err == nil) != c.ok {
			t.Errorf("%s: the app was asked %d times, the error is %v", name, asked, err)
		}
	}
}
