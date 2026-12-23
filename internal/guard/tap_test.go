package guard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const tapEdge = "10.0.0.1" // the trusted proxy that sends the copies

// tapped is a sensor's guard and its tap, with an app that fails the test
// if it is asked for anything.
func tapped(t *testing.T, edit func(*Config)) (g *Guard, tap http.Handler, alerts, access *syncBuf, m *canary.Minter) {
	t.Helper()
	p, m := plainSetup(t)
	alerts, access = &syncBuf{}, &syncBuf{}
	c := Config{Plan: p, Minter: m, Alerts: alerts, Sensor: true}
	if edit != nil {
		edit(&c)
	}
	g = New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reMadeUp.MatchString(r.URL.Path) { // the guard's own question beside a trap that is read
			http.NotFound(w, r)
			return
		}
		t.Errorf("a copy reached the app: %s %s", r.Method, r.URL)
	}), c)
	copies := g.Tap(func(h http.Handler) http.Handler { return proxy.Logged(proxy.Sensor(h), access, false) })
	return g, proxy.RealIP(copies, []netip.Prefix{netip.MustParsePrefix(tapEdge + "/32")}), alerts, access, m
}

func entries(t *testing.T, b *syncBuf) (out []proxy.Entry) {
	t.Helper()
	b.mu.Lock()
	defer b.mu.Unlock()
	for dec := json.NewDecoder(bytes.NewReader(b.b.Bytes())); ; {
		var e proxy.Entry
		if err := dec.Decode(&e); err == io.EOF {
			return out
		} else if err != nil {
			t.Fatal(err)
		}
		out = append(out, e)
	}
}

// A fake secret confirms its client from a copy of the request that used
// it against the app, wherever in the request it stands. The app is asked
// nothing, the edge gets a 204, and the alert and the access log say that
// it was a copy.
func TestTheTapConfirmsAClientFromACopy(t *testing.T) {
	const client = "203.0.113.9"
	for name, send := range map[string]func(secret string) (method, target, body string, hdr []string){
		"header": func(s string) (string, string, string, []string) {
			return "GET", "/orders", "", []string{"X-Api-Key", s}
		},
		"bearer": func(s string) (string, string, string, []string) {
			return "GET", "/orders", "", []string{"Authorization", "Bearer " + s}
		},
		"query": func(s string) (string, string, string, []string) { return "GET", "/orders?key=" + s, "", nil },
		"cookie": func(s string) (string, string, string, []string) {
			return "GET", "/orders", "", []string{"Cookie", "a=b; token=" + s}
		},
		"path": func(s string) (string, string, string, []string) { return "GET", "/keys/" + s, "", nil },
		"body": func(s string) (string, string, string, []string) {
			return "POST", "/login", "user=a&password=" + s, nil
		},
		"a long body": func(s string) (string, string, string, []string) {
			return "POST", "/login", strings.Repeat("x ", scanMax/4) + s + strings.Repeat(" y", scanMax), nil
		},
	} {
		g, tap, alerts, access, m := tapped(t, nil)
		secret, id := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		method, target, body, hdr := send(secret)
		w := do(tap, tapEdge, method, target, body, append(hdr, "X-Forwarded-For", client)...)
		if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
			t.Errorf("%s: answered %d %q", name, w.Code, w.Body)
		}
		ev := alerts.events(t)
		if len(ev) != 1 || ev[0].Signal != "secret_reuse" || ev[0].Client != client || ev[0].Level != "confirmed" || !ev[0].Tap || !ev[0].Sensor || len(ev[0].IDs) != 1 || ev[0].IDs[0] != id {
			t.Errorf("%s: alerts %+v", name, ev)
		}
		lines := entries(t, access)
		if len(lines) != 1 || !lines[0].Tap || !lines[0].Sensor || lines[0].Client != client || lines[0].Status != 0 || lines[0].Level != "" {
			t.Errorf("%s: access log %+v", name, lines)
		}
		if strings.Contains(access.b.String(), secret) || strings.Contains(alerts.b.String(), secret) {
			t.Errorf("%s: a log holds the secret", name)
		}
		if n := g.Health(t.Context()).Proxy.Requests; n != 0 {
			t.Errorf("%s: a copy counts as %d requests serve answered", name, n)
		}
	}
}

// What came through serve itself is not looked at, logged or counted a
// second time. What an edge may have sent straight to the app is.
func TestTheTapPassesOverTheTrapPaths(t *testing.T) {
	const client = "203.0.113.9"
	plan := `{"robots_disallow":["/backup/"],"decoys":[
{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"},
{"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"},
{"id":"export","path":"/api/tenants/{tenant}/export","content_type":"application/json","body":"{}","requires":"KEY","locked_body":"{}"}]}`
	for path, over := range map[string]bool{
		"/.env": true, "/.env?a=b": true, "/robots.txt": true, "/api/tenants/acme/export": true, "/svc/llm/v1/models": true, "/svc/llm": true,
		// These go to the app on an edge that matches a path to the letter.
		"/%2eenv": false, "/api/tenants/%61cme/export": false, "/svc/llm/%61": false,
		"/": false, "/.env/": false, "/api/tenants": false,
	} {
		g, tap, alerts, access, m := tapped(t, func(c *Config) {
			p, err := ParsePlan([]byte(plan))
			if err != nil {
				t.Fatal(err)
			}
			c.Plan = p
		})
		secret, _ := m.Mint(canary.Hex, client, "", "KEY")
		w := do(tap, tapEdge, "GET", path, "", "X-Forwarded-For", client, "X-Key", secret)
		want := 1
		if over {
			want = 0
		}
		if ev, lines := alerts.events(t), entries(t, access); w.Code != http.StatusNoContent || len(ev) != want || len(lines) != want {
			t.Errorf("%s: %d, alerts %+v, lines %+v, want %d of each", path, w.Code, ev, lines, want)
		}
		if n, traps := g.n.copies.Load(), g.n.copiesOfTraps.Load(); n != int64(want) || traps != int64(1-want) {
			t.Errorf("%s: counted %d searched, %d of traps", path, n, traps)
		}
	}
}

// Whoever else reaches the port could name any address in the header, and
// have it confirmed with a fake secret read from there.
func TestTheTapRefusesACopyFromAnyoneButTheEdge(t *testing.T) {
	const client = "203.0.113.9"
	g, tap, alerts, access, m := tapped(t, nil)
	secret, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
	for _, peer := range []string{"198.51.100.7", "10.0.0.2", client} {
		if w := do(tap, peer, "GET", "/orders", "", "X-Forwarded-For", client, "X-Key", secret); w.Code != http.StatusForbidden {
			t.Errorf("%s: answered %d", peer, w.Code)
		}
	}
	if ev, lines := alerts.events(t), entries(t, access); len(ev) != 0 || len(lines) != 0 || len(g.Clients()) != 0 {
		t.Errorf("a refused copy left alerts %+v, lines %+v", ev, lines)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	if !strings.Contains(b.String(), `baitwire_tap_copies_total{result="refused"} 3`+"\n") {
		t.Errorf("the refused copies are not counted:\n%s", b.String())
	}
}

// The copies count on the client they are of, apart from what serve
// answered it, and the message that tells of it says how it was seen.
func TestTheTapTellsWhatItSawOfAClient(t *testing.T) {
	const client = "203.0.113.9"
	g, tap, alerts, _, m := tapped(t, func(c *Config) { c.Allow = []netip.Prefix{netip.MustParsePrefix("192.0.2.7/32")} })
	do(g, client, "GET", "/.env", "")
	secret, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
	do(tap, tapEdge, "GET", "/a", "", "X-Forwarded-For", client)
	do(tap, tapEdge, "POST", "/b", "x=1", "X-Forwarded-For", client)
	do(tap, tapEdge, "POST", "/login", "p="+secret, "X-Forwarded-For", client)
	do(tap, tapEdge, "GET", "/a", "", "X-Forwarded-For", "198.51.100.1") // at normal: not kept
	other, _ := m.Mint(canary.Hex, "192.0.2.7", "", "ADMIN_API_TOKEN")
	do(tap, tapEdge, "GET", "/a", "", "X-Forwarded-For", "192.0.2.7", "X-Key", other) // let through, as on its own way in
	list := g.Clients()
	if len(list) != 1 || list[0].Copied != 3 || list[0].Served != 0 || list[0].PassedAsSuspect+list[0].PassedAsConfirmed != 0 {
		t.Fatalf("clients %+v", list)
	}
	ev := alerts.events(t)
	last := ev[len(ev)-1]
	if last.From != "suspect" || last.Level != "confirmed" || last.Copied != 3 || !last.Tap || ev[0].Tap {
		t.Fatalf("alerts %+v", ev)
	}
	line, _ := json.Marshal(last)
	for _, want := range []string{"The request went straight to the app, and baitwire read a copy of it.", "baitwire saw copies of 3 of its requests for the app, and not what the app answered"} {
		if text := string(chat("slack", line)); !strings.Contains(text, want) {
			t.Errorf("no %q in %s", want, text)
		}
	}
}

// The edge has its answer once what is searched was read, with the rest of
// the body still to come.
func TestTheTapAnswersBeforeTheEndOfALongBody(t *testing.T) {
	_, addr, _, _ := tapServer(t)
	conn := dialTap(t, addr)
	io.WriteString(conn, "POST /upload HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 203.0.113.9\r\nContent-Length: 2097152\r\n\r\n")
	conn.Write(bytes.Repeat([]byte("x"), scanMax))
	res, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil || res.StatusCode != http.StatusNoContent {
		t.Fatalf("half of the body sent: %v %v", res, err)
	}
	if _, err := conn.Write(bytes.Repeat([]byte("x"), 1<<20)); err != nil {
		t.Errorf("the rest of the body: %v", err)
	}
	if n, err := conn.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Errorf("after the copy: %d %v, want the connection closed", n, err)
	}
}

// tapServer is a tap that listens, as serve runs it.
func tapServer(t *testing.T) (g *Guard, addr string, alerts *syncBuf, m *canary.Minter) {
	t.Helper()
	g, _, alerts, _, m = tapped(t, nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	copies := g.Tap(func(h http.Handler) http.Handler { return proxy.Logged(h, io.Discard, false) })
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	srv := &http.Server{Handler: proxy.Paced(proxy.RealIP(copies, trusted), time.Minute, time.Minute)}
	go srv.Serve(g.TapListener(srv, l, trusted))
	t.Cleanup(func() { srv.Close() })
	return g, l.Addr().String(), alerts, m
}

func dialTap(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { conn.Close() })
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	return conn
}

// A header that Go's server refuses, and that an edge passes on to the app,
// does not hide the copy it is on, however the bytes are cut up on the way.
// The body is searched as it was sent, and what Go refuses still is counted.
func TestAHeaderGoRefusesDoesNotHideACopy(t *testing.T) {
	g, addr, alerts, m := tapServer(t)
	secret, _ := m.Mint(canary.Hex, "203.0.113.9", "", "ADMIN_API_TOKEN")
	send := func(raw string, each int) int { // to the tap at addr, each bytes at a time
		t.Helper()
		conn := dialTap(t, addr)
		for len(raw) > 0 {
			n := min(each, len(raw))
			io.WriteString(conn, raw[:n])
			raw = raw[n:]
		}
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		io.Copy(io.Discard, conn) // to its end: the alert is written by then
		return res.StatusCode
	}
	const from = "X-Forwarded-For: 203.0.113.9\r\n"
	want := 0
	for name, head := range map[string]string{
		"a control character": "Host: a\r\nX-Junk: \x01\x0b\x7f\r\n",
		"a folded line":       "Host: a\r\nX-Junk: a\r\n \x02\r\n",
		"a name":              "Host: a\r\nX(Junk: a\r\nX : b\r\n: c\r\n",
		"no colon":            "Host: a\r\nno colon\r\n",
		"a first line folded": " a: b\r\nHost: a\r\n",
	} {
		for _, each := range []int{1 << 20, 1} {
			if code := send("GET /orders HTTP/1.1\r\n"+head+from+"Authorization: Bearer "+secret+"\r\n\r\n", each); code != http.StatusNoContent {
				t.Errorf("%s, %d bytes at a time: answered %d", name, each, code)
			}
			if want++; len(alerts.events(t)) != want {
				t.Fatalf("%s, %d bytes at a time: %d alerts, want %d", name, each, len(alerts.events(t)), want)
			}
		}
	}
	if n := g.n.copiesUnread.Load(); n != 0 {
		t.Errorf("%d copies counted as unreadable", n)
	}
	for _, target := range []string{
		"/a#?key=KEY", "/a#%zz?key=KEY", "/a%zz?key=KEY", "/a%?key=KEY", "/a%u0041?key=KEY", "/a?key=KEY&b=%", "/a?key=KEY#%", "/a%4?key=KEY",
		"/KEY#%zz", "/a b?key=KEY", "/a\x01\x7f?key=KEY", "/a\xe9\xff?key=KEY", "/a\"<>^`{}|\\?key=KEY",
	} {
		g, addr, alerts, _ = tapServer(t) // its own: past twenty alike an alert is counted, not written
		for i, each := range []int{1 << 20, 1} {
			if code := send("GET "+strings.ReplaceAll(target, "KEY", secret)+" HTTP/1.1\r\nHost: a\r\n"+from+"\r\n", each); code != http.StatusNoContent {
				t.Errorf("%q, %d bytes at a time: answered %d", target, each, code)
			}
			if len(alerts.events(t)) != i+1 {
				t.Fatalf("%q, %d bytes at a time: %d alerts, want %d", target, each, len(alerts.events(t)), i+1)
			}
		}
		if n := g.n.copiesUnread.Load(); n != 0 {
			t.Errorf("%q: %d copies counted as unreadable", target, n)
		}
	}
	for name, c := range map[string]struct{ head, host string }{
		"a quote":         {"Host: shop\"example:80\r\n", "shop%22example:80"},
		"a sign":          {"Host: shop@example\r\n", "shop%40example"},
		"high bytes":      {"Host: caf\xc3\xa9<\x01 x\r\n", "caf%C3%A9%3C%01%20x"},
		"folded":          {"Host: a\r\n b\r\n", "a%20b"},
		"none":            {"", ""},
		"an empty one":    {"Host:\r\n", ""},
		"two":             {"hOST: a\r\nHost: b\r\n", "a"},
		"with a shadow":   {"Host: shop-shadow\r\n", "shop-shadow"},
		"an Expect":       {"Host: a\r\nExpect: foo\r\n", "a"},
		"the Expect":      {"Host: a\r\nExpect: 100-Continue\r\n", "a"},
		"many headers":    {"Host: a\r\n" + strings.Repeat("a:b\r\n", 5000), "a"},
		"a key in Expect": {"Host: a\r\nExpect: KEY\r\n", "a"},
		"a Trailer":       {"Host: a\r\nTrailer: X-A\r\n", "a"},
		"Trailer: length": {"Host: a\r\nTransfer-Encoding: chunked\r\nTrailer: Content-Length\r\n", "a"},
		"Trailer: coding": {"Host: a\r\nTransfer-Encoding: chunked\r\nTrailer: Transfer-Encoding\r\n", "a"},
		"Trailer: itself": {"Host: a\r\nTransfer-Encoding: chunked\r\ntrailer: trailer\r\n", "a"},
		"a key in it":     {"Host: a\r\nTransfer-Encoding: chunked\r\nTrailer: Content-Length, KEY\r\n", "a"},
	} {
		_, addr, alerts, _ = tapServer(t)
		body := ""
		if strings.Contains(c.head, "chunked") {
			body = "3\r\na=b\r\n0\r\nX-A: 9\r\n\r\n"
		}
		auth := "X-Key: KEY\r\n"
		if strings.Contains(c.head, "KEY") {
			auth = ""
		}
		if code := send(strings.ReplaceAll("GET /orders HTTP/1.1\r\n"+c.head+from+auth+"\r\n"+body, "KEY", secret), 1<<20); code != http.StatusNoContent {
			t.Errorf("%s: answered %d", name, code)
		}
		if ev := alerts.events(t); len(ev) != 1 || ev[0].Client != "203.0.113.9" || ev[0].Level != "confirmed" || ev[0].Host != c.host {
			t.Errorf("%s: alerts %+v, want the host %q", name, ev, c.host)
		}
	}
	g, addr, _, _ = tapServer(t)
	if code := send("G(T /orders HTTP/1.1\r\nHost: a\r\n\r\n", 1<<20); code != http.StatusBadRequest {
		t.Errorf("a method that is none: answered %d", code)
	}
	for range 500 {
		if g.n.copiesUnread.Load() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	if !strings.Contains(b.String(), `baitwire_tap_copies_total{result="unreadable"} 1`+"\n") {
		t.Errorf("a copy that could not be read is not counted:\n%s", b.String())
	}
}

func TestOnlyWhatGoRefusesOfARequestLineIsMended(t *testing.T) {
	for in, want := range map[string]string{
		"GET /a%2Fb//c/../d?x=%20&y=a+b;c HTTP/1.1\r": "GET /a%2Fb//c/../d?x=%20&y=a+b;c HTTP/1.1\r",
		"GET /a#?key=1 HTTP/1.1\r":                    "GET /a%23?key=1 HTTP/1.1\r",
		"G%T /%zz%4%41% HTTP/1.1#\r":                  "G%T /%25zz%254%41%25 HTTP/1.1#\r",
		"GET /a b\x01 HTTP/1.0":                       "GET /a%20b%01 HTTP/1.0",
		"GET /":                                       "GET /", "junk%": "junk%",
	} {
		if got := string(mended([]byte(in))); got != want {
			t.Errorf("%q: %q, want %q", in, got, want)
		}
	}
}

// The rest of a head stays as it is, and so does all of the body. What is
// changed in a Host is what Go refuses there, byte for byte.
func TestTheRestOfAHeadStaysAsItIs(t *testing.T) {
	const line = "POST /a HTTP/1.1\r\n"
	head := line + "Host: shop.example:80\r\nHostile: \"a\"\tb\x80\r\nX: a:b\r\nX: \r\n\r\n"
	if got := string(mendedHead([]byte(head))); got != head {
		t.Errorf("got %q", got)
	}
	client, server := net.Pipe()
	body := "Host: \"\x01\r\n\r\nX(: \x01"
	go func() { io.WriteString(client, head+body); client.Close() }()
	if got, err := io.ReadAll(&copyConn{Conn: server}); err != nil || string(got) != head+body {
		t.Errorf("read %q, %v", got, err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.Start()
	defer srv.Close()
	for b := range 256 {
		if strings.ContainsRune("\r\n \t", rune(b)) {
			continue
		}
		conn := dialTap(t, srv.Listener.Addr().String())
		io.WriteString(conn, line+"Host: a"+string([]byte{byte(b)})+"b\r\nConnection: close\r\n\r\n")
		res, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if taken := res.StatusCode == http.StatusOK; taken != isHost[b] {
			t.Errorf("Go takes the byte %#x in a Host: %v, and the tap thinks %v", b, taken, isHost[b])
		}
	}
}

// A head of nothing but folded lines takes no longer than its length: each
// line is copied once.
func TestALongFoldedHeaderIsMendedInItsLength(t *testing.T) {
	const line = " a\n"
	head := []byte("GET / HTTP/1.1\r\nHost: a\r\nX: b\r\n" + strings.Repeat(line, 1<<20/len(line)) + "\r\n")
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	got := mendedHead(head)
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	// Copying the value for each line took 84 GiB and most of a minute. The
	// clock is a loose bound: a busy machine is slow with little.
	if n, b := after.Mallocs-before.Mallocs, after.TotalAlloc-before.TotalAlloc; n > 10_000 || b > 64<<20 || took > 20*time.Second {
		t.Errorf("a MiB took %v, %d bytes in %d allocations", took, b, n)
	}
	if want := 1<<20/len(line)*2 + len("GET / HTTP/1.1\r\nHost: a\r\nX:b\r\n\r\n"); len(got) != want {
		t.Errorf("%d bytes, want %d", len(got), want)
	}
}

// Whoever is not trusted is refused whatever the head says, so nothing is
// done to it: Go reads it as it came, or cannot, and that is counted.
func TestTheHeadOfAnUntrustedPeerIsNotMended(t *testing.T) {
	g, _, _, _, _ := tapped(t, nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	copies := g.Tap(func(h http.Handler) http.Handler { return h })
	trusted := []netip.Prefix{netip.MustParsePrefix("192.0.2.1/32")}
	srv := &http.Server{Handler: proxy.RealIP(copies, trusted)}
	go srv.Serve(g.TapListener(srv, l, trusted))
	defer srv.Close()
	for host, want := range map[string]int{"a": http.StatusForbidden, "a\"b": http.StatusBadRequest} {
		conn := dialTap(t, l.Addr().String())
		io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+host+"\r\n\r\n")
		if res, err := http.ReadResponse(bufio.NewReader(conn), nil); err != nil || res.StatusCode != want {
			t.Errorf("Host %s: %v %v, want %d", host, res, err, want)
		}
	}
	for range 500 {
		if g.n.copiesUnread.Load() == 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if refused, unread := g.n.copiesRefused.Load(), g.n.copiesUnread.Load(); refused != 1 || unread != 1 {
		t.Errorf("counted %d refused, %d unreadable", refused, unread)
	}
}
