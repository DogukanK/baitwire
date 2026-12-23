package guard

import (
	"bufio"
	"bytes"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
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
// the body still to come, and its connection takes the next copy.
func TestTheTapAnswersBeforeTheEndOfALongBody(t *testing.T) {
	g, _, alerts, _, m := tapped(t, nil)
	srv := httptest.NewServer(proxy.Paced(proxy.RealIP(g.Tap(func(h http.Handler) http.Handler { return proxy.Logged(h, io.Discard, false) }),
		[]netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}), time.Minute, time.Minute))
	defer srv.Close()
	conn, err := net.Dial("tcp", srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(20 * time.Second))
	in := bufio.NewReader(conn)
	answered := func(what string) {
		t.Helper()
		res, err := http.ReadResponse(in, nil)
		if err != nil || res.StatusCode != http.StatusNoContent {
			t.Fatalf("%s: %v %v", what, res, err)
		}
	}
	const rest = 1 << 20
	io.WriteString(conn, "POST /upload HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 203.0.113.9\r\nContent-Length: "+"2097152"+"\r\n\r\n")
	conn.Write(bytes.Repeat([]byte("x"), scanMax))
	answered("half of the body sent")
	conn.Write(bytes.Repeat([]byte("x"), rest))
	secret, _ := m.Mint(canary.Hex, "203.0.113.9", "", "ADMIN_API_TOKEN")
	io.WriteString(conn, "GET /orders HTTP/1.1\r\nHost: shop.example\r\nX-Forwarded-For: 203.0.113.9\r\nX-Key: "+secret+"\r\n\r\n")
	answered("the next copy on the connection")
	for range 500 { // the search goes on after the answer
		if len(alerts.events(t)) == 1 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Error("the second copy raised no alert")
}
