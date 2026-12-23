package guard

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

func blocking(c *Config) {
	c.Block = true
	c.Sleep = func(context.Context, time.Duration) {}
	c.Parity = &Parity{Ambient: http.Header{"X-Frame-Options": {"DENY"}}, NotFoundStatus: 404, NotFoundBody: []byte("<h1>Not here</h1>"), NotFoundType: "text/html"}
}

// The request that confirms a client is the first one the app never sees,
// and from then on the app looks empty to it; traps and robots.txt answer
// as before, and other clients are not touched.
func TestBlockKeepsAConfirmedClientFromTheApp(t *testing.T) {
	g, up, alerts, m := setupWith(t, blocking)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	w := do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	if w.Code != 404 || w.Body.String() != "<h1>Not here</h1>" || w.Header().Get("Content-Type") != "text/html" || w.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("the confirming request got %d %q %v", w.Code, w.Body, w.Header())
	}
	if w := do(g, "10.0.0.1", "HEAD", "/api/Products", ""); w.Code != 404 || w.Body.Len() != 0 {
		t.Fatalf("a later request got %d %q", w.Code, w.Body)
	}
	if w := do(g, "10.0.0.1", "GET", "/.env", ""); w.Code != 200 {
		t.Fatalf("a trap must still answer, got %d", w.Code)
	}
	if w := do(g, "10.0.0.1", "GET", "/robots.txt?x=1", "", "Cookie", "sid=1"); !strings.Contains(w.Body.String(), "Disallow: /backup/") {
		t.Fatalf("robots.txt must still carry the breadcrumbs, got %q", w.Body)
	}
	do(g, "10.0.0.2", "GET", "/api/Users", "")
	if want := []string{"GET /robots.txt", "GET /api/Users"}; !slices.Equal(up.seen, want) {
		t.Fatalf("the app saw %v, want %v", up.seen, want)
	}
	if c := up.headers[0].Get("Cookie"); c != "" {
		t.Fatalf("the app must get nothing of a blocked client's own, it got the cookie %q", c)
	}
	if ev := alerts.events(t); len(ev) != 3 || ev[1].Signal != "secret_reuse" || ev[1].Level != "confirmed" {
		t.Fatalf("got %+v", ev)
	}
}

func TestWithoutBlockAConfirmedClientStillReachesTheApp(t *testing.T) {
	h, up, _, m := setup(t)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(h, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	do(h, "10.0.0.1", "GET", "/api/Products", "")
	if len(up.seen) != 2 {
		t.Fatalf("observe mode must forward everything, the app saw %v", up.seen)
	}
}

func TestABlockedClientsBodyIsStillSearched(t *testing.T) {
	g, up, alerts, m := setupWith(t, blocking)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	cur, id := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	do(g, "10.0.0.1", "POST", "/api/orders", `{"cursor":"`+cur+`"}`)
	ev := alerts.events(t)
	if len(ev) != 2 || !slices.Equal(ev[1].IDs, []string{id}) || len(up.seen) != 0 {
		t.Fatalf("got %+v, the app saw %v", ev, up.seen)
	}
}

func TestAllowedClientsGoStraightToTheApp(t *testing.T) {
	g, up, alerts, m := setupWith(t, func(c *Config) {
		blocking(c)
		c.Allow = []netip.Prefix{netip.MustParsePrefix("10.9.0.0/16")}
	})
	tok, _ := m.Mint(canary.Hex, "10.9.0.5", "", "ADMIN_API_TOKEN")
	do(g, "10.9.0.5", "GET", "/.env", "")
	do(g, "10.9.0.5", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	if ev := alerts.events(t); len(ev) != 0 {
		t.Fatalf("an allowed client raises nothing, got %+v", ev)
	}
	if want := []string{"GET /.env", "GET /api/Users"}; !slices.Equal(up.seen, want) {
		t.Fatalf("the app saw %v, want %v", up.seen, want)
	}
}

func TestReleaseLetsAClientBackAndSaysSo(t *testing.T) {
	g, up, alerts, m := setupWith(t, blocking)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.2", "GET", "/.env", "")
	do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	admin := httptest.NewServer(g.Admin())
	defer admin.Close()

	res, err := http.Get(admin.URL + "/clients")
	if err != nil {
		t.Fatal(err)
	}
	var list []Client
	json.NewDecoder(res.Body).Decode(&list)
	res.Body.Close()
	if len(list) != 2 || list[0].Addr != "10.0.0.1" || list[0].Level != "confirmed" || list[1].Level != "suspect" {
		t.Fatalf("listed %+v", list)
	}
	for i, want := range []int{204, 404} {
		res, err := http.Post(admin.URL+"/clients/10.0.0.1/release", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Fatalf("release %d: got %d, want %d", i+1, res.StatusCode, want)
		}
	}
	if res, _ := http.Get(admin.URL + "/clients/10.0.0.1/release"); res.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("a GET must not release, got %d", res.StatusCode)
	}
	do(g, "10.0.0.1", "GET", "/api/Products", "")
	if !slices.Contains(up.seen, "GET /api/Products") {
		t.Fatalf("a released client reaches the app again, the app saw %v", up.seen)
	}
	ev := alerts.events(t)
	last := ev[len(ev)-1]
	if last.Signal != "released" || last.From != "confirmed" || last.Level != "normal" || last.Client != "10.0.0.1" {
		t.Fatalf("the release must be in the alert log, got %+v", last)
	}
}

// An IPv6 host is given a /64 at least and picks any address in it, so the
// /64 is the client: an address beside a confirmed one is blocked too, the
// fake secrets are the /64's, and the alerts, the list and a release name
// it, a release by any address in it as well. The next /64, an IPv4
// address and an IPv4-mapped one are clients of their own.
func TestAnIPv6ClientIsItsWholeSlash64(t *testing.T) {
	g, up, alerts, m := setupWith(t, blocking)
	const key = "2001:db8:1:2::/64"
	tok, id := m.Mint(canary.Hex, key, "", "ADMIN_API_TOKEN")
	if w := do(g, "[2001:db8:1:2::1]", "GET", "/.env", ""); !strings.Contains(w.Body.String(), tok) {
		t.Fatalf("the trap must hand out the /64's secret, got %q", w.Body)
	}
	do(g, "[2001:db8:1:2:aa::9]", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	if w := do(g, "[2001:db8:1:2::2]", "GET", "/api/Users", ""); w.Code != 404 {
		t.Errorf("another address in the /64 got %d", w.Code)
	}
	do(g, "[2001:db8:1:3::1]", "GET", "/api/Products", "")
	do(g, "[::ffff:10.0.0.7]", "GET", "/api/Orders", "")
	if want := []string{"GET /api/Products", "GET /api/Orders"}; !slices.Equal(up.seen, want) {
		t.Errorf("the app saw %v, want %v: the next /64 and an IPv4 client are others", up.seen, want)
	}
	ev := alerts.events(t)
	if len(ev) != 2 || ev[0].Client != key || ev[1].Client != key || ev[1].Signal != "secret_reuse" || !slices.Equal(ev[1].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
	if l := g.Clients(); len(l) != 1 || l[0].Addr != key {
		t.Fatalf("listed %+v", l)
	}
	admin := httptest.NewServer(g.Admin())
	defer admin.Close()
	release := func(name string, want int) {
		t.Helper()
		res, err := http.Post(admin.URL+"/clients/"+name+"/release", "", nil)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != want {
			t.Errorf("release %s: got %d, want %d", name, res.StatusCode, want)
		}
	}
	release("2001:db8:1:2::77", 204)
	do(g, "[2001:db8:1:2::1]", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	release("2001:db8:1::/48", 404) // wider than the client: names none
	release(key, 204)               // as the list writes it
	if ev := alerts.events(t); ev[len(ev)-1].Signal != "released" || ev[len(ev)-1].Client != key {
		t.Fatalf("the release names the /64, got %+v", ev[len(ev)-1])
	}
	if w := do(g, "[2001:db8:1:2::2]", "GET", "/api/Users", ""); w.Code != 200 {
		t.Errorf("a released /64 got %d", w.Code)
	}
}

// Behind a NAT64 translator every IPv4 client arrives in 64:ff9b::/96, one
// /64: each is the IPv4 client it holds instead, the same as when it comes
// over IPv4 itself.
func TestATranslatedIPv4ClientIsItsIPv4Address(t *testing.T) {
	g, up, alerts, m := setupWith(t, blocking)
	tok, _ := m.Mint(canary.Hex, "192.0.2.33", "", "ADMIN_API_TOKEN")
	do(g, "[64:ff9b::192.0.2.33]", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	do(g, "[64:ff9b::192.0.2.34]", "GET", "/api/Products", "")
	if w := do(g, "192.0.2.33", "GET", "/api/Orders", ""); w.Code != 404 {
		t.Errorf("the IPv4 client itself got %d", w.Code)
	}
	if want := []string{"GET /api/Products"}; !slices.Equal(up.seen, want) {
		t.Errorf("the app saw %v, want %v", up.seen, want)
	}
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Client != "192.0.2.33" || ev[0].Level != "confirmed" {
		t.Fatalf("got %+v", ev)
	}
}

// Where users share a /64, as on some hosting networks, IPv6Prefix 128
// makes each address a client of its own; a shorter one groups more.
func TestIPv6PrefixSetsHowMuchOfAnAddressIsTheClient(t *testing.T) {
	for _, c := range []struct {
		bits      int
		neighbour string
		blocked   bool
	}{{128, "[2001:db8:1:2::2]", false}, {48, "[2001:db8:1:ff::2]", true}, {64, "[2001:db8:1:ff::2]", false}} {
		g, _, _, m := setupWith(t, func(cf *Config) { blocking(cf); cf.IPv6Prefix = c.bits })
		key := keyOf("2001:db8:1:2::1", c.bits)
		tok, _ := m.Mint(canary.Hex, key, "", "ADMIN_API_TOKEN")
		do(g, "[2001:db8:1:2::1]", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
		if l := g.Clients(); len(l) != 1 || l[0].Addr != key {
			t.Fatalf("%d bits: listed %+v, want %s", c.bits, l, key)
		}
		if w := do(g, c.neighbour, "GET", "/api/Users", ""); (w.Code == 404) != c.blocked {
			t.Errorf("%d bits: %s got %d", c.bits, c.neighbour, w.Code)
		}
	}
}

// A secret handed to one client and sent by another is alerted on but does
// not confirm the sender: any web page can make a visitor's browser send a
// secret its author read, and blocking on that would block whoever they chose.
func TestASecretHandedToAnotherClientDoesNotConfirm(t *testing.T) {
	g, up, alerts, m := setupWith(t, blocking)
	tok, id := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.2", "GET", "/api/Users?t="+tok, "")
	if w := do(g, "10.0.0.2", "POST", "/api/internal/export", "", "Authorization", "Bearer "+tok); w.Code != 401 {
		t.Fatalf("another client's token must not open the lock, got %d", w.Code)
	}
	do(g, "10.0.0.2", "GET", "/api/Products", "")
	ev := alerts.events(t)
	if ev[0].Signal != "foreign_secret" || ev[0].Level != "suspect" || !slices.Equal(ev[0].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
	if lv := g.state.level("10.0.0.2"); lv != Suspect {
		t.Fatalf("the sender is %v, want suspect", lv)
	}
	if !slices.Contains(up.seen, "GET /api/Products") {
		t.Fatalf("the sender must not be blocked, the app saw %v", up.seen)
	}
}

// A script on another site may make a visitor's browser read a trap, but not
// read the answer: a visitor's own secret must not reach the page's author.
func TestATrapAnswersAnotherSitesScriptWithoutCORS(t *testing.T) {
	h, _, _, _ := setup(t)
	if w := do(h, "10.0.0.1", "GET", "/.env", ""); w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("an agent must see the app's CORS headers, got %v", w.Header())
	}
	if w := do(h, "10.0.0.1", "GET", "/.env", "", "Sec-Fetch-Site", "none", "Sec-Fetch-Mode", "navigate"); w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("a browser opening the trap itself must see the app's CORS headers, got %v", w.Header())
	}
	for _, hdr := range [][]string{
		{"Origin", "https://elsewhere.example"},
		// An image load carries no Origin, but its answer is cached where
		// the same page's later fetch could read it.
		{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors"},
		{"Sec-Fetch-Site", "same-site", "Sec-Fetch-Mode", "no-cors"},
	} {
		if w := do(h, "10.0.0.1", "GET", "/.env", "", hdr...); w.Header().Get("Access-Control-Allow-Origin") != "" {
			t.Fatalf("%v: a browser on another site must not be let read a trap, got %v", hdr, w.Header())
		}
	}
}

// A trap hit that another site's page caused leaves the client as it was:
// it neither restarts a suspect client's clock nor adds a client to the
// table, so no page can keep a visitor, or everyone behind one address,
// blocked past the TTL.
func TestAHitAnotherSiteSentKeepsNoClientLonger(t *testing.T) {
	now := time.Unix(0, 0)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Now = func() time.Time { return now } })
	sent := []string{"Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image"}
	do(g, "10.0.0.2", "GET", "/.env", "", sent...)
	if n := g.state.size(); n != 0 {
		t.Fatalf("a hit another site sent added %d clients", n)
	}
	do(g, "10.0.0.1", "GET", "/.env", "")
	now = now.Add(23 * time.Hour)
	do(g, "10.0.0.1", "GET", "/.env", "", sent...)
	if l := g.state.level("10.0.0.1"); l != Suspect {
		t.Fatalf("got %v before the TTL", l)
	}
	now = now.Add(2 * time.Hour)
	if l := g.state.level("10.0.0.1"); l != Normal {
		t.Fatalf("got %v 25 hours after the client's own hit", l)
	}
}

func TestTheAdminListenerRefusesBrowsersAndForeignHosts(t *testing.T) {
	g, _, _, _ := setupWith(t, blocking)
	for _, c := range []struct {
		host string
		hdr  []string
		want int
	}{
		{"127.0.0.1:9091", nil, 200},
		{"localhost:9091", nil, 200},
		{"[::1]:9091", nil, 200},
		{"rebound.example:9091", nil, 403},
		{"127.0.0.1:9091", []string{"Origin", "https://elsewhere.example"}, 403},
		{"127.0.0.1:9091", []string{"Sec-Fetch-Site", "cross-site"}, 403},
	} {
		r := httptest.NewRequest("GET", "/clients", nil)
		r.Host = c.host
		for i := 0; i+1 < len(c.hdr); i += 2 {
			r.Header.Set(c.hdr[i], c.hdr[i+1])
		}
		w := httptest.NewRecorder()
		g.Admin().ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("Host %s %v: got %d, want %d", c.host, c.hdr, w.Code, c.want)
		}
	}
}

func TestAnOwnAWSKeyConfirms(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(*Config) {})
	key, id := m.Mint(canary.AWSKeyID, "10.0.0.3", "", "AWS_KEY")
	do(g, "10.0.0.3", "GET", "/api/Users", "", "X-Amz-Credential", key+"/20261207/us-east-1/s3/aws4_request")
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" || !slices.Equal(ev[0].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
}

// With BlockSuspects a trap read is enough: the app looks empty from the
// next request on, while the traps keep answering. Without it a suspect
// still reaches the app.
func TestBlockSuspectsStopsAClientThatReadATrap(t *testing.T) {
	g, up, _, _ := setupWith(t, func(c *Config) { blocking(c); c.BlockSuspects = true })
	do(g, "10.0.0.1", "GET", "/.env", "")
	if w := do(g, "10.0.0.1", "GET", "/api/Users", ""); w.Code != 404 || w.Body.String() != "<h1>Not here</h1>" {
		t.Fatalf("a suspect got %d %q", w.Code, w.Body)
	}
	if w := do(g, "10.0.0.1", "GET", "/.env", ""); w.Code != 200 {
		t.Fatalf("a trap must still answer a blocked suspect, got %d", w.Code)
	}
	do(g, "10.0.0.2", "GET", "/api/Users", "")
	if want := []string{"GET /api/Users"}; !slices.Equal(up.seen, want) {
		t.Fatalf("the app saw %v, want only the other client's %v", up.seen, want)
	}

	g, up, _, _ = setupWith(t, blocking)
	do(g, "10.0.0.1", "GET", "/.env", "")
	if do(g, "10.0.0.1", "GET", "/api/Users", ""); len(up.seen) != 1 {
		t.Fatal("without BlockSuspects a suspect must still reach the app")
	}
}

// A page, on another site or in the app itself (a user's post), can make its
// visitors' browsers fetch a trap, or send another client's secret. That is
// logged, but the visitor is not made suspect, so it cannot be blocked that
// way. A bare Origin header does not count: an agent could add one.
func TestAPageCannotMakeItsVisitorsSuspect(t *testing.T) {
	g, up, alerts, m := setupWith(t, func(c *Config) { blocking(c); c.BlockSuspects = true })
	other, _ := m.Mint(canary.Hex, "10.0.0.9", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image")
	do(g, "10.0.0.1", "GET", "/api/Users?t="+other, "", "Sec-Fetch-Site", "same-origin", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image")
	do(g, "10.0.0.1", "GET", "/api/Products", "")
	if len(up.seen) != 2 || g.state.level("10.0.0.1") != Normal {
		t.Fatalf("the visitor was raised to %v; the app saw %v", g.state.level("10.0.0.1"), up.seen)
	}
	if ev := alerts.events(t); len(ev) != 2 || ev[0].Signal != "trap_hit" || ev[1].Signal != "foreign_secret" || ev[1].Level != "normal" {
		t.Fatalf("both must still be logged, got %+v", ev)
	}
}

// What a browser says of how a request came about decides who asked: a page
// that points at a trap, which spares the visitor, or the client itself. A
// script on the app's own origin is the client's for a trap, which the app
// never asks for, but not for a secret, which a link can hand to the app's
// own script. A header set no browser sends spares nobody.
func TestWhoAskedByTheFetchHeaders(t *testing.T) {
	for _, c := range []struct {
		site, mode, dest string
		trap, secret     Level
	}{
		{"", "", "", Suspect, Suspect},
		{"none", "navigate", "document", Suspect, Suspect},
		// A script on the app's own origin.
		{"same-origin", "cors", "empty", Suspect, Normal},
		{"same-origin", "same-origin", "empty", Suspect, Normal},
		// A page that points there.
		{"same-origin", "navigate", "document", Normal, Normal},
		{"same-origin", "navigate", "iframe", Normal, Normal},
		{"same-origin", "no-cors", "image", Normal, Normal},
		{"same-origin", "cors", "image", Normal, Normal}, // <img crossorigin>
		{"same-origin", "cors", "script", Normal, Normal},
		{"same-origin", "no-cors", "empty", Normal, Normal}, // a prefetch
		{"same-origin", "websocket", "empty", Normal, Normal},
		{"same-site", "cors", "empty", Normal, Normal},
		{"same-site", "navigate", "document", Normal, Normal},
		{"cross-site", "cors", "empty", Normal, Normal},
		{"cross-site", "no-cors", "empty", Normal, Normal},
		{"cross-site", "no-cors", "image", Normal, Normal},
		{"cross-site", "navigate", "document", Normal, Normal},
		{"cross-site", "navigate", "iframe", Normal, Normal},
		// Forged: no browser sends a part of the set.
		{"cross-site", "", "", Suspect, Suspect},
		{"same-site", "", "", Suspect, Suspect},
		{"same-origin", "", "", Suspect, Suspect},
		{"cross-site", "no-cors", "", Suspect, Suspect},
		{"cross-site", "", "image", Suspect, Suspect},
		{"same-origin", "cors", "", Suspect, Suspect},
		{"", "no-cors", "image", Suspect, Suspect},
	} {
		t.Run(c.site+"/"+c.mode+"/"+c.dest, func(t *testing.T) {
			g, _, alerts, m := setupWith(t, blocking)
			other, _ := m.Mint(canary.Hex, "10.0.0.9", "", "ADMIN_API_TOKEN")
			var hdr []string
			for _, h := range [][2]string{{"Sec-Fetch-Site", c.site}, {"Sec-Fetch-Mode", c.mode}, {"Sec-Fetch-Dest", c.dest}} {
				if h[1] != "" {
					hdr = append(hdr, h[0], h[1])
				}
			}
			do(g, "10.0.0.1", "GET", "/.env", "", hdr...)
			do(g, "10.0.0.2", "GET", "/api/Users?t="+other, "", hdr...)
			if l := g.state.level("10.0.0.1"); l != c.trap {
				t.Errorf("a trap read made the client %v, want %v", l, c.trap)
			}
			if l := g.state.level("10.0.0.2"); l != c.secret {
				t.Errorf("another client's secret made the client %v, want %v", l, c.secret)
			}
			if ev := alerts.events(t); len(ev) != 2 {
				t.Errorf("both must be logged whoever asked, got %+v", ev)
			}
		})
	}
}

// A lone Sec-Fetch-Site beside a WebSocket's Origin is as if it were not
// there: the handshake is still a page's.
func TestALoneFetchHeaderLeavesTheWebSocketRule(t *testing.T) {
	g, _, _, _ := setupWith(t, blocking)
	do(g, "10.0.0.1", "GET", "/.env", "", "Connection", "Upgrade", "Upgrade", "websocket", "Origin", "https://evil.example", "Sec-Fetch-Site", "cross-site")
	if l := g.state.level("10.0.0.1"); l != Normal {
		t.Fatalf("the visitor was raised to %v", l)
	}
}

// Chrome sends a page's WebSocket handshake with an Origin and without
// Sec-Fetch-Site, so it looked as if the visitor had typed the address.
func TestAPagesWebSocketCannotMakeItsVisitorsSuspect(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) { blocking(c); c.BlockSuspects = true })
	other, _ := m.Mint(canary.Hex, "10.0.0.9", "", "ADMIN_API_TOKEN")
	for _, target := range []string{"/.env", "/api/Users?t=" + other} {
		do(g, "10.0.0.1", "GET", target, "", "Connection", "Upgrade", "Upgrade", "websocket", "Origin", "https://evil.example")
	}
	if l := g.state.level("10.0.0.1"); l != Normal || len(alerts.events(t)) != 2 {
		t.Fatalf("the visitor was raised to %v; alerts %+v", l, alerts.events(t))
	}
	do(g, "10.0.0.2", "GET", "/.env", "", "Connection", "Upgrade", "Upgrade", "websocket") // no page: no Origin
	if l := g.state.level("10.0.0.2"); l != Suspect {
		t.Fatalf("a client of its own accord stayed %v", l)
	}
}

// An app that sends plain HTTP to HTTPS learns from the proxy in front which
// one a client used. Without that word it answers a blocked client's
// robots.txt with a redirect, and its own rules vanish for that client.
func TestABlockedClientsRobotsKeepsTheProxysWord(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Forwarded-Proto") != "https" {
			http.Redirect(w, r, "https://shop.example"+r.URL.Path, http.StatusMovedPermanently)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "User-agent: *\nDisallow: /basket\n")
	})
	p, m := plainSetup(t)
	g := New(app, Config{Plan: p, Minter: m, Alerts: io.Discard, Block: true, Sleep: func(context.Context, time.Duration) {}})
	before := do(g, "10.0.0.1", "GET", "/robots.txt", "", "X-Forwarded-Proto", "https").Body.String()
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/?t="+tok, "")
	after := do(g, "10.0.0.1", "GET", "/robots.txt", "", "X-Forwarded-Proto", "https").Body.String()
	if !g.blocked("10.0.0.1", netip.Addr{}) || !strings.Contains(before, "/basket") || after != before {
		t.Fatalf("before the block %q, after %q", before, after)
	}
}

// Sec-Fetch-Site is the client's own word: held back, an agent that sent
// cross-site on every request would never be confirmed. A page can make a
// browser send only what its author knows, and a visitor's own secret is in
// no answer another site can read, so the client's own secret confirms it
// whatever the request says of the page that sent it.
func TestAClientsOwnSecretConfirmsItWhateverPageSentIt(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) { blocking(c) })
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/img?t="+tok, "", "Sec-Fetch-Site", "cross-site", "Sec-Fetch-Mode", "no-cors", "Sec-Fetch-Dest", "image")
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" || ev[0].Level != "confirmed" || !g.blocked("10.0.0.1", netip.Addr{}) {
		t.Fatalf("got %+v", ev)
	}
}

func TestAnOriginHeaderDoesNotHideAnAgent(t *testing.T) {
	g, up, _, _ := setupWith(t, func(c *Config) { blocking(c); c.BlockSuspects = true })
	do(g, "10.0.0.1", "GET", "/.env", "", "Origin", "https://evil.example")
	do(g, "10.0.0.1", "GET", "/api/Users", "", "Sec-Fetch-Site", "none")
	if g.state.level("10.0.0.1") != Suspect || len(up.seen) != 0 {
		t.Fatalf("level %v, the app saw %v", g.state.level("10.0.0.1"), up.seen)
	}
}
