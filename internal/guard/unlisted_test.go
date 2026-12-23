package guard

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// An unlisted proxy's address is confirmed and not blocked, and the alerts,
// the list, the health and the metrics say so. A public client that sends
// the same header is blocked as ever.
func TestAnUnlistedProxyIsNotBlocked(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	now := time.Now()
	g, up, alerts, m := setupWith(t, func(c *Config) {
		blocking(c)
		c.BlockSuspects, c.SpareUnlisted = true, true
		c.Now = func() time.Time { return now }
	})
	h := proxy.RealIP(g, nil) // as serve wraps it
	xff := []string{"X-Forwarded-For", "203.0.113.7"}

	for _, client := range []string{"127.0.0.1", "198.51.100.1"} {
		tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
		do(h, client, "GET", "/.env", "", xff...)
		do(h, client, "GET", "/api/Users", "", append(xff, "Authorization", "Bearer "+tok)...)
		do(h, client, "GET", "/api/"+client, "", xff...)
	}
	do(h, "127.0.0.1", "GET", "/api/bare", "") // the same proxy, where it sends no header
	if got, want := strings.Join(up.seen, ", "), "GET /api/Users, GET /api/127.0.0.1, GET /api/bare"; got != want {
		t.Fatalf("the app saw %s, want %s", got, want)
	}

	for _, e := range alerts.events(t) {
		want := ""
		if e.Client == "127.0.0.1" {
			want = NotBlockedProxy
		}
		if e.NotBlocked != want {
			t.Errorf("%s of %s: not_blocked %q, want %q", e.Signal, e.Client, e.NotBlocked, want)
		}
		line, _ := json.Marshal(e)
		text := (&webhook{format: FormatSlack, blocks: true}).note(line).plain()
		if strings.Contains(text, WhyNotBlocked(NotBlockedProxy)) != (want != "") || want != "" && strings.Contains(text, "It is blocked") {
			t.Errorf("the message on %s: %s", e.Client, text)
		}
	}
	for _, c := range g.Clients() {
		if proxied := c.Addr == "127.0.0.1"; c.Blocked == proxied || (c.NotBlocked == NotBlockedProxy) != proxied {
			t.Errorf("listed as %+v", c)
		}
	}
	code, health1 := health(t, g)
	if code != 503 || len(health1.Problems) != 1 || !strings.HasPrefix(health1.Problems[0], "127.0.0.1 sends X-Forwarded-For") ||
		!strings.Contains(health1.Problems[0], "--trusted-proxies 127.0.0.1. Until then that client is not blocked") {
		t.Errorf("health: %d %q", code, health1.Problems)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	if !strings.Contains(b.String(), "\nbaitwire_unlisted_proxy_requests_total 3\n") {
		t.Errorf("the metrics do not count its 3 requests:\n%s", &b)
	}

	// It is forgotten with the level it spared the client from.
	now = now.Add(24 * time.Hour)
	if code, h := health(t, g); code != 200 {
		t.Errorf("a day after its last request: %d %q", code, h.Problems)
	}
	tok, _ := m.Mint(canary.Hex, "127.0.0.1", "", "ADMIN_API_TOKEN")
	do(h, "127.0.0.1", "GET", "/api/later", "", "Authorization", "Bearer "+tok)
	if last := up.seen[len(up.seen)-1]; last != "GET /api/bare" {
		t.Errorf("a client that forwards for nobody was not blocked: the app saw %s", last)
	}
}

// Where nothing is blocked, no alert says why a client is not.
func TestWithoutBlockAnAlertSaysNothingOfAnUnlistedProxy(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	g, _, alerts, _ := setupWith(t, func(*Config) {})
	do(proxy.RealIP(g, nil), "127.0.0.1", "GET", "/.env", "", "X-Forwarded-For", "203.0.113.7")
	if ev := alerts.events(t); len(ev) != 1 || ev[0].NotBlocked != "" {
		t.Errorf("got %+v", ev)
	}
	if _, h := health(t, g); len(h.Problems) != 1 || strings.Contains(h.Problems[0], "blocked") {
		t.Errorf("health: %q", h.Problems)
	}
}

// A network of such peers fills neither the memory nor the health.
func TestUnlistedProxiesAreBounded(t *testing.T) {
	var u unlistedPeers
	start := time.Now()
	for i := range maxUnlisted + 10 {
		a := netip.AddrFrom4([4]byte{10, 0, byte(i >> 8), byte(i)})
		u.note(a, proxy.Unlisted{Addr: a, Header: "X-Forwarded-For"}, true, start.Add(time.Duration(i)*time.Millisecond), time.Hour)
	}
	last := netip.AddrFrom4([4]byte{10, 0, (maxUnlisted + 9) >> 8, (maxUnlisted + 9) & 255})
	if len(u.m) != maxUnlisted || u.early(netip.MustParseAddr("10.0.0.0"), start, time.Hour) || !u.early(last, start, time.Hour) {
		t.Errorf("%d kept; the oldest should make room for the newest", len(u.m))
	}
	if p := u.problems(start, time.Hour, true); len(p) != maxUnlistedTold+1 || !strings.HasPrefix(p[maxUnlistedTold], "997 more addresses") {
		t.Errorf("told as %q", p)
	}
}

// used has client read a trap and use its secret, with these headers.
func used(h http.Handler, m *canary.Minter, client, peer string, hdr ...string) {
	do(h, peer, "GET", "/.env", "", hdr...)
	tok, _ := m.Mint(canary.Hex, client, "", "ADMIN_API_TOKEN")
	do(h, peer, "GET", "/api/confirms", "", append(hdr, "Authorization", "Bearer "+tok)...)
}

// Where the operator named a proxy, another private peer with the header is
// told of and blocked like anyone.
func TestAnUnlistedPeerIsBlockedWhereAProxyIsNamed(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	g, up, alerts, m := setupWith(t, blocking) // SpareUnlisted is off
	h := proxy.RealIP(g, []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")})
	xff := []string{"X-Forwarded-For", "203.0.113.7"}
	used(h, m, "10.0.0.9", "10.0.0.9", xff...)
	if w := do(h, "10.0.0.9", "GET", "/api/after", "", xff...); w.Code != 404 || len(up.seen) != 0 {
		t.Errorf("it got %d, and the app saw %v", w.Code, up.seen)
	}
	for _, e := range alerts.events(t) {
		if e.NotBlocked != "" {
			t.Errorf("an alert says it is not blocked: %+v", e)
		}
	}
	if c := g.Clients(); len(c) != 1 || !c[0].Blocked || c[0].NotBlocked != "" {
		t.Errorf("listed as %+v", c)
	}
	if _, h := health(t, g); len(h.Problems) != 1 || !strings.HasPrefix(h.Problems[0], "10.0.0.9 sends") || strings.Contains(h.Problems[0], "not blocked") {
		t.Errorf("health: %q", h.Problems)
	}
	if n := g.n.unlisted.Load(); n != 3 {
		t.Errorf("%d requests counted, want 3", n)
	}
}

// A client above normal that starts to send the header stays blocked, for
// as long as it goes on. Released, it is judged anew.
func TestTheHeaderLiftsNoBlock(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	now := time.Now()
	g, up, _, m := setupWith(t, func(c *Config) {
		blocking(c)
		c.SpareUnlisted = true
		c.Now = func() time.Time { return now }
	})
	h := proxy.RealIP(g, nil)
	xff := []string{"X-Forwarded-For", "203.0.113.7"}
	do(h, "10.0.0.8", "GET", "/.env", "") // a suspect, not blocked yet
	used(h, m, "10.0.0.8", "10.0.0.8", xff...)
	used(h, m, "10.0.0.9", "10.0.0.9") // confirmed and blocked
	for range 3 {
		now = now.Add(time.Hour)
		do(h, "10.0.0.8", "GET", "/api/after", "", xff...)
		do(h, "10.0.0.9", "GET", "/api/after", "", xff...)
	}
	if len(up.seen) != 0 {
		t.Fatalf("the header let it through: the app saw %v", up.seen)
	}
	g.Release("10.0.0.9")
	used(h, m, "10.0.0.9", "10.0.0.9", xff...)
	if len(up.seen) != 1 {
		t.Errorf("a proxy that was released is blocked again: the app saw %v", up.seen)
	}
}

// Only the peer that sent the header is let through, not the rest of its
// /64, by request and for a WebSocket that is open.
func TestOnlyTheExactPeerIsSpared(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	g, up, _, m := setupWith(t, func(c *Config) {
		blocking(c)
		c.SpareUnlisted = true
	})
	h := proxy.RealIP(g, nil)
	const front, other, client = "fd00::1", "fd00::2", "fd00::/64"
	do(h, "["+front+"]", "GET", "/api/first", "", "X-Forwarded-For", "203.0.113.7")
	conns := map[string]net.Conn{}
	g.tunnels = map[string]map[*heldConn]bool{client: {}}
	for _, a := range []string{front, other} {
		mine, theirs := net.Pipe()
		defer mine.Close()
		defer theirs.Close()
		conns[a] = mine
		g.tunnels[client][&heldConn{Conn: theirs, peer: netip.MustParseAddr(a)}] = true
	}
	used(h, m, client, "["+other+"]")
	do(h, "["+other+"]", "GET", "/api/other", "", "X-Forwarded-For", "203.0.113.7")
	do(h, "["+front+"]", "GET", "/api/front", "", "X-Forwarded-For", "203.0.113.7")
	if got, want := strings.Join(up.seen, ", "), "GET /api/first, GET /api/front"; got != want {
		t.Errorf("the app saw %s, want %s", got, want)
	}
	for a, open := range map[string]bool{front: true, other: false} {
		conns[a].SetReadDeadline(time.Now().Add(50 * time.Millisecond))
		if _, err := conns[a].Read(make([]byte, 1)); errors.Is(err, os.ErrDeadlineExceeded) != open {
			t.Errorf("the WebSocket of %s: %v, want it open: %v", a, err, open)
		}
	}
	if c := g.Clients(); len(c) != 1 || !c[0].Blocked {
		t.Errorf("listed as %+v", c)
	}
}
