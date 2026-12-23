package guard

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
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
		c.BlockSuspects = true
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
		u.note(a.String(), proxy.Unlisted{Addr: a, Header: "X-Forwarded-For"}, start.Add(time.Duration(i)*time.Millisecond))
	}
	last := fmt.Sprintf("10.0.%d.%d", (maxUnlisted+9)>>8, (maxUnlisted+9)&255)
	if len(u.m) != maxUnlisted || u.has("10.0.0.0", start, time.Hour) || !u.has(last, start, time.Hour) {
		t.Errorf("%d kept; the oldest should make room for the newest", len(u.m))
	}
	if p := u.problems(start, time.Hour, true); len(p) != maxUnlistedTold+1 || !strings.HasPrefix(p[maxUnlistedTold], "997 more addresses") {
		t.Errorf("told as %q", p)
	}
}
