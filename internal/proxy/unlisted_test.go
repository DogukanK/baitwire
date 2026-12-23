package proxy

import (
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

// A peer on this machine or a private network that says whom it forwards
// for is a proxy nobody named. A public one is never taken for one, nor is a
// trusted proxy's client.
func TestAnUnlistedProxyIsToldFromAClient(t *testing.T) {
	log.SetOutput(&strings.Builder{})
	defer log.SetOutput(os.Stderr)
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32"), netip.MustParsePrefix("fe80::5/128")}
	for _, c := range []struct{ peer, header, value, want string }{
		{"127.0.0.1:1", "X-Forwarded-For", "203.0.113.7", "127.0.0.1"},
		{"[::1]:1", "X-Forwarded-For", "203.0.113.7", "::1"},
		{"10.0.0.6:1", "X-Forwarded-For", "203.0.113.7", "10.0.0.6"},
		{"[::ffff:192.168.1.2]:1", "X-Forwarded-For", "203.0.113.7", "192.168.1.2"},
		{"172.18.0.1:1", "Forwarded", "for=203.0.113.7", "172.18.0.1"},
		{"[fd00::2]:1", "X-Forwarded-For", "203.0.113.7", "fd00::2"},
		{"[fe80::2%eth0]:1", "X-Forwarded-For", "203.0.113.7", "fe80::2"},
		{"127.0.0.1:1", "X-Forwarded-For", " ", ""}, // says nobody
		{"127.0.0.1:1", "X-Real-Ip", "203.0.113.7", ""},
		{"198.51.100.1:1", "X-Forwarded-For", "203.0.113.7", ""}, // anyone can write it
		{"198.51.100.1:1", "X-Forwarded-For", "127.0.0.1", ""},
		{"198.51.100.1:1", "Forwarded", "for=127.0.0.1", ""},
		{"[2001:db8::1]:1", "X-Forwarded-For", "203.0.113.7", ""},
		{"10.0.0.5:1", "X-Forwarded-For", "203.0.113.7", ""}, // trusted
		{"10.0.0.5:1", "X-Forwarded-For", "10.0.0.6", ""},    // and so is what it says of a private client
		{"[fe80::5%eth0]:1", "X-Forwarded-For", "203.0.113.7", ""},
	} {
		var got Unlisted
		var ok bool
		h := RealIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, ok = UnlistedPeer(r) }), trusted)
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		r.Header.Set(c.header, c.value)
		h.ServeHTTP(httptest.NewRecorder(), r)
		if ok != (c.want != "") || ok && (got.Addr.String() != c.want || got.Header != c.header) {
			t.Errorf("peer %s, %s %q: got %v %v, want %q", c.peer, c.header, c.value, got, ok, c.want)
		}
	}
}

// Each such peer is logged once, with the flag to add, and a network of
// them does not fill the log.
func TestAnUnlistedProxyIsLoggedOnce(t *testing.T) {
	var b strings.Builder
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	h := RealIP(http.NotFoundHandler(), nil)
	ask := func(peer, header string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = peer + ":1"
		r.Header.Set(header, "203.0.113.7")
		h.ServeHTTP(httptest.NewRecorder(), r)
	}
	ask("198.51.100.1", "X-Forwarded-For")
	if b.Len() != 0 {
		t.Fatalf("a public peer is logged: %s", &b)
	}
	ask("127.0.0.1", "X-Forwarded-For")
	ask("127.0.0.1", "X-Forwarded-For")
	if s := b.String(); strings.Count(s, "\n") != 1 || !strings.Contains(s, "warning: 127.0.0.1 sends X-Forwarded-For") || !strings.HasSuffix(s, "start serve with --trusted-proxies 127.0.0.1\n") {
		t.Fatalf("logged %q", s)
	}
	ask("10.0.0.9", "Forwarded")
	if s := b.String(); !strings.HasSuffix(s, "--trusted-proxies 10.0.0.9 and have it send X-Forwarded-For: baitwire does not read Forwarded\n") {
		t.Fatalf("one that sends Forwarded alone: %q", s)
	}
	for i := range 50 {
		ask(fmt.Sprintf("10.1.0.%d", i), "X-Forwarded-For")
	}
	if n := strings.Count(b.String(), "\n"); n != maxWarned {
		t.Errorf("%d lines for 52 peers, want %d", n, maxWarned)
	}
}
