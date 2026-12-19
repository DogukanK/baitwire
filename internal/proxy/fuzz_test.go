package proxy

import (
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"testing"
)

// Whatever X-Forwarded-For holds, the client RealIP picks is the peer or an
// address from the header, and never one of the trusted proxies.
func FuzzRealIP(f *testing.F) {
	for _, s := range []string{"", "203.0.113.7", "203.0.113.7, 10.0.0.2", "garbage, 10.0.0.2", "[2001:db8::1]:443", "::ffff:10.0.0.3", "fe80::1%eth0", "203.0.113.7, 10.0.0.9%x", ",,,"} {
		f.Add(s)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}
	var got string
	h := RealIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got = r.RemoteAddr }), trusted)
	f.Fuzz(func(t *testing.T, xff string) {
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = "10.0.0.2:5000"
		r.Header.Set("X-Forwarded-For", xff)
		got = ""
		h.ServeHTTP(httptest.NewRecorder(), r)
		if got == r.RemoteAddr {
			return // every hop trusted, or none readable: the peer stays
		}
		ap, err := netip.ParseAddrPort(got)
		if err != nil {
			t.Fatalf("client %q is not an address", got)
		}
		if trusted[0].Contains(ap.Addr()) {
			t.Fatalf("client %q is a trusted proxy (header %q)", got, xff)
		}
		if !slices.ContainsFunc(strings.Split(xff, ","), func(hop string) bool {
			hop = strings.TrimSpace(hop)
			a, err := netip.ParseAddr(hop)
			if err != nil {
				p, perr := netip.ParseAddrPort(hop)
				if perr != nil {
					return false
				}
				a = p.Addr()
			}
			return a.WithZone("").Unmap() == ap.Addr() // RealIP drops a zone
		}) {
			t.Fatalf("client %q is not in the header %q", got, xff)
		}
	})
}
