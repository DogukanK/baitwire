package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

func TestTheAppLearnsTheClientAddress(t *testing.T) {
	got := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.Header.Clone() }))
	defer up.Close()
	px := httptest.NewServer(New(mustURL(t, up.URL), io.Discard))
	defer px.Close()
	req, _ := http.NewRequest("GET", px.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "6.6.6.6") // anyone can write this
	req.Header.Set("X-Forwarded-Proto", "https")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	h := <-got
	if h.Get("X-Forwarded-For") != "127.0.0.1" || h.Get("X-Forwarded-Proto") != "http" || h.Get("X-Forwarded-Host") == "" {
		t.Fatalf("upstream saw %v", h)
	}
}

func TestRealIPTrustsOnlyItsProxies(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	for _, c := range []struct{ peer, xff, want string }{
		{"10.0.0.5:1234", "6.6.6.6, 203.0.113.7, 10.0.0.9", "203.0.113.7:0"}, // the rightmost hop not trusted; anything left of it is the client's own writing
		{"198.51.100.1:1234", "203.0.113.7", "198.51.100.1:1234"},            // not from a trusted proxy: ignored
		{"10.0.0.5:1234", "", "10.0.0.5:1234"},
		{"10.0.0.5:1234", "203.0.113.7, not-an-address", "10.0.0.5:1234"}, // a hop that does not parse ends the walk
		{"[::ffff:10.0.0.5]:1234", "2001:db8::1", "[2001:db8::1]:0"},
		{"10.0.0.5:1234", "203.0.113.7:51234", "203.0.113.7:0"}, // some balancers append the client's port
		{"10.0.0.5:1234", "[2001:db8::2]:443", "[2001:db8::2]:0"},
		{"10.0.0.5:1234", "fe80::1%<!channel>", "[fe80::1]:0"}, // a zone can be any text
	} {
		var seen string
		h := RealIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen = r.RemoteAddr }), trusted)
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		if c.xff != "" {
			r.Header.Set("X-Forwarded-For", c.xff)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if seen != c.want {
			t.Errorf("peer %s, X-Forwarded-For %q: got %s, want %s", c.peer, c.xff, seen, c.want)
		}
	}
}

func TestATrustedProxyKeepsTheSchemeItSaw(t *testing.T) {
	got := make(chan http.Header, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got <- r.Header.Clone() }))
	defer up.Close()
	h := RealIP(New(mustURL(t, up.URL), io.Discard), []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")})
	px := httptest.NewServer(h)
	defer px.Close()
	req, _ := http.NewRequest("GET", px.URL+"/", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.7")
	req.Header.Set("X-Forwarded-Proto", "https")
	req.Header.Set("X-Forwarded-Host", "shop.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	hd := <-got
	if hd.Get("X-Forwarded-For") != "203.0.113.7" || hd.Get("X-Forwarded-Proto") != "https" || hd.Get("X-Forwarded-Host") != "shop.example" {
		t.Fatalf("upstream saw %v", hd)
	}
}
