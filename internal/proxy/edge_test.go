package proxy

import (
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"testing"
)

const (
	edgeSecret = "9f3c1b7a5e2d8046c1f0b39d7a6e5528b4d1f7093ac68e2d5b70914fe3a8c6d2"
	oldSecret  = "1b7e4c9035ad68f2e07c5b1948d3fa6627c0e98b5f14a3d7806be2c59f7d3a41"
)

// Whoever has the secret says who the client is, from any address; whoever
// has not is named by its own.
func TestTheEdgeSecretMakesXForwardedForCount(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.5/32")}
	const peer, client = "198.51.100.1:1234", "203.0.113.7:0"
	for _, c := range []struct {
		name    string
		peer    string
		send    []string
		secrets []string
		want    string
	}{
		{"the secret", peer, []string{edgeSecret}, []string{edgeSecret}, client},
		{"the one before it", peer, []string{oldSecret}, []string{edgeSecret, oldSecret}, client},
		{"beside one the client sent", peer, []string{"junk", edgeSecret}, []string{edgeSecret}, client},
		{"none", peer, nil, []string{edgeSecret}, peer},
		{"an empty one", peer, []string{""}, []string{edgeSecret}, peer},
		{"another", peer, []string{oldSecret}, []string{edgeSecret}, peer},
		{"off by its last byte", peer, []string{edgeSecret[:63] + "3"}, []string{edgeSecret}, peer},
		{"off by its first byte", peer, []string{"8" + edgeSecret[1:]}, []string{edgeSecret}, peer},
		{"a byte short", peer, []string{edgeSecret[:63]}, []string{edgeSecret}, peer},
		{"a byte long", peer, []string{edgeSecret + "0"}, []string{edgeSecret}, peer},
		{"in capitals", peer, []string{strings.ToUpper(edgeSecret)}, []string{edgeSecret}, peer},
		{"an empty one, where serve has none", peer, []string{""}, nil, peer},
		// Either is enough.
		{"none, from a trusted proxy", "10.0.0.5:1", nil, []string{edgeSecret}, client},
		{"another, from a trusted proxy", "10.0.0.5:1", []string{oldSecret}, []string{edgeSecret}, client},
	} {
		var secrets [][]byte
		for _, s := range c.secrets {
			secrets = append(secrets, []byte(s))
		}
		var seen string
		var via bool
		h := RealIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { seen, via = r.RemoteAddr, FromTrusted(r) }), trusted, secrets...)
		r := httptest.NewRequest("GET", "/", nil)
		r.RemoteAddr = c.peer
		r.Header.Set("X-Forwarded-For", "192.0.2.1, 203.0.113.7")
		for _, v := range c.send {
			r.Header.Add(EdgeHeader, v)
		}
		h.ServeHTTP(httptest.NewRecorder(), r)
		if seen != c.want || via != (c.want == client) {
			t.Errorf("%s: the client is %s, through the edge %v; want %s", c.name, seen, via, c.want)
		}
	}
}

// Right or wrong, and also where serve has no secret, the header ends at
// serve: the app does not get it, under any spelling, and no log has it.
func TestTheEdgeHeaderGoesNoFurther(t *testing.T) {
	var said, access strings.Builder
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	var got http.Header
	var host string
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { got, host = r.Header.Clone(), r.Host }))
	defer up.Close()
	for _, secrets := range [][][]byte{{[]byte(edgeSecret)}, {[]byte(oldSecret)}, nil} {
		px := httptest.NewServer(RealIP(Logged(Forward(mustURL(t, up.URL)), &access, true), nil, secrets...))
		req, _ := http.NewRequest("GET", px.URL+"/x?y=1", nil)
		req.Header.Set("X-Forwarded-For", "203.0.113.7")
		req.Header.Set("X-Forwarded-Host", "shop.example")
		for _, k := range []string{EdgeHeader, "x_baitwire_edge", "X-Baitwire_Edge"} {
			req.Header[k] = []string{edgeSecret}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		px.Close()
		for k, vs := range got {
			if strings.Contains(strings.ToLower(k), "baitwire") || strings.Contains(strings.Join(vs, ""), edgeSecret) {
				t.Errorf("the app was sent %s: %q", k, vs)
			}
		}
		// The site's Host is taken from an edge with the secret alone.
		if want := secrets != nil && string(secrets[0]) == edgeSecret; (host == "shop.example") != want {
			t.Errorf("the app was asked for %q, the site's name %v", host, want)
		}
	}
	if s := said.String() + access.String(); strings.Contains(s, edgeSecret) || strings.Count(access.String(), "\n") != 3 {
		t.Errorf("logged:\n%s", s)
	}
}

// What is no host is not taken for the site's name.
func TestTheEdgeNamesTheSite(t *testing.T) {
	for sent, want := range map[string]string{
		"shop.example": "shop.example", "shop.example:8443": "shop.example:8443", "[2001:db8::1]:80": "[2001:db8::1]:80",
		"": "traps.example", "a.example, b.example": "traps.example", "shop.example/x": "traps.example", "u@shop.example": "traps.example", "shop.example?x": "traps.example",
	} {
		var host string
		h := RealIP(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { host = r.Host }), nil, []byte(edgeSecret))
		r := httptest.NewRequest("GET", "http://traps.example/", nil)
		r.Header.Set(EdgeHeader, edgeSecret)
		r.Header.Set("X-Forwarded-Host", sent)
		h.ServeHTTP(httptest.NewRecorder(), r)
		if host != want {
			t.Errorf("X-Forwarded-Host %q: asked for %q, want %q", sent, host, want)
		}
	}
}

// Where serve has an edge secret, the advice for a peer that lacks it is not
// to trust its address: that may be a tunnel's, open to everyone.
func TestAPeerWithoutTheSecretIsNotToldToBeTrusted(t *testing.T) {
	var b strings.Builder
	log.SetOutput(&b)
	defer log.SetOutput(os.Stderr)
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "127.0.0.1:1"
	r.Header.Set("X-Forwarded-For", "203.0.113.7")
	r.Header.Set(EdgeHeader, oldSecret)
	RealIP(http.NotFoundHandler(), nil, []byte(edgeSecret)).ServeHTTP(httptest.NewRecorder(), r)
	if s := b.String(); !strings.Contains(s, "without the secret of --edge-secret") || strings.Contains(s, "start serve with --trusted-proxies") || strings.Contains(s, oldSecret) || strings.Contains(s, edgeSecret) {
		t.Errorf("logged %q", s)
	}
}

// serve's own 502 is marked for an edge that has the secret and asks, and an
// app's never is.
func TestAnEdgeCanTellServesOwn502(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get(NoAnswerHeader) != "" {
			t.Error("the app was sent the edge's question")
		}
		w.Header().Set(NoAnswerHeader, "1")
		w.WriteHeader(http.StatusBadGateway)
	}))
	gone := httptest.NewServer(http.NotFoundHandler())
	gone.Close()
	defer up.Close()
	for _, c := range []struct {
		upstream, secret, asks, want string
	}{
		{gone.URL, edgeSecret, "1", "1"},
		{gone.URL, edgeSecret, "", ""},
		{gone.URL, oldSecret, "1", ""},
		{up.URL, edgeSecret, "1", ""},
	} {
		r := httptest.NewRequest("GET", "/", nil)
		r.Header.Set(EdgeHeader, c.secret)
		if c.asks != "" {
			r.Header.Set(NoAnswerHeader, c.asks)
		}
		w := httptest.NewRecorder()
		RealIP(Forward(mustURL(t, c.upstream)), nil, []byte(edgeSecret)).ServeHTTP(w, r)
		if got := w.Header().Get(NoAnswerHeader); w.Code != 502 || got != c.want {
			t.Errorf("%+v: %d, marked %q", c, w.Code, got)
		}
	}
}
