package guard

import (
	"bytes"
	"compress/zlib"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/canary"
)

// Whatever is written around them, a client's fake secrets, a token or a
// cookie signed with one and a Laravel payload made with one are found,
// unless more than maxTokens candidates come first.
func FuzzFind(f *testing.F) {
	for _, s := range [][2]string{{"", ""}, {"%", "%2"}, {"a.b.", ".c"}, {"eyJ", "=="}, {"\x00\xff", "AKIA"}, {"eyJpdiI6", "+/="}} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	g, _, _, m := setupWith(f, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "laravel-env", Path: "/app/.env", ContentType: "text/plain", Body: "APP_KEY=base64:{{base64 APP_KEY}}\n"})
	})
	key, id := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	b64, b64ID := m.Mint(canary.Base64Key, "10.0.0.1", "", "APP_KEY")
	raw, _ := base64.StdEncoding.DecodeString(b64)
	f.Fuzz(func(t *testing.T, pre, post []byte) {
		if bytes.Count(pre, []byte("eyJ")) >= maxTokens || bytes.Count(pre, []byte(".")) >= maxTokens {
			t.Skip("enough candidates first to pass the cap")
		}
		for _, s := range [][2]string{{key, id}, {signedWith(key, `{"alg":"HS256"}`), id}, {b64, b64ID}, {laravel(raw), b64ID},
			{flaskCookie(key, true), id}, {"s:" + cookieSignature(key, "42"), id}, {starletteSession(key, `{"user": "admin????"}`), id}} {
			data := slices.Concat(pre, []byte(" "), []byte(s[0]), []byte(" "), post)
			if !slices.ContainsFunc(g.find("10.0.0.1", data), func(h canary.Hit) bool { return h.ID == s[1] }) {
				t.Fatalf("lost %q in %q", s[0], data)
			}
		}
	})
}

// A masked secret is told whatever stands around it: its start and its
// end are looked for where the mask is, not as a token of their own.
func FuzzShortened(f *testing.F) {
	for _, s := range [][2]string{{"", ""}, {"token=", "&a=1"}, {"...", "..."}, {"a.", ".b"}, {"\\u2026*", "\xe2\x80"}, {`{"k":"`, `"}`}} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	g, _, _, m := setupWith(f, masking)
	key, id := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	do(g, "10.0.0.1", "GET", "/.env", "") // a suspect from here on
	f.Fuzz(func(t *testing.T, pre, post []byte) {
		around, masks := slices.Concat(pre, []byte(" "), post), 0
		for i := 0; i < len(around); i++ {
			if n, _ := maskAt(around[i:]); n > 0 {
				masks, i = masks+1, i+n-1
			}
		}
		if masks > maxGuesses/4 {
			t.Skip("masks enough around it to be taken for guessing")
		}
		for _, mask := range []string{"...", "…", `\u2026`, "*****"} {
			g.state.release("10.0.0.1") // with no guesses behind it
			g.state.raise("10.0.0.1", Suspect)
			data := slices.Concat(pre, []byte(key[:6]+mask+key[len(key)-4:]), post)
			if !slices.ContainsFunc(g.find("10.0.0.1", data), func(h canary.Hit) bool { return h.ID == id && h.Kind == maskedKind }) {
				t.Fatalf("lost the masked secret in %q", data)
			}
			g.unshortened("10.0.0.1", string(data)) // and its path is rewritten without a panic
		}
	})
}

// Whatever is found in a body is found in it sent gzip or deflate, which
// inflates whole within the cap, and in it sent as is under either name,
// as most apps read it.
func FuzzInflated(f *testing.F) {
	for _, s := range [][2]string{{"", ""}, {"x^", "\x1f\x8b"}, {"token=", "&a=1"}, {`{"k":"`, `"}`}} {
		f.Add([]byte(s[0]), []byte(s[1]))
	}
	g, _, _, m := setupWith(f, func(*Config) {})
	key, id := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	f.Fuzz(func(t *testing.T, pre, post []byte) {
		body := slices.Concat(pre, []byte(" "+key+" "), post)
		if len(body) > 64<<10 || !slices.ContainsFunc(g.find("10.0.0.1", body), func(h canary.Hit) bool { return h.ID == id }) {
			t.Skip("past the least inflate cap, or lost as sent, which FuzzFind covers")
		}
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write(body)
		zw.Close()
		for _, s := range [][2]string{{"gzip", gzipped(string(body))}, {"deflate", z.String()}} {
			if got := inflated(s[0], []byte(s[1])); !bytes.Equal(got, body) { // short bodies go out stored, the key plain in them
				t.Fatalf("a %s body of %q inflated to %q", s[0], body, got)
			}
		}
		for _, s := range [][2]string{{"gzip", gzipped(string(body))}, {"deflate", z.String()}, {"gzip", string(body)}, {"deflate", string(body)}} {
			if found, _ := g.findBody("10.0.0.1", s[0], []byte(s[1])); !slices.ContainsFunc(found, func(h canary.Hit) bool { return h.ID == id }) {
				t.Fatalf("lost %q in a %s body %q", key, s[0], s[1])
			}
		}
	})
}

// FuzzDotted checks that searching only the long runs with a dot finds every
// match long enough to hold a signed token, as the regexp over all of it does.
// reDotted is what dotted finds, as a regexp.
var reDotted = regexp.MustCompile(`[A-Za-z0-9_-]+={0,2}(?:\.[A-Za-z0-9_-]*={0,2})+`)

func FuzzDotted(f *testing.F) {
	jwt := "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
	for _, s := range []string{"", "a.b.c", "token=" + jwt, "x=y." + jwt + "==.z", "537.36 " + jwt + "\n" + jwt, "==." + jwt} {
		f.Add([]byte(s))
	}
	long := func(ms [][]byte) (out []string) {
		for _, m := range ms {
			if len(m) >= 46 {
				out = append(out, string(m))
			}
		}
		return out
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if got, want := long(dotted(data)), long(reDotted.FindAll(data, -1)); !slices.Equal(got, want) {
			t.Fatalf("dotted(%q)\n got %q\nwant %q", data, got, want)
		}
	})
}

// reSealed is what sealedRuns finds, as a regexp.
var reSealed = regexp.MustCompile(`eyJ[A-Za-z0-9+/]+={0,2}`)

func FuzzSealedRuns(f *testing.F) {
	for _, s := range []string{"", "eyJ", "eyJ=", "eyJa", "eyJa===", "eyJeyJ", "xeyJab+/==eyJc", "eyeyJa", "eyJ\x00eyJb"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		str := func(ms [][]byte) (out []string) {
			for _, m := range ms {
				out = append(out, string(m))
			}
			return out
		}
		if got, want := str(slices.Collect(sealedRuns(data))), str(reSealed.FindAll(data, -1)); !slices.Equal(got, want) {
			t.Fatalf("sealedRuns(%q)\n got %q\nwant %q", data, got, want)
		}
	})
}

// reRailsCookie is what railsCookies finds, as a regexp.
var reRailsCookie = regexp.MustCompile(`[A-Za-z0-9+/]+={0,2}--[A-Za-z0-9+/]{16}--[A-Za-z0-9+/]{22}==`)

func FuzzRailsCookies(f *testing.F) {
	iv, tag := strings.Repeat("A", 16), strings.Repeat("B", 22)+"=="
	for _, s := range []string{"", "--", "a--" + iv + "--" + tag, "a==--" + iv + "--" + tag, "a===--" + iv + "--" + tag,
		"x--a--" + iv + "--" + tag + "c--" + iv + "--" + tag, tag + "--" + iv + "--" + tag, "a---" + iv + "--" + tag, "=a--" + iv + "--" + tag + "==="} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		str := func(ms [][]byte) (out []string) {
			for _, m := range ms {
				out = append(out, string(m))
			}
			return out
		}
		if got, want := str(slices.Collect(railsCookies(data))), str(reRailsCookie.FindAll(data, -1)); !slices.Equal(got, want) {
			t.Fatalf("railsCookies(%q)\n got %q\nwant %q", data, got, want)
		}
	})
}

// Every escape is undone, and nothing else changes.
func FuzzUnescape(f *testing.F) {
	for _, s := range []string{"", "a b/c?d=e", "%", "%zz", "100%", "\x00\xff"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if got := string(unescape([]byte(url.PathEscape(s)))); got != s {
			t.Fatalf("unescape(PathEscape(%q)) = %q", s, got)
		}
		if out := unescape([]byte(s)); len(out) > len(s) {
			t.Fatalf("unescape grew %q to %q", s, out)
		}
	})
}

// A plan that parses still parses after a round trip through JSON, so what
// the operator reads is what is served.
func FuzzParsePlan(f *testing.F) {
	f.Add([]byte(testPlan))
	f.Add([]byte(`{"decoys":[]}`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		p, err := ParsePlan(raw)
		if err != nil {
			return
		}
		again, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := ParsePlan(again); err != nil {
			t.Fatalf("%s parsed, but its re-encoding %s does not: %v", raw, again, err)
		}
	})
}

// Any request is answered, and one that is not for a trap or robots.txt
// reaches the app.
func FuzzServe(f *testing.F) {
	f.Add("GET", "/.env", "", "x=1", "")
	f.Add("POST", "/api/internal/export", "Bearer x", "", "{}")
	f.Add("GET", "/a/../b", "%", "%%", "%ff")
	f.Add("POST", "/api/x", "", "", gzipped(`{"token":"x"}`))
	h, up, _, _ := setup(f)
	traps := map[string]bool{"/robots.txt": true}
	p, _ := ParsePlan([]byte(testPlan))
	for _, d := range p.Decoys {
		traps[d.Path] = true
	}
	f.Fuzz(func(t *testing.T, method, path, auth, query, body string) {
		if !validMethod(method) || reMadeUp.MatchString(path) { // the test's app keeps such names apart
			return
		}
		enc := "" // a body that begins as gzip or zlib does is sent as one
		if strings.HasPrefix(body, "\x1f") {
			enc = "gzip"
		} else if strings.HasPrefix(body, "x") {
			enc = "deflate"
		}
		r := &http.Request{
			Method: method, URL: &url.URL{Path: path, RawQuery: query},
			Header: http.Header{"Authorization": {auth}, "Content-Encoding": {enc}}, Body: io.NopCloser(bytes.NewReader([]byte(body))),
			RemoteAddr: "10.0.0.9:1", Host: "app",
		}
		up.mu.Lock()
		before := len(up.seen)
		up.mu.Unlock()
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		up.mu.Lock()
		reached := len(up.seen) > before
		up.mu.Unlock()
		if !traps[path] && !reached {
			t.Fatalf("%s %q did not reach the app (status %d)", method, path, w.Code)
		}
	})
}

// Whatever a client sends around another client's fake secrets, including a
// token signed with one, it is never confirmed and so never blocked: no one
// can get someone else blocked with a secret read elsewhere.
func FuzzNoFraming(f *testing.F) {
	f.Add("/api/x", "", "", uint8(0))
	f.Add("/api/internal/export", "Bearer ", `{"token":"`, uint8(1))
	f.Add("/.env", "Basic ", "%3A", uint8(7))
	g, _, _, m := setupWith(f, blocking)
	const victim, sender = "10.0.0.1", "10.0.0.9"
	tok, _ := m.Mint(canary.Hex, victim, "", "ADMIN_API_TOKEN")
	cur, _ := m.Mint(canary.Hex, victim, "", "EXPORT_CURSOR")
	key, _ := m.Mint(canary.AWSKeyID, victim, "", "AWS_KEY")
	signed := jwt(sha256.New, "HS256", tok)
	theirs := []string{tok, cur, key, signed, flaskCookie(cur, true), "s:" + cookieSignature(cur, "42"), starletteSession(cur, `{"user": "admin????"}`)}
	f.Fuzz(func(t *testing.T, path, auth, body string, where uint8) {
		v := theirs[int(where)%len(theirs)]
		q := url.Values{"t": {v}}.Encode()
		switch where / 4 % 3 {
		case 0:
			auth += v
		case 1:
			body += v
		default:
			path += "/" + v
		}
		r := &http.Request{
			Method: http.MethodPost, URL: &url.URL{Path: "/" + path, RawQuery: q},
			Header: http.Header{"Authorization": {auth}}, Body: io.NopCloser(strings.NewReader(body)),
			RemoteAddr: sender + ":1", Host: "app",
		}
		g.ServeHTTP(httptest.NewRecorder(), r)
		if lv := g.state.level(sender); lv == Confirmed {
			t.Fatalf("a client was confirmed with another client's secret %q", v)
		}
	})
}

func validMethod(m string) bool {
	if m == "" {
		return false
	}
	for _, c := range []byte(m) {
		if c < '!' || c > '~' || bytes.IndexByte([]byte(`()<>@,;:\"/[]?={}`), c) >= 0 {
			return false
		}
	}
	return true
}

// Traps with a status, a query or 401 headers of their own still let every
// other request through, and no Authorization a client makes up opens a lock.
func FuzzServeShapes(f *testing.F) {
	f.Add("GET", "/backup", "", "")
	f.Add("GET", "/debug/pprof/goroutine", "debug=2", "")
	f.Add("GET", "/debug/pprof/goroutine", "debug=1", "")
	f.Add("POST", "/api/v2/export", "", "Bearer x")
	g, up, _, _ := setupWith(f, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys,
			Decoy{ID: "bare", Path: "/backup", Status: http.StatusMovedPermanently, Headers: map[string]string{"Location": "/backup/"}},
			Decoy{ID: "g2", Path: "/debug/pprof/goroutine?debug=2", ContentType: "text/plain", Body: "goroutine 1 [running]:\n"},
			Decoy{ID: "jwt", Path: "/api/v2/export", ContentType: "application/json", Body: `{"ok":true}`,
				Requires: "API_TOKEN", LockedHeaders: map[string]string{"WWW-Authenticate": "Bearer"}})
	})
	traps := map[string]bool{"/robots.txt": true}
	for _, d := range g.Plan.Decoys {
		traps[d.Path] = true
	}
	f.Fuzz(func(t *testing.T, method, path, query, auth string) {
		if !validMethod(method) || reMadeUp.MatchString(path) { // the test's app keeps such names apart
			return
		}
		r := &http.Request{
			Method: method, URL: &url.URL{Path: path, RawQuery: query},
			Header: http.Header{"Authorization": {auth}}, Body: http.NoBody,
			RemoteAddr: "10.0.0.9:1", Host: "app",
		}
		up.mu.Lock()
		before := len(up.seen)
		up.mu.Unlock()
		w := httptest.NewRecorder()
		g.ServeHTTP(w, r)
		up.mu.Lock()
		reached := len(up.seen) > before
		up.mu.Unlock()
		if trap := traps[path] || query != "" && traps[path+"?"+query]; !trap && !reached {
			t.Fatalf("%s %q ?%q did not reach the app (status %d)", method, path, query, w.Code)
		}
		if strings.Contains(w.Body.String(), `"ok":true`) {
			t.Fatalf("%q opened the lock", auth)
		}
	})
}

// Whatever address a client sends from and whatever prefix the operator
// set, the key it gets names that same client again: the admin listener
// releases a client by the key it lists, and its fake secrets are minted
// for the key, so a key that named another client would release, or
// confirm, the wrong one. Any address in a key's prefix gets that key.
func FuzzKeyOf(f *testing.F) {
	for _, s := range []string{"203.0.113.7", "2001:db8:1:2::1", "64:ff9b::c000:221", "2001:0:4136:e378:8000:63bf:3fff:fdd2",
		"2002:c000:221::1", "::1", "fe80::1%eth0", "::ffff:203.0.113.7", "64:ff9b:1::1", "not an address", "2001:db8::/32"} {
		f.Add(s, uint8(64), uint64(0))
	}
	f.Fuzz(func(t *testing.T, s string, bits uint8, low uint64) {
		bits = 48 + bits%81
		key := keyOf(s, int(bits))
		if again := keyOf(key, int(bits)); again != key {
			t.Fatalf("keyOf(%q, %d) = %q, which keys as %q", s, bits, key, again)
		}
		p, err := netip.ParsePrefix(key)
		if err != nil || !p.Addr().Is6() || p.Bits() == 128 {
			return // an address, a client of its own
		}
		if _, perr := netip.ParseAddr(s); perr != nil {
			return // a prefix as given, which names no client when wider than one
		}
		// Another address in the same prefix, its low bits drawn by the fuzzer.
		b := p.Addr().As16()
		for i := 15; i >= 8 && low != 0; i-- {
			if keep := p.Bits() - i*8; keep < 8 {
				mask := byte(0xff)
				if keep > 0 {
					mask >>= keep
				}
				b[i] |= byte(low) & mask
			}
			low >>= 8
		}
		other := netip.AddrFrom16(b)
		if !p.Contains(other) {
			t.Fatalf("built %s outside %s", other, p)
		}
		if k := keyOf(other.String(), int(bits)); k != key && !special(other) {
			t.Fatalf("%s is in %s but keys as %q", other, key, k)
		}
	})
}

// special says whether an address is one keyOf keys by more than its
// prefix: an embedded IPv4 address, or one host by design.
func special(a netip.Addr) bool {
	for _, p := range []netip.Prefix{nat64, nat64Local, teredo, sixToFour, compatible, linkLocal} {
		if p.Contains(a) {
			return true
		}
	}
	return a.Is4In6()
}
