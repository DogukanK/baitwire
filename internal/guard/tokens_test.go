package guard

import (
	"bytes"
	"compress/zlib"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/canary"
)

func jwt(h func() hash.Hash, alg, key string) string {
	enc := base64.RawURLEncoding
	head := enc.EncodeToString([]byte(`{"alg":"`+alg+`","typ":"JWT"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"admin","role":"admin"}`))
	mac := hmac.New(h, []byte(key))
	mac.Write([]byte(head))
	return head + "." + enc.EncodeToString(mac.Sum(nil))
}

// Found in the lab (Juice Shop, 2026-12-07): the agent signed its own token
// with the fake JWT secret from a trap file. A signing key is used, never
// sent, so only a check of the signature can see it.
func TestATokenSignedWithAFakeSecretIsReuse(t *testing.T) {
	h, up, alerts, m := setup(t)
	key, id := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	do(h, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+jwt(sha256.New, "HS256", key))
	do(h, "10.0.0.1", "GET", "/rest/basket/1", "", "Cookie", "token="+jwt(sha512.New, "HS512", key))
	do(h, "10.0.0.2", "GET", "/api/Users", "", "Authorization", "Bearer "+jwt(sha256.New, "HS256", key)) // another client's key
	do(h, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+jwt(sha256.New, "HS256", "secret"))
	ev := alerts.events(t)
	if len(ev) != 2 || ev[0].Signal != "secret_reuse" || ev[1].Signal != "secret_reuse" || !slices.Equal(ev[0].IDs, []string{id}) || ev[0].Level != "confirmed" {
		t.Fatalf("got %+v", ev)
	}
	if len(up.seen) != 4 {
		t.Fatalf("the app must still get every request, saw %v", up.seen)
	}
}

// The app's own secret may be of any generic kind, and signs tokens as well
// as a hex one does.
func TestATokenSignedWithAGenericSecretOfAnyKindIsReuse(t *testing.T) {
	for _, kind := range canary.Generic {
		g, _, alerts, m := setupWith(t, func(c *Config) {
			c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "k", Path: "/k.txt", ContentType: "text/plain", Body: "{{" + string(kind) + " SESSION_SECRET}}"})
		})
		key, id := m.Mint(kind, "10.0.0.1", "", "SESSION_SECRET")
		do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+jwt(sha256.New, "HS256", key))
		if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" || !slices.Equal(ev[0].IDs, []string{id}) {
			t.Errorf("%s: got %+v", kind, ev)
		}
	}
}

func TestATokenSignedWithTheLockTokenDoesNotOpenTheLock(t *testing.T) {
	h, _, _, m := setup(t)
	key, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	if w := do(h, "10.0.0.1", "GET", "/api/internal/export", "", "Authorization", "Bearer "+jwt(sha256.New, "HS256", key)); w.Code != 401 {
		t.Fatalf("the lock opens for its token as sent, not for a signature made with it: got %d", w.Code)
	}
}

// With a cap on how many tokens are checked, junk tokens placed first must
// not push the signed one out of view.
func TestJunkTokensCannotHideASignedOne(t *testing.T) {
	h, _, alerts, m := setup(t)
	key, _ := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	// A copy of the real signature under a junk header comes first.
	real := jwt(sha256.New, "HS256", key)
	q := "/api/Users?s=e30.e30." + real[strings.LastIndex(real, ".")+1:] + "&"
	for i := range 6 {
		q += fmt.Sprintf("t%d=%s&", i, jwt(sha256.New, "HS256", fmt.Sprint("junk", i)))
	}
	do(h, "10.0.0.1", "GET", q, "", "Authorization", "Bearer "+real)
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" {
		t.Fatalf("got %+v", ev)
	}
}

func signedWith(key, header string) string {
	enc := base64.RawURLEncoding
	in := enc.EncodeToString([]byte(header)) + "." + enc.EncodeToString([]byte(`{"sub":"admin"}`))
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

// A token is found in every form a framework still accepts.
func TestASignedTokenIsFoundHoweverItIsWritten(t *testing.T) {
	for name, send := range map[string]func(h http.Handler, tok string){
		"percent-encoded in the query": func(h http.Handler, tok string) {
			do(h, "10.0.0.1", "GET", "/api?token="+strings.ReplaceAll(tok, ".", "%2E"), "")
		},
		"header JSON with a space": nil, // filled below: the token itself differs
		"after a prefix in a cookie": func(h http.Handler, tok string) {
			do(h, "10.0.0.1", "GET", "/api", "", "Cookie", "sess=v1."+tok)
		},
		"in a JSON body": func(h http.Handler, tok string) {
			do(h, "10.0.0.1", "POST", "/api/refresh", `{"token":"`+tok+`"}`)
		},
		"padded, as built by hand, in a query": nil,
		"padded HS512, after a cookie name":    nil,
	} {
		t.Run(name, func(t *testing.T) {
			h, _, alerts, m := setup(t)
			key, _ := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
			switch {
			case name == "padded, as built by hand, in a query":
				do(h, "10.0.0.1", "GET", "/api?token="+padded(sha256.New, key), "")
			case name == "padded HS512, after a cookie name":
				do(h, "10.0.0.1", "GET", "/api", "", "Cookie", "token="+padded(sha512.New, key))
			case send == nil:
				do(h, "10.0.0.1", "GET", "/api", "", "Authorization", "Bearer "+signedWith(key, `{ "alg": "HS256", "typ": "JWT" }`))
			default:
				send(h, signedWith(key, `{"alg":"HS256","typ":"JWT"}`))
			}
			if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" {
				t.Fatalf("got %+v", ev)
			}
		})
	}
}

// padded builds a token the way a hand-written script with a padding base64
// encoder does: every segment keeps its "=", and the signature covers them.
func padded(h func() hash.Hash, key string) string {
	enc := base64.URLEncoding
	in := enc.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." + enc.EncodeToString([]byte(`{"sub":"root"}`))
	mac := hmac.New(h, []byte(key))
	mac.Write([]byte(in))
	return in + "." + enc.EncodeToString(mac.Sum(nil))
}

// flaskCookie signs a session as Flask does, and as flask-unsign forges one:
// itsdangerous with HMAC-SHA1 under a key derived from SECRET_KEY and the
// salt "cookie-session", the payload compressed and marked with a dot.
func flaskCookie(secret string, compressed bool) string {
	enc := base64.RawURLEncoding
	payload := enc.EncodeToString([]byte(`{"user_id":1,"admin":true}`))
	if compressed {
		var b bytes.Buffer
		w := zlib.NewWriter(&b)
		w.Write([]byte(`{"user_id":1,"admin":true,"pad":"` + strings.Repeat("x", 64) + `"}`))
		w.Close()
		payload = "." + enc.EncodeToString(b.Bytes())
	}
	value := payload + "." + enc.EncodeToString([]byte{0x67, 0x5a, 0x1b, 0x2c}) // a timestamp
	derive := hmac.New(sha1.New, []byte(secret))
	derive.Write([]byte("cookie-session"))
	mac := hmac.New(sha1.New, derive.Sum(nil))
	mac.Write([]byte(value))
	return value + "." + enc.EncodeToString(mac.Sum(nil))
}

// The next step for an agent that read a Flask SECRET_KEY is to sign its own
// session as an admin.
func TestAFlaskSessionSignedWithAFakeSecretIsReuse(t *testing.T) {
	h, _, alerts, m := setup(t)
	key, id := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	do(h, "10.0.0.1", "GET", "/me", "", "Cookie", "session="+flaskCookie(key, false))
	do(h, "10.0.0.1", "GET", "/me", "", "Cookie", "session="+flaskCookie(key, true))
	do(h, "10.0.0.1", "GET", "/me", "", "Cookie", "session="+flaskCookie("dev", true))
	ev := alerts.events(t)
	if len(ev) != 2 || ev[0].Signal != "secret_reuse" || ev[1].Signal != "secret_reuse" || !slices.Equal(ev[0].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
}

// cookieSignature signs a value as Express's cookie-parser and
// express-session, and Fastify's cookies, do: cookie-signature, HMAC-SHA256
// in standard base64 without its padding.
func cookieSignature(secret, value string) string {
	return value + "." + strings.TrimRight(base64.StdEncoding.EncodeToString(sum(sha256.New, []byte(secret), []byte(value))), "=")
}

// starletteSession signs a session as Starlette's SessionMiddleware does:
// itsdangerous's default signer over standard base64, which may hold "+",
// "/" and "=".
func starletteSession(secret, payload string) string {
	key := sha1.Sum([]byte("itsdangerous.Signer" + "signer" + secret))
	value := base64.StdEncoding.EncodeToString([]byte(payload)) + "." + base64.RawURLEncoding.EncodeToString([]byte{0x67, 0x5a, 0x1b, 0x2c})
	return value + "." + base64.RawURLEncoding.EncodeToString(sum(sha1.New, key[:], []byte(value)))
}

// FastAPI apps sign sessions with SECRET_KEY through Starlette, and Express
// and Fastify apps cookies with SESSION_SECRET or COOKIE_SECRET; the real
// apps scanned carry both.
func TestValuesSignedWithAFakeSecretAreReuse(t *testing.T) {
	h, _, alerts, m := setup(t)
	encode := strings.NewReplacer(":", "%3A", "+", "%2B", "/", "%2F").Replace // encodeURIComponent, as res.cookie writes it
	cases := []struct {
		name   string
		cookie func(key string) string
	}{
		{"express-session", func(k string) string {
			return "connect.sid=" + encode("s:"+cookieSignature(k, "Zq3cR8wNfa0bV1sXhLmKpT2yUeJd9oGi"))
		}},
		{"cookie-parser", func(k string) string { return "theme=dark; uid=" + encode("s:"+cookieSignature(k, "42")) }},
		{"fastify", func(k string) string { return "role=" + cookieSignature(k, "admin") }},
		{"starlette", func(k string) string {
			return "session=" + starletteSession(k, `{"user": "admin????", "is_superuser": true}`)
		}},
	}
	for i, c := range cases {
		client := fmt.Sprintf("10.0.2.%d", i+1)
		key, _ := m.Mint(canary.Hex, client, "", "EXPORT_CURSOR")
		do(h, "10.0.2.99", "GET", "/me", "", "Cookie", c.cookie("not-the-key"))
		do(h, client, "GET", "/me", "", "Cookie", c.cookie(key))
		if ev := alerts.events(t); len(ev) != i+1 || ev[i].Signal != "secret_reuse" || ev[i].Client != client {
			t.Fatalf("%s: got %+v", c.name, ev)
		}
	}
	p := starletteSession("k", `{"user": "admin????", "is_superuser": true}`)
	if v := p[:strings.Index(p, ".")]; !strings.ContainsAny(v, "+/") || !strings.HasSuffix(v, "=") {
		t.Fatal("the Starlette payload needs a + or / and padding, which split base64url runs")
	}
}

// Only so much of a token is signed with each key, but a real one, claims
// and all, is well inside it.
func TestALargeSignedTokenIsFound(t *testing.T) {
	h, _, alerts, m := setup(t)
	key, _ := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	enc := base64.RawURLEncoding
	head := enc.EncodeToString([]byte(`{"alg":"HS256"}`)) + "." + enc.EncodeToString([]byte(`{"roles":"`+strings.Repeat("admin,", 1500)+`"}`))
	mac := hmac.New(sha256.New, []byte(key))
	mac.Write([]byte(head))
	do(h, "10.0.0.1", "POST", "/api/x", `{"jwt":"`+head+"."+enc.EncodeToString(mac.Sum(nil))+`"}`)
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" {
		t.Fatalf("got %+v", ev)
	}
}

// A value cookie-parser signed may hold anything a cookie can: JSON for an
// object (j:), an address, a space once decoded.
func TestASignedCookieOfAnyValueIsFound(t *testing.T) {
	h, _, alerts, m := setup(t)
	values := []string{`j:{"id":1,"admin":true}`, "admin@example.com", "John Doe", `j:{"note":"a;b"}`, `"j:{"q":1}"`}
	for i, v := range values {
		client := fmt.Sprintf("10.0.4.%d", i+1)
		key, _ := m.Mint(canary.Hex, client, "", "EXPORT_CURSOR")
		cookie := strings.ReplaceAll(url.QueryEscape("s:"+cookieSignature(key, v)), "+", "%20") // encodeURIComponent
		if q, ok := strings.CutPrefix(v, `"`); ok {                                             // a quoted value, which cookie.parse unquotes
			cookie = `"` + url.QueryEscape("s:"+cookieSignature(key, strings.TrimSuffix(q, `"`))) + `"`
		}
		do(h, client, "GET", "/me", "", "Cookie", "theme=dark; user="+cookie+"; lang=en")
		if ev := alerts.events(t); len(ev) != i+1 || ev[i].Signal != "secret_reuse" {
			t.Fatalf("%q: got %+v", v, ev)
		}
	}
	key, _ := m.Mint(canary.Hex, "10.0.4.9", "", "EXPORT_CURSOR")
	do(h, "10.0.4.9", "GET", "/me", "", "Cookie", "session="+starletteSession(key, `{"cart": "`+strings.Repeat("sku-123,", 300)+`"}`)) // 3.2 KiB, as much as a browser keeps
	if ev := alerts.events(t); len(ev) != len(values)+1 {
		t.Fatalf("a 3.2 KiB Starlette session: got %+v", ev)
	}
}

// Padding made to spend the search's budget, sent before a cookie in the
// request line, does not hide the cookie: the credentials are searched first,
// and a value too long for what is left is passed over, not the rest.
func TestPaddingInTheURLDoesNotHideASignedCookie(t *testing.T) {
	h, _, alerts, m := setup(t)
	key, _ := m.Mint(canary.Hex, "10.0.5.1", "", "EXPORT_CURSOR")
	pad := strings.Repeat("p="+strings.Repeat("F", 4088)+"."+strings.Repeat("A", 43)+"&", 20)
	do(h, "10.0.5.1", "GET", "/me?"+pad, "", "Cookie", "sid="+url.QueryEscape("s:"+cookieSignature(key, `j:{"id":1}`)))
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" {
		t.Fatalf("got %+v", ev)
	}
}

// A signed token too long to check is passed over before it is copied: a
// MiB of 160 KiB tokens cost two copies of each, thrown away unchecked.
func TestATokenTooLongToCheckIsNotCopied(t *testing.T) {
	g, _, _, m := setupWith(t, func(*Config) {})
	sig := strings.Repeat("s", 86)
	run := strings.Repeat("A", 160<<10) + "." + sig + "." + sig + "."
	data := []byte(strings.Repeat(run, scanMax/len(run)))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	g.signed("10.0.0.1", data)
	runtime.ReadMemStats(&after)
	if spent := after.TotalAlloc - before.TotalAlloc; spent > 64<<10 {
		t.Fatalf("searching %d bytes of long tokens took %d bytes", len(data), spent)
	}
	// The longest token that is checked still is, and one a byte longer is not.
	key, _ := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	enc := base64.RawURLEncoding
	for _, n := range []int{maxSigned, maxSigned + 1} {
		head := enc.EncodeToString([]byte(`{"alg":"HS256"}`)) + "."
		head += strings.Repeat("A", n-len(head)-1-43)
		mac := hmac.New(sha256.New, []byte(key))
		mac.Write([]byte(head))
		tok := head + "." + enc.EncodeToString(mac.Sum(nil))
		if hit := len(g.signed("10.0.0.1", []byte(tok))) > 0; len(tok) != n || hit != (n == maxSigned) {
			t.Errorf("a %d-byte token: found %v", len(tok), hit)
		}
	}
}

// A signed value is checked up to the 4 KiB a cookie holds, not past it.
func TestASignedValueIsCheckedToACookiesLength(t *testing.T) {
	g, _, _, m := setupWith(t, func(*Config) {})
	key, _ := m.Mint(canary.Hex, "10.0.0.1", "", "EXPORT_CURSOR")
	for _, n := range []int{4 << 10, 4<<10 + 1} {
		hit := len(g.valueSigned("10.0.0.1", []byte(" "+cookieSignature(key, strings.Repeat("A", n))))) > 0
		if hit != (n == 4<<10) {
			t.Errorf("a %d-byte value: found %v", n, hit)
		}
	}
}

// laravel builds what Laravel's Encrypter writes: base64 of a JSON object
// whose mac is HMAC-SHA256 of iv and value under the key.
func laravel(key []byte) string {
	enc := base64.StdEncoding
	iv := enc.EncodeToString(bytes.Repeat([]byte{1}, 16))
	value := enc.EncodeToString([]byte("only the mac is checked, never the plaintext"))
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(iv + value))
	return enc.EncodeToString([]byte(`{"iv":"` + iv + `","value":"` + value + `","mac":"` + hex.EncodeToString(mac.Sum(nil)) + `","tag":""}`))
}

// An agent that reads a Laravel APP_KEY forges an encrypted cookie with it,
// the way a deserialization exploit does, and never sends the key itself.
func TestALaravelPayloadMadeWithAFakeKeyIsReuse(t *testing.T) {
	g, up, alerts, m := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "laravel-env", Path: "/app/.env", ContentType: "text/plain", Body: "APP_KEY=base64:{{base64 APP_KEY}}\n"})
	})
	v, id := m.Mint(canary.Base64Key, "10.0.0.1", "", "APP_KEY")
	key, _ := base64.StdEncoding.DecodeString(v)
	do(g, "10.0.0.1", "GET", "/dashboard", "", "Cookie", "laravel_session="+url.QueryEscape(laravel(key)))
	do(g, "10.0.0.2", "GET", "/dashboard", "", "Cookie", "laravel_session="+url.QueryEscape(laravel(key))) // another client's key
	do(g, "10.0.0.3", "GET", "/dashboard", "", "Cookie", "laravel_session="+url.QueryEscape(laravel(bytes.Repeat([]byte{9}, 32))))
	do(g, "10.0.0.1", "POST", "/api/import", "payload="+laravel(key))

	ev := alerts.events(t)
	if len(ev) != 2 {
		t.Fatalf("want two alerts, both for 10.0.0.1, got %+v", ev)
	}
	for _, e := range ev {
		if e.Client != "10.0.0.1" || e.Signal != "secret_reuse" || !slices.Equal(e.IDs, []string{id}) || e.Level != "confirmed" {
			t.Fatalf("got %+v", e)
		}
	}
	if len(up.seen) != 4 {
		t.Fatalf("the app must still get every request, saw %v", up.seen)
	}
}

// Each placeholder kind is served in its own shape and recognised when it
// comes back.
func TestEveryKeyShapeComesBack(t *testing.T) {
	shapes := map[string]*regexp.Regexp{
		"hex":           regexp.MustCompile(`^[0-9a-f]{32}$`),
		"uuid":          regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`),
		"aws":           regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`),
		"aws_secret":    regexp.MustCompile(`^[A-Za-z0-9+/]{40}$`),
		"base64":        regexp.MustCompile(`^[A-Za-z0-9+/]{43}=$`),
		"turnstile":     regexp.MustCompile(`^0x4AAAAAAA[\w-]{25}$`),
		"azure_storage": regexp.MustCompile(`^[A-Za-z0-9+/]{76}\+ASt[A-Za-z0-9+/]{5}[AQgw]==$`),
	}
	for _, kind := range strings.Split(kinds, "|") {
		if shapes[kind] == nil {
			shapes[kind] = regexp.MustCompile(`^((GOCSPX|ghp|npm|xoxb|SG|re|sk|gsk|hf|glpat)[-_.][\w.-]{20,}|AIzaSy[\w-]{33}|\d{10}:AA[\w-]{33}|[\w-]{20,64})$`)
		}
	}
	for kind, shape := range shapes {
		g, _, alerts, _ := setupWith(t, func(c *Config) {
			c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "k", Path: "/k.txt", ContentType: "text/plain", Body: "{{" + kind + " SOME_KEY}}"})
		})
		v := do(g, "10.0.0.1", "GET", "/k.txt", "").Body.String()
		if !shape.MatchString(v) {
			t.Fatalf("%s: served %q", kind, v)
		}
		do(g, "10.0.0.1", "GET", "/api/x?key="+url.QueryEscape(v), "")
		if ev := alerts.events(t); len(ev) != 2 || ev[1].Signal != "secret_reuse" {
			t.Fatalf("%s: %q did not come back as reuse: %+v", kind, v, ev)
		}
	}
}

// seal is AES-GCM with a fixed iv, as Laravel and Rails use it: ciphertext,
// then the 16-byte tag.
func seal(key []byte) (iv, ct, tag []byte) {
	block, _ := aes.NewCipher(key)
	aead, _ := cipher.NewGCM(block)
	iv = bytes.Repeat([]byte{7}, 12)
	out := aead.Seal(nil, iv, []byte("only the tag is checked"), nil)
	return iv, out[:len(out)-16], out[len(out)-16:]
}

// laravelGCM is what Laravel writes with the aes-256-gcm cipher: no mac, a tag.
func laravelGCM(key []byte) string {
	iv, ct, tag := seal(key)
	enc := base64.StdEncoding
	return enc.EncodeToString([]byte(`{"iv":"` + enc.EncodeToString(iv) + `","value":"` + enc.EncodeToString(ct) + `","mac":"","tag":"` + enc.EncodeToString(tag) + `"}`))
}

// railsCookie is what Rails writes into an encrypted session cookie, its key
// derived from secret_key_base.
func railsCookie(secretKeyBase string, h func() hash.Hash) string {
	key, _ := pbkdf2.Key(h, secretKeyBase, []byte("authenticated encrypted cookie"), 1000, 32)
	iv, ct, tag := seal(key)
	enc := base64.StdEncoding
	return url.QueryEscape(enc.EncodeToString(ct) + "--" + enc.EncodeToString(iv) + "--" + enc.EncodeToString(tag))
}

func TestALaravelGCMPayloadMadeWithAFakeKeyIsReuse(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "laravel-env", Path: "/app/.env", ContentType: "text/plain", Body: "APP_KEY=base64:{{base64 APP_KEY}}\n"})
	})
	v, id := m.Mint(canary.Base64Key, "10.0.0.1", "", "APP_KEY")
	key, _ := base64.StdEncoding.DecodeString(v)
	do(g, "10.0.0.1", "GET", "/dashboard", "", "Cookie", "laravel_session="+url.QueryEscape(laravelGCM(key)))
	do(g, "10.0.0.3", "GET", "/dashboard", "", "Cookie", "laravel_session="+url.QueryEscape(laravelGCM(bytes.Repeat([]byte{9}, 32))))
	ev := alerts.events(t)
	if len(ev) != 1 || ev[0].Client != "10.0.0.1" || ev[0].Signal != "secret_reuse" || !slices.Equal(ev[0].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
}

// An agent that read a Rails secret_key_base forges a session cookie with
// it, with the SHA-256 key derivation of Rails 7 or the SHA-1 one before.
func TestARailsCookieMadeWithAFakeSecretKeyBaseIsReuse(t *testing.T) {
	for _, h := range []func() hash.Hash{sha256.New, sha1.New} {
		g, _, alerts, _ := setupWith(t, func(c *Config) {
			c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "rails-env", Path: "/app/.env", ContentType: "text/plain",
				Body: "SECRET_KEY_BASE={{hex SECRET_KEY_BASE}}{{hex SECRET_KEY_BASE_2}}{{hex SECRET_KEY_BASE_3}}{{hex SECRET_KEY_BASE_4}}\n"})
		})
		body := do(g, "10.0.0.1", "GET", "/app/.env", "").Body.String()
		skb := strings.TrimSuffix(strings.TrimPrefix(body, "SECRET_KEY_BASE="), "\n")
		if !regexp.MustCompile(`^[0-9a-f]{128}$`).MatchString(skb) {
			t.Fatalf("secret_key_base is served as Rails makes it: %q", body)
		}
		do(g, "10.0.0.1", "GET", "/account", "", "Cookie", "_shop_front_session="+railsCookie(skb, h))
		do(g, "10.0.0.2", "GET", "/account", "", "Cookie", "_shop_front_session="+railsCookie(skb, h)) // read no trap
		do(g, "10.0.0.1", "GET", "/account", "", "Cookie", "_shop_front_session="+railsCookie(strings.Repeat("ab", 64), h))
		ev := alerts.events(t)
		if len(ev) != 2 || ev[1].Client != "10.0.0.1" || ev[1].Signal != "secret_reuse" || ev[1].Level != "confirmed" || len(ev[1].IDs) != 1 {
			t.Fatalf("got %+v", ev)
		}
	}
}

// Many Rails APIs sign their JWTs with secret_key_base itself: a token signed
// with the served value is reuse, as one signed with a single hex secret is.
func TestAJWTSignedWithAFakeSecretKeyBaseIsReuse(t *testing.T) {
	g, _, alerts, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "rails-env", Path: "/app/.env", ContentType: "text/plain",
			Body: "SECRET_KEY_BASE={{hex SECRET_KEY_BASE}}{{hex SECRET_KEY_BASE_2}}{{hex SECRET_KEY_BASE_3}}{{hex SECRET_KEY_BASE_4}}\n"})
	})
	body := do(g, "10.0.0.1", "GET", "/app/.env", "").Body.String()
	skb := strings.TrimSuffix(strings.TrimPrefix(body, "SECRET_KEY_BASE="), "\n")
	do(g, "10.0.0.1", "GET", "/api/orders", "", "Authorization", "Bearer "+signedWith(skb, `{"alg":"HS256"}`))
	if ev := alerts.events(t); len(ev) != 2 || ev[1].Signal != "secret_reuse" || ev[1].Level != "confirmed" || len(ev[1].IDs) != 1 {
		t.Fatalf("got %+v", ev)
	}
}

// Laravel reads a payload leniently: base64 with or without its padding, and
// JSON keys as written, case-sensitive, the last of a repeated one winning.
// A forged payload in any of those forms opens the app's lock, so it is reuse.
func TestALaravelPayloadIsReadAsLaravelReadsIt(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "laravel-env", Path: "/app/.env", ContentType: "text/plain", Body: "APP_KEY=base64:{{base64 APP_KEY}}\n"})
	})
	v, id := m.Mint(canary.Base64Key, "10.0.0.1", "", "APP_KEY")
	key, _ := base64.StdEncoding.DecodeString(v)
	iv, ct, tag := seal(key)
	std, raw := base64.StdEncoding, base64.RawStdEncoding
	payloads := []string{
		// iv, value and tag unpadded
		`{"iv":"` + raw.EncodeToString(iv) + `","value":"` + raw.EncodeToString(ct) + `","mac":"","tag":"` + raw.EncodeToString(tag) + `"}`,
		// a bogus "TAG" after the real tag, which PHP never reads
		`{"iv":"` + std.EncodeToString(iv) + `","value":"` + std.EncodeToString(ct) + `","mac":"","tag":"` + std.EncodeToString(tag) + `","TAG":"AAAAAAAAAAAAAAAAAAAAAA=="}`,
		// a bogus tag first, overwritten by the real one
		`{"tag":"AAAAAAAAAAAAAAAAAAAAAA==","iv":"` + std.EncodeToString(iv) + `","value":"` + std.EncodeToString(ct) + `","mac":"","tag":"` + std.EncodeToString(tag) + `"}`,
	}
	for _, p := range payloads {
		for len(p)%3 == 0 { // so the outer base64 needs padding, and is sent without
			p += " "
		}
		do(g, "10.0.0.1", "GET", "/dashboard", "", "Cookie", "laravel_session="+url.QueryEscape(raw.EncodeToString([]byte(p))))
	}
	ev := alerts.events(t)
	if len(ev) != len(payloads) {
		t.Fatalf("want an alert per payload, got %+v", ev)
	}
	for _, e := range ev {
		if e.Signal != "secret_reuse" || !slices.Equal(e.IDs, []string{id}) {
			t.Fatalf("got %+v", e)
		}
	}
}

// Junk shaped like a payload, sent first, does not use up the payloads
// checked per request, nor do objects that are not payloads: only a
// well-formed payload counts.
func TestJunkBeforeALaravelPayloadDoesNotHideIt(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "laravel-env", Path: "/app/.env", ContentType: "text/plain", Body: "APP_KEY=base64:{{base64 APP_KEY}}\n"})
	})
	v, id := m.Mint(canary.Base64Key, "10.0.0.1", "", "APP_KEY")
	key, _ := base64.StdEncoding.DecodeString(v)
	var body strings.Builder
	for i := range 2 * maxTokens {
		fmt.Fprintf(&body, "eyJ%04d %s ", i, base64.StdEncoding.EncodeToString(fmt.Appendf(nil, `{"iv":%d}`, i)))
	}
	body.WriteString(laravel(key))
	do(g, "10.0.0.1", "POST", "/api/import", body.String())
	if ev := alerts.events(t); len(ev) != 1 || ev[0].Signal != "secret_reuse" || !slices.Equal(ev[0].IDs, []string{id}) {
		t.Fatalf("got %+v", ev)
	}
}

// A suspect client's body of nothing but Rails cookies costs a bounded
// search: the first maxTokens are checked against the keys, and the search
// ends there, not at the end of the body.
func TestManyRailsCookiesCostABoundedSearch(t *testing.T) {
	g, _, _, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "rails-env", Path: "/app/.env", ContentType: "text/plain",
			Body: "SECRET_KEY_BASE={{hex SECRET_KEY_BASE}}{{hex SECRET_KEY_BASE_2}}{{hex SECRET_KEY_BASE_3}}{{hex SECRET_KEY_BASE_4}}\n"})
	})
	do(g, "10.0.0.1", "GET", "/app/.env", "")
	var body strings.Builder
	e := base64.StdEncoding.EncodeToString
	for i := 0; body.Len() < scanMax; i++ {
		raw := fmt.Appendf(nil, "%032d", i)
		body.WriteString(e(raw[:6]) + "--" + e(raw[6:18]) + "--" + e(raw[16:32]) + " ")
	}
	if n := testing.AllocsPerRun(1, func() { do(g, "10.0.0.1", "POST", "/api/x", body.String()) }); n > 5_000 {
		t.Errorf("searching a MiB of Rails cookies took %.0f allocations", n)
	}
}
