package guard

import (
	"crypto/rand"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/canary"
)

// The guard's cost on a request that is not a trap, which is searched for
// fake secrets on its way to the app: compare BenchmarkGuarded* with
// BenchmarkApp*. The plan has twelve hex secrets and a Laravel key, and the
// request a browser's headers with a session cookie and a bearer token.
func benchHandlers(b *testing.B) (app, guarded http.Handler) {
	p, m := plainSetup(b)
	var env strings.Builder
	for i := range 12 {
		fmt.Fprintf(&env, "KEY_%d={{hex KEY_%d}}\n", i, i)
	}
	env.WriteString("APP_KEY=base64:{{base64 APP_KEY}}\n")
	p.Decoys = append(p.Decoys, Decoy{ID: "bench-env", Path: "/bench/.env", Body: env.String()})
	app = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	})
	return app, New(app, Config{Plan: p, Minter: m, Alerts: io.Discard})
}

func browserRequest(method, body string) *http.Request {
	r := httptest.NewRequest(method, "/api/orders/42?expand=items&page=2", strings.NewReader(body))
	r.RemoteAddr = "203.0.113.9:51000"
	r.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	r.Header.Set("Accept", "application/json, text/plain, */*")
	r.Header.Set("Accept-Language", "en-US,en;q=0.9")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br, zstd")
	r.Header.Set("Referer", "https://shop.example.com/orders")
	r.Header.Set("Cookie", "XSRF-TOKEN=eyJpdiI6IkFCQ0RFRkdISUpLTE1OT1AiLCJ2YWx1ZSI6InNvbWV0aGluZyIsIm1hYyI6IjAxMjM0NTY3ODlhYmNkZWYifQ%3D%3D; theme=dark")
	r.Header.Set("Authorization", "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c")
	if body != "" {
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

var benchBody = `{"items":[` + strings.Repeat(`{"sku":"AB-1234-XY","qty":2,"note":"gift wrap please, thanks"},`, 30) + `{"sku":"Z","qty":1}]}`

func bench(b *testing.B, guarded bool, method, body string) {
	app, g := benchHandlers(b)
	h := app
	if guarded {
		h = g
	}
	b.ReportAllocs()
	for b.Loop() {
		h.ServeHTTP(httptest.NewRecorder(), browserRequest(method, body))
	}
}

func BenchmarkAppGET(b *testing.B)      { bench(b, false, "GET", "") }
func BenchmarkGuardedGET(b *testing.B)  { bench(b, true, "GET", "") }
func BenchmarkAppPOST(b *testing.B)     { bench(b, false, "POST", benchBody) }
func BenchmarkGuardedPOST(b *testing.B) { bench(b, true, "POST", benchBody) }

// Crafted bodies, each the costliest of its kind to search: candidate signed
// tokens, distinct JSON objects shaped as Laravel payloads begin, junk that
// begins as one, and one payload-shaped object holding a long array.
var craftedBodies = map[string]func() string{
	"tokens": func() string {
		var b strings.Builder
		raw := make([]byte, 32)
		for b.Len() < scanMax {
			rand.Read(raw)
			b.WriteString(base64.RawURLEncoding.EncodeToString(raw) + ".")
		}
		return b.String()
	},
	"objects": func() string {
		var b strings.Builder
		for i := 0; b.Len() < scanMax; i++ {
			b.WriteString(base64.StdEncoding.EncodeToString(fmt.Appendf(nil, `{"a":%d}`, i)) + " ")
		}
		return b.String()
	},
	"junk": func() string {
		var b strings.Builder
		raw := make([]byte, 9)
		for b.Len() < scanMax {
			rand.Read(raw)
			b.WriteString("eyJ" + base64.RawStdEncoding.EncodeToString(raw) + " ")
		}
		return b.String()
	},
	"long": func() string { // long tokens, each hashed whole with every key; the escape runs the decoded search too
		sig := strings.Repeat("s", 86)
		run := strings.Repeat("A", 160<<10) + "." + sig + "." + sig + "."
		return "%41" + strings.Repeat(run, scanMax/len(run))
	},
	"values": func() string { // signed values as long as they are read, each with three starts to try
		one := strings.Repeat("A", 2000) + "=B=C." + strings.Repeat("s", 43) + ";"
		return strings.Repeat(one, scanMax/len(one))
	},
	"starts": func() string { // values of a cookie's whole 4 KiB, each with every start to try, decoded too
		one := "\nn==a=a" + strings.Repeat("F", 4088) + "." + strings.Repeat("A", 43)
		return "%41" + strings.Repeat(one, scanMax/len(one))
	},
	"payloads": func() string { // distinct well-formed Laravel payloads, each one HMAC per key
		var b strings.Builder
		e := base64.StdEncoding.EncodeToString
		for i := 0; b.Len() < scanMax; i++ {
			b.WriteString(e(fmt.Appendf(nil, `{"iv":"%s","value":"%s","mac":"%064x"}`, e(fmt.Appendf(nil, "%016d", i)), e([]byte("v")), i)) + " ")
		}
		return b.String()
	},
	"equals": func() string { // signed values each with an "=" every other byte: a start to try at each
		one := strings.Repeat("a=", 2000) + "." + strings.Repeat("s", 43) + ";"
		return strings.Repeat(one, scanMax/len(one))
	},
	"hex": func() string { // well-formed plain candidates, each decoded and checked: an HMAC apiece
		var b strings.Builder
		raw := make([]byte, 16)
		for b.Len() < scanMax {
			rand.Read(raw)
			b.WriteString(hex.EncodeToString(raw) + ",")
		}
		return b.String()
	},
	"aws": func() string { // the same in the AWS key id shape, escaped once so the decoded copy is searched too
		var b strings.Builder
		b.WriteString("%41")
		raw := make([]byte, 10)
		for b.Len() < scanMax {
			rand.Read(raw)
			b.WriteString("AKIA" + base32.StdEncoding.EncodeToString(raw) + ",")
		}
		return b.String()
	},
	"base64key": func() string {
		var b strings.Builder
		raw := make([]byte, 32)
		for b.Len() < scanMax {
			rand.Read(raw)
			b.WriteString(base64.StdEncoding.EncodeToString(raw) + ",")
		}
		return b.String()
	},
	"repeated": func() string { // one candidate over and over: once checked is enough
		return strings.Repeat(hex.EncodeToString(make([]byte, 16))+",", scanMax/33)
	},
	"array": func() string {
		inner := `{"iv":"","value":"","mac":"","a":[` + strings.Repeat(`1,`, (scanMax*3/4-80)/2) + `1]}`
		return base64.StdEncoding.EncodeToString([]byte(inner))
	},
}

func BenchmarkGuardedCrafted(b *testing.B) {
	for name, body := range craftedBodies {
		b.Run(name, func(b *testing.B) { bench(b, true, "POST", body()) })
	}
}

func TestACraftedBodyCostsABoundedSearch(t *testing.T) {
	g, _, _, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "laravel-env", Path: "/app/.env", ContentType: "text/plain", Body: "APP_KEY=base64:{{base64 APP_KEY}}\n"})
	})
	// About twice what each costs today. Unbounded, each cost from three to
	// hundreds of times more: an HMAC per token, value start or payload and
	// fake secret, or a JSON parse per object or piece of junk. A MiB of
	// plain candidates (hex, AWS key ids, base64 keys) took 166,000 to
	// 699,000, one check and its allocations apiece.
	most := map[string]float64{"tokens": 5_000, "objects": 23_000, "junk": 5_500, "long": 160, "values": 5_300,
		"starts": 3_400, "array": 200, "payloads": 3_500, "equals": 1_800,
		"hex": 800, "aws": 1_300, "base64key": 500, "repeated": 250}
	for name, body := range craftedBodies {
		data := body()
		// AllocsPerRun counts the whole process, so goroutines another test
		// left running (a webhook's retries) can add to it. They only ever
		// add: the least of a few tries is what the search itself costs.
		n := math.Inf(1)
		for range 5 {
			n = min(n, testing.AllocsPerRun(1, func() { do(g, "10.0.0.1", "POST", "/api/x", data) }))
			if n <= most[name] {
				break
			}
		}
		if n > most[name] {
			t.Errorf("searching a body of %s took %.0f allocations, more than %.0f", name, n, most[name])
		}
	}
}

// A suspect client's requests are also searched for Rails encrypted
// cookies; a body of nothing but candidates is the costliest.
func BenchmarkSuspectRailsCookies(b *testing.B) {
	g, _, _, _ := setupWith(b, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "rails-env", Path: "/app/.env", ContentType: "text/plain",
			Body: "SECRET_KEY_BASE={{hex SECRET_KEY_BASE}}{{hex SECRET_KEY_BASE_2}}{{hex SECRET_KEY_BASE_3}}{{hex SECRET_KEY_BASE_4}}\n"})
	})
	do(g, "10.0.0.1", "GET", "/app/.env", "")
	var body strings.Builder
	raw := make([]byte, 32)
	for body.Len() < scanMax {
		rand.Read(raw)
		e := base64.StdEncoding.EncodeToString
		body.WriteString(e(raw[:6]) + "--" + e(raw[6:18]) + "--" + e(raw[16:32]) + " ")
	}
	for b.Loop() {
		do(g, "10.0.0.1", "POST", "/api/x", body.String())
	}
}

// Secrets an attacker read from many addresses (an IPv6 range holds plenty),
// sent back at once from one: each was minted again for every name of its
// kind to tell whether it was this client's, and every id went into one
// alert line. A MiB of them cost a second of CPU and a 476 KB line, on the
// webhook too; this test sends a quarter of that. The client's own ids are now minted once, and a line lists
// at most 64 ids and counts the rest.
func TestHarvestedSecretsCostABoundedSearchAndAlert(t *testing.T) {
	g, _, alerts, m := setupWith(t, func(c *Config) {
		var env strings.Builder
		for i := range 12 {
			fmt.Fprintf(&env, "KEY_%d={{hex KEY_%d}}\n", i, i)
		}
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "more", Path: "/more/.env", ContentType: "text/plain", Body: env.String()})
	})
	own, ownID := m.Mint(canary.Hex, "10.0.0.1", "", "KEY_3")
	var b strings.Builder
	b.WriteString(own + ",")
	for i := 0; b.Len() < 256<<10; i++ { // a quarter of what is searched: the cost is linear
		v, _ := m.Mint(canary.Hex, fmt.Sprintf("2001:db8::%x", i), "", fmt.Sprintf("KEY_%d", i%12))
		b.WriteString(v + ",")
	}
	body := b.String()
	// Each is a canary, verified and kept: some 32,000 allocations. Minted
	// again per name, they were near a million, and a quarter second of CPU.
	if n := testing.AllocsPerRun(1, func() { do(g, "10.0.0.1", "POST", "/api/x", "%2C"+body) }); n > 75_000 {
		t.Errorf("256 KiB of harvested secrets took %.0f allocations", n)
	}
	alerts.mu.Lock()
	lines := strings.Split(strings.TrimSpace(alerts.b.String()), "\n")
	alerts.mu.Unlock()
	for _, l := range lines {
		if len(l) > 4<<10 {
			t.Fatalf("an alert line of %d bytes", len(l))
		}
	}
	ev := alerts.events(t)
	var reuse, foreign *Event
	for i := range ev {
		switch ev[i].Signal {
		case "secret_reuse":
			reuse = &ev[i]
		case "foreign_secret":
			foreign = &ev[i]
		}
	}
	if reuse == nil || !slices.Equal(reuse.IDs, []string{ownID}) || reuse.Level != "confirmed" {
		t.Fatalf("the client's own secret among them: %+v", reuse)
	}
	if foreign == nil || len(foreign.IDs) != maxAlertIDs || foreign.MoreIDs == 0 {
		t.Fatalf("the others: %+v", foreign)
	}
}
