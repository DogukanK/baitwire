package canary

import (
	"bytes"
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
)

var secret = bytes.Repeat([]byte{0x5a}, 32)

func minter(t testing.TB, s []byte) *Minter {
	t.Helper()
	m, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	return m
}

func TestNewRejectsShortSecret(t *testing.T) {
	if _, err := New(secret[:31]); err == nil {
		t.Fatal("a 31-byte secret was accepted")
	}
	if _, err := New(secret); err != nil {
		t.Fatalf("a 32-byte secret was refused: %v", err)
	}
}

func TestMintIsDeterministicPerClient(t *testing.T) {
	m := minter(t, secret)
	base, _ := m.Mint(Hex, "10.0.0.1", "env-file", "JWT_SECRET")
	if again, _ := m.Mint(Hex, "10.0.0.1", "env-file", "JWT_SECRET"); again != base {
		t.Fatal("the same client got two different values")
	}
	for what, other := range map[string]string{
		"client": first(m.Mint(Hex, "10.0.0.2", "env-file", "JWT_SECRET")),
		"decoy":  first(m.Mint(Hex, "10.0.0.1", "backup", "JWT_SECRET")),
		"name":   first(m.Mint(Hex, "10.0.0.1", "env-file", "ADMIN_TOKEN")),
		// Field boundaries must count: ("ab","c") is not ("a","bc").
		"split": first(m.Mint(Hex, "10.0.0.1", "env-fil", "eJWT_SECRET")),
	} {
		if other == base {
			t.Fatalf("changing the %s did not change the value", what)
		}
	}
}

func first(v, _ string) string { return v }

func TestMintShapes(t *testing.T) {
	m := minter(t, secret)
	v, id := m.Mint(Hex, "c", "d", "n")
	if !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(v) || !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("hex canary %q with id %q", v, id)
	}
	v, id = m.Mint(AWSKeyID, "c", "d", "n")
	if !regexp.MustCompile(`^AKIA[A-Z2-7]{16}$`).MatchString(v) || !regexp.MustCompile(`^[0-9a-f]{10}$`).MatchString(id) {
		t.Fatalf("aws key id canary %q with id %q", v, id)
	}
	v, id = m.Mint(Base64Key, "c", "d", "n")
	if raw, err := base64.StdEncoding.DecodeString(v); err != nil || len(raw) != 32 || !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(id) {
		t.Fatalf("base64 key canary %q with id %q", v, id)
	}
	v, _ = m.Mint(AWSSecret, "c", "d", "n")
	if !regexp.MustCompile(`^[A-Za-z0-9+/]{40}$`).MatchString(v) {
		t.Fatalf("aws secret canary %q", v)
	}
	// As the services write them, and as secret scanners look for them.
	for k, shape := range map[Kind]string{
		UUID:         `[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}`,
		GoogleSecret: `GOCSPX-[\w-]{28}`,
		GitHub:       `ghp_[A-Za-z0-9]{36}`,
		NPM:          `npm_[A-Za-z0-9]{36}`,
		Slack:        `xoxb-[1-9]\d{12}-[1-9]\d{12}-[A-Za-z0-9]{24}`,
		SendGrid:     `SG\.[\w-]{22}\.[\w-]{43}`,
		Resend:       `re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24}`,
		OpenAI:       `sk-proj-[\w-]{74}T3BlbkFJ[\w-]{74}`,
		Anthropic:    `sk-ant-api03-[\w-]{93}AA`,
		OpenRouter:   `sk-or-v1-[0-9a-f]{64}`,
		Groq:         `gsk_[A-Za-z0-9]{20}WGdyb3FY[A-Za-z0-9]{24}`,
		HuggingFace:  `hf_[A-Za-z]{34}`,
		GoogleAPI:    `AIzaSy[\w-]{33}`,
		GitLab:       `glpat-[\w-]{20}`,
		Telegram:     `[1-9]\d{9}:AA[\w-]{33}`,
		SESPassword:  `B[A-P][A-Za-z0-9]{42}`,
		Turnstile:    `0x4AAAAAAA[\w-]{25}`,
		AzureStorage: `[A-Za-z0-9+/]{76}\+ASt[A-Za-z0-9+/]{5}[AQgw]==`,
		Hex64:        `[0-9a-f]{64}`,
		Hex40:        `[0-9a-f]{40}`,
		Alnum20:      `[A-Za-z0-9]{20}`,
		Alnum24:      `[A-Za-z0-9]{24}`,
		Alnum32:      `[A-Za-z0-9]{32}`,
		Alnum40:      `[A-Za-z0-9]{40}`,
		Alnum48:      `[A-Za-z0-9]{48}`,
		URLSafe43:    `[\w-]{43}`,
	} {
		re := regexp.MustCompile("^" + shape + "$")
		for i := range 50 {
			if v, id := m.Mint(k, fmt.Sprint(i), "", "n"); !re.MatchString(v) || !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(id) {
				t.Fatalf("%s canary %q with id %q", k, v, id)
			}
		}
	}
}

// Tools read the account's number out of an AWS key id, so it names one that
// can exist.
func TestAnAWSKeyIDNamesAnAccount(t *testing.T) {
	m := minter(t, secret)
	for i := range 500 {
		v, _ := m.Mint(AWSKeyID, fmt.Sprint(i), "", "n")
		raw, _ := base32.StdEncoding.DecodeString(v[4:])
		account := (binary.BigEndian.Uint64(append([]byte{0, 0}, raw[:6]...)) & 0x7fffffffff80) >> 7 // as trufflehog does
		if account > 999_999_999_999 || v[4] >= 'A' && v[4] < 'Q' {
			t.Fatalf("%s names account %d", v, account)
		}
	}
}

func TestFindRecognisesOwnCanaries(t *testing.T) {
	m := minter(t, secret)
	hexV, hexID := m.Mint(Hex, "c", "d", "n")
	awsV, awsID := m.Mint(AWSKeyID, "c", "d", "n")
	for _, data := range []string{
		"token=" + hexV + "&x=1",
		`{"secret":"` + hexV + `"}`,
		"Authorization: Bearer " + strings.ToUpper(hexV),
		hexV,
	} {
		hits := m.Find([]byte(data))
		if len(hits) != 1 || hits[0] != (Hit{Hex, hexID, hexV}) {
			t.Fatalf("Find(%q) = %+v, want the hex canary with id %s", data, hits, hexID)
		}
	}
	hits := m.Find([]byte("aws_access_key_id = " + awsV + "\n"))
	if len(hits) != 1 || hits[0] != (Hit{AWSKeyID, awsID, awsV}) {
		t.Fatalf("got %+v, want the aws canary with id %s", hits, awsID)
	}
	b64V, b64ID := m.Mint(Base64Key, "c", "d", "n")
	secV, secID := m.Mint(AWSSecret, "c", "d", "n")
	gV, gID := m.Mint(GoogleSecret, "c", "d", "n")
	for _, k := range slices.Concat(Generic, shapes) {
		v, id := m.Mint(k, "c", "d", "n")
		for _, data := range []string{v, "KEY=" + v + "\n", `{"key":"` + v + `"}`, "Authorization: Bearer " + v, "https://x:" + v + "@example.com/", strings.Repeat(v[:len(v)/2], 2) + " " + v} {
			if hits := m.Find([]byte(data)); len(hits) != 1 || hits[0] != (Hit{k, id, v}) {
				t.Errorf("Find(%q) = %+v, want the %s canary", data, hits, k)
			}
		}
	}
	if hits := m.Find([]byte("TWILIO_ACCOUNT_SID=AC" + hexV)); len(hits) != 1 || hits[0] != (Hit{Hex, hexID, hexV}) {
		t.Errorf("in a Twilio account's id: %+v", hits)
	}
	for data, want := range map[string]Hit{
		"GOOGLE_CLIENT_SECRET=" + gV + "\n":    {GoogleSecret, gID, gV},
		`{"client_secret":"` + gV + `"}`:       {GoogleSecret, gID, gV},
		"client_secret=" + gV + "&code=abc":    {GoogleSecret, gID, gV},
		"APP_KEY=base64:" + b64V + "\n":        {Base64Key, b64ID, b64V},
		"?key=" + b64V:                         {Base64Key, b64ID, b64V},
		"aws_secret_access_key = " + secV:      {AWSSecret, secID, secV},
		"AWS_SECRET_ACCESS_KEY=" + secV + "\n": {AWSSecret, secID, secV},
	} {
		if hits := m.Find([]byte(data)); len(hits) != 1 || hits[0] != want {
			t.Fatalf("Find(%q) = %+v, want %+v", data, hits, want)
		}
	}
}

// A UUID is found as it stands in a path, in either case, and only whole
// and unchanged: every one the app has is looked at.
func TestFindKnowsItsOwnUUIDs(t *testing.T) {
	m := minter(t, secret)
	v, id := m.Mint(UUID, "c", "d", "n")
	for _, data := range []string{v, "GET /api/tenants/" + v + "/export", `{"id":"` + strings.ToUpper(v) + `"}`, "urn:uuid:" + v, "x-" + v + "-y"} {
		if hits := m.Find([]byte(data)); len(hits) != 1 || hits[0] != (Hit{UUID, id, v}) {
			t.Errorf("Find(%q) = %+v", data, hits)
		}
	}
	changed := []byte(v)
	changed[35] = "10"[changed[35]&1]
	other, _ := m.Mint(Hex, "c", "d", "n")
	for _, data := range []string{string(changed), v + "0", "0" + v, v[:35], strings.ReplaceAll(v, "-", "_"), v[:14] + "7" + v[15:], v[:19] + "0" + v[20:],
		"9b2f7c1e-3d4a-4f5b-8c6d-7e8f9a0b1c2d", other[:8] + "-" + other[8:12] + "-" + other[12:16] + "-" + other[16:20] + "-" + other[20:]} {
		if hits := m.Find([]byte(data)); len(hits) != 0 {
			t.Errorf("Find(%q) = %+v, want nothing", data, hits)
		}
	}
}

func TestFindRejectsForgeries(t *testing.T) {
	m := minter(t, secret)
	v, _ := m.Mint(Hex, "c", "d", "n")
	a, _ := m.Mint(AWSKeyID, "c", "d", "n")
	flipped := "0" + v[1:]
	if v[0] == '0' {
		flipped = "1" + v[1:]
	}
	foreign, _ := minter(t, bytes.Repeat([]byte{0x11}, 32)).Mint(Hex, "c", "d", "n")
	for _, data := range []string{
		"d41d8cd98f00b204e9800998ecf8427e", // an MD5: right shape, not ours
		flipped,
		foreign,
		"AKIAIOSFODNN7EXAMPLE", // right shape, not ours
		"AKIA" + strings.Repeat("A", 16),
		a[:19] + "2",
		"GOCSPX-" + strings.Repeat("A", 28), // right shape, not ours
		"GOCSPX-",
	} {
		if data == a {
			continue // the last-character swap happened to be a no-op
		}
		if hits := m.Find([]byte(data)); len(hits) != 0 {
			t.Fatalf("Find(%q) = %+v, want nothing", data, hits)
		}
	}
}

func TestFindNeedsExactRuns(t *testing.T) {
	m := minter(t, secret)
	v, _ := m.Mint(Hex, "c", "d", "n")
	a, _ := m.Mint(AWSKeyID, "c", "d", "n")
	// A canary is only looked for as a whole token, so digests and longer
	// identifiers that merely contain the same characters cost nothing.
	b, _ := m.Mint(Base64Key, "c", "d", "n")
	s, _ := m.Mint(AWSSecret, "c", "d", "n")
	z, _ := m.Mint(AzureStorage, "c", "d", "n")
	if hits := m.Find([]byte("AccountKey=" + z + ";EndpointSuffix=core.windows.net")); len(hits) != 1 || hits[0].Value != z {
		t.Errorf("an Azure key in a connection string: %+v", hits)
	}
	for _, data := range []string{"x" + z, z[:87], z + "=", z[:76] + "+ASx" + z[80:], z[:40] + "/" + z[41:86], "ab" + v, v + "0", v + v + v + v + v, "X" + a, a + "Q", "x" + b, b + "=", b[:43] + "a", "x" + s, s + "a", s + "="} {
		if hits := m.Find([]byte(data)); len(hits) != 0 {
			t.Fatalf("Find(%q) = %+v, want nothing", data, hits)
		}
	}
}

// "/" is base64 too, so in a URL path a base64 canary runs into the
// segments around it.
func TestFindSeesABase64CanaryInAPath(t *testing.T) {
	m := minter(t, secret)
	b, _ := m.Mint(Base64Key, "c", "d", "n")
	s, _ := m.Mint(AWSSecret, "c", "d", "n")
	for _, data := range []string{"GET /v1/keys/" + b + " HTTP/1.1", "/k/" + b + "/revoke", "/s3/" + s + "/object", "/s3/" + s, s + "/object"} {
		if hits := m.Find([]byte(data)); len(hits) != 1 {
			t.Errorf("Find(%q) = %+v, want one hit", data, hits)
		}
	}
}

// A 128-character key is served as four hex canaries end to end, and each
// comes back on its own.
func TestFindSplitsAKeyOfFourHexCanaries(t *testing.T) {
	m := minter(t, secret)
	var key string
	for _, n := range []string{"K1", "K2", "K3", "K4"} {
		v, _ := m.Mint(Hex, "c", "d", n)
		key += v
	}
	if hits := m.Find([]byte("secret_key_base: " + key + "\n")); len(hits) != 4 {
		t.Fatalf("got %+v", hits)
	}
	if hits := m.Find([]byte(key[:96] + "0123456789abcdef0123456789abcdef")); len(hits) != 3 {
		t.Fatalf("a digest of the right length is checked part by part: %+v", hits)
	}
}

func TestFindReturnsEachValueOnce(t *testing.T) {
	m := minter(t, secret)
	v, _ := m.Mint(Hex, "c", "d", "n")
	w, _ := m.Mint(Hex, "c", "d", "other")
	if hits := m.Find([]byte(v + " " + w + " " + strings.ToUpper(v))); len(hits) != 2 {
		t.Fatalf("got %d hits, want 2: %+v", len(hits), hits)
	}
}

func FuzzFind(f *testing.F) {
	m := minter(f, secret)
	v, _ := m.Mint(Hex, "c", "d", "n")
	a, _ := m.Mint(AWSKeyID, "c", "d", "n")
	b, _ := m.Mint(Base64Key, "c", "d", "n")
	s, _ := m.Mint(AWSSecret, "c", "d", "n")
	g, _ := m.Mint(GoogleSecret, "c", "d", "n")
	u, _ := m.Mint(UUID, "c", "d", "n")
	f.Add([]byte(u + "-" + u + " " + strings.ToUpper(u)))
	for _, k := range shapes {
		x, _ := m.Mint(k, "c", "d", "n")
		f.Add([]byte(x + " " + shaped[k].prefix + x))
	}
	for _, k := range Generic {
		x, _ := m.Mint(k, "c", "d", "n")
		f.Add([]byte(x + " a" + x + " -" + x))
	}
	for _, seed := range []string{"", v, a, "x=" + v + "&y=" + a, v[:31], "AKIA", strings.Repeat("f", 4096), "k=" + b, s + "==", b + s, g, "x" + g, g + "a", "GOCSPX-GOCSPX-" + g[7:]} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, h := range m.Find(data) {
			if !bytes.Contains(bytes.ToLower(data), bytes.ToLower([]byte(h.Value))) { // hex matches in any case
				t.Fatalf("hit %q is not in the data", h.Value)
			}
			again := m.Find([]byte(h.Value))
			if len(again) != 1 || again[0] != h {
				t.Fatalf("hit %+v does not verify on its own", h)
			}
		}
	})
}

func TestMintingAtOnceGivesTheSameValues(t *testing.T) {
	m := minter(t, secret)
	want, wantID := m.Mint(Hex, "10.0.0.1", "", "API_TOKEN")
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			for i := range 200 {
				if v, id := m.Mint(Hex, "10.0.0.1", "", "API_TOKEN"); v != want || id != wantID {
					t.Errorf("minted %s/%s, want %s/%s", v, id, want, wantID)
				}
				if hits := m.Find([]byte("k=" + want)); len(hits) != 1 {
					t.Errorf("found %d", len(hits))
				}
				m.Mint(AWSKeyID, "10.0.0.2", "d", strings.Repeat("N", i)) // other HMACs in between
			}
		})
	}
	wg.Wait()
}

// A body of slashes is the worst case for the candidates after a slash.
func BenchmarkFindSlashes(b *testing.B) {
	m := minter(b, secret)
	data := bytes.Repeat([]byte("/"), 1<<20)
	b.SetBytes(int64(len(data)))
	for b.Loop() {
		m.Find(data)
	}
}

// A body of slashes costs a bounded search: so many candidates after a
// slash are verified, not one at every byte.
func TestFindVerifiesFewCandidatesInSlashes(t *testing.T) {
	m := minter(t, secret)
	data := bytes.Repeat([]byte("/"), 1<<20)
	if n := testing.AllocsPerRun(1, func() { m.Find(data) }); n > 1_000 {
		t.Fatalf("searching a MiB of slashes took %.0f allocations", n)
	}
}

// A canary that another kind's search has turned down is found all the same:
// else a client could hide one behind another service's prefix.
func TestAKindDoesNotHideAnother(t *testing.T) {
	m := minter(t, secret)
	for _, k := range shapes {
		v, id := m.Mint(k, "c", "d", "n")
		f := shaped[k]
		body := strings.TrimSuffix(v[len(f.lead)+len(f.prefix)+len(f.filler):], f.end)
		padding := ""
		for _, o := range shapes {
			if o != k {
				padding += " " + strings.Repeat("1", len(shaped[o].lead)) + shaped[o].prefix + strings.Repeat("x", len(shaped[o].filler)) + body + shaped[o].end
			}
		}
		if hits := m.Find([]byte(padding + " " + v + padding)); len(hits) != 1 || hits[0].ID != id {
			t.Errorf("%s behind the others' prefixes: %+v", k, hits)
		}
	}
}

// What stands between a shaped key's prefix and its canary is the client's to
// write: only what the key could hold makes it one, and an altered copy hides
// no real one behind it.
func TestAShapedKeysFillerIsChecked(t *testing.T) {
	m := minter(t, secret)
	for _, k := range shapes {
		f := shaped[k]
		v, id := m.Mint(k, "c", "d", "n")
		for i := range len(f.lead) + len(f.prefix) + len(f.filler) {
			if i >= len(f.lead) && i < len(f.lead)+len(f.prefix) {
				continue
			}
			for _, c := range []byte{0xff, '/', 0} {
				bad := []byte(v)
				bad[i] = c
				if hits := m.Find(bad); len(hits) != 0 {
					t.Fatalf("%s with %q at %d: %+v", k, c, i, hits)
				}
				if hits := m.Find([]byte(string(bad) + " " + v)); len(hits) != 1 || hits[0].ID != id || hits[0].Value != v {
					t.Fatalf("%s behind an altered copy: %+v", k, hits)
				}
			}
		}
		if f.end != "" {
			if hits := m.Find([]byte(v[:len(v)-1] + "\xff")); len(hits) != 0 {
				t.Errorf("%s with an altered end: %+v", k, hits)
			}
		}
	}
}

// A Google secret is a whole token too: prefixed or followed by more of
// its alphabet, it is someone else's string.
func TestGoogleSecretNeedsTheWholeToken(t *testing.T) {
	m := minter(t, secret)
	g, _ := m.Mint(GoogleSecret, "c", "d", "n")
	for _, data := range []string{"x" + g, g + "a", g + "-", "_" + g, g[:34]} {
		if hits := m.Find([]byte(data)); len(hits) != 0 {
			t.Errorf("Find(%q) = %+v, want nothing", data, hits)
		}
	}
	if hits := m.Find([]byte(g + "." + g)); len(hits) != 1 {
		t.Errorf("the same secret twice is one hit: %+v", hits)
	}
}

// Every candidate is checked, however many come before a canary: a limit
// would let a few KiB of padding hide one. Each distinct candidate is
// checked once, so a digest sent a thousand times costs one check, and
// turning candidates down allocates nothing per candidate.
func TestFindChecksEveryCandidateOnce(t *testing.T) {
	m := minter(t, secret)
	v, _ := m.Mint(Hex, "c", "d", "n")
	k, _ := m.Mint(AWSKeyID, "c", "d", "AWS_ACCESS_KEY_ID")
	var b strings.Builder
	for i := range 20_000 {
		fmt.Fprintf(&b, "%032x AKIA%016d ", i+1, i)
	}
	page := []byte(b.String())
	if hits := m.Find(append(append(page, v...), " "+k...)); len(hits) != 2 {
		t.Errorf("canaries after 40,000 other candidates: %d of 2 found", len(hits))
	}
	if n := testing.AllocsPerRun(2, func() { m.Find(page) }); n > 400 {
		t.Errorf("turning 40,000 candidates down took %.0f allocations", n)
	}
	same := []byte(strings.Repeat(fmt.Sprintf("%032x ", 7), 30_000))
	if n := testing.AllocsPerRun(2, func() { m.Find(same) }); n > 20 {
		t.Errorf("one candidate repeated 30,000 times took %.0f allocations: it was kept 30,000 times", n)
	}
}

// Ends must not say more of a canary is its own than is: past what it
// names at each end, the characters differ from client to client.
func TestEndsNamesWhatEveryCanaryOfAKindShares(t *testing.T) {
	m, err := New(bytes.Repeat([]byte{9}, 32))
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range slices.Concat(Generic, []Kind{AWSKeyID, Base64Key, AWSSecret, AzureStorage, SESPassword}, shapes) {
		start, end, bits := Ends(k)
		first, last, same := map[byte]bool{}, map[byte]bool{}, true
		var one string
		for i := range 400 {
			v, _ := m.Mint(k, "10.0."+strconv.Itoa(i/250)+"."+strconv.Itoa(i%250), "", "NAME")
			if one == "" {
				one = v
			}
			first[v[start]], last[v[len(v)-1-end]] = true, true
			if s := shaped[k]; v[len(s.lead):len(s.lead)+len(s.prefix)] != one[len(s.lead):len(s.lead)+len(s.prefix)] || v[len(v)-len(s.end):] != one[len(one)-len(s.end):] {
				same = false
			}
		}
		if len(first) < 8 || len(last) < 8 || !same || bits < 4 || bits > 6 {
			t.Errorf("%s: Ends says %d and %d of %q are shared and a character holds %d bits, but %d and %d differ there over 400 clients (the shape's own ends the same: %v)",
				k, start, end, one, bits, len(first), len(last), same)
		}
	}
}
