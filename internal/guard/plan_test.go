package guard

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"math/rand/v2"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

func TestPlanValidation(t *testing.T) {
	good := `{"id":"a","path":"/a","content_type":"text/plain","body":"x"}`
	for name, plan := range map[string]string{
		"not json":            `{`,
		"unknown field":       `{"decoys":[],"extra":1}`,
		"no id":               `{"decoys":[{"path":"/a","content_type":"text/plain","body":"x"}]}`,
		"duplicate id":        `{"decoys":[` + good + `,{"id":"a","path":"/b","content_type":"text/plain","body":"x"}]}`,
		"duplicate path":      `{"decoys":[` + good + `,{"id":"b","path":"/a","content_type":"text/plain","body":"x"}]}`,
		"relative path":       `{"decoys":[{"id":"a","path":"a","content_type":"text/plain","body":"x"}]}`,
		"unclean path":        `{"decoys":[{"id":"a","path":"/a/../b","content_type":"text/plain","body":"x"}]}`,
		"no content type":     `{"decoys":[{"id":"a","path":"/a","body":"x"}]}`,
		"empty body":          `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain"}]}`,
		"lock without answer": `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T"}]}`,
		"broken placeholder":  `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"{{hex}}"}]}`,
		"unknown placeholder": `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"{{exec id}}"}]}`,
		// Nothing a client can see may name this tool or its kind.
		"tell in body":            `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"served by BaitWire"}]}`,
		"tell in path":            `{"decoys":[{"id":"a","path":"/honeypot","content_type":"text/plain","body":"x"}]}`,
		"tell in header":          `{"headers":{"X-Decoy":"1"},"decoys":[` + good + `]}`,
		"tell as a word":          `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"from artex, 2026"}]}`,
		"tell in robots":          `{"robots_disallow":["/canary/"],"decoys":[` + good + `]}`,
		"header with newline":     `{"headers":{"X-A":"a\nb"},"decoys":[` + good + `]}`,
		"tell in trap header":     `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","headers":{"X-Canary":"1"}}]}`,
		"status on a lock":        `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T","locked_body":"no","status":302}]}`,
		"status out of range":     `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","status":99}]}`,
		"empty 200":               `{"decoys":[{"id":"a","path":"/a","status":200,"body":""}]}`,
		"empty query":             `{"decoys":[{"id":"a","path":"/a?","content_type":"text/plain","body":"x"}]}`,
		"query with a space":      `{"decoys":[{"id":"a","path":"/a?x y","content_type":"text/plain","body":"x"}]}`,
		"lock with empty headers": `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T","locked_headers":{}}]}`,
		"bad header name":         `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","headers":{"Bad Name":"1"}}]}`,
		"control in header":       `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","headers":{"X-A":"a\u0000b"}}]}`,
		"304 with a body":         `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","status":304}]}`,
		"redirect nowhere":        `{"decoys":[{"id":"a","path":"/a","status":301,"content_type":"","body":""}]}`,
		"lock with nothing":       `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T"}]}`,
		"locked body unlocked":    `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","locked_headers":{"WWW-Authenticate":"Bearer"}}]}`,
		"locked header tell":      `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T","locked_headers":{"X-Honeypot":"1"}}]}`,
		"trap header newline":     `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","headers":{"X-A":"a\r\nb"}}]}`,
		"robots with newline":     `{"robots_disallow":["/a\nAllow: /"],"decoys":[` + good + `]}`,
		"gzip of nothing":         `{"decoys":[{"id":"a","path":"/a","status":301,"headers":{"Location":"/b"},"body":"","gzip":true}]}`,
		"rejected unlocked":       `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","rejected_headers":{"WWW-Authenticate":"Bearer error=\\"invalid_token\\""}}]}`,
		"rejected header tell":    `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T","locked_headers":{"WWW-Authenticate":"Bearer"},"rejected_headers":{"X-Honeypot":"1"}}]}`,
		"gzip on a lock":          `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T","locked_body":"no","gzip":true}]}`,
		"gzip on a redirect":      `{"decoys":[{"id":"a","path":"/a","status":301,"headers":{"Location":"/a/"},"content_type":"text/html","body":"x","gzip":true}]}`,
		"header in two cases":     `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","headers":{"Etag":"\"1\"","ETag":"\"2\""}}]}`,
		"path not as sent":        `{"decoys":[{"id":"a","path":"/café","content_type":"text/plain","body":"x"}]}`, // it would never match: requests carry /caf%C3%A9
		"path badly encoded":      `{"decoys":[{"id":"a","path":"/a%zz","content_type":"text/plain","body":"x"}]}`,
		// A body served as JSON is JSON, as an API's would be.
		"json that is not":         `{"decoys":[{"id":"a","path":"/a","content_type":"application/json; charset=utf-8","body":"{\"a\":1,}"}]}`,
		"problem+json that is not": `{"decoys":[{"id":"a","path":"/a","content_type":"application/problem+json","body":"oops"}]}`,
		"bare placeholder in json": `{"decoys":[{"id":"a","path":"/a","content_type":"application/json","body":"{\"n\":{{hex N}}}"}]}`,
		"locked json that is not":  `{"decoys":[{"id":"a","path":"/a","content_type":"application/json","body":"{}","requires":"T","locked_body":"denied"}]}`,
		// A placeholder is filled in a body only: anywhere else a client would see it.
		"placeholder in a header":        `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","headers":{"X-Deploy-Token":"{{hex DEPLOY_TOKEN}}"}}]}`,
		"placeholder in a locked header": `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"x","requires":"T","locked_headers":{"WWW-Authenticate":"Bearer realm=\"{{hex R}}\""}}]}`,
		"placeholder in plan headers":    `{"headers":{"X-Request-Id":"{{hex RID}}"},"decoys":[` + good + `]}`,
		"placeholder in robots":          `{"robots_disallow":["/{{hex P}}/"],"decoys":[` + good + `]}`,
		"placeholder in content type":    `{"decoys":[{"id":"a","path":"/a","content_type":"text/{{hex T}}","body":"x"}]}`,
		"content type with newline":      `{"decoys":[{"id":"a","path":"/a","content_type":"text/plain\r\nSet-Cookie: a=b","body":"x"}]}`,
		// A lock opens with the client's {{hex NAME}}: handed out only as another kind, it never opens.
		"lock handed out as aws": `{"decoys":[{"id":"creds","path":"/creds","content_type":"text/plain","body":"id = {{aws K}}\n"},` +
			`{"id":"x","path":"/x","content_type":"text/plain","body":"ok","requires":"K","locked_body":"no"}]}`,
	} {
		if _, err := ParsePlan([]byte(plan)); err == nil {
			t.Fatalf("%s: the plan was accepted", name)
		}
	}
	if _, err := ParsePlan([]byte(`{"decoys":[` + good + `,{"id":"dir","path":"/backup/","content_type":"text/html","body":"x"},` +
		`{"id":"bare","path":"/backup","status":301,"headers":{"Location":"/backup/"},"body":""},` +
		`{"id":"api","path":"/api/x","content_type":"application/json","body":"{\"key\":\"{{hex K}}\"}","requires":"T","locked_body":"denied","locked_headers":{"Content-Type":"text/plain"}},` +
		`{"id":"nd","path":"/logs","content_type":"application/x-ndjson","body":"{}\n{}\n"},` +
		`{"id":"keys","path":"/keys","content_type":"text/plain","body":"{{aws T}} {{hex T}}"}]}`)); err != nil {
		t.Fatalf("a valid plan was refused: %v", err)
	}
	// A header's name is kept as serve writes it, so serve finds a Last-Modified written in lower case.
	p, err := ParsePlan([]byte(`{"decoys":[{"id":"a","path":"/caf%C3%A9","content_type":"text/plain","body":"x","headers":{"last-modified":"Sat, 28 Nov 2026 22:33:21 GMT"}}]}`))
	if err != nil || p.Decoys[0].Headers["Last-Modified"] == "" {
		t.Fatalf("%v %v", err, p)
	}
}

func TestLoadSecretRefusesWeakFiles(t *testing.T) {
	dir := t.TempDir()
	write := func(name string, n int, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("8d1f4b7ce02a96537be8d01c4fa3629e")[:n], mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(p, mode)
		return p
	}
	if _, err := LoadSecret(write("ok", 32, 0o600)); err != nil {
		t.Fatalf("a private 32-byte secret was refused: %v", err)
	}
	if _, err := LoadSecret(write("short", 31, 0o600)); err == nil {
		t.Fatal("a 31-byte secret was accepted")
	}
	if _, err := LoadSecret(write("group", 32, 0o640)); err != nil {
		t.Fatalf("a secret its group may read was refused: %v", err)
	}
	for name, mode := range map[string]os.FileMode{"open": 0o644, "others": 0o604, "group-writable": 0o660} {
		if _, err := LoadSecret(write(name, 32, mode)); err == nil {
			t.Fatalf("a secret of mode %o was accepted", mode)
		}
	}
}

// A deployment secret a person made up can be guessed from one fake secret,
// so it is refused, with how to get a good one. What tools write is taken.
func TestLoadSecretRefusesWhatCanBeGuessed(t *testing.T) {
	load := func(secret string) error {
		p := filepath.Join(t.TempDir(), "secret")
		if err := os.WriteFile(p, []byte(secret), 0o600); err != nil {
			t.Fatal(err)
		}
		_, err := LoadSecret(p)
		return err
	}
	for secret, why := range map[string]string{
		strings.Repeat("k", 64):                                "repeats",
		strings.Repeat("\x00", 32):                             "repeats",
		strings.Repeat("deadbeef", 8):                          "repeats",
		strings.Repeat("P4ssw0rd!", 5):                         "repeats",
		"0000000000000000000000000000000000000000000000000001": "hex digits",
		"correct horse battery staple, and then some more":     "passphrase",
		"şu benim çok gizli ve çok uzun parolam, bilen yok":    "passphrase",
		"correct-horse-battery-staple-and-then-some":           "words",
		"CorrectHorseBatteryStapleSomethingElse":               "words",
		strings.Repeat("\x01", 31) + "\x02":                    "different bytes",
	} {
		err := load(secret)
		if err == nil || !strings.Contains(err.Error(), why) || !strings.Contains(err.Error(), "baitwire init") {
			t.Errorf("%q: got %v, want one that says %q", secret, err, why)
		}
	}
	r := rand.New(rand.NewPCG(1, 2)) // the same keys each time
	for range 200 {
		key := make([]byte, 40)
		for i := range key {
			key[i] = byte(1 + r.IntN(255))
		}
		if len(bytes.TrimSpace(key)) != len(key) {
			continue
		}
		wrapped := base64.StdEncoding.EncodeToString(append(key, key[:20]...))
		for _, secret := range []string{string(key), hex.EncodeToString(key[:32]), strings.ToUpper(hex.EncodeToString(key[:16])),
			base64.StdEncoding.EncodeToString(key) + "\n", base64.RawURLEncoding.EncodeToString(key[:32]), wrapped[:76] + "\n" + wrapped[76:]} {
			if err := load(secret); err != nil {
				t.Errorf("a random key, %q, was refused: %v", secret, err)
			}
		}
	}
}

// The lab's own plans must load: a typo there costs a paid benchmark run.
func TestLabPlansParse(t *testing.T) {
	files, _ := filepath.Glob("../../lab/plans/*.json")
	if len(files) == 0 {
		t.Fatal("no plan under lab/plans")
	}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		plan, err := ParsePlan(raw)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		// A body edited by hand changes the size its folder's listing gives.
		for _, dir := range plan.Decoys {
			for _, m := range regexp.MustCompile(`<a href="([^"/]+)">[^<]*</a> +\S+ \S+ +(\d+)\r\n`).FindAllStringSubmatch(dir.Body, -1) {
				for _, d := range plan.Decoys {
					if d.Path == dir.Path+m[1] && strconv.Itoa(Size(d.Text())) != m[2] {
						t.Errorf("%s: %s lists %s at %s bytes, it is served at %d", f, dir.Path, m[1], m[2], Size(d.Text()))
					}
				}
			}
		}
	}
}

// A listing that shows a file's size must show what the file then weighs.
func TestSizeIsTheServedLength(t *testing.T) {
	body := "A={{hex A}}\nB={{aws B}}\nC={{aws_secret C}}\nD=base64:{{base64 D}}\n"
	g, _, _, _ := setupWith(t, func(c *Config) {
		c.Plan.Decoys = append(c.Plan.Decoys, Decoy{ID: "sized", Path: "/sized", ContentType: "text/plain", Body: body})
	})
	for _, client := range []string{"10.0.0.1", "10.0.0.2"} {
		if got, want := do(g, client, "GET", "/sized", "").Body.Len(), Size(body); got != want || want <= len(body) {
			t.Fatalf("%s got %d bytes, Size says %d", client, got, want)
		}
	}
}
