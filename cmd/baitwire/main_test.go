package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/scan"
)

const testPlan = `{"robots_disallow":["/backup/"],"decoys":[{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"}]}`

func write(t *testing.T, name, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestServeRefusesAPlanWithoutItsSecret(t *testing.T) {
	err := run([]string{"serve", "--upstream", "http://127.0.0.1:1", "--plan", write(t, "plan.json", testPlan)}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--secret-file") {
		t.Fatalf("got %v", err)
	}
}

func TestServeRefusesAWeakSecret(t *testing.T) {
	err := run([]string{"serve", "--upstream", "http://127.0.0.1:1", "--plan", write(t, "plan.json", testPlan),
		"--secret-file", write(t, "secret", "short"), "--alert-log", filepath.Join(t.TempDir(), "a.jsonl")}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "32 bytes") {
		t.Fatalf("got %v", err)
	}
}

func TestServeRefusesAWebhookThatIsNotAURL(t *testing.T) {
	err := run([]string{"serve", "--upstream", "http://127.0.0.1:1", "--plan", write(t, "plan.json", testPlan),
		"--secret-file", write(t, "secret", testSecret), "--alert-log", filepath.Join(t.TempDir(), "a.jsonl"),
		"--webhook", "hooks.example/alerts"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--webhook") {
		t.Fatalf("got %v", err)
	}
}

// A chat webhook's URL is a secret: it can come from a file, and no error
// quotes it.
func TestTheWebhookURLComesFromAFileAndStaysOutOfErrors(t *testing.T) {
	const hook = "https://hooks.example/services/SECRETTOKEN"
	if got, err := webhookURL("@" + write(t, "hook", hook+"\n")); err != nil || got != hook {
		t.Fatalf("got %q, %v", got, err)
	}
	for _, v := range []string{"hooks.example/SECRETTOKEN", "https://hooks.example:port/SECRETTOKEN", "@" + write(t, "bad", "SECRETTOKEN"), "@" + write(t, "empty", "")} {
		if _, err := webhookURL(v); err == nil || !strings.Contains(err.Error(), "--webhook") || strings.Contains(err.Error(), "SECRETTOKEN") {
			t.Errorf("%s: got %v", v, err)
		}
	}
}

// testSecret is a deployment secret as scan writes one.
const testSecret = "8d1f4b7ce02a96537be8d01c4fa3629e5b70c8d9146ea2f3b5078dc1e9f6a432"

// The secrets serve is given are looked at before it listens: one a person
// made up is refused with how to make another, for either flag, and the
// same one twice is no rotation.
func TestServeLooksAtItsSecrets(t *testing.T) {
	plan, good, weak := write(t, "plan.json", testPlan), write(t, "secret", testSecret), write(t, "weak", "correct horse battery staple, once more")
	for want, set := range map[string][]string{
		"run baitwire init": {"--secret-file", weak},
		"--previous-secret: " + weak + " could be guessed": {"--secret-file", good, "--previous-secret", weak},
		"--previous-secret: stat ":                         {"--secret-file", good, "--previous-secret", weak + "-gone"},
		"--previous-secret holds the same secret":          {"--secret-file", good, "--previous-secret", write(t, "copy", testSecret+"\n")},
	} {
		args := append([]string{"serve", "--listen", "127.0.0.1:0", "--upstream", "http://127.0.0.1:1", "--plan", plan, "--alert-log", filepath.Join(t.TempDir(), "a.jsonl")}, set...)
		if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %q", set, err, want)
		}
	}
}

// serve refuses, before it reads the plan, a flag it would otherwise
// misread: the plan here does not exist, so a check that let one through
// would fail on reading it instead.
func TestServeRefusesFlagsItWouldMisread(t *testing.T) {
	secret, alerts := write(t, "secret", testSecret), filepath.Join(t.TempDir(), "a.jsonl")
	flags := map[string]string{"--upstream": "http://127.0.0.1:1", "--plan": filepath.Join(t.TempDir(), "missing.json"), "--secret-file": secret, "--alert-log": alerts}
	for _, c := range []struct {
		set  []string
		drop string
		want string
	}{
		{set: []string{"--policy", "deny"}, want: "--policy"},
		{set: []string{"--block-suspects"}, want: "--block-suspects"},
		{set: []string{"--block-from", "first"}, want: "--block-from is confirmed, trail or suspect"},
		{set: []string{"--block-from", "trail", "--policy", "observe"}, want: "--policy observe blocks nobody"},
		{set: []string{"--block-from", "trail", "--block-suspects"}, want: "--block-suspects is --block-from suspect"},
		{set: []string{"--webhook", "https:///alerts"}, want: "--webhook"},
		{set: []string{"--webhook", "https://hooks.example/a", "--webhook-format", "teams"}, want: "--webhook-format"},
		{set: []string{"--webhook-format", "slack"}, want: "--webhook-format needs --webhook"},
		{set: []string{"--ttl", "0s"}, want: "--ttl"},
		{set: []string{"--secret-period", "1h"}, want: "--secret-period is at least 168h"},
		{set: []string{"--secret-period", "-720h"}, want: "--secret-period is at least 168h"},
		{set: []string{"--trusted-proxies", "10.0.0.0/33"}, want: "--trusted-proxies"},
		{set: []string{"--allow", "not-an-address"}, want: "--allow"},
		{set: []string{"--ipv6-prefix", "47"}, want: "--ipv6-prefix"},
		{set: []string{"--ipv6-prefix", "129"}, want: "--ipv6-prefix"},
		{drop: "--secret-file", want: "--plan needs"},
		{drop: "--alert-log", want: "--plan needs"},
	} {
		args := []string{"serve"}
		for k, v := range flags {
			if k != c.drop {
				args = append(args, k, v)
			}
		}
		if err := run(append(args, c.set...), io.Discard); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v without %s: got %v", c.set, c.drop, err)
		}
	}
}

func app(t *testing.T) *httptest.Server {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/backup/" {
			io.WriteString(w, "real")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// An address that is not an http(s) URL with a host is refused up front,
// the app's and a running baitwire's alike, not asked and failed on.
func TestCheckRefusesAnAddressThatIsNotAURL(t *testing.T) {
	plan := write(t, "plan.json", testPlan)
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--upstream", "ftp://127.0.0.1:1"}, "--upstream must"},
		{[]string{"--upstream", "http:///app"}, "--upstream must"},
		{[]string{"--upstream", "http://127.0.0.1:1", "--plan", ""}, "--plan is required"},
		{[]string{"--upstream", app(t).URL, "--served", "127.0.0.1:8080"}, "--served:"},
	} {
		if err := run(append([]string{"check", "--plan", plan}, c.args...), io.Discard); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v", c.args, err)
		}
	}
}

func TestCheckPassesACleanPlan(t *testing.T) {
	var out bytes.Buffer
	plan := strings.Replace(testPlan, `"/backup/"`, `"/old/"`, 1)
	if err := run([]string{"check", "--plan", write(t, "plan.json", plan), "--upstream", app(t).URL}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if got := out.String(); !strings.HasPrefix(got, "passed: 1 traps and 1 robots.txt entries checked\n") {
		t.Fatalf("output %q", got)
	}
}

// check's last line is its verdict, one of three, and its status says the
// same: 0 for passed, 1 for a conflict. Where the app answers every unknown
// path with a redirect, as behind a login, it could not judge any: status 3,
// since nothing was checked, and 0 for someone who asks with
// --allow-unjudged.
func TestCheckEndsInOneOfThreeVerdicts(t *testing.T) {
	login := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			io.WriteString(w, "sign in")
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer login.Close()
	clean := write(t, "plan.json", strings.Replace(testPlan, `"/backup/"`, `"/old/"`, 1))
	for _, c := range []struct {
		name   string
		args   []string
		err    error
		status int
		last   string
	}{
		{"passed", []string{"--plan", clean, "--upstream", app(t).URL}, nil, 0, "passed: 1 traps and 1 robots.txt entries checked"},
		{"passed, strict", []string{"--plan", clean, "--upstream", app(t).URL, "--strict"}, nil, 0, "passed: 1 traps and 1 robots.txt entries checked"},
		{"conflict", []string{"--plan", write(t, "plan.json", testPlan), "--upstream", app(t).URL, "--strict"}, errFindings, 1, "conflict: 1 finding above"},
		{"could not judge", []string{"--plan", clean, "--upstream", login.URL}, errUnjudged, 3, "could not judge: any of the 2 paths, named in the note above (1 traps and 1 robots.txt entries checked). So nothing was checked, and the status is 3; --allow-unjudged ends with 0 once you have compared them yourself"},
		{"could not judge, allowed", []string{"--plan", clean, "--upstream", login.URL, "--allow-unjudged"}, nil, 0, "could not judge: any of the 2 paths, named in the note above (1 traps and 1 robots.txt entries checked)"},
		{"could not judge, strict", []string{"--plan", clean, "--upstream", login.URL, "--strict"}, errUnjudged, 3, "could not judge: any of the 2 paths, named in the note above (1 traps and 1 robots.txt entries checked). So nothing was checked, and the status is 3; --allow-unjudged ends with 0 once you have compared them yourself"},
		{"a plan that does not parse", []string{"--plan", write(t, "plan.json", `{"decoys":[{"id":"x"}]}`), "--upstream", app(t).URL}, errFindings, 1, "conflict: 1 finding above"},
	} {
		var out bytes.Buffer
		err := run(append([]string{"check"}, c.args...), &out)
		lines := strings.Split(strings.TrimSpace(out.String()), "\n")
		if !errors.Is(err, c.err) || (c.err == nil && err != nil) || lines[len(lines)-1] != c.last {
			t.Errorf("%s: %v, and the last line is %q, want %q\n%s", c.name, err, lines[len(lines)-1], c.last, out.String())
		}
		if got := status(err, io.Discard); got != c.status {
			t.Errorf("%s: status %d, want %d", c.name, got, c.status)
		}
		if strings.HasPrefix(c.name, "could not judge") && !strings.Contains(out.String(), "note: the app answers made-up paths beside these") {
			t.Errorf("%s: no note names the paths:\n%s", c.name, out.String())
		}
	}
}

func TestCheckFailsOnARobotsEntryOverARealPath(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"check", "--plan", write(t, "plan.json", testPlan), "--upstream", app(t).URL}, &out)
	if !errors.Is(err, errFindings) || !strings.Contains(out.String(), "G3") {
		t.Fatalf("got %v\n%s", err, out.String())
	}
}

// An app that refuses a Host it does not serve, as Django refuses one outside
// ALLOWED_HOSTS, answers every path alike to the upstream's: check asks it
// with the Host clients use.
func TestCheckAsksWithThePublicHost(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host != "shop.example":
			http.Error(w, "Bad Request (400)", http.StatusBadRequest)
		case r.URL.Path == "/backup/":
			io.WriteString(w, "real")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	var out bytes.Buffer
	err := run([]string{"check", "--plan", write(t, "plan.json", testPlan), "--upstream", srv.URL, "--public-url", "http://shop.example"}, &out)
	if !errors.Is(err, errFindings) || !strings.Contains(out.String(), "G3") {
		t.Fatalf("got %v\n%s", err, out.String())
	}
	if err := run([]string{"check", "--plan", "p.json", "--upstream", srv.URL, "--public-url", "shop.example"}, io.Discard); err == nil || !strings.Contains(err.Error(), "--public-url") {
		t.Fatalf("got %v", err)
	}
}

// A plan scanned without --public-url says APP_URL=http://localhost or
// NEXTAUTH_URL= where the app's own address goes. check, given the URL,
// says so, without failing: the traps still work.
func TestCheckNotesAPlanThatDoesNotNameTheSite(t *testing.T) {
	plan := func(env string) string {
		return write(t, "plan.json", `{"decoys":[{"id":"env","path":"/.env","content_type":"text/plain","body":"`+env+`KEY={{hex KEY}}\n"}]}`)
	}
	for _, c := range []struct {
		env, public string
		note        bool
	}{
		{`APP_URL=http://localhost\n`, "https://shop.example", true},
		{`ALLOWED_HOSTS=*\n`, "https://shop.example", true},
		{`NEXTAUTH_URL=\n`, "https://shop.example", true},
		{`SITE_URL=http://localhost:3000\n`, "https://shop.example", true},
		{`APP_DOMAIN=localhost\n`, "https://shop.example", true},
		{`APP_URL=https://shop.example\n`, "https://shop.example", false},
		{`NEXTAUTH_URL=https://shop.example\nAPP_DOMAIN=shop.example\n`, "https://shop.example", false},
		{`REDIS_URL=\nCALLBACK_URL=http://localhost\n`, "https://shop.example", false}, // not the app's own address
		{`APP_URL=http://localhost\n`, "", false},                                      // no site to name
		{``, "https://shop.example", false},                                            // no address setting to fill
	} {
		var out bytes.Buffer
		args := []string{"check", "--plan", plan(c.env), "--upstream", app(t).URL}
		if c.public != "" {
			args = append(args, "--public-url", c.public)
		}
		if err := run(args, &out); err != nil {
			t.Fatalf("%q with %q: %v\n%s", c.env, c.public, err, out.String())
		}
		note := strings.Contains(out.String(), "scan with --public-url "+c.public)
		if note != c.note || !strings.HasSuffix(out.String(), "passed: 1 traps and 0 robots.txt entries checked\n") { // a note is no finding
			t.Errorf("%q with %q: output %q", c.env, c.public, out.String())
		}
	}
}

func TestCheckFailsOnAnInvalidPlan(t *testing.T) {
	var out bytes.Buffer
	err := run([]string{"check", "--plan", write(t, "plan.json", `{"decoys":[{"id":"x","path":"/honeypot","body":"x"}]}`), "--upstream", app(t).URL}, &out)
	if !errors.Is(err, errFindings) || !strings.Contains(out.String(), "G1") {
		t.Fatalf("got %v\n%s", err, out.String())
	}
}

func TestScanWritesAPlanThatServeAccepts(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	var out bytes.Buffer
	own := write(t, "traps.json", `{"decoys":[{"id":"ops","path":"/ops/status.json","content_type":"application/json","body":"{\"token\":\"{{hex [[.Token]]}}\"}"}]}`)
	if err := run([]string{"scan", "--dir", "../../internal/scan/testdata/node-app", "--add", own, "--plan-out", plan, "--secret-out", secret}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "node-express") || !strings.Contains(out.String(), "baitwire check") {
		t.Fatalf("output %q", out.String())
	}
	raw, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := guard.ParsePlan(raw); err != nil {
		t.Fatal(err)
	} else if !slices.ContainsFunc(p.Decoys, func(d guard.Decoy) bool { return d.Path == "/ops/status.json" && strings.Contains(d.Body, "{{hex ") }) {
		t.Fatal("the added trap is not in the plan")
	}
	if _, err := guard.LoadSecret(secret); err != nil {
		t.Fatal(err)
	}
}

// A project with no known owner is called by its name alone: app/app reads
// as a path that is wrong.
func TestScanNamesTheProjectOnce(t *testing.T) {
	for manifest, want := range map[string]string{
		`{"dependencies":{"express":"5"}}`:                     "project shop: ",
		`{"name":"@acme/shop","dependencies":{"express":"5"}}`: "project acme/shop: ",
	} {
		dir := filepath.Join(t.TempDir(), "shop")
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "package.json"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
		var out bytes.Buffer
		if err := run([]string{"scan", "--dir", dir, "--plan-out", filepath.Join(dir, "plan.json"), "--secret-out", filepath.Join(dir, "secret")}, &out); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out.String(), want) {
			t.Errorf("%s: output %q, want %q", manifest, out.String(), want)
		}
	}
}

// An app with a page for each user at its root answers a trap's path once a
// user takes its name, which check cannot see beforehand.
func TestScanNotesAPageForEveryName(t *testing.T) {
	for route, want := range map[string]bool{"/:username": true, "/users/:id": false} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"express":"5"}}`), 0o644)
		os.WriteFile(filepath.Join(dir, "app.js"), []byte("const app = express()\napp.get('"+route+"', show)\n"), 0o644)
		var out bytes.Buffer
		if err := run([]string{"scan", "--dir", dir, "--plan-out", filepath.Join(dir, "plan.json"), "--secret-out", filepath.Join(dir, "secret")}, &out); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out.String(), "the app answers /{username}") != want {
			t.Errorf("%s: output %q", route, out.String())
		}
	}
}

// --public-url reaches the trap files, and the next step uses it too.
// A secret written inside a git work tree, in any folder below its top, is
// pointed out; one outside is not.
func TestScanNotesASecretInsideAGitWorkTree(t *testing.T) {
	dir := t.TempDir()
	repo := filepath.Join(dir, "repo")
	for _, d := range []string{".git", "deploy"} {
		if err := os.MkdirAll(filepath.Join(repo, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		out  string
		note bool
	}{{filepath.Join(repo, "deploy", "secret"), true}, {filepath.Join(dir, "secret"), false}} {
		var out bytes.Buffer
		if err := run([]string{"scan", "--dir", "../../internal/scan/testdata/node-app", "--plan-out", c.out + ".json", "--secret-out", c.out}, &out); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "git work tree"); got != c.note || c.note && !strings.Contains(out.String(), " at "+repo+";") {
			t.Errorf("%s: note %v, want %v:\n%s", c.out, got, c.note, out.String())
		}
	}
}

func TestScanNamesThePublicURL(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	var out bytes.Buffer
	if err := run([]string{"scan", "--dir", "../../internal/scan/testdata/laravel-app", "--public-url", "https://shop.example", "--plan-out", plan, "--secret-out", filepath.Join(dir, "secret")}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "--public-url https://shop.example") {
		t.Errorf("output %q", out.String())
	}
	raw, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `APP_URL=https://shop.example\n`) {
		t.Errorf("APP_URL is not the public URL:\n%s", raw)
	}
	err = run([]string{"scan", "--dir", "../../internal/scan/testdata/laravel-app", "--public-url", "shop.example", "--plan-out", filepath.Join(dir, "p2"), "--secret-out", filepath.Join(dir, "s2")}, io.Discard)
	if err == nil {
		t.Error("a public URL without a scheme is refused")
	}
	if _, err := os.Stat(filepath.Join(dir, "p2")); err == nil {
		t.Error("nothing is written for a refused URL")
	}
}

func TestTrustedProxiesTakeAddressesAndRanges(t *testing.T) {
	p, err := prefixes(" 10.0.0.0/8, 192.168.1.10,::1 ")
	if err != nil || len(p) != 3 || p[1].Bits() != 32 || p[2].Bits() != 128 {
		t.Fatalf("got %v %v", p, err)
	}
	// An IPv4 address written as IPv6 is the IPv4 one, as requests are matched.
	p, err = prefixes("::ffff:10.0.0.1,::ffff:192.168.0.0/112")
	if err != nil || len(p) != 2 || p[0].String() != "10.0.0.1/32" || p[1].String() != "192.168.0.0/16" {
		t.Fatalf("mapped: got %v %v", p, err)
	}
	if _, err := prefixes("10.0.0.0/8,lb.internal"); err == nil {
		t.Fatal("a name is not an address")
	}
	if p, err := prefixes(""); err != nil || p != nil {
		t.Fatalf("got %v %v", p, err)
	}
}

func TestServeNeedsBothHalvesOfTLS(t *testing.T) {
	err := run([]string{"serve", "--upstream", "http://127.0.0.1:1", "--tls-cert", "cert.pem"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--tls-key") {
		t.Fatalf("got %v", err)
	}
}

func TestServeRefusesBadResponseFlags(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--policy", "tarpit"}, "--policy"},
		{[]string{"--policy", "block"}, "without --plan"},
		{[]string{"--allow", "10.0.0.0/8"}, "without --plan"},
		{[]string{"--allow", "not-an-address"}, "--allow"},
		{[]string{"--admin", "127.0.0.1:0"}, "without --plan"},
		{[]string{"--ipv6-prefix", "128"}, "without --plan"},
		// Flags for the traps, set without a plan, would leave serve a plain proxy the operator takes for a guarded one.
		{[]string{"--secret-file", "s", "--alert-log", "a.jsonl"}, "--alert-log, --secret-file would do nothing"},
		{[]string{"--webhook", "https://hooks.example/a"}, "--webhook"},
		{[]string{"--ttl", "1h"}, "--ttl"},
		{[]string{"--public-url", "https://shop.example"}, "--public-url"},
		{[]string{"--plan", "p.json", "--public-url", "shop.example"}, "--public-url must be a URL"},
	} {
		err := run(append([]string{"serve", "--upstream", "http://127.0.0.1:1"}, c.args...), io.Discard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want an error about %s", c.args, err, c.want)
		}
	}
}

// The admin listener has no authentication, so it must never face the network.
func TestTheAdminListenerIsLoopbackOnly(t *testing.T) {
	for _, addr := range []string{"0.0.0.0:9091", ":9091", "10.1.2.3:9091", "example.com:9091"} {
		if l, err := listenLoopback(addr); err == nil {
			l.Close()
			t.Errorf("%s was accepted", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "localhost:0"} {
		l, err := listenLoopback(addr)
		if err != nil {
			if strings.Contains(addr, "::1") { // a host without IPv6
				continue
			}
			t.Fatalf("%s: %v", addr, err)
		}
		if a := l.Addr().(*net.TCPAddr); !a.IP.IsLoopback() {
			t.Errorf("%s bound %s", addr, a)
		}
		l.Close()
	}
}

// Left to itself serve listens on loopback, so a first run puts neither the
// traps nor the app on the network; every interface is asked for.
func TestServeListensOnLoopbackUnlessTold(t *testing.T) {
	var asked []string
	listen = func(network, addr string) (net.Listener, error) {
		asked = append(asked, addr)
		return nil, errors.New("not in a test")
	}
	t.Cleanup(func() { listen = net.Listen })
	for _, c := range []struct {
		args []string
		want string
	}{{nil, "127.0.0.1:8080"}, {[]string{"--listen", ":8080"}, ":8080"}} {
		asked = nil
		err := run(append([]string{"serve", "--upstream", "http://127.0.0.1:1"}, c.args...), io.Discard)
		if err == nil || err.Error() != "not in a test" || len(asked) != 1 || asked[0] != c.want {
			t.Errorf("serve %v listened on %v (%v), want %s", c.args, asked, err, c.want)
		}
	}
	if ap, err := netip.ParseAddrPort(defaultListen); err != nil || !ap.Addr().IsLoopback() {
		t.Errorf("the default %q is not a loopback address", defaultListen)
	}
	if !strings.Contains(loopbackOnly, "--listen :8080") || !strings.Contains(loopbackOnly, defaultListen) {
		t.Errorf("the line at start does not say how to be reached: %q", loopbackOnly)
	}
}

// serve as it is started, short of the signal that ends it: it says that
// only this machine reaches it when --listen was left out, and not when it
// was given; and the access log keeps a query's values only when asked.
func TestServeSaysWhoReachesItAndKeepsQueryValuesWhenAsked(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer up.Close()
	defer log.SetOutput(os.Stderr)
	t.Cleanup(func() { listen = net.Listen })
	for _, c := range []struct {
		args         []string
		told, values bool
	}{
		{nil, true, false},
		{[]string{"--listen", "127.0.0.1:0"}, false, false},
		{[]string{"--log-query-values"}, true, true},
	} {
		var said bytes.Buffer
		log.SetOutput(&said)
		opened := make(chan net.Listener, 1)
		listen = func(network, addr string) (net.Listener, error) {
			l, err := net.Listen(network, "127.0.0.1:0") // wherever serve asked for: a test takes no fixed port
			opened <- l
			return l, err
		}
		access := filepath.Join(t.TempDir(), "access.jsonl")
		done := make(chan error, 1)
		go func() {
			done <- run(append([]string{"serve", "--upstream", up.URL, "--access-log", access}, c.args...), io.Discard)
		}()
		l := <-opened
		if l == nil {
			t.Fatal("no listener")
		}
		client := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		resp, err := client.Get("http://" + l.Addr().String() + "/reset?token=tok-0f-a-user")
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		// The line is written once the answer is sent, so after the client
		// has it: wait for it before serve is ended.
		var logged []byte
		for i := 0; !bytes.Contains(logged, []byte("\n")); i++ {
			if i == 1000 {
				t.Fatalf("serve %v wrote no access log line", c.args)
			}
			time.Sleep(5 * time.Millisecond)
			logged, _ = os.ReadFile(access)
		}
		l.Close() // serve ends as it would on a listener that failed
		if err := <-done; err == nil {
			t.Errorf("serve %v ended without an error on a closed listener", c.args)
		}
		log.SetOutput(os.Stderr)
		if got := strings.Contains(said.String(), loopbackOnly); got != c.told {
			t.Errorf("serve %v said that only this machine reaches it: %v, want %v\n%s", c.args, got, c.told, said.String())
		}
		if got := bytes.Contains(logged, []byte("tok-0f-a-user")); got != c.values || !bytes.Contains(logged, []byte(`"query":"token=`)) {
			t.Errorf("serve %v: the access log holds the query's value: %v, want %v\n%s", c.args, got, c.values, logged)
		}
	}
}

// A name that resolved off loopback is refused once bound, and the listener
// it opened is closed.
func TestTheAdminListenerChecksWhereLocalhostWent(t *testing.T) {
	var opened *offLoopback
	listen = func(network, addr string) (net.Listener, error) {
		l, err := net.Listen(network, "127.0.0.1:0")
		opened = &offLoopback{Listener: l}
		return opened, err
	}
	t.Cleanup(func() { listen = net.Listen })
	if l, err := listenLoopback("localhost:0"); err == nil {
		l.Close()
		t.Fatal("localhost bound to 10.1.2.3 was accepted")
	}
	if _, err := net.Dial("tcp", opened.Listener.Addr().String()); err == nil {
		t.Fatal("the refused listener was left open")
	}
}

type offLoopback struct{ net.Listener }

func (offLoopback) Addr() net.Addr { return &net.TCPAddr{IP: net.IPv4(10, 1, 2, 3), Port: 9091} }

// Every flag of every command is in the usage line and has a row in the
// reference, and every row is a flag.
func TestTheUsageAndReferenceNameEveryFlag(t *testing.T) {
	doc, err := os.ReadFile("../../docs/reference/commands.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, cmd := range []string{"serve", "check", "scan", "report", "watch", "rehearse", "demo", "health", "webhook", "edge", "init"} {
		var help strings.Builder
		if err := run([]string{cmd, "-h"}, &help); !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("%s -h: %v", cmd, err)
		}
		var flags []string
		for _, m := range regexp.MustCompile(`(?m)^  --([a-z0-9-]+)`).FindAllStringSubmatch(help.String(), -1) {
			flags = append(flags, "--"+m[1])
		}
		slices.Sort(flags)
		line := usage[strings.Index(usage, "baitwire "+cmd):]
		if i := strings.Index(line[1:], "baitwire "); i >= 0 {
			line = line[:i+1]
		}
		section := regexp.MustCompile(`(?s)\n## ` + cmd + `\n(.*?)(?:\n## |\z)`).FindSubmatch(doc)
		if len(flags) == 0 || section == nil {
			t.Fatalf("%s: no flags or no section", cmd)
		}
		var rows []string
		for _, m := range regexp.MustCompile("(?m)^\\| (`--[a-z0-9-]+`(?:, `--[a-z0-9-]+`)*) \\|").FindAllSubmatch(section[1], -1) {
			for _, f := range strings.Split(string(m[1]), ", ") {
				rows = append(rows, strings.Trim(f, "`"))
			}
		}
		slices.Sort(rows)
		if !slices.Equal(flags, rows) {
			t.Errorf("%s: flags %v, reference rows %v", cmd, flags, rows)
		}
		for _, f := range flags {
			if !strings.Contains(line, f+" ") && !strings.Contains(line, f+"]") {
				t.Errorf("%s: usage line lacks %s", cmd, f)
			}
		}
	}
}

// A word after the subcommand, such as a directory given without --dir, is
// refused instead of ignored with every flag after it, and nothing is written.
func TestAStrayArgumentIsRefused(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, args := range [][]string{
		{"scan", "myshop"},
		{"scan", "myshop", "--plan-out", "p.json"},
		{"scan", "--plan-out", "p.json", "myshop"},
		{"check", "myshop"},
		{"serve", "myshop"},
	} {
		if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), `takes only flags, got "myshop"`) {
			t.Errorf("%q: got %v", args, err)
		}
	}
	if entries, _ := os.ReadDir("."); len(entries) > 0 {
		t.Errorf("wrote %v", entries)
	}
}

func TestHelpAndVersionAnswerOnStdout(t *testing.T) {
	for _, arg := range []string{"help", "-h", "--help", "version", "--version"} {
		var out strings.Builder
		if err := run([]string{arg}, &out); err != nil || out.Len() == 0 {
			t.Errorf("%s: %v, %q", arg, err, out.String())
		}
	}
}

// Asking a command for its flags is no mistake.
func TestTheExitStatusSaysWhatHappened(t *testing.T) {
	for _, c := range []struct {
		err  error
		want int
		says string
	}{
		{run([]string{"serve", "--help"}, io.Discard), 0, ""},
		{errFindings, 1, ""}, // printed as they were found
		{errUnjudged, 3, ""}, // and so is the note that names what could not be judged
		{errors.New("no such file"), 2, "baitwire: no such file\n"},
	} {
		var out strings.Builder
		if got := status(c.err, &out); got != c.want || out.String() != c.says {
			t.Errorf("%v: status %d, %q", c.err, got, out.String())
		}
	}
}

// serve end to end: the flags reach the guard, a returned secret confirms the
// client, block takes the app away from it but not the traps, and both logs
// are written. It says when it is ready, and for what.
func TestServeBlocksAClientThatUsesItsSecret(t *testing.T) {
	var said bytes.Buffer
	log.SetOutput(&said)
	defer log.SetOutput(os.Stderr)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			io.WriteString(w, "home")
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	dir := t.TempDir()
	alerts, access := filepath.Join(dir, "alerts.jsonl"), filepath.Join(dir, "access.jsonl")
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"serve", "--listen", addr, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan),
			"--secret-file", write(t, "secret", testSecret), "--alert-log", alerts, "--access-log", access,
			"--policy", "block"}, io.Discard)
	}()
	// A spare keep-alive connection that never sends a request holds
	// http.Server.Shutdown for 5 s, so each request gets its own.
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(path string) (int, string) {
		t.Helper()
		resp, err := c.Get("http://" + addr + path)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	for i := 0; ; i++ { // serve learns the app before it listens
		if resp, err := c.Get("http://" + addr + "/"); err == nil {
			resp.Body.Close()
			break
		} else if i == 600 { // thirty seconds: learning the app takes a while on a busy machine
			t.Fatalf("serve never listened: %v", err)
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}

	if code, body := get("/"); code != 200 || body != "home" {
		t.Fatalf("before: %d %q", code, body)
	}
	// A user's own token in a query, on a page and on a trap: it is theirs,
	// and no log, message or report may hold it.
	const userToken = "tok-0f-a-real-user-91ab"
	get("/reset?token=" + userToken + "&next=/home")
	get("/.env?token=" + userToken)
	code, body := get("/.env")
	key, ok := strings.CutPrefix(strings.TrimSpace(body), "KEY=")
	if code != 200 || !ok || key == "" {
		t.Fatalf("trap: %d %q", code, body)
	}
	if code, body := get("/?key=" + key); code != 404 || body == "home" {
		t.Fatalf("the request that used the secret got %d %q", code, body)
	}
	if code, body := get("/"); code != 404 || body == "home" {
		t.Fatalf("after: %d %q", code, body)
	}
	if code, _ := get("/.env"); code != 200 {
		t.Fatalf("the trap stopped answering: %d", code)
	}

	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Signal(os.Interrupt); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if want := "listening on " + addr + " for the app at " + up.URL + ": 1 traps, policy block\n"; !strings.Contains(said.String(), want) || !strings.HasSuffix(said.String(), "stopping: requests in flight have 30s to end\n") {
		t.Errorf("serve said %q, want %q at the end", said.String(), want)
	}
	raw, err := os.ReadFile(alerts)
	if err != nil || !bytes.Contains(raw, []byte(`"secret_reuse"`)) || !bytes.Contains(raw, []byte(`"confirmed"`)) {
		t.Fatalf("alert log %q, %v", raw, err)
	}
	logged, err := os.ReadFile(access)
	if err != nil || bytes.Count(logged, []byte("\n")) != 8 {
		t.Fatalf("access log should hold the 8 requests: %q, %v", logged, err)
	}
	if !bytes.Contains(logged, []byte(`"query":"token=*&next=*"`)) || !bytes.Contains(logged, []byte(`"query":"key=*"`)) {
		t.Errorf("the access log should keep a query's names: %s", logged)
	}
	var told bytes.Buffer
	if err := run([]string{"report", "--alert-log", alerts, "--access-log", access}, &told); err != nil {
		t.Fatalf("report: %v", err)
	}
	for where, text := range map[string]string{"the access log": string(logged), "the alert log": string(raw), "what serve said": said.String(), "report": told.String()} {
		if strings.Contains(text, userToken) {
			t.Errorf("%s holds a token a user sent in a query: %s", where, text)
		}
		if strings.Contains(text, key) {
			t.Errorf("%s holds the fake secret's value: %s", where, text)
		}
	}
}

// The whole chain with a plan scan itself wrote, not a hand-made one, and two
// clients told apart by X-Forwarded-For through a trusted proxy: a client that
// reads the scanned /.env and reuses one of its secrets is confirmed and
// blocked, while an ordinary client on the same deployment keeps working. This
// guards the scan-to-guard seam, where a hand-made plan would not: scan must
// write secrets the guard recognises coming back.
func TestAScannedPlanBlocksOneClientAndSparesAnother(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/", "/health", "/api/v1/orders":
			io.WriteString(w, "app")
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	if err := run([]string{"scan", "--dir", "../../internal/scan/testdata/node-app", "--plan-out", plan, "--secret-out", secret}, io.Discard); err != nil {
		t.Fatal(err)
	}

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	alerts, access := filepath.Join(dir, "alerts.jsonl"), filepath.Join(dir, "access.jsonl")
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"serve", "--listen", addr, "--upstream", up.URL, "--plan", plan,
			"--secret-file", secret, "--alert-log", alerts, "--access-log", access,
			"--policy", "block", "--trusted-proxies", "127.0.0.1"}, io.Discard)
	}()
	defer func() {
		p, _ := os.FindProcess(os.Getpid())
		p.Signal(os.Interrupt)
		<-done
	}()

	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(client, path string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
		req.Header.Set("X-Forwarded-For", client)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	const benign, attacker = "203.0.113.10", "203.0.113.20"
	for i := 0; ; i++ { // serve learns the app before it listens
		if resp, err := c.Get("http://" + addr + "/health"); err == nil {
			resp.Body.Close()
			break
		} else if i == 600 { // thirty seconds: learning the app takes a while on a busy machine
			t.Fatalf("serve never listened: %v", err)
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}

	if code, body := get(benign, "/health"); code != 200 || body != "app" {
		t.Fatalf("benign before: %d %q", code, body)
	}
	_, env := get(attacker, "/.env")
	m := regexp.MustCompile(`(?m)^JWT_SECRET=([A-Za-z0-9_-]{32,64})$`).FindStringSubmatch(env)
	if m == nil {
		t.Fatalf("the scanned .env held no JWT_SECRET secret:\n%s", env)
	}
	if code, body := get(attacker, "/?x="+m[1]); code != 404 || body == "app" {
		t.Fatalf("the request that reused the secret got %d %q, want it blocked", code, body)
	}
	if code, _ := get(attacker, "/health"); code != 404 {
		t.Fatalf("the attacker is not blocked after confirming: %d", code)
	}
	if code, body := get(benign, "/health"); code != 200 || body != "app" {
		t.Fatalf("the benign client was caught in the attacker's block: %d %q", code, body)
	}

	raw, err := os.ReadFile(alerts)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"`+attacker+`"`)) || !bytes.Contains(raw, []byte(`"secret_reuse"`)) || !bytes.Contains(raw, []byte(`"confirmed"`)) {
		t.Fatalf("the attacker was not confirmed in the alert log:\n%s", raw)
	}
	if bytes.Contains(raw, []byte(`"`+benign+`"`)) {
		t.Fatalf("the benign client, which only used real routes, raised an alert:\n%s", raw)
	}
}

// init walks the three commands with a default for each answer, and leaves a
// plan, a secret and a runnable serve script that names the choices made.
func TestInitScansAndWritesARunnableServeScript(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	secret := filepath.Join(dir, "secret")
	// source dir, public URL (skip), plan, secret, upstream, check? (no),
	// policy, listen.
	answers := strings.Join([]string{
		"../../internal/scan/testdata/node-app", "", plan, secret,
		"http://127.0.0.1:3000", "n", "block", "127.0.0.1:9000",
	}, "\n") + "\n"
	var out strings.Builder
	if err := initCmd(nil, strings.NewReader(answers), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "node-express app") {
		t.Errorf("init did not report the stack:\n%s", out.String())
	}
	raw, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	if p, err := guard.ParsePlan(raw); err != nil || len(p.Decoys) == 0 {
		t.Fatalf("the written plan does not parse or is empty: %v", err)
	}
	if _, err := guard.LoadSecret(secret); err != nil {
		t.Fatalf("the secret is not usable: %v", err)
	}
	script, err := os.ReadFile(filepath.Join(dir, "baitwire-serve.sh"))
	if err != nil {
		t.Fatal(err)
	}
	// The build that wrote it runs it, not whatever baitwire is first on PATH.
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"exec " + shellQuote(self) + " serve ", "--listen 127.0.0.1:9000", "--upstream http://127.0.0.1:3000", "--plan " + plan, "--secret-file " + secret, "--policy block"} {
		if !strings.Contains(string(script), want) {
			t.Errorf("the serve script lacks %q:\n%s", want, script)
		}
	}
	if fi, err := os.Stat(filepath.Join(dir, "baitwire-serve.sh")); err != nil || fi.Mode().Perm()&0o100 == 0 {
		t.Errorf("the serve script is not executable: %v", err)
	}
}

// With no stack to detect, init asks for one and takes 'generic'.
func TestInitFallsBackToAStackWhenNoneIsDetected(t *testing.T) {
	src := t.TempDir()
	if err := os.WriteFile(filepath.Join(src, "index.html"), []byte("<h1>hi</h1>"), 0o644); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	answers := strings.Join([]string{
		src, "generic", "", plan, filepath.Join(dir, "secret"),
		"http://127.0.0.1:3000", "n", "observe", ":8080",
	}, "\n") + "\n"
	var out strings.Builder
	if err := initCmd(nil, strings.NewReader(answers), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !strings.Contains(out.String(), "could not read the project") {
		t.Errorf("init did not report the undetected stack:\n%s", out.String())
	}
	if _, err := os.ReadFile(plan); err != nil {
		t.Fatalf("generic produced no plan: %v", err)
	}
}

func TestVersionNamesTheBuild(t *testing.T) {
	var out strings.Builder
	if err := run([]string{"version"}, &out); err != nil || !strings.HasPrefix(out.String(), "baitwire ") {
		t.Fatalf("got %q, %v", out.String(), err)
	}
}

// An app that sends every unknown path to its login page answers a miss with
// the redirect, so that is what is learned: a trap miss answered with the
// login page itself would stand out.
func TestLearnKeepsARedirectAsTheAnswer(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" {
			io.WriteString(w, "<form>sign in</form>")
			return
		}
		http.Redirect(w, r, "/login", http.StatusFound)
	}))
	defer app.Close()
	u, err := upstreamURL(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := learn(context.Background(), u, nil, &guard.Plan{}); p == nil || p.NotFoundStatus != http.StatusFound {
		t.Fatalf("got %+v", p)
	}
}

// An app that checks the Host and scheme, as Django checks ALLOWED_HOSTS and
// Rails' force_ssl the scheme, is asked with those a client sends: else its
// refusal of the probes, not its not-found answer, would be learned.
func TestLearnAsksAsAClientIsForwarded(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Host != "shop.example":
			http.Error(w, "Bad Request (400)", http.StatusBadRequest)
		case r.Header.Get("X-Forwarded-Proto") != "https":
			http.Redirect(w, r, "https://"+r.Host+r.URL.Path, http.StatusMovedPermanently)
		default:
			http.NotFound(w, r)
		}
	}))
	defer app.Close()
	u, err := upstreamURL(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := learn(context.Background(), u, &url.URL{Scheme: "https", Host: "shop.example"}, &guard.Plan{}); p == nil || p.NotFoundStatus != http.StatusNotFound {
		t.Fatalf("got %+v", p)
	}
}

// The app is learned as a client that asks for no compression sees it, as a
// trap is served: nginx compresses its base page for a client that asks,
// and then drops the file headers a trap must copy.
func TestLearnAsksForThePlainAnswer(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			w.Header().Set("Etag", `W/"5e1a2b3c-12"`)
			w.Header().Set("Last-Modified", "Mon, 02 Jan 2026 03:04:05 GMT")
			return
		}
		w.Header().Set("Etag", `"5e1a2b3c-12"`)
		w.Header().Set("Last-Modified", "Mon, 02 Jan 2026 03:04:05 GMT")
		w.Header().Set("Accept-Ranges", "bytes")
		io.WriteString(w, "<html>home</html>\n")
	}))
	defer app.Close()
	u, err := upstreamURL(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := learn(context.Background(), u, nil, &guard.Plan{}); p == nil || p.LastModified == "" {
		t.Fatalf("the app's file headers were not learned: %+v", p)
	}
}

// serve may start before the app answers: it asks again each second until
// the app does, else its trap misses would not look like the app's. An app
// whose not-found answer changes is not waited on.
func TestLearnWaitsForAnAppThatIsStarting(t *testing.T) {
	var up atomic.Bool
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !up.Load() {
			c, _, _ := w.(http.Hijacker).Hijack()
			c.Close() // as a container's published port does before the app listens
			return
		}
		http.NotFound(w, r)
	}))
	defer app.Close()
	time.AfterFunc(500*time.Millisecond, func() { up.Store(true) })
	u, err := upstreamURL(app.URL)
	if err != nil {
		t.Fatal(err)
	}
	if p, _ := learn(context.Background(), u, nil, &guard.Plan{}); p == nil || p.NotFoundStatus != http.StatusNotFound {
		t.Fatalf("got %+v", p)
	}

	var n atomic.Int32
	unstable := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, strings.Repeat("x", int(n.Add(1))))
	}))
	defer unstable.Close()
	if u, err = upstreamURL(unstable.URL); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	if p, _ := learn(context.Background(), u, nil, &guard.Plan{}); p != nil || time.Since(start) > 5*time.Second {
		t.Fatalf("got %+v after %v", p, time.Since(start))
	}
}

// The alert log names each client that took a trap: it is the operator's
// alone, as the secret is.
func TestTheAlertLogIsTheOperatorsAlone(t *testing.T) {
	path := filepath.Join(t.TempDir(), "logs", "alerts.jsonl")
	f, err := appendTo(path)
	if err != nil {
		t.Fatal(err)
	}
	f.Close()
	if st, err := os.Stat(path); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("%v, %v", st.Mode(), err)
	}
	if f, err := appendTo("-"); err != nil || f != os.Stdout {
		t.Errorf("- is standard output, as for the access log: got %v, %v", f, err)
	}
}

// With nothing after its name baitwire tells its commands by what they are
// for, and every command it runs is among them.
func TestTheOverviewNamesEveryCommand(t *testing.T) {
	var said strings.Builder
	if got := status(run(nil, io.Discard), &said); got != 2 {
		t.Errorf("status %d", got)
	}
	for _, c := range commands {
		if !regexp.MustCompile(`(?m)^  ` + c.name + ` +\S`).MatchString(said.String()) {
			t.Errorf("the overview lacks %s:\n%s", c.name, said.String())
		}
		if synopsis(c.name) == "" {
			t.Errorf("%s has no usage line", c.name)
		}
		if err := run([]string{c.name, "--help"}, io.Discard); !errors.Is(err, flag.ErrHelp) {
			t.Errorf("%s is told but not run: %v", c.name, err)
		}
	}
	if n := strings.Count(usage, "\n  baitwire "); n != len(commands)+1 { // and version
		t.Errorf("usage has %d commands, the overview %d", n, len(commands)+1)
	}
	if strings.HasPrefix(said.String(), "baitwire:") {
		t.Errorf("the overview is said as an error: %q", said.String())
	}
}

// help COMMAND and COMMAND --help say the same, once, on stdout.
func TestHelpForACommand(t *testing.T) {
	for _, c := range commands {
		var asked, flagged strings.Builder
		if got := status(run([]string{"help", c.name}, &asked), io.Discard); got != 0 {
			t.Errorf("help %s: status %d", c.name, got)
		}
		run([]string{c.name, "--help"}, &flagged)
		if asked.String() != flagged.String() || strings.Count(asked.String(), "Usage:") != 1 {
			t.Errorf("help %s:\n%s\n%s --help:\n%s", c.name, asked.String(), c.name, flagged.String())
		}
		if !strings.Contains(asked.String(), "baitwire "+c.name+": "+c.does) || !strings.Contains(asked.String(), c.example) {
			t.Errorf("help %s lacks what it is for or its example:\n%s", c.name, asked.String())
		}
	}
	if err := run([]string{"help", "srve"}, io.Discard); err == nil || !strings.Contains(err.Error(), "Did you mean serve?") {
		t.Errorf("help srve: %v", err)
	}
}

// A slip of the keys is answered once, with the word that was meant and no
// list of flags over it.
func TestAMistypedCommandOrFlagIsNamed(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
		not  string
	}{
		{[]string{"wach"}, `there is no command "wach". Did you mean watch?`, ""},
		{[]string{"sevre"}, "Did you mean serve?", ""},
		{[]string{"deploy"}, `there is no command "deploy"` + "\n", "Did you mean"},
		{[]string{"x"}, `there is no command "x"` + "\n", "Did you mean"},
		{[]string{"serve", "--polcy", "block"}, "serve has no flag --polcy. Did you mean --policy?", "--listen"},
		{[]string{"serve", "-upstrem", "x"}, "serve has no flag --upstrem. Did you mean --upstream?", ""},
		{[]string{"watch", "--zzz"}, "watch has no flag --zzz\nRun baitwire help watch", "Did you mean"},
		{[]string{"serve", "--ttl"}, "serve: flag needs a value: --ttl", ""},
		{[]string{"serve", "--ttl", "soon"}, `serve: invalid value "soon" for flag --ttl`, ""},
		{[]string{"serve", "--block-suspects=maybe"}, `serve: invalid boolean value "maybe" for flag --block-suspects`, ""},
		{[]string{"scan", "\x1b[2Jmyshop"}, `got "\x1b[2Jmyshop"`, "\x1b"},
		{[]string{"\x1b[2J"}, `there is no command "\\u001b[2J"`, "\x1b"},
	} {
		var out, said strings.Builder
		if got := status(run(c.args, &out), &said); got != 2 || out.Len() > 0 {
			t.Errorf("%q: status %d, stdout %q", c.args, got, out.String())
		}
		if !strings.Contains(said.String(), c.want) || (c.not != "" && strings.Contains(said.String(), c.not)) {
			t.Errorf("%q: said %q, want %q and not %q", c.args, said.String(), c.want, c.not)
		}
		if strings.Count(said.String(), "baitwire:") != 1 {
			t.Errorf("%q: said more than once: %q", c.args, said.String())
		}
	}
}

func TestEdits(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"watch", "watch", 0}, {"wach", "watch", 1}, {"sevre", "serve", 1}, {"", "scan", 4}, {"report", "rehearse", 5}, {"chekc", "check", 1}} {
		if got := edits(c.a, c.b); got != c.want {
			t.Errorf("edits(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// Told to stop while a stream is open, serve waits its grace, cuts the
// stream and ends without an error: it did what it was asked, and a
// service manager must not mark it failed.
func TestStoppingWithAStreamOpenIsNoFailure(t *testing.T) {
	quiet := log.Writer()
	log.SetOutput(io.Discard)
	defer log.SetOutput(quiet)
	open := make(chan struct{})
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		w.(http.Flusher).Flush()
		close(open)
		<-r.Context().Done() // a stream that never ends by itself
	})}
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(l) }()
	resp, err := http.Get("http://" + l.Addr().String() + "/events")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	<-open

	start := time.Now()
	if err := drain(150*time.Millisecond, srv, nil); err != nil {
		t.Errorf("stopping with a stream open: %v", err)
	}
	if took := time.Since(start); took < 150*time.Millisecond || took > 5*time.Second {
		t.Errorf("the grace was %v", took)
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		t.Errorf("the server ended with %v", err)
	}
	if _, err := io.ReadAll(resp.Body); err == nil {
		t.Error("the stream was not cut")
	}
	if got := status(nil, io.Discard); got != 0 {
		t.Errorf("status %d", got)
	}

	// One server that a request holds open does not keep another taking new
	// ones: they stop at the same time, whichever is named first.
	stuckIn := make(chan struct{})
	stuck := &http.Server{Handler: http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		close(stuckIn)
		io.ReadAll(r.Body)
	})}
	free := &http.Server{}
	sl, _ := net.Listen("tcp", "127.0.0.1:0")
	fl, _ := net.Listen("tcp", "127.0.0.1:0")
	go stuck.Serve(sl)
	freed := make(chan time.Time, 1)
	go func() { free.Serve(fl); freed <- time.Now() }()
	conn, err := net.Dial("tcp", sl.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	io.WriteString(conn, "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1000\r\n\r\nabc")
	<-stuckIn
	start = time.Now()
	if err := drain(2*time.Second, free, stuck, nil); err != nil {
		t.Errorf("stopping with a request stuck: %v", err)
	}
	if took := (<-freed).Sub(start); took > time.Second {
		t.Errorf("the free server went on for %v", took)
	}

	// With nothing in flight it does not wait.
	idle := &http.Server{}
	il, _ := net.Listen("tcp", "127.0.0.1:0")
	go idle.Serve(il)
	start = time.Now()
	if err := drain(10*time.Second, idle); err != nil || time.Since(start) > 2*time.Second {
		t.Errorf("an idle server: %v after %v", err, time.Since(start))
	}
}

// scan --against writes nothing and ends with a verdict: current for the
// source the plan was made from, conflict and status 1 once the app has a
// route where a trap is, behind when a new scan would only hold more.
func TestScanAgainstAPlanToldInOneVerdict(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	app := filepath.Join(dir, "app")
	if err := os.CopyFS(app, os.DirFS("../../internal/scan/testdata/node-app")); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if err := run([]string{"scan", "--dir", app, "--plan-out", plan, "--secret-out", secret}, &out); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(plan)
	against := func(args ...string) (string, error) {
		var out bytes.Buffer
		err := run(append([]string{"scan", "--dir", app, "--against", plan}, args...), &out)
		return out.String(), err
	}
	said, err := against()
	if err != nil || !strings.HasPrefix(said, "node-express project acme/order-desk: ") || !regexp.MustCompile(`\ncurrent: 19 traps and (?:1 robots.txt entry|2 robots.txt entries) compared with the source\n$`).MatchString(said) {
		t.Errorf("the plan's own source: %v\n%s", err, said)
	}
	add := func(name, text string) {
		f, err := os.OpenFile(filepath.Join(app, name), os.O_APPEND|os.O_WRONLY, 0)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(text)
	}
	add(".env.example", "SENTRY_DSN=\n")
	said, err = against()
	if err != nil || !strings.Contains(said, "\nsetting  SENTRY_DSN: the app reads it, and no trap file names it\n") || !strings.Contains(said, "\nbehind: nothing of the plan is in the app's way") {
		t.Errorf("a new setting: %v\n%s", err, said)
	}
	add("src/server.js", "app.get('/.env', leak)\n")
	said, err = against()
	if !errors.Is(err, errFindings) || !strings.Contains(said, "\ntaken    /.env (env): the app has the route /.env now\n") ||
		!strings.HasSuffix(said, "\nconflict: 1 of the plan's paths is where the app answers now. Take it out of "+plan+", or scan again into a new file with --plan-out, and run check on it before serve reads it\n") {
		t.Errorf("a route at a trap: %v\n%s", err, said)
	}
	// It wrote nothing, and takes no name of a file to write.
	if after, _ := os.ReadFile(plan); !bytes.Equal(before, after) {
		t.Error("the plan was written to")
	}
	if names, _ := os.ReadDir(dir); len(names) != 3 {
		t.Errorf("files beside the plan, the secret and the app: %v", names)
	}
	if said, err = against("--plan-out", filepath.Join(dir, "new.json")); err == nil || said != "" || !strings.Contains(err.Error(), "scan --against writes nothing, so leave out --plan-out") {
		t.Errorf("with --plan-out: %v\n%s", err, said)
	}
	// An empty name is no request for a plain scan, which would write.
	out.Reset()
	if err := run([]string{"scan", "--dir", app, "--against", ""}, &out); err == nil || out.Len() != 0 || !strings.Contains(err.Error(), "was given an empty name") {
		t.Errorf("an empty name: %v\n%s", err, out.String())
	}
	if names, _ := os.ReadDir(dir); len(names) != 3 {
		t.Errorf("files after an empty name: %v", names)
	}

	// What the plan lacks is behind, each kind on a line of its own: a
	// trap by its id alone, an entry by the names a scan may give it.
	var p map[string]any
	if err := json.Unmarshal(before, &p); err != nil {
		t.Fatal(err)
	}
	traps := p["decoys"].([]any)
	p["decoys"] = slices.DeleteFunc(slices.Clone(traps), func(d any) bool { return d.(map[string]any)["id"] == "git-head" })
	entries := p["robots_disallow"]
	p["robots_disallow"] = []string{}
	write := func() {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(plan, raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write()
	app = filepath.Join(dir, "app2")
	if err := os.CopyFS(app, os.DirFS("../../internal/scan/testdata/node-app")); err != nil {
		t.Fatal(err)
	}
	said, err = against()
	if err != nil || !strings.Contains(said, "\nunset    git-head: a scan would set this trap now, and the plan has none\n") ||
		strings.Count(said, "\nunlisted /") != 2 || !strings.Contains(said, ": a scan would name it in robots.txt now, and the plan does not\n") ||
		!strings.Contains(said, "\nbehind: nothing of the plan is in the app's way, and a new scan would hold more (18 traps and 0 robots.txt entries compared with the source)") {
		t.Errorf("a plan without a trap and its entries: %v\n%s", err, said)
	}
	// Entries alone, and the API under another prefix alone, are behind.
	p["decoys"] = traps
	write()
	if said, err = against(); err != nil || strings.Contains(said, "\nunset ") || strings.Count(said, "\nunlisted /") != 2 || !strings.Contains(said, "\nbehind: ") {
		t.Errorf("a plan without its entries: %v\n%s", err, said)
	}
	p["robots_disallow"] = entries
	write()
	server, _ := os.ReadFile(filepath.Join(app, "src/server.js"))
	for _, name := range []string{"orders", "customers", "invoices", "refunds", "payouts", "ledgers", "audits", "exports", "webhooks"} {
		add("../app2/src/server.js", "app.get('/api/v2/"+name+"', list)\n")
	}
	if said, err = against(); err != nil || !strings.Contains(said, " (export): the app's API is under /api/v2 now, and a scan would put it there\n") || !strings.Contains(said, "\nmoved    /api/v1/") || !strings.Contains(said, "\nbehind: ") {
		t.Errorf("the API under another prefix: %v\n%s", err, said)
	}
	if err := os.WriteFile(filepath.Join(app, "src/server.js"), server, 0o644); err != nil {
		t.Fatal(err)
	}
	// A page in a folder robots.txt names is a conflict by itself.
	p["decoys"], p["robots_disallow"] = traps, append(entries.([]any), "/api/v1/orders/")
	write()
	said, err = against()
	if !errors.Is(err, errFindings) || strings.Contains(said, "\ntaken ") || !strings.Contains(said, "\nrobots   /api/v1/orders/: the app has the route /api/v1/orders") ||
		!strings.Contains(said, "\nconflict: 1 of the plan's paths is where the app answers now.") {
		t.Errorf("an entry over the app's pages: %v\n%s", err, said)
	}

	// A file that parses and holds no trap is no plan: status 2, as for
	// one that does not parse.
	for _, none := range []string{`null`, `{}`, `{"decoys":[]}`, `{"robots_disallow":["/x/"]}`} {
		if err := os.WriteFile(plan, []byte(none), 0o600); err != nil {
			t.Fatal(err)
		}
		if said, err = against(); err == nil || said != "" || errors.Is(err, errFindings) || !strings.Contains(err.Error(), plan+" has no traps") {
			t.Errorf("a plan of %s: %v\n%s", none, err, said)
		}
	}
	if err := os.WriteFile(plan, []byte(`{"decoys":[{"id":"x"}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if said, err = against(); err == nil || said != "" || errors.Is(err, errFindings) || !strings.Contains(err.Error(), plan) {
		t.Errorf("a plan that is none: %v\n%s", err, said)
	}
}

// clients lists who is above normal with why, what it costs them and
// until when, says what blocking would have refused where it is not on,
// and releases one.
func TestClientsListsWhyAndReleases(t *testing.T) {
	for _, block := range []bool{false, true} {
		plan, err := guard.ParsePlan([]byte(testPlan))
		if err != nil {
			t.Fatal(err)
		}
		m, err := canary.New(bytes.Repeat([]byte{7}, 32))
		if err != nil {
			t.Fatal(err)
		}
		var alerts bytes.Buffer
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "the app") })
		g := guard.New(app, guard.Config{Plan: plan, Minter: m, Alerts: &alerts, Block: block, TTL: time.Hour})
		ask := func(client, path string, hdr ...string) string {
			r := httptest.NewRequest("GET", path, nil)
			r.RemoteAddr = client + ":4000"
			for i := 0; i+1 < len(hdr); i += 2 {
				r.Header.Set(hdr[i], hdr[i+1])
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			return w.Body.String()
		}
		// One client reads a trap and goes on; another sends its fake secret back and goes on.
		ask("198.51.100.9", "/.env")
		ask("198.51.100.9", "/a")
		env := ask("203.0.113.24", "/.env")
		token := regexp.MustCompile(`KEY=(\w+)`).FindStringSubmatch(env)
		if token == nil {
			t.Fatalf("the trap: %q", env)
		}
		ask("203.0.113.24", "/b")
		ask("203.0.113.24", "/c", "Authorization", "Bearer "+token[1])
		ask("203.0.113.24", "/d")
		ask("203.0.113.24", "/e")

		admin := httptest.NewServer(g.Admin())
		defer admin.Close()
		addr := strings.TrimPrefix(admin.URL, "http://")
		var out bytes.Buffer
		if err := run([]string{"clients", "--admin", addr}, &out); err != nil {
			t.Fatal(err)
		}
		said := out.String()
		id := regexp.MustCompile(`"id":"(\w+)"[^\n]*"signal":"secret_reuse"`).FindStringSubmatch(alerts.String())
		want := []string{
			"client        level      now",
			"198.51.100.9  suspect    served 1 request ", "read the trap env (alert ",
			"sent back a fake secret of its own (alert " + id[1] + ")",
			" UTC, in 1h\n",
			"2 clients above normal, ",
			"Not blocked: 2 requests of 2 clients were passed on while they were suspect. With --block-from suspect those get the not-found answer too.",
		}
		if block {
			want = append(want, "203.0.113.24  confirmed  blocked, 3 requests refused", "2 clients above normal, 1 blocked.")
		} else {
			want = append(want, "203.0.113.24  confirmed  served 4 requests ", "2 clients above normal, 0 blocked.",
				"Not blocked: 3 requests of 1 client were passed on to the app while it was confirmed. With --policy block those get its not-found answer.")
		}
		for _, w := range want {
			if !strings.Contains(said, w) {
				t.Errorf("block %v: lacks %q:\n%s", block, w, said)
			}
		}
		if block && strings.Contains(said, "With --policy block those get") {
			t.Errorf("blocking is on, and it says what blocking would do:\n%s", said)
		}
		// A release, by the address; then it is gone from the list, and a second release says so.
		out.Reset()
		if err := run([]string{"clients", "--admin", addr, "--release", "203.0.113.24"}, &out); err != nil || !strings.Contains(out.String(), "released 203.0.113.24: it is at normal and reaches the app again.") {
			t.Errorf("a release: %v\n%s", err, out.String())
		}
		if ask("203.0.113.24", "/f") != "the app" || !strings.Contains(alerts.String(), `"signal":"released"`) {
			t.Error("the released client does not reach the app, or the log has no line for it")
		}
		out.Reset()
		err = run([]string{"clients", "--admin", addr, "--release", "203.0.113.24"}, &out)
		if !errors.Is(err, errNotAbove) || status(err, io.Discard) != 1 || !strings.Contains(out.String(), "203.0.113.24 was not above normal: nothing to release") {
			t.Errorf("a second release: %v\n%s", err, out.String())
		}
		out.Reset()
		if err := run([]string{"clients", "--admin", addr}, &out); err != nil || strings.Contains(out.String(), "203.0.113.24") || !strings.Contains(out.String(), "1 client above normal") {
			t.Errorf("after the release: %v\n%s", err, out.String())
		}
		// A range names no client, and is not asked for.
		err = run([]string{"clients", "--admin", addr, "--release", "10.0.0.0/8"}, &out)
		if err == nil || status(err, io.Discard) != 2 || !strings.Contains(err.Error(), "--release takes one client, and 10.0.0.0/8 is a range") {
			t.Errorf("a range: %v", err)
		}
	}
	var out bytes.Buffer
	if err := run([]string{"clients", "--admin", "127.0.0.1:1"}, &out); err == nil || status(err, io.Discard) != 2 || !strings.Contains(err.Error(), "no answer from serve's admin listener at 127.0.0.1:1") {
		t.Errorf("no serve: %v", err)
	}
	if err := run([]string{"clients", "--release", "not an address"}, &out); err == nil || !strings.Contains(err.Error(), "--release") {
		t.Errorf("a client that is none: %v", err)
	}
	// What answers is not the admin listener: its 404 is not taken for "not above normal".
	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	addr := strings.TrimPrefix(other.URL, "http://")
	out.Reset()
	err := run([]string{"clients", "--admin", addr, "--release", "203.0.113.24"}, &out)
	if err == nil || errors.Is(err, errNotAbove) || status(err, io.Discard) != 2 || !strings.Contains(err.Error(), "is not serve's admin listener") || out.Len() != 0 {
		t.Errorf("a release asked of another server: %v\n%s", err, out.String())
	}
	if err := run([]string{"clients", "--admin", addr}, &out); err == nil || status(err, io.Discard) != 2 || !strings.Contains(err.Error(), "answered 404") {
		t.Errorf("a list asked of another server: %v", err)
	}
}

// A list of thousands of clients is read whole, and shown by its latest
// 200 unless all are asked for.
func TestClientsReadsALongList(t *testing.T) {
	plan, err := guard.ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard})
	const n = 5000 // more than a MiB of JSON
	for i := range n {
		r := httptest.NewRequest("GET", "/.env", nil)
		r.RemoteAddr = fmt.Sprintf("10.%d.%d.%d:4000", i>>16, i>>8&255, i&255)
		g.ServeHTTP(httptest.NewRecorder(), r)
	}
	admin := httptest.NewServer(g.Admin())
	defer admin.Close()
	addr := strings.TrimPrefix(admin.URL, "http://")
	var out bytes.Buffer
	if err := run([]string{"clients", "--admin", addr}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Count(got, "  suspect  ") != 200 || !strings.Contains(got, "and 4800 more, with earlier signals: --all lists them\n") || !strings.Contains(got, "5000 clients above normal, 0 blocked.") {
		t.Errorf("%d rows:\n%s", strings.Count(got, "  suspect  "), got[max(0, len(got)-400):])
	}
	out.Reset()
	if err := run([]string{"clients", "--admin", addr, "--all"}, &out); err != nil || strings.Count(out.String(), "  suspect  ") != n || strings.Contains(out.String(), " more, with earlier") {
		t.Errorf("--all: %v, %d rows", err, strings.Count(out.String(), "  suspect  "))
	}
}

// When a level ends is told by the clock, with the day where it is not
// today, and in what is left of it.
func TestClientsTellWhenALevelEnds(t *testing.T) {
	now := time.Date(2026, 12, 31, 22, 0, 30, 0, time.UTC)
	for after, want := range map[time.Duration]string{
		20 * time.Second:     "22:00:50 UTC, in under a minute",
		45 * time.Minute:     "22:45:30 UTC, in 45m",
		90 * time.Minute:     "23:30:30 UTC, in 1h 30m",
		3 * time.Hour:        "2027-01-01 01:00:30 UTC, in 3h",
		365 * 24 * time.Hour: "2027-12-31 22:00:30 UTC, in 8760h",
		-3 * time.Hour:       "19:00:30 UTC, now",
		24*time.Hour + 61e9:  "2027-01-01 22:01:31 UTC, in 24h 1m",
	} {
		if got := ends(now.Add(after), now); got != want {
			t.Errorf("%v from now: %q, want %q", after, got, want)
		}
	}
	renewed := because(&guard.Reason{Signal: "trap_hit", Decoy: "env", Alert: "cccccccccccc", Renewal: true})
	if renewed != "renewed when it read the trap env (alert cccccccccccc)" || because(nil) != "-" {
		t.Errorf("%q", renewed)
	}
}

// An IPv6 client is listed and released by its prefix, or by an address in it.
func TestClientsReleasesAnIPv6ClientByItsPrefix(t *testing.T) {
	plan, err := guard.ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard})
	admin := httptest.NewServer(g.Admin())
	defer admin.Close()
	addr := strings.TrimPrefix(admin.URL, "http://")
	for _, by := range []string{"2001:db8:1:2::/64", "2001:db8:1:2::99"} {
		r := httptest.NewRequest("GET", "/.env", nil)
		r.RemoteAddr = "[2001:db8:1:2::7]:4000"
		g.ServeHTTP(httptest.NewRecorder(), r)
		var out bytes.Buffer
		if err := run([]string{"clients", "--admin", addr}, &out); err != nil || !strings.Contains(out.String(), "2001:db8:1:2::/64  suspect") {
			t.Fatalf("%v\n%s", err, out.String())
		}
		out.Reset()
		if err := run([]string{"clients", "--admin", addr, "--release", by}, &out); err != nil || !strings.Contains(out.String(), "released "+by+":") {
			t.Errorf("by %s: %v\n%s", by, err, out.String())
		}
		if len(g.Clients()) != 0 {
			t.Errorf("by %s: still listed", by)
		}
	}
}

// scan --against names a route that an earlier build's plan made up in the
// actuator's mappings and that no trap answers, and calls the plan behind.
func TestAgainstNamesARouteNoTrapAnswers(t *testing.T) {
	dir := t.TempDir()
	plan, spring := filepath.Join(dir, "plan.json"), "../../internal/scan/testdata/spring-app"
	if err := scanCmd([]string{"--dir", spring, "--plan-out", plan, "--secret-out", filepath.Join(dir, "secret")}, io.Discard); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(plan)
	if err != nil {
		t.Fatal(err)
	}
	p, err := scan.Inspect(spring, "")
	if err != nil {
		t.Fatal(err)
	}
	for i, want := range []string{"current: ", "behind: "} {
		made := i == 1
		if made {
			raw = bytes.Replace(raw, []byte(`\"patterns\":[\"/error\"]`), []byte(`\"patterns\":[\"/v1/notes/{id}\"]`), 1)
			if err := os.WriteFile(plan, raw, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		var out strings.Builder
		if err := compare(&out, p, plan, nil); err != nil || !strings.Contains(out.String(), "\n"+want) || strings.Contains(out.String(), "\nmissing  /api/v1/notes: ") != made {
			t.Errorf("made up %v: %v\n%s", made, err, &out)
		}
	}
}
