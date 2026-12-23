package main

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/scan"
)

// What is wrong with scan's command line is said before the source is
// read, and nothing is written.
func TestScanRefusesABadCommandLineFirst(t *testing.T) {
	t.Chdir(t.TempDir())
	for want, args := range map[string][]string{
		"are both to be written to same":                   {"--plan-out", "same", "--secret-out", "./same"},
		"never to standard output":                         {"--secret-out", "-"},
		"give its address alone, https://shop.example,":    {"--public-url", "https://shop.example/app"},
		`"shop.example" is not a URL such as`:              {"--public-url", "shop.example"},
		"--endpoint: the locked endpoint needs a path":     {"--endpoint", "export"},
		"writes nothing, so leave out --plan-out and --se": {"--against", "p", "--secret-out", "s", "--plan-out", "x"},
	} {
		err := run(append([]string{"scan", "--dir", "not-there"}, args...), io.Discard) // a walk would fail in other words
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %q", args, err, want)
		}
	}
	if names, _ := os.ReadDir("."); len(names) > 0 {
		t.Errorf("wrote %v", names)
	}
	if site, err := siteURL("https://shop.example:8443/"); err != nil || site != "https://shop.example:8443" {
		t.Errorf("an address with a slash at its end: %q, %v", site, err)
	}
}

// --plan-out - is the plan alone on standard output, and no file named -.
func TestScanWritesThePlanToStandardOutput(t *testing.T) {
	app, _ := filepath.Abs(nodeApp)
	t.Chdir(t.TempDir())
	var out bytes.Buffer
	if err := run([]string{"scan", "--dir", app, "--plan-out", "-", "--endpoint", "/api/ops/dump"}, &out); err != nil {
		t.Fatal(err)
	}
	plan, err := guard.ParsePlan(out.Bytes())
	if err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	if !slices.ContainsFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Path == "/api/ops/dump" && d.Requires != "" }) {
		t.Error("the locked endpoint is not where --endpoint says")
	}
	names, _ := filepath.Glob("*")
	if !slices.Equal(names, []string{"baitwire-secret"}) {
		t.Errorf("files: %v", names)
	}
	if _, err := guard.LoadSecret("baitwire-secret"); err != nil {
		t.Error(err)
	}
}

// A source read in part gives no plan unless that is asked for: a trap
// could sit on a route past the limit.
func TestScanStopsAtASourceItCannotReadWhole(t *testing.T) {
	defer func(n int) { scan.MaxFiles = n }(scan.MaxFiles)
	scan.MaxFiles = 1
	app, _ := filepath.Abs(nodeApp)
	t.Chdir(t.TempDir())
	err := run([]string{"scan", "--dir", app}, io.Discard)
	if names, _ := os.ReadDir("."); status(err, io.Discard) != 2 || !strings.Contains(err.Error(), "--allow-partial") || len(names) > 0 {
		t.Errorf("got %v, and files %v", err, names)
	}
	if err := initCmd([]string{"--dir", app, "--yes"}, strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), "more files than I read") {
		t.Errorf("init: %v", err)
	}
	var out bytes.Buffer
	if err := run([]string{"scan", "--dir", app, "--allow-partial"}, &out); err != nil || !strings.Contains(out.String(), "the walk stopped at its file limit") {
		t.Errorf("%v\n%s", err, out.String())
	}
	if err := run([]string{"scan", "--dir", app, "--against", "baitwire-plan.json"}, io.Discard); !errors.Is(err, errPartial) {
		t.Errorf("--against gives a verdict on a part: %v", err)
	}
}

// The line that says how far a long walk is: none for a short one or with
// no terminal, and gone at the end.
func TestALongWalkShowsProgress(t *testing.T) {
	for _, c := range []struct {
		ago      time.Duration
		terminal bool
		want     string
	}{
		{time.Minute, true, "\rreading the source: 7 files so far\033[K\r\033[K"},
		{0, true, ""},
		{time.Minute, false, ""},
	} {
		var out strings.Builder
		tick, done := reading(&out, time.Now().Add(-c.ago), c.terminal)
		tick(7)
		tick(8) // too soon after
		if done(); out.String() != c.want {
			t.Errorf("%v: %q, want %q", c, out.String(), c.want)
		}
	}
}

// Run in an empty folder with no one to answer, init says what it needs
// and writes nothing, where it had made a plan of an app it never saw.
func TestInitRefusesAnEmptyFolder(t *testing.T) {
	t.Chdir(t.TempDir())
	for _, c := range []struct {
		args []string
		in   string
	}{{nil, ""}, {nil, "\n\n"}, {[]string{"--yes"}, "never read\n"}} {
		var out strings.Builder
		err := initCmd(c.args, strings.NewReader(c.in), &out)
		if err == nil || !strings.Contains(err.Error(), "--dir") || !strings.Contains(err.Error(), "--no-source") {
			t.Errorf("%v %q: %v\n%s", c.args, c.in, err, out.String())
		}
	}
	if names, _ := os.ReadDir("."); len(names) > 0 {
		t.Errorf("wrote %v", names)
	}
}

// Someone with the URL alone gets the generic traps, named for the site.
func TestInitGoesByTheURLAlone(t *testing.T) {
	for _, flags := range [][]string{nil, {"--no-source", "--public-url", "https://shop.example", "--upstream", closedPort(t), "--behind-proxy", "nginx", "--yes"}} {
		t.Chdir(t.TempDir())
		answers := ""
		if flags == nil {
			answers = strings.Join([]string{"url", "https://shop.example/app", "https://shop.example", "", "", closedPort(t), "skip", "observe", "", "nginx"}, "\n") + "\n"
		}
		var out strings.Builder
		if err := initCmd(flags, strings.NewReader(answers), &out); err != nil {
			t.Fatalf("%v: %v\n%s", flags, err, out.String())
		}
		raw, _ := os.ReadFile("baitwire-plan.json")
		if _, err := guard.ParsePlan(raw); err != nil || !strings.Contains(string(raw), "shop.example") {
			t.Errorf("%v: the plan does not parse or does not name the site: %v", flags, err)
		}
		script, _ := os.ReadFile("baitwire-serve.sh")
		if !strings.Contains(string(script), "--trusted-proxies 127.0.0.1") {
			t.Errorf("%v: behind a proxy each visitor is one client:\n%s", flags, script)
		}
		for _, want := range []string{"address alone", "proxy_pass http://127.0.0.1:8080;", "proxy_set_header X-Forwarded-For $remote_addr;"} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%v: init does not say %q:\n%s", flags, want, out.String())
			}
		}
	}
}

// Each flag answers its question, which is then not asked, and a bad one
// is refused before anything is read.
func TestInitTakesItsAnswersFromFlags(t *testing.T) {
	app, _ := filepath.Abs(nodeApp)
	t.Chdir(t.TempDir())
	var out strings.Builder
	if err := initCmd([]string{"--dir", app, "--stack", "node-fastify", "--public-url", "https://shop.example", "--upstream", closedPort(t),
		"--endpoint", "/api/ops/dump", "--behind-proxy", "caddy", "--yes"}, strings.NewReader(""), &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, not := range []string{"source directory", "Which stack", "Public URL of", "Where the app is running", "Does nginx"} {
		if strings.Contains(out.String(), "? "+not) {
			t.Errorf("init asks %q all the same", not)
		}
	}
	if raw, _ := os.ReadFile("baitwire-plan.json"); !strings.Contains(string(raw), `"/api/ops/dump"`) {
		t.Error("the endpoint is not where --endpoint says")
	}
	if !strings.Contains(out.String(), "a node-fastify app") || !strings.Contains(out.String(), "shop.example {\n        reverse_proxy 127.0.0.1:8080\n    }") {
		t.Errorf("the stack or Caddy's block is missing:\n%s", out.String())
	}

	for want, args := range map[string][]string{
		"give one of them":              {"--dir", app, "--no-source"},
		"takes the generic profile":     {"--no-source", "--stack", "go-http"},
		`no profile "rails"`:            {"--stack", "rails"},
		"--public-url":                  {"--public-url", "https://shop.example/app"},
		"--upstream must be a URL":      {"--upstream", "3000"},
		"--endpoint":                    {"--endpoint", "/x"},
		"--behind-proxy is one of no, ": {"--behind-proxy", "haproxy"},
		"nowhere is not a directory":    {"--dir", "nowhere"},
	} {
		if err := initCmd(args, strings.NewReader(""), io.Discard); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want %q", args, err, want)
		}
	}
}

// A Next.js app goes on with generic without a question, and a monorepo
// named by --dir is answered with the apps in it.
func TestInitKnowsAFrameworkWithoutAProfile(t *testing.T) {
	src := t.TempDir()
	os.MkdirAll(filepath.Join(src, "apps", "web"), 0o755)
	os.WriteFile(filepath.Join(src, "apps", "web", "package.json"), []byte(`{"dependencies":{"next":"16"}}`), 0o644)
	t.Chdir(t.TempDir())
	var out strings.Builder
	if err := initCmd([]string{"--dir", src, "--yes"}, strings.NewReader(""), &out); err == nil || !strings.Contains(err.Error(), "apps/web (Next.js)") {
		t.Errorf("a monorepo: %v", err)
	}
	out.Reset()
	if err := initCmd([]string{"--dir", filepath.Join(src, "apps", "web"), "--yes"}, strings.NewReader(""), &out); err != nil || !strings.Contains(out.String(), "This looks like Next.js") {
		t.Errorf("%v\n%s", err, out.String())
	}
}

// The plan and the secret cannot be one file.
func TestInitAsksAgainForASecretOverThePlan(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	out, err := initWith(t, nodeApp, "", plan, plan, secret, closedPort(t), "skip")
	if err != nil || !strings.Contains(out, "are both to be written to") {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := guard.LoadSecret(secret); err != nil {
		t.Error(err)
	}
}

func TestTheDefaultPortIsTheStacks(t *testing.T) {
	for _, c := range []struct {
		p    scan.Project
		want string
	}{
		{scan.Project{Stack: "python-django"}, "8000"},
		{scan.Project{Stack: "python-flask"}, "5000"},
		{scan.Project{Stack: "java-spring"}, "8080"},
		{scan.Project{Stack: "node-express"}, "3000"},
		{scan.Project{Stack: "generic"}, "3000"},
		{scan.Project{Stack: "python-django", Env: []scan.Var{{Name: "DB_PORT", Example: "5432"}, {Name: "API_PORT", Example: "9001"}}}, "9001"},
		{scan.Project{Stack: "go-http", Env: []scan.Var{{Name: "SERVER_PORT", Example: "9001"}, {Name: "PORT", Example: "9002"}}}, "9002"},
		{scan.Project{Stack: "go-http", Env: []scan.Var{{Name: "PORT", Example: "auto"}}}, "8080"},
	} {
		if got := port(&c.p); got != c.want {
			t.Errorf("%+v: %s, want %s", c.p, got, c.want)
		}
	}
}

// A proxy on this machine connects to one of its own addresses from that
// same address, and to the loopback ones from theirs.
func TestTheProxyOnThisMachineIsTrusted(t *testing.T) {
	for listen, want := range map[string]string{
		"127.0.0.1:8080": "127.0.0.1", "127.0.0.2:8080": "127.0.0.1", "[::1]:8080": "::1", "localhost:8080": "127.0.0.1",
		":8080": "127.0.0.1", "0.0.0.0:8080": "127.0.0.1", "[::]:8080": "127.0.0.1",
		"10.0.0.5:8080": "10.0.0.5", "[2001:db8::5]:8080": "2001:db8::5", "[::ffff:10.0.0.5]:8080": "10.0.0.5",
	} {
		got, err := proxyFrom(listen)
		if err != nil || got != want {
			t.Errorf("%s: %q, %v, want %q", listen, got, err, want)
		}
		if _, err := prefixes(got); err != nil {
			t.Errorf("%s: serve does not take %q: %v", listen, got, err)
		}
	}
	if got, err := proxyFrom("no-such-host.invalid:8080"); err == nil {
		t.Errorf("a name with no address: %q", got)
	}

	for _, c := range []struct{ listen, proxy, trusted, block string }{
		{"10.0.0.5:8080", "nginx", " --trusted-proxies 10.0.0.5", "proxy_pass http://10.0.0.5:8080;"},
		{"[2001:db8::5]:8080", "caddy", " --trusted-proxies 2001:db8::5", "reverse_proxy [2001:db8::5]:8080"},
		{"0.0.0.0:8080", "nginx", " --trusted-proxies 127.0.0.1", "have the proxy use 127.0.0.1"},
		{"10.0.0.5:8080", "no", "", ""},
	} {
		dir := t.TempDir()
		out, err := initWith(t, nodeApp, "", filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret"), closedPort(t), "skip", "observe", "no-such-host.invalid:8080", c.listen, c.proxy)
		if err != nil {
			t.Fatalf("%v: %v\n%s", c, err, out)
		}
		script, _ := os.ReadFile(filepath.Join(dir, "baitwire-serve.sh"))
		if !strings.Contains(string(script), c.trusted) || c.trusted == "" && strings.Contains(string(script), "--trusted-proxies") {
			t.Errorf("%v: the script:\n%s", c, script)
		}
		if !strings.Contains(out, c.block) || !strings.Contains(out, `the name "no-such-host.invalid" has no address`) {
			t.Errorf("%v: init does not say what the proxy needs, or takes a name with no address:\n%s", c, out)
		}
	}
}

func TestCheckRefusesStrictWithAllowUnjudged(t *testing.T) {
	if err := run([]string{"check", "--plan", "p", "--upstream", "http://127.0.0.1:1", "--strict", "--allow-unjudged"}, io.Discard); err == nil || errors.Is(err, errUnjudged) || !strings.Contains(err.Error(), "opposite") {
		t.Errorf("got %v", err)
	}
}
