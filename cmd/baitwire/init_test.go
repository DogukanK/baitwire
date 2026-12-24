package main

import (
	"bufio"
	"bytes"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

const nodeApp = "../../internal/scan/testdata/node-app"

// initWith runs init on answers, one a line, and returns what it wrote.
// What a test reads is always the plain output: a buffer is no terminal.
func initWith(t *testing.T, answers ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	err := initCmd(nil, strings.NewReader(strings.Join(answers, "\n")+"\n"), &out)
	if strings.Contains(out.String(), "\033") {
		t.Errorf("output that is not a terminal's holds an escape code:\n%s", out.String())
	}
	return out.String(), err
}

// closedPort is the URL of a loopback port nothing listens on.
func closedPort(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return "http://" + l.Addr().String()
}

// appThat serves "app" at / and its plain 404 elsewhere, and own on the
// paths named.
func appThat(t *testing.T, own ...string) string {
	t.Helper()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/":
			io.WriteString(w, "app")
		case strings.Contains(" "+strings.Join(own, " ")+" ", " "+r.URL.Path+" "):
			io.WriteString(w, "the app's own page")
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(up.Close)
	return up.URL
}

// A plan that is already there is met at the question that names it, with
// three ways on, and none of them loses the old plan.
func TestInitAsksWhatToDoWithAPlanThatIsThere(t *testing.T) {
	down := closedPort(t)
	for _, c := range []struct {
		choice  []string
		written string // the plan the serve script names
		old     string // where the plan that was there is afterwards
	}{
		{[]string{"use"}, "plan.json", "plan.json"},
		{[]string{"name", ""}, "plan-2.json", "plan.json"},
		{[]string{"n", "other.json"}, "other.json", "plan.json"},
		{[]string{"replace"}, "plan.json", "plan.json.old"},
		{[]string{"what", "r"}, "plan.json", "plan.json.old"}, // an answer that is none of them asks again
	} {
		dir := t.TempDir()
		plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
		if err := run([]string{"scan", "--dir", nodeApp, "--plan-out", plan, "--secret-out", secret}, io.Discard); err != nil {
			t.Fatal(err)
		}
		was, _ := os.ReadFile(plan)
		key, _ := os.ReadFile(secret)

		answers := append([]string{nodeApp, "", plan}, c.choice...)
		if c.choice[len(c.choice)-1] == "other.json" {
			answers[len(answers)-1] = filepath.Join(dir, "other.json")
		}
		out, err := initWith(t, append(answers, secret, down, "skip", "observe", "")...)
		if err != nil {
			t.Fatalf("%v: %v\n%s", c.choice, err, out)
		}
		if !strings.Contains(out, "plan.json is already there") || strings.Contains(out, "--plan-out") {
			t.Errorf("%v: the plan that is there is not met in init's own words:\n%s", c.choice, out)
		}
		if at := strings.Index(out, "The old plan is now"); at >= 0 && at < strings.Index(out, "Write the deployment secret to") {
			t.Errorf("%v: the old plan is moved before the last question about it:\n%s", c.choice, out)
		}
		if now, err := os.ReadFile(filepath.Join(dir, c.old)); err != nil || !bytes.Equal(now, was) {
			t.Errorf("%v: the old plan is not whole at %s: %v", c.choice, c.old, err)
		}
		if now, _ := os.ReadFile(secret); !bytes.Equal(now, key) {
			t.Errorf("%v: the secret changed, so fake secrets handed out are lost", c.choice)
		}
		if !strings.Contains(out, "Kept the secret") {
			t.Errorf("%v: init does not say the secret was kept:\n%s", c.choice, out)
		}
		script, _ := os.ReadFile(filepath.Join(dir, "baitwire-serve.sh"))
		if want := "--plan " + filepath.Join(dir, c.written) + " "; !strings.Contains(string(script), want) {
			t.Errorf("%v: the serve script lacks %q:\n%s", c.choice, want, script)
		}
		raw, err := os.ReadFile(filepath.Join(dir, c.written))
		if err != nil {
			t.Fatalf("%v: %v", c.choice, err)
		}
		if _, err := guard.ParsePlan(raw); err != nil {
			t.Errorf("%v: the plan in use does not parse: %v", c.choice, err)
		}
	}
}

// The old plan does not go where the new secret is to be written.
func TestInitKeepsTheOldPlanOffTheSecret(t *testing.T) {
	dir := t.TempDir()
	plan := filepath.Join(dir, "plan.json")
	if err := run([]string{"scan", "--dir", nodeApp, "--plan-out", plan, "--secret-out", filepath.Join(dir, "secret")}, io.Discard); err != nil {
		t.Fatal(err)
	}
	was, _ := os.ReadFile(plan)
	if out, err := initWith(t, nodeApp, "", plan, "replace", plan+".old", closedPort(t), "skip", "observe", ""); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := guard.LoadSecret(plan + ".old"); err != nil {
		t.Error(err)
	}
	if now, err := os.ReadFile(plan + ".old.old"); err != nil || !bytes.Equal(now, was) {
		t.Errorf("the old plan is not whole: %v", err)
	}
}

// What init says of the backup and of the traps at a user's name is of the
// plan taken: one made before the app had such a route has neither moved.
func TestInitsNotesAreOfThePlanTaken(t *testing.T) {
	down := closedPort(t)
	for choice, want := range map[string]map[string]bool{
		"use":     {"starts with a dot": false, "the name of a trap (/backup/, /console)": true},
		"replace": {"starts with a dot": true, "the name of a trap": false},
	} {
		dir := t.TempDir()
		src, plan := filepath.Join(dir, "app"), filepath.Join(dir, "plan.json")
		if err := os.Mkdir(src, 0o700); err != nil {
			t.Fatal(err)
		}
		for name, body := range map[string]string{
			filepath.Join(src, "package.json"): `{"dependencies":{"express":"^5"}}`,
			filepath.Join(src, "app.js"):       "app.get('/:username', show)\n",
			plan:                               `{"decoys":[{"id":"backup-index-slash","path":"/backup/","content_type":"text/html","body":"x"},{"id":"own","path":"/console","content_type":"text/plain","body":"x"}]}`,
		} {
			if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		out, err := initWith(t, src, "", plan, choice, filepath.Join(dir, "secret"), down, "skip", "observe", "")
		if err != nil {
			t.Fatalf("%s: %v\n%s", choice, err, out)
		}
		for says, is := range want {
			if strings.Contains(strings.Join(strings.Fields(out), " "), says) != is {
				t.Errorf("%s: %q, want %v:\n%s", choice, says, is, out)
			}
		}
	}
}

// A plan taken as it is, with its secret gone, gets a new one of the mode
// serve asks for.
func TestInitMakesASecretForAPlanThatLostIts(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	if err := run([]string{"scan", "--dir", nodeApp, "--plan-out", plan, "--secret-out", secret}, io.Discard); err != nil {
		t.Fatal(err)
	}
	os.Remove(secret)
	if out, err := initWith(t, nodeApp, "", plan, "use", secret, closedPort(t), "skip"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if _, err := guard.LoadSecret(secret); err != nil {
		t.Errorf("the new secret is not one serve takes: %v", err)
	}
}

// Run from a folder that holds the app in a folder of its own, init finds
// it and offers it, instead of scanning the folder its own files are in.
func TestInitOffersTheAppBelowWhereItRuns(t *testing.T) {
	root := t.TempDir()
	if err := os.Mkdir(filepath.Join(root, "shop"), 0o755); err != nil {
		t.Fatal(err)
	}
	down := closedPort(t)
	_, port, _ := net.SplitHostPort(strings.TrimPrefix(down, "http://"))
	for name, body := range map[string]string{
		"shop/package.json": `{"dependencies":{"express":"^4"}}`,
		"shop/.env.example": "PORT=" + port + "\nSESSION_SECRET=\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(root)
	var out strings.Builder
	if err := initCmd(nil, strings.NewReader(""), &out); err != nil { // no answers at all: every default
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{
		"below it: shop (node-express)", "Your app's source directory [shop]", "Read it as a node-express app",
		"[" + down + "]", // the port the app's own settings name
		"Nothing answers at " + down + " (connection refused)", "Not checked.",
		"a trap answers only while the app beside", "Start baitwire now, in the foreground? [y/N]",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("with no answers, init does not say %q:\n%s", want, out.String())
		}
	}
	script, err := os.ReadFile("baitwire-serve.sh")
	if err != nil {
		t.Fatal(err)
	}
	if want := "--listen 127.0.0.1:8080 --upstream " + down + " --plan baitwire-plan.json"; !strings.Contains(string(script), want) {
		t.Errorf("the defaults are not %q:\n%s", want, script)
	}
	if strings.Contains(string(script), "--policy") || strings.Contains(string(script), "--admin") {
		t.Errorf("with no answer, init chose to block, or to run a listener with no password:\n%s", script)
	}
	if !strings.Contains(out.String(), "has no password") || !strings.Contains(out.String(), "restart serve, which clears them all") {
		t.Errorf("init does not say what the admin listener is, or how to do without it:\n%s", out.String())
	}
}

// A project init cannot place gets a short account and a way on, not the
// list of everything scan knows.
func TestInitIsBriefAboutAStackItCannotRead(t *testing.T) {
	src, dir := t.TempDir(), t.TempDir()
	out, err := initWith(t, filepath.Join(src, "none"), src, "rails", "list", "",
		"not a url", "", filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret"), closedPort(t), "skip")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	for _, want := range []string{"is not a directory", "could not read the project's stack", `no profile "rails"`, "\n    python-flask\n", "Read it as a generic app", `"not a url" is not a URL`} {
		if !strings.Contains(out, want) {
			t.Errorf("init does not say %q:\n%s", want, out)
		}
	}
	for _, long := range []string{"no profile fits", "scan knows", "Pipfile"} {
		if strings.Contains(out, long) {
			t.Errorf("init repeats scan's long account (%q):\n%s", long, out)
		}
	}
}

// An app that is not up is noticed before the check is offered; Enter
// tries again, another URL is taken, and then each trap has its line.
func TestInitWaitsForTheAppAndShowsEachTrap(t *testing.T) {
	dir := t.TempDir()
	down, up := closedPort(t), appThat(t)
	out, err := initWith(t, nodeApp, "", filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret"),
		down, "", "nonsense", up, "y", "observe", ":8080")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if n := strings.Count(out, "Nothing answers at "+down); n != 3 {
		t.Errorf("init looked for the app %d times, want 3 (the URL, Enter, and after an answer that is no URL):\n%s", n, out)
	}
	if strings.Contains(out, "could not finish") || !strings.Contains(out, "Check the plan against it now?") {
		t.Errorf("the check did not wait for the app:\n%s", out)
	}
	raw, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range plan.Decoys {
		if !lineHas(out, d.Path, "free") {
			t.Errorf("no line says %s is free:\n%s", d.Path, out)
		}
	}
	for _, r := range plan.RobotsDisallow {
		if !lineHas(out, "robots.txt: "+r, "free") {
			t.Errorf("no line says the robots.txt entry %s is free:\n%s", r, out)
		}
	}
	if !strings.Contains(out, "paths are free") || !strings.Contains(out, "every network interface") {
		t.Errorf("init does not sum up the check, or does not say what :8080 means:\n%s", out)
	}
	if !strings.Contains(out, "Watch it? [y/N]: \n  Skipped.") || strings.Contains(out, "GET /robots.txt") {
		t.Errorf("with no one to answer, the rehearsal is not left out:\n%s", out)
	}
	script, _ := os.ReadFile(filepath.Join(dir, "baitwire-serve.sh"))
	if !strings.Contains(string(script), "--upstream "+up+" ") {
		t.Errorf("the serve script does not name the URL given second:\n%s", script)
	}
}

// lineHas tells whether a line of out starts, after its indent, with the
// first word and holds the second.
func lineHas(out, start, word string) bool {
	for _, l := range strings.Split(out, "\n") {
		if rest, ok := strings.CutPrefix(strings.TrimSpace(l), start+" "); ok && strings.Contains(rest, word) {
			return true
		}
	}
	return false
}

// A trap on a page of the app's own is named on its line, and without a
// yes init goes no further.
func TestInitStopsAtATrapOnTheAppsOwnPage(t *testing.T) {
	up := appThat(t, "/.env")
	for _, c := range []struct {
		answer []string
		want   error
	}{{nil, errFindings}, {[]string{"n"}, errFindings}, {[]string{"y"}, nil}} {
		dir := t.TempDir()
		answers := append([]string{nodeApp, "", filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret"), up, "y"}, c.answer...)
		out, err := initWith(t, answers...)
		if !errors.Is(err, c.want) || err != nil && c.want == nil {
			t.Fatalf("answer %v: %v, want %v\n%s", c.answer, err, c.want, out)
		}
		if !lineHas(out, "/.env", "CLASH: the app answers it itself") || !lineHas(out, "/.git/HEAD", "free") {
			t.Errorf("the lines do not tell the trap that clashes from one that is free:\n%s", out)
		}
		if !strings.Contains(out, "1 of ") || strings.Contains(out, "paths are free") {
			t.Errorf("the clash is not counted:\n%s", out)
		}
		if _, serr := os.Stat(filepath.Join(dir, "baitwire-serve.sh")); (serr == nil) != (c.want == nil) {
			t.Errorf("answer %v: a serve script is there: %v", c.answer, serr == nil)
		}
	}
}

// The rehearsal shows one client go from normal to suspect to confirmed
// on a proxy of its own, and leaves no alert behind.
func TestInitRehearsalFiresATrapAndLeavesNoAlert(t *testing.T) {
	app, _ := filepath.Abs(nodeApp)
	for _, policy := range []string{"observe", "block"} {
		t.Chdir(t.TempDir()) // where a serve script's alerts.jsonl would be
		out, err := initWith(t, app, "", "plan.json", "secret", appThat(t), "n", policy, "", "", "", "", "y", "n")
		if err != nil {
			t.Fatalf("%s: %v\n%s", policy, err, out)
		}
		for _, want := range []string{
			"1. GET /\n", "200 from your app", "GET /robots.txt", "GET /.env\n", "In it: ",
			"alert: trap_hit, trap env", "level: normal -> suspect",
			"Authorization: Bearer ", "alert: secret_reuse", "level: suspect -> confirmed",
			"nothing was written to", "baitwire clients --release ADDRESS.",
		} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: the rehearsal does not show %q:\n%s", policy, want, out)
			}
		}
		if cut := strings.Contains(out, "404: the app's not-found page"); cut != (policy == "block") {
			t.Errorf("%s: the client that confirmed is cut off: %v\n%s", policy, cut, out)
		}
		names, _ := filepath.Glob("*")
		for _, n := range names {
			if n != "plan.json" && n != "secret" && n != "baitwire-serve.sh" {
				t.Errorf("%s: the rehearsal left %s behind", policy, n)
			}
		}
	}
}

// With the app down a trap would answer with the app's error, as serve has
// it, so the rehearsal is not offered, and init says why.
func TestInitOffersNoRehearsalWithoutTheApp(t *testing.T) {
	dir := t.TempDir()
	out, err := initWith(t, nodeApp, "", filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret"), closedPort(t), "skip", "observe", "", "", "n")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if strings.Contains(out, "Watch it?") || strings.Contains(out, "GET /") || !strings.Contains(out, "a trap answers only while the app beside") {
		t.Errorf("the rehearsal is offered with no app, or init does not say why not:\n%s", out)
	}
}

// The value the rehearsal sends back is the one the trap handed out, read
// from where the plan's placeholder stands.
func TestFakeSecretIsReadWhereThePlaceholderStands(t *testing.T) {
	for _, c := range []struct{ body, answer, lead, value string }{
		{"# app\nPORT=3000\nJWT_SECRET={{hex JWT_SECRET}}\n", "# app\nPORT=3000\nJWT_SECRET=8351ba1ba2ca340e4a0ac44907a72080\n", "JWT_SECRET=", "8351ba1ba2ca340e4a0ac44907a72080"},
		{"{\n  \"apiKey\": \"{{hex API_KEY}}\",\n}", "{\n  \"apiKey\": \"0065b968f03df891df11f4464e0a0718\",\n}", `"apiKey": "`, "0065b968f03df891df11f4464e0a0718"},
		{"{{hex A}}\nurl=postgres://app:{{hex DB}}@db/app\n", "be03268d4e9a0c922680567f60548c76\nurl=postgres://app:69204073afe094841f2b74c543bbf74c@db/app\n", "url=postgres://app:", "69204073afe094841f2b74c543bbf74c"},
		{"KEY={{hex KEY}}\n", "the app's own page", "", ""},
		{"no placeholder", "no placeholder", "", ""},
	} {
		if lead, value := fakeSecret(guard.Decoy{Body: c.body}, c.answer); lead != c.lead || value != c.value {
			t.Errorf("%q: read %q %q, want %q %q", c.body, lead, value, c.lead, c.value)
		}
	}
}

// Colour and the banner go to a terminal that takes them and nowhere else,
// and the plain account says everything the dressed one does.
func TestOnlyATerminalIsDecorated(t *testing.T) {
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	for name, v := range map[string]any{"a buffer": &strings.Builder{}, "a pipe": w, "/dev/null": null} {
		if terminal(v) {
			t.Errorf("%s is taken for a terminal", name)
		}
	}
	t.Setenv("TERM", "xterm")
	t.Setenv("NO_COLOR", "")
	t.Setenv("CI", "")
	if plainAsked() || decorated(w) {
		t.Error("a terminal's environment asks for plain output, or a pipe is decorated")
	}
	for _, e := range [][2]string{{"NO_COLOR", "1"}, {"CI", "true"}, {"TERM", "dumb"}, {"TERM", ""}} {
		t.Setenv(e[0], e[1])
		if !plainAsked() {
			t.Errorf("%s=%q does not ask for plain output", e[0], e[1])
		}
		t.Setenv("TERM", "xterm")
		t.Setenv("NO_COLOR", "")
		t.Setenv("CI", "")
	}

	var plain, dressed strings.Builder
	for _, tm := range []*term{{w: &plain}, {w: &dressed, fancy: true}} {
		tm.banner()
		tm.step(2, "The trap plan")
		tm.done("Wrote %s.", "plan.json")
		tm.warn("Nothing answers.")
		tm.say("  level: %s %s %s", tm.paint(green, "normal"), tm.arrow(), tm.paint(yellow, "suspect"))
		tm.wait("asking the app", func() error { return nil })
	}
	if strings.ContainsAny(plain.String(), "\033\r") || strings.Contains(plain.String(), "┌") {
		t.Errorf("the plain output is decorated:\n%q", plain.String())
	}
	if !strings.Contains(dressed.String(), "\033[") || !strings.Contains(dressed.String(), "│ .env │") {
		t.Errorf("the terminal's output has no colour or no banner:\n%q", dressed.String())
	}
	for _, want := range []string{"[2/6] The trap plan", "Wrote plan.json.", "Nothing answers.", "level: normal -> suspect", "asking the app"} {
		if !strings.Contains(plain.String(), want) {
			t.Errorf("the plain output lacks %q:\n%s", want, plain.String())
		}
	}
}

// A yes to the last question hands the choices to serve itself, which a
// port that is taken shows without a proxy left running; the script is
// written either way.
func TestInitStartsServeWithTheChoicesMade(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	taken, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer taken.Close()
	app, _ := filepath.Abs(nodeApp)
	dir := t.TempDir()
	t.Chdir(dir) // serve opens its logs, named as the script names them, before it listens
	out, err := initWith(t, app, "", filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret"), appThat(t), "n", "observe", taken.Addr().String(), "", "y", "", "n", "y")
	if err == nil || !strings.Contains(err.Error(), "address already in use") {
		t.Fatalf("serve was not started on the address given: %v\n%s", err, out)
	}
	if script, _ := os.ReadFile(filepath.Join(dir, "baitwire-serve.sh")); !strings.Contains(string(script), "--admin 127.0.0.1:9091") || !strings.Contains(out, "baitwire clients --release ADDRESS") {
		t.Errorf("a yes to the admin listener is not in the script and the summary:\n%s\n%s", script, out)
	}
	if !strings.Contains(out, "Starting. Ctrl-C stops it.") {
		t.Errorf("init does not say how to stop what it starts:\n%s", out)
	}
	if _, err := os.Stat(filepath.Join(dir, "baitwire-serve.sh")); err != nil {
		t.Errorf("the serve script is not written when init starts the proxy itself: %v", err)
	}
}

// Ctrl-D at a keyboard stops init where it is: the defaults a dry pipe
// takes are not taken for someone who left.
func TestInitStopsWhenAKeyboardsInputEnds(t *testing.T) {
	app, _ := filepath.Abs(nodeApp)
	t.Chdir(t.TempDir())
	var out strings.Builder
	err := guide(&term{w: &out, in: bufio.NewScanner(strings.NewReader(app + "\n\n")), live: true}, answers{})
	if err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Fatalf("init went on past the end of a keyboard's input: %v\n%s", err, out.String())
	}
	if names, _ := filepath.Glob("*"); len(names) > 0 {
		t.Errorf("init wrote %v for someone who left at the plan's question", names)
	}
}

// rehearse is the rehearsal alone, for a plan that is there: the trap
// fires, the fake secret comes back, the client is confirmed, and nothing
// is left behind. Without the app it says why it cannot run.
func TestRehearseShowsATrapFireForAPlanThatIsThere(t *testing.T) {
	app, _ := filepath.Abs(nodeApp)
	t.Chdir(t.TempDir())
	if err := run([]string{"scan", "--dir", app}, io.Discard); err != nil {
		t.Fatal(err)
	}
	for _, policy := range []string{"observe", "block"} {
		var out strings.Builder
		if err := run([]string{"rehearse", "--upstream", appThat(t), "--policy", policy}, &out); err != nil {
			t.Fatalf("%s: %v\n%s", policy, err, out.String())
		}
		for _, want := range []string{
			"Watch a trap fire", "1. GET /\n", "GET /.env\n", "alert: trap_hit, trap env", "level: normal -> suspect",
			"alert: secret_reuse", "level: suspect -> confirmed", "nothing was written to",
		} {
			if !strings.Contains(out.String(), want) {
				t.Errorf("%s: the rehearsal does not show %q:\n%s", policy, want, out.String())
			}
		}
		if cut := strings.Contains(out.String(), "404: the app's not-found page"); cut != (policy == "block") {
			t.Errorf("%s: the client that confirmed is cut off: %v\n%s", policy, cut, out.String())
		}
	}
	names, _ := filepath.Glob("*")
	if slices.Sort(names); !slices.Equal(names, []string{"baitwire-plan.json", "baitwire-secret"}) {
		t.Errorf("the rehearsal left something behind: %v", names)
	}

	for want, args := range map[string][]string{
		"a trap answers only while the app beside it does": {"rehearse", "--upstream", closedPort(t)},
		"--policy is observe or block":                     {"rehearse", "--upstream", "http://127.0.0.1:1", "--policy", "tarpit"},
		"the plan that scan or init wrote":                 {"rehearse", "--upstream", "http://127.0.0.1:1", "--plan", "none.json"},
		"--upstream":                                       {"rehearse"},
	} {
		if err := run(args, io.Discard); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%v: got %v, want an error that says %q", args, err, want)
		}
	}
}

// An app that answers only under its own host and over HTTPS, as Django
// behind ALLOWED_HOSTS and Rails with force_ssl do, is asked under the
// public URL in the rehearsal too: the attacker's own requests, not only
// the ones the copy learns the app with.
// demo needs nothing but the binary: it runs a sample app and the proxy in
// front of it, plays the attacker, reports on it from the logs the proxy
// wrote, and leaves no file behind.
func TestDemoShowsAnAttackAndItsReportAndLeavesNothing(t *testing.T) {
	for _, c := range []struct {
		args []string
		last string
	}{
		{nil, "200: with observe, the client is not cut off."},
		{[]string{"--policy", "block"}, "404: the app's not-found page. The client is cut off, with no sign of why."},
	} {
		tmp := t.TempDir()
		t.Setenv("TMPDIR", tmp)
		var out bytes.Buffer
		if err := run(append([]string{"demo"}, c.args...), &out); err != nil {
			t.Fatalf("demo %v: %v\n%s", c.args, err, out.String())
		}
		got := out.String()
		for _, want := range []string{
			"in front of the sample app at 127.0.0.1:",
			"1. GET /\n     200 from the sample app.",
			"2. GET /robots.txt\n     200, with ",
			" at the traps. Reading it is no offence.",
			"3. GET /.env\n",
			"alert: trap_hit, trap env\n     level: normal -> suspect",
			c.last,
			"alert: secret_reuse\n     level: suspect -> confirmed",
			"  alerts.jsonl: 2 alerts,", // the report, from the logs the proxy wrote
			"  127.0.0.1  confirmed",
			"read the trap /.env",
			"sent back a fake secret made for it alone,",
			"What the app answered it, traps left out (4 requests in all, 1 of them for traps",
			"baitwire report --html FILE writes",
			"run baitwire init in an empty folder.",
		} {
			if !strings.Contains(got, want) {
				t.Errorf("demo %v does not say %q:\n%s", c.args, want, got)
			}
		}
		if strings.Contains(got, tmp) {
			t.Errorf("demo %v names the folder it removed:\n%s", c.args, got)
		}
		if strings.Contains(got, "release") { // report's advice is for a proxy that still runs
			t.Errorf("demo %v says how to release a client from a proxy that is gone:\n%s", c.args, got)
		}
		if left, err := os.ReadDir(tmp); err != nil || len(left) != 0 {
			t.Errorf("demo %v left %v behind (%v)", c.args, left, err)
		}
	}
	if err := run([]string{"demo", "--policy", "drop"}, io.Discard); err == nil || !strings.Contains(err.Error(), "observe or block") {
		t.Errorf("demo --policy drop: %v", err)
	}
}

func TestRehearseAsksAsThePublicURL(t *testing.T) {
	var (
		mu        sync.Mutex
		strangers []string
	)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Host != "shop.example":
			strangers = append(strangers, r.Method+" "+r.URL.Path+" Host="+r.Host)
			http.Error(w, "Bad Request (400)", http.StatusBadRequest)
		case r.Header.Get("X-Forwarded-Proto") != "https":
			strangers = append(strangers, r.Method+" "+r.URL.Path+" over "+r.Header.Get("X-Forwarded-Proto"))
			http.Redirect(w, r, "https://shop.example"+r.URL.Path, http.StatusMovedPermanently)
		case r.URL.Path == "/":
			io.WriteString(w, "app")
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	app, _ := filepath.Abs(nodeApp)
	t.Chdir(t.TempDir())
	if err := run([]string{"scan", "--dir", app, "--public-url", "https://shop.example"}, io.Discard); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	if err := run([]string{"rehearse", "--upstream", up.URL, "--public-url", "https://shop.example"}, &out); err != nil {
		t.Fatalf("%v\n%s", err, out.String())
	}
	for _, want := range []string{"200 from your app", "alert: trap_hit, trap env", "level: suspect -> confirmed"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the rehearsal does not show %q:\n%s", want, out.String())
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if len(strangers) > 0 {
		t.Errorf("the app was asked as a stranger: %v", strangers)
	}
}

// The serve script may hold what its owner added by hand. Run again, init
// keeps it under another name and says so; it leaves an unchanged one
// alone, and moves a link aside instead of writing through it.
func TestInitKeepsAServeScriptThatIsThere(t *testing.T) {
	dir := t.TempDir()
	plan, secret, script := filepath.Join(dir, "baitwire-plan.json"), filepath.Join(dir, "baitwire-secret"), filepath.Join(dir, "baitwire-serve.sh")
	down := closedPort(t)
	first, err := initWith(t, nodeApp, "", plan, secret, down, "skip")
	if err != nil {
		t.Fatalf("%v\n%s", err, first)
	}
	written, _ := os.ReadFile(script)

	// Unchanged: nothing to keep.
	if out, err := initWith(t, nodeApp, "", plan, "use", secret, down, "skip"); err != nil || strings.Contains(out, "that was there is kept as") {
		t.Fatalf("an unchanged script was set aside: %v\n%s", err, out)
	}
	if names, _ := filepath.Glob(script + "*"); len(names) != 1 {
		t.Fatalf("an unchanged script was copied: %v", names)
	}

	// Edited by hand: kept, and said.
	mine := []byte(strings.TrimSpace(string(written)) + " --webhook @hook --trusted-proxies 10.0.0.1\n")
	if err := os.WriteFile(script, mine, 0o755); err != nil {
		t.Fatal(err)
	}
	out, err := initWith(t, nodeApp, "", plan, "use", secret, down, "skip")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if kept, _ := os.ReadFile(script + ".old"); !bytes.Equal(kept, mine) || !strings.Contains(out, "the baitwire-serve.sh that was there is kept as "+script+".old") {
		t.Errorf("the edited script is not kept, or not said to be:\n%s", out)
	}
	if now, _ := os.ReadFile(script); !bytes.Equal(now, written) {
		t.Errorf("the script is not the one init writes: %s", now)
	}

	// A link: moved aside, and what it points at is left as it was.
	target := filepath.Join(dir, "elsewhere")
	if err := os.WriteFile(target, []byte("not a script\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	os.Remove(script)
	if err := os.Symlink(target, script); err != nil {
		t.Fatal(err)
	}
	if out, err := initWith(t, nodeApp, "", plan, "use", secret, down, "skip"); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if got, _ := os.ReadFile(target); string(got) != "not a script\n" {
		t.Errorf("init wrote through the link: %q", got)
	}
	if fi, err := os.Lstat(script); err != nil || !fi.Mode().IsRegular() {
		t.Errorf("the script is not a file of its own: %v", err)
	}
	if fi, err := os.Lstat(script + ".old-2"); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("the link is not kept as the second old one: %v", err)
	}
}

// init asks where alerts go, tries the address, and keeps it in a file of
// its own that serve reads: the script holds the file's name, not the
// address, which lets whoever has it post there.
func TestInitAsksWhereAlertsGo(t *testing.T) {
	got := make(chan string, 4)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
	}))
	defer hook.Close()
	dir := t.TempDir()
	addr := hook.URL + "/services/SECRETTOKEN"
	out, err := initWith(t, nodeApp, "", filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret"), closedPort(t), "skip", "observe", "", "", "n",
		"hooks.example/no-scheme", addr, "slack", "y", "")
	if err != nil {
		t.Fatal(err, out)
	}
	select {
	case m := <-got:
		if m != `{"text":"baitwire is set up: its alerts arrive here."}` {
			t.Errorf("the first message: %s", m)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no first message arrived")
	}
	file := filepath.Join(dir, "baitwire-webhook")
	if b, err := os.ReadFile(file); err != nil || string(b) != addr+"\n" {
		t.Errorf("the address file: %q, %v", b, err)
	}
	if fi, err := os.Stat(file); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the address file is not private: %v, %v", fi.Mode(), err)
	}
	script, _ := os.ReadFile(filepath.Join(dir, "baitwire-serve.sh"))
	if want := " --webhook @" + file + " --webhook-format slack --webhook-level confirmed --webhook-digest 24h"; !strings.Contains(string(script), want) || strings.Contains(string(script), "SECRETTOKEN") {
		t.Errorf("the script lacks %q or holds the address:\n%s", want, script)
	}
	for _, want := range []string{"That will not work: the webhook must be a URL.", "Sent as slack", file} {
		if !strings.Contains(out, want) {
			t.Errorf("init does not say %q:\n%s", want, out)
		}
	}

	// Run again: Enter keeps the address that is there, and "all" sends every alert.
	out, err = initWith(t, nodeApp, "", filepath.Join(dir, "plan.json"), "use", filepath.Join(dir, "secret"), closedPort(t), "skip", "observe", "", "", "n",
		"", "slack", "n", "all")
	if err != nil {
		t.Fatal(err, out)
	}
	script, _ = os.ReadFile(filepath.Join(dir, "baitwire-serve.sh"))
	if !strings.Contains(string(script), " --webhook @"+file+" --webhook-format slack") || strings.Contains(string(script), "--webhook-level") {
		t.Errorf("the script of the second run:\n%s", script)
	}

	// With no one to answer, the address from before is kept and nothing is
	// sent: init without a keyboard starts nothing, and that holds for a
	// message too.
	for len(got) > 0 {
		<-got
	}
	if out, err = initWith(t, nodeApp, "", filepath.Join(dir, "plan.json"), "use", filepath.Join(dir, "secret"), closedPort(t), "skip"); err != nil {
		t.Fatal(err, out)
	}
	script, _ = os.ReadFile(filepath.Join(dir, "baitwire-serve.sh"))
	if !strings.Contains(string(script), " --webhook @"+file) || strings.Contains(out, "sending") || len(got) != 0 {
		t.Errorf("a run without answers: %d messages sent, script:\n%s", len(got), script)
	}

	// An address that no longer answers, and answers that run out there:
	// init says so and ends.
	if err := os.WriteFile(file, []byte(closedPort(t)+"/hook\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err = initWith(t, nodeApp, "", filepath.Join(dir, "plan.json"), "use", filepath.Join(dir, "secret"), closedPort(t), "skip", "observe", "", "", "n",
		"", "slack", "y")
	if err != nil || !strings.Contains(out, "It did not arrive") {
		t.Fatalf("an address that does not answer: %v\n%s", err, out)
	}

	// And none means none: the script names no webhook.
	other := t.TempDir()
	out, err = initWith(t, nodeApp, "", filepath.Join(other, "plan.json"), filepath.Join(other, "secret"), closedPort(t), "skip", "observe", "", "", "n", "none")
	if err != nil {
		t.Fatal(err, out)
	}
	script, _ = os.ReadFile(filepath.Join(other, "baitwire-serve.sh"))
	if strings.Contains(string(script), "--webhook") {
		t.Errorf("a webhook nobody gave:\n%s", script)
	}
}
