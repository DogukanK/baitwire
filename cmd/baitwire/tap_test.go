package main

import (
	"encoding/json"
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
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

func TestServeTakesATapOnlyAsASensor(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	os.WriteFile(plan, []byte(edgePlan), 0o644)
	os.WriteFile(secret, []byte(testSecret+"\n"), 0o600)
	app := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(app.Close)
	listen = func(_, addr string) (net.Listener, error) {
		if addr == "127.0.0.1:8091" {
			return nil, errors.New("the tap's port is taken")
		}
		return net.Listen("tcp", "127.0.0.1:0")
	}
	t.Cleanup(func() { listen = net.Listen })
	base := []string{"serve", "--upstream", app.URL, "--tap", "127.0.0.1:8091"}
	planned := append(slices.Clone(base), "--plan", plan, "--secret-file", secret, "--alert-log", filepath.Join(dir, "a.jsonl"))
	for _, c := range []struct {
		args []string
		want string
	}{
		{planned, "Leave --tap out, or add --sensor"},
		{base, "Leave --tap out, or add --sensor"},
		{append(slices.Clone(base), "--sensor", "--trusted-proxies", "127.0.0.1"), "--sensor, --tap would do nothing"},
		{append(slices.Clone(planned), "--sensor"), "--trusted-proxies"},
		{append(slices.Clone(planned), "--sensor", "--trusted-proxies", "127.0.0.1", "--policy", "block"), "nothing here to block"},
		{append(slices.Clone(planned), "--sensor", "--trusted-proxies", "127.0.0.1"), "--tap: the tap's port is taken"},
	} {
		if err := run(c.args, os.Stderr); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want an error about %q", c.args, err, c.want)
		}
	}
}

// serve with a tap, asked as an edge asks it: the trap read comes in at
// the one port, and the copy of the request that uses what the trap gave at
// the other. The app is asked nothing for the copy, and report tells both.
func TestServeConfirmsAClientFromTheTap(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	alerts, access := filepath.Join(dir, "alerts.jsonl"), filepath.Join(dir, "access.jsonl")
	os.WriteFile(plan, []byte(edgePlan), 0o644)
	os.WriteFile(secret, []byte(testSecret+"\n"), 0o600)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/login" || r.URL.Path == "/cart" {
			t.Errorf("the app was asked for %s", r.URL)
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	opened := make(chan net.Listener, 2)
	listen = func(network, _ string) (net.Listener, error) {
		l, err := net.Listen(network, "127.0.0.1:0")
		opened <- l
		return l, err
	}
	t.Cleanup(func() { listen = net.Listen })
	said := &locked{}
	log.SetOutput(said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"serve", "--upstream", app.URL, "--plan", plan, "--secret-file", secret, "--alert-log", alerts, "--access-log", access,
			"--sensor", "--tap", "127.0.0.1:8091", "--trusted-proxies", "127.0.0.1"}, os.Stderr)
	}()
	main, tap := <-opened, <-opened
	ask := func(l net.Listener, method, path, body string) (int, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+l.Addr().String()+path, strings.NewReader(body))
		req.Header.Set("X-Forwarded-For", "203.0.113.24")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res.StatusCode, string(b)
	}
	_, env := ask(main, "GET", "/.env", "")
	key := strings.TrimSpace(strings.TrimPrefix(env, "KEY="))
	if len(key) < 32 {
		t.Fatalf("the trap answered %q", env)
	}
	for _, c := range [][3]string{{"GET", "/.env", ""}, {"GET", "/cart", ""}, {"POST", "/login", "user=admin&password=" + key}} {
		if code, body := ask(tap, c[0], c[1], c[2]); code != http.StatusNoContent || body != "" {
			t.Errorf("%s: the tap answered %d %q", c[1], code, body)
		}
	}
	lines := func(file string, n int) []string {
		var out []string
		for range 500 {
			b, _ := os.ReadFile(file)
			if out = strings.Split(strings.TrimSpace(string(b)), "\n"); len(out) >= n {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		return out
	}
	got := lines(alerts, 2)
	var last guard.Event
	json.Unmarshal([]byte(got[len(got)-1]), &last)
	if len(got) != 2 || last.Client != "203.0.113.24" || last.Level != "confirmed" || last.Signal != "secret_reuse" || last.Path != "/login" || !last.Tap || !last.Sensor {
		t.Errorf("alerts:\n%s", strings.Join(got, "\n"))
	}
	requests := map[string]bool{}
	for _, l := range lines(access, 3) {
		var e proxy.Entry
		json.Unmarshal([]byte(l), &e)
		requests[e.Path] = e.Tap
	}
	if len(requests) != 3 || requests["/.env"] || !requests["/cart"] || !requests["/login"] {
		t.Errorf("the access log has %v", requests)
	}
	if s := said.String(); !strings.Contains(s, "copies of the other requests at the tap") || !strings.Contains(s, "tap: taking copies of the requests for the app on "+tap.Addr().String()) || strings.Contains(s, "is not seen") {
		t.Errorf("at start serve says\n%s", s)
	}
	var out strings.Builder
	if err := run([]string{"report", "--alert-log", alerts, "--access-log", access, "--plan", plan}, &out); err != nil || !strings.Contains(out.String(), "on POST /login, seen as a copy") || !strings.Contains(out.String(), "(3 requests in all, 1 of them for traps") {
		t.Errorf("%v\n%s", err, out.String())
	}
	main.Close()
	<-done
	if _, err := net.DialTimeout("tcp", tap.Addr().String(), time.Second); err == nil {
		t.Error("the tap is still open once serve has ended")
	}
}

// A copy says what a client asked for and not what it got: no part of a
// report may tell the edge's 204, or any answer, as the app's.
func TestReportTellsCopiesApartFromAnswers(t *testing.T) {
	const client = "203.0.113.24"
	mark := func(line, more string) string { return line[:len(line)-1] + more + "}" }
	copied := func(at, method, path string) string {
		return mark(accessLine(at, client, method, path, 0), `,"sensor":true,"tap":true`)
	}
	alerts := []string{
		mark(alertLine("10:00:01", client, "trap_hit", "normal", "suspect", "env", "GET", "/.env", "a1b2c3d4e5f6"), `,"sensor":true`),
		mark(alertLine("10:00:05", client, "secret_reuse", "suspect", "confirmed", "", "POST", "/login", "a1b2c3d4e5f6"), `,"sensor":true,"tap":true,"copied":3`),
	}
	access := []string{
		copied("10:00:00", "GET", "/"),
		mark(accessLine("10:00:01", client, "GET", "/.env", 200), `,"sensor":true`),
		copied("10:00:02", "GET", "/cart"), copied("10:00:03", "GET", "/cart"), copied("10:00:05", "POST", "/login"),
	}
	out, err := reportOn(t, alerts, access)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"note: serve ran as a sensor with --tap: it saw the requests for the trap paths, and copies of the others while the tap ran.",
		"on POST /login, seen as a copy",
		"What it asked of the app, traps left out (5 requests in all, 1 of them for traps",
		"2  GET    /cart  answer not seen", "1  POST   /login  answer not seen",
		"1 of these was a write request seen as a copy",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	for _, not := range []string{"it saw the requests for the trap paths alone", "this is not all the", "the app accepted", "the app was passed", "that it answered", "  0\n", "  -1"} {
		if strings.Contains(out, not) {
			t.Errorf("%q in\n%s", not, out)
		}
	}
	page, err := reportOn(t, alerts, access, "--html", "-")
	if err != nil || !strings.Contains(page, "<h4>What it asked of the app</h4>") || !strings.Contains(page, "<td>answer not seen</td>") || !strings.Contains(page, "1 write request seen as a copy.") || strings.Contains(page, "-1<") {
		t.Errorf("the page: %v\n%s", err, page)
	}
	md, err := reportOn(t, alerts, access, "--client", client, "--export", "md")
	if err != nil || !strings.Contains(md, "and what it answered 4 requests seen as copies is not known") || !strings.Contains(md, "it ran as a sensor with --tap") || strings.Contains(md, "only the trap paths came through it") {
		t.Errorf("the export: %v\n%s", err, md)
	}
	js, err := reportOn(t, alerts, access, "--client", client, "--export", "json")
	var x exported
	if err != nil || json.Unmarshal([]byte(js), &x) != nil || len(x.Requests.Stretches) != 3 {
		t.Fatalf("the export: %v\n%s", err, js)
	}
	if s := x.Requests.Stretches[1]; s.Copies != 2 || s.Writes != 0 || len(s.Answered) != 1 || s.Answered[0] != (exportedRow{"GET", "/cart", 0, 2, true, false}) {
		t.Errorf("as a suspect: %+v", s)
	}
	// On a schedule: a client that sent a write is not one that only looks,
	// whatever the app made of it.
	steady := reads("203.0.113.7", "env", "/.env", 5*time.Minute, 30)
	tap := func(method string) []string {
		return []string{mark(accessLine("00:00:00", "203.0.113.7", method, "/x", 0), `,"sensor":true,"tap":true`)}
	}
	if out, err = reportOn(t, steady, tap("GET")); err != nil || !strings.Contains(out, "sent 1 other request, no write among the copies the tap saw") {
		t.Errorf("%v\n%s", err, out)
	}
	if out, err = reportOn(t, steady, tap("POST")); err != nil || strings.Contains(out, "On a schedule") {
		t.Errorf("%v\n%s", err, out)
	}
}

// With --tap the piece for nginx copies every request but those for the
// trap paths, each once, with who sent it.
func TestEdgeCopiesTheOtherRequestsInNginx(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "nginx", "--app", "127.0.0.1:3000", "--tap", "127.0.0.1:8091")
	if err != nil {
		t.Fatal(err)
	}
	if want := `
mirror baitwire.tap;
mirror_request_body on;
location = baitwire.tap {
    internal;
    # One copy of a request, also where nginx takes it to a second location.
    uninitialized_variable_warn off;
    if ($baitwire_copied) { return 204; }
    set $baitwire_copied 1;
    proxy_pass http://127.0.0.1:8091$request_uri;
    proxy_http_version 1.1;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
    # A tap that is away or slow holds a client up no longer than this.
    proxy_connect_timeout 250ms;
    proxy_send_timeout 1s;
    proxy_read_timeout 1s;
    # Whatever the server block has for these stays out of it: a cache would
    # keep the tap's empty answer for the page, and an error page is a request.
    proxy_cache off;
    proxy_intercept_errors off;
    error_page 500 502 503 504 = @baitwire_tap_gone;
}
location @baitwire_tap_gone {
    return 204;
}
`; !strings.Contains(out, want) {
		t.Errorf("no copies in\n%s", out)
	}
	// Each location for a trap's path, and the way to the app from there.
	if traps, off := strings.Count(out, "\nlocation ")-2, strings.Count(out, " {\n    mirror off;\n"); traps != 6 || off != traps {
		t.Errorf("%d of %d locations make no copy:\n%s", off, traps, out)
	}
	if !strings.Contains(out, "# take only a path with a slash: ^(/.*)$ in place of ^(.*)$") {
		t.Errorf("the head does not warn of rewrites:\n%s", out)
	}
	if !strings.Contains(out, " --app 127.0.0.1:3000 --tap 127.0.0.1:8091\n") {
		t.Errorf("the head does not name the command:\n%s", out)
	}
	if plain, _ := edge(t, edgePlan, "--for", "nginx"); strings.Contains(plain, "mirror") {
		t.Errorf("copies without --tap:\n%s", plain)
	}
	for tap, want := range map[string]string{"baitwire:8091": "no name", "127.0.0.1": "no name", "127.0.0.1:0": "no name", "127.0.0.1:8091;}": "no name", "127.0.0.1:8080": "a port of their own"} {
		if out, err := edge(t, edgePlan, "--for", "nginx", "--tap", tap); err == nil || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("--tap %s: %v\n%s", tap, err, out)
		}
	}
}

// Where edge has no way to make the copies it says so, and writes nothing.
func TestEdgeRefusesATapWhereItWritesNone(t *testing.T) {
	for kind, want := range map[string]string{
		"caddy": "Caddy has no directive", "worker": "a second time", "ingress": "an Ingress has no field", "helm": "the chart gives serve no port", "paths": "only lists the paths",
	} {
		if out, err := edge(t, edgePlan, "--for", kind, "--tap", "127.0.0.1:8091"); err == nil || !strings.Contains(err.Error(), "--tap is for nginx and httproute: ") || !strings.Contains(err.Error(), want) || out != "" {
			t.Errorf("--for %s --tap: %v\n%s", kind, err, out)
		}
	}
}

// The requests to copy go through the app's own route, so the filter is
// written to be put there, and the trap route itself makes no copy.
func TestEdgeWritesTheFilterForTheAppsRoute(t *testing.T) {
	args := []string{"--for", "httproute", "--gateway", "web", "--host", "shop.example"}
	plain, _ := edge(t, edgePlan, args...)
	out, err := edge(t, edgePlan, append(args, "--tap", "baitwire:8091")...)
	if err != nil {
		t.Fatal(err)
	}
	object := func(s string) string { return s[strings.Index(s, "\napiVersion"):] }
	if object(out) != object(plain) {
		t.Errorf("the trap route is another with --tap:\n%s", out)
	}
	// The lines of the comment, taken out of it, are the filter.
	var rule strings.Builder
	rule.WriteString("rule:\n")
	in := false
	for _, l := range strings.Split(out, "\n") {
		l = strings.TrimPrefix(l, "# ")
		if in = in && l != "#" || strings.HasSuffix(l, " filters:"); in {
			rule.WriteString(l + "\n")
		}
	}
	docs := yamlDocs(t, rule.String())
	if len(docs) != 1 {
		t.Fatalf("%d documents in\n%s", len(docs), rule.String())
	}
	filters := yamlList(yamlAt(docs[0], "rule", "filters"))
	if len(filters) != 1 || yamlAt(filters[0], "type") != "RequestMirror" || yamlAt(filters[0], "requestMirror", "backendRef", "name") != "baitwire" || yamlStr(yamlAt(filters[0], "requestMirror", "backendRef", "port")) != "8091" {
		t.Errorf("the filter reads as %v:\n%s", filters, out)
	}
	for _, tap := range []string{"127.0.0.1:8091", "baitwire", "baitwire:0", "baitwire:80"} {
		if out, err := edge(t, edgePlan, append(args, "--tap", tap)...); err == nil || !strings.Contains(err.Error(), "--tap") || out != "" {
			t.Errorf("--tap %s: %v", tap, err)
		}
	}
}

// A request that serve gave back to the app is the app's, though its path is a
// trap's, and its answer is not known: a write among them is no "no write".
func TestReportTellsWhatWasGivenBack(t *testing.T) {
	const client = "203.0.113.7"
	line := func(method, path string) string {
		l := accessLine("00:00:30", client, method, path, 0)
		return l[:len(l)-1] + `,"sensor":true,"deferred":true}`
	}
	steady := reads(client, "env", "/.env", 5*time.Minute, 30)
	out, err := reportOn(t, steady, []string{line("GET", "/.env")})
	if err != nil || !strings.Contains(out, "sent 1 other request, no write among those given back to the app, answer unknown") || strings.Contains(out, "the app took") {
		t.Errorf("a read given back: %v\n%s", err, out)
	}
	post := []string{line("POST", "/.env"), line("GET", "/.env")}
	out, err = reportOn(t, steady, post)
	if err != nil || strings.Contains(out, "On a schedule") || strings.Contains(out, "no write") {
		t.Errorf("a write given back: %v\n%s", err, out)
	}
	out, err = reportOn(t, steady, post, "--client", client)
	for _, want := range []string{"What it asked of the app, traps left out (2 requests in all, 0 of them for traps", "1  POST   /.env  given back to the app, answer unknown", "1 of these was a write request given back to the app, answer unknown: a POST"} {
		if err != nil || !strings.Contains(out, want) {
			t.Errorf("%v: no %q in\n%s", err, want, out)
		}
	}
	for _, not := range []string{"copy", "copies", "accepted", "-2"} {
		if strings.Contains(out, not) {
			t.Errorf("%q in\n%s", not, out)
		}
	}
	if page, err := reportOn(t, steady, post, "--html", "-"); err != nil || !strings.Contains(page, "1 write request given back to the app, answer unknown.") || strings.Contains(page, "It accepted no write request") {
		t.Errorf("the page: %v\n%s", err, page)
	}
	if md, err := reportOn(t, steady, post, "--client", client, "--export", "md"); err != nil || !strings.Contains(md, "and what it answered 2 requests given back to it is not known") {
		t.Errorf("the export: %v\n%s", err, md)
	}
	js, err := reportOn(t, steady, post, "--client", client, "--export", "json")
	if err != nil || !strings.Contains(js, `"writes_given_back": 1`) || !strings.Contains(js, `"given_back": 2`) {
		t.Errorf("the export: %v\n%s", err, js)
	}
}
