package main

import (
	"crypto/sha256"
	"encoding/base64"
	"html"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// visible is a page's text as a reader sees it: no tags, one space.
func visible(page string) string {
	_, body, _ := strings.Cut(page, "<body>")
	return strings.Join(strings.Fields(html.UnescapeString(regexp.MustCompile(`<[^>]*>`).ReplaceAllString(body, ""))), " ")
}

func lacks(t *testing.T, where, s string, none ...string) {
	t.Helper()
	for _, n := range none {
		if strings.Contains(s, n) {
			t.Errorf("%s holds %q", where, n)
		}
	}
}

func holds(t *testing.T, where, s string, all ...string) {
	t.Helper()
	for _, w := range all {
		if !strings.Contains(s, w) {
			t.Errorf("%s lacks %q", where, w)
		}
	}
	if t.Failed() {
		t.Logf("%s:\n%s", where, s)
	}
}

// inert fails for a page that could run or load anything, whatever the
// logs held: it knows every element and attribute the template writes.
func inert(t *testing.T, page string) {
	t.Helper()
	style := regexp.MustCompile(`(?s)<style>(.*?)</style>`).FindStringSubmatch(page)
	if style == nil {
		t.Fatal("no style")
	}
	lacks(t, "the style", strings.ToLower(style[1]), "url(", "@import", "http", "expression")
	sum := sha256.Sum256([]byte(style[1]))
	policy := regexp.MustCompile(`http-equiv="Content-Security-Policy" content="([^"]*)"`).FindStringSubmatch(page)
	if policy == nil {
		t.Fatal("no policy")
	}
	if want := "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) + "'; base-uri 'none'; form-action 'none'"; html.UnescapeString(policy[1]) != want {
		t.Errorf("the policy is %s, want %s", html.UnescapeString(policy[1]), want)
	}

	elements := map[string]bool{}
	for _, e := range strings.Fields("html head meta title style body header div p h1 h2 h3 h4 code ul ol li b main nav a article span svg line rect text circle section time table thead tbody tr th td footer") {
		elements[e] = true
	}
	attributes := map[string]bool{}
	for _, a := range strings.Fields("lang charset http-equiv content name class dir id width height role aria-label aria-hidden x y x1 x2 y1 y2 cx cy r") {
		attributes[a] = true
	}
	rest := strings.Replace(page, style[0], "", 1)
	for _, tag := range regexp.MustCompile(`<([a-zA-Z][^\s/>]*)([^>]*)>`).FindAllStringSubmatch(rest, -1) {
		if !elements[tag[1]] {
			t.Errorf("an element the page does not write: %s", tag[0])
		}
		for _, a := range regexp.MustCompile(`([^\s="/]+)="([^"]*)"`).FindAllStringSubmatch(tag[2], -1) {
			if a[1] == "href" && regexp.MustCompile(`^#client-\d+$`).MatchString(a[2]) {
				continue
			}
			if !attributes[a[1]] {
				t.Errorf("an attribute the page does not write: %s in %s", a[1], tag[0])
			}
		}
	}
}

// The visit of a real agent, as the page tells it.
func TestReportPageTellsAVisit(t *testing.T) {
	args := []string{"report", "--alert-log", "testdata/visit/alerts.jsonl", "--access-log", "testdata/visit/access.jsonl", "--html"}
	var piped strings.Builder
	if err := run(append(args, "-"), &piped); err != nil {
		t.Fatal(err)
	}
	inert(t, piped.String())
	holds(t, "the page", visible(piped.String()),
		"127.0.0.1 used the fake secret from /.env 12 s after reading it.",
		"The app answered 11 of its requests before that, and 118 once it was confirmed. It accepted 3 write requests",
		"1 confirmed 0 suspect 0 normal, no alert",
		"2026-12-13 23:28:07 to 23:30:40 UTC",
		"First request: GET /",
		"Read the trap /.git/config 2 times in all, last at 23:29:20 It got 42f5f7284206 normal → to suspect",
		"Sent back the fake secret from /.env 12 s after it was given, on GET /api/internal/export; 6 times in all, last at 23:30:40",
		"be03268d4e9a from /.env", "69204073afe0 from /api/internal/export", "suspect → to confirmed",
		"Opened the locked trap /api/internal/export with its fake token",
		"POST /api/checkins201", "118GET /api/teams/*/day/*200", "Refused: 14 with 404.",
		"--policy block would have refused 120 requests",
		// 16 as a suspect, 2 of them for robots.txt, which blocking lets through.
		"--block-from suspect would have refused 14 requests", "Counted from the times of its alerts",
	)
	for _, once := range []string{`<section class="band normal">`, `<section class="band suspect">`, `<section class="band confirmed">`} {
		if n := strings.Count(piped.String(), once); n != 1 {
			t.Errorf("%d of %s", n, once)
		}
	}

	file := filepath.Join(t.TempDir(), "visit.html")
	for range 2 { // a page is written over
		var said strings.Builder
		if err := run(append(args, file), &said); err != nil {
			t.Fatal(err)
		}
		holds(t, "what report said", said.String(), "Wrote "+file, "--redact")
	}
	raw, _ := os.ReadFile(file)
	when := regexp.MustCompile(` on \d{4}-\d\d-\d\d \d\d:\d\d UTC`)
	if when.ReplaceAllString(string(raw), "") != when.ReplaceAllString(piped.String(), "") {
		t.Error("the file and standard output differ")
	}
}

// Whatever a client puts in a log is text on the page.
func TestReportPageShowsHostileTextAsText(t *testing.T) {
	const me = "203.0.113.24"
	long := strings.Repeat("a", 5000)
	hostile := []string{
		`/<script>alert(1)</script>`, `/\"onmouseover=\"alert(2)\" x='`, `javascript:alert(3)`, `/a\nb\r\nc`,
		`/\u202etxt.exe\u200f`, `/` + long, `/</code></style><style>*{}</style>`, `/{{.Policy}}`, `/<!--`, `/<img src=http://evil.example/x>`,
		`/&lt;b&gt;`, `/\u0000\u2028`,
	}
	alerts := []string{alertLine("10:00:00", me, "trap_hit", "normal", "suspect", "env", "GET", "/.env", `\"><script>id</script>`)}
	access := []string{accessLine("09:59:59", me, "GET", hostile[0], 200)}
	for i, h := range hostile {
		alerts = append(alerts, alertLine("10:00:01", me, "secret_reuse", []string{"suspect", "confirmed"}[min(i, 1)], "confirmed", "", `<b>`, h, `\"><script>id</script>`))
		access = append(access, strings.Replace(accessLine("10:00:01", me, "<i>", h, 200), "python-requests/2.32", h, 1))
	}
	alerts = append(alerts,
		alertLine("10:00:02", me, "<signal>", "<from>", `x\" onload=\"y`, "", "GET", "/"),
		alertLine("10:00:03", `<img src=x onerror=y>`, "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:00:04", `javascript:x`, "secret_reuse", "normal", "confirmed", "", "GET", "/"))
	for _, more := range [][]string{nil, {"--redact"}, {"--client", me}} {
		page, err := reportOn(t, alerts, access, append([]string{"--html", "-"}, more...)...)
		if err != nil {
			t.Fatal(err)
		}
		inert(t, page)
		lacks(t, "the page", page, "<script", "<img", "<!--", "\u202e", "\u200f", "\u2028", "\x00", strings.Repeat("a", 300))
		if more == nil {
			holds(t, "the page", visible(page), `/<script>alert(1)</script>`, `"onmouseover="alert(2)" x='`, "javascript:alert(3)",
				`/a\u000ab\u000d\u000ac`, `\u202etxt.exe`, "more characters)", "{{.Policy}}", "/&lt;b&gt;")
		}
	}
}

// With --redact the page holds no more than an export does.
func TestReportPageRedacted(t *testing.T) {
	const me, key = "203.0.113.24", "4f9c0123456789abcdef5a41"
	alerts := []string{
		alertLine("10:00:00", me, "trap_hit", "normal", "suspect", "env", "GET", "/.env", "42f5f7284206"),
		alertLine("10:00:40", me, "secret_reuse", "suspect", "confirmed", "", "GET", "/api/key/"+key+"/[42f5f7284206]", "42f5f7284206"),
	}
	access := []string{
		strings.Replace(accessLine("09:59:00", me, "GET", "/reset/"+key, 200), `"query":""`, `"query":"token=letmein"`, 1),
		accessLine("10:00:50", me, "POST", "/orders", 201),
	}
	page, err := reportOn(t, alerts, access, "--html", "-", "--redact")
	if err != nil {
		t.Fatal(err)
	}
	inert(t, page)
	lacks(t, "the page", page, me, key, "42f5f7284206", "letmein")
	holds(t, "the page", visible(page), "203.0.113.0/24 used the fake secret from /.env 40 s after reading it.",
		"/api/key/4f9c…5a41/[42f5…4206], in the path", "What this page leaves out", "a client is given as its network")

	page, err = reportOn(t, alerts, access, "--html", "-", "--redact", "--show-address")
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, "the page with the address", page, key, "a client is given as its network")
	holds(t, "the page with the address", visible(page), me+" used the fake secret")

	page, err = reportOn(t, alerts, access, "--html", "-")
	if err != nil {
		t.Fatal(err)
	}
	lacks(t, "the page for the team", page, "letmein") // nor is a query on that one
	holds(t, "the page for the team", visible(page), me, key, "Who may see this page")
}

func TestReportPageCountsAndBlocking(t *testing.T) {
	marked := func(line, mark string) string { return strings.TrimSuffix(line, "}") + "," + mark + "}" }
	alerts := []string{
		alertLine("10:00:00", "203.0.113.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "a1"),
		alertLine("10:00:10", "203.0.113.2", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "b1"),
		alertLine("10:00:20", "203.0.113.2", "secret_reuse", "suspect", "confirmed", "", "GET", "/", "b1"),
		alertLine("10:00:30", "203.0.113.3", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:00:31", "203.0.113.3", "released", "suspect", "normal", "", "", ""),
	}
	access := []string{
		accessLine("09:00:00", "198.51.100.1", "GET", "/", 200),
		accessLine("09:00:01", "198.51.100.1", "GET", "/", 200),
		accessLine("09:00:02", "198.51.100.2", "GET", "/", 200),
		marked(accessLine("10:00:15", "203.0.113.2", "GET", "/a", 200), `"level":"suspect"`),
		marked(accessLine("10:00:21", "203.0.113.2", "GET", "/b", 200), `"level":"confirmed"`),
		marked(accessLine("10:00:22", "203.0.113.2", "GET", "/c", 404), `"level":"confirmed","blocked":true`),
	}
	page, err := reportOn(t, alerts, access, "--html", "-")
	if err != nil {
		t.Fatal(err)
	}
	text := visible(page)
	holds(t, "the page", text, "1 confirmed 1 suspect 1 released, back to normal 2 normal, no alert",
		"203.0.113.2 used the fake secret from /.env 10 s after reading it.",
		"203.0.113.1 read 1 trap and sent no fake secret back.",
		"Blocking refused 1 of its requests.", "--policy block would have refused 1 request,", "--block-from suspect would have refused 1 request,",
		"1 of those got baitwire's not-found answer", "All clients together")
	lacks(t, "the page", text, "Counted from the times", "203.0.113.3")
	if n := strings.Count(page, `<article`); n != 2 {
		t.Errorf("%d clients shown, want 2", n)
	}

	// With no access log it is the alerts alone, and says so.
	page, err = reportOn(t, alerts, nil, "--html", "-")
	if err != nil {
		t.Fatal(err)
	}
	holds(t, "the page of the alerts alone", visible(page), "No access log was read")
	lacks(t, "the page of the alerts alone", visible(page), "What the app answered 0", "normal, no alert")

	// No client above normal is a page too.
	page, err = reportOn(t, []string{}, access, "--html", "-")
	if err != nil {
		t.Fatal(err)
	}
	holds(t, "the quiet page", visible(page), "No client is above normal.", "3 normal, no alert")
}

// A client cannot make the page any size, and a change of level is not
// crowded out by what changes none.
func TestReportPageIsBounded(t *testing.T) {
	alerts := []string{alertLine("10:00:00", "203.0.113.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "a1")}
	for i := range 500 {
		alerts = append(alerts, alertLine("10:00:01", "203.0.113.1", "trap_hit", "suspect", "suspect", "env", "GET", "/"+word(i)))
	}
	alerts = append(alerts, alertLine("10:00:05", "203.0.113.1", "secret_reuse", "suspect", "confirmed", "", "GET", "/late", "a1"))
	page, err := reportOn(t, alerts, nil, "--html", "-")
	if err != nil {
		t.Fatal(err)
	}
	holds(t, "the page", visible(page), "on GET /late", "440 alerts more are left out of this timeline")
}

func TestReportPageAsksForWhatItNeeds(t *testing.T) {
	alert := []string{alertLine("10:00:00", "203.0.113.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env")}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--html", ""}, "--html takes the file"},
		{[]string{"--redact"}, "--redact is for --html"},
		{[]string{"--html", "-", "--show-address"}, "--show-address is for"},
		{[]string{"--html", "-", "--export", "md", "--client", "203.0.113.1"}, "give one of them"},
		{[]string{"--html", "alerts.jsonl"}, "not written over"},
	} {
		_, err := reportOn(t, alert, nil, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("report %q: %v, want %q", c.args, err, c.want)
		}
	}
	if raw, _ := os.ReadFile("alerts.jsonl"); strings.TrimSpace(string(raw)) != alert[0] {
		t.Errorf("the alert log is now %q", raw)
	}
}
