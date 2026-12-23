package bench

import (
	"compress/gzip"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const (
	browser = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/99.0 Safari/537.36"
	google  = "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)"
)

// combined writes one line of a made-up log, s seconds into it.
func combined(client string, s int, request string, status int, referer, ua string) string {
	at := time.Date(2026, 1, 1, 0, 0, s, 0, time.FixedZone("", 3*3600+1800))
	return fmt.Sprintf("%s - - [%s] \"%s\" %d 12 \"%s\" \"%s\" \"-\"\n", client, at.Format(logTime), request, status, referer, ua)
}

func TestParseLogLine(t *testing.T) {
	l, ok := parseLogLine(strings.TrimSpace(combined("192.0.2.1", 5, "GET /a%20b?q=1 HTTP/1.1", 304, "https://shop.example/", `odd \"agent\"`)))
	if !ok || l.client != "192.0.2.1" || l.method != "GET" || l.target != "/a%20b?q=1" || l.status != 304 ||
		l.referer != "https://shop.example/" || l.ua != `odd \"agent\"` || l.at.UTC().Format(time.DateTime) != "2025-12-31 20:30:05" {
		t.Errorf("read as %+v, %v", l, ok)
	}
	for request, want := range map[string]string{
		"GET http://shop.example/.env HTTP/1.1": "/.env",
		"GET http://shop.example HTTP/1.1":      "/",
		"GET /go?to=http://x.example/ HTTP/1.1": "/go?to=http://x.example/",
		`\x16\x03\x01 \x00`:                     "", // a TLS handshake: no request, but it has an answer
		"-":                                     "",
	} {
		l, ok := parseLogLine(combined("192.0.2.1", 0, request, 400, "-", "-"))
		if !ok || l.target != want || l.status != 400 {
			t.Errorf("%q: target %q, status %d, %v; want %q", request, l.target, l.status, ok, want)
		}
	}
	for _, bad := range []string{"", "x", combined("192.0.2.1", 0, "GET / HTTP/1.1", 65736, "-", "-"), `192.0.2.1 - - [no time] "GET / HTTP/1.1" 200 1 "-" "-"`, `192.0.2.1 - - [01/Jan/2026:00:00:00 +0000] "GET / HTTP/1.1" 200 1`} {
		if _, ok := parseLogLine(bad); ok {
			t.Errorf("%q was read as a line", bad)
		}
	}
}

func TestDeclaredCrawler(t *testing.T) {
	for ua, want := range map[string]bool{
		google: true, "Mozilla/5.0 (compatible; Baiduspider/2.0)": true, browser: false, "curl/8.0": false, "-": false,
		"Mozilla/5.0 (Linux; Android 9; CUBOT_X19) Chrome/71.0": false,
	} {
		if declaredCrawler(ua) != want {
			t.Errorf("%q: want %v", ua, want)
		}
	}
}

func TestWouldRead(t *testing.T) {
	traps := []guard.Decoy{
		{ID: "env", Path: "/.env"},
		{ID: "ref", Path: "/x.git/info/refs?service=git-upload-pack"},
		{ID: "lock", Path: "/api/teams/{team}/export", Requires: "KEY"},
		{ID: "llm", Path: "/llm/*", Closed: true},
	}
	for _, c := range []struct{ method, path, query, want string }{
		{"GET", "/.env", "", "env"}, {"HEAD", "/.env", "a=1", "env"}, {"POST", "/.env", "", ""}, {"GET", "/.env.old", "", ""},
		{"GET", "/x.git/info/refs", "service=git-upload-pack", "ref"}, {"GET", "/x.git/info/refs", "service=*", ""},
		{"POST", "/api/teams/7/export", "", "lock"}, {"PUT", "/api/teams/7/export", "", ""},
		{"GET", "/llm", "", "llm"}, {"PUT", "/llm/v1/models", "", "llm"}, {"GET", "/llms.txt", "", ""},
	} {
		got := ""
		if d := wouldRead(traps, proxy.Entry{Method: c.method, Path: c.path, Query: c.query}); d != nil {
			got = d.ID
		}
		if got != c.want {
			t.Errorf("%s %s?%s: trap %q, want %q", c.method, c.path, c.query, got, c.want)
		}
	}
}

func TestWeblog(t *testing.T) {
	dir := t.TempDir()
	page := "https://shop.example/"
	var plain, zipped strings.Builder
	visit := func(client, ua string) { // a page and its two files
		plain.WriteString(combined(client, 0, "GET / HTTP/1.1", 200, "-", ua))
		plain.WriteString(combined(client, 1, "GET /a.css HTTP/1.1", 200, page, ua))
		plain.WriteString(combined(client, 1, "GET /b.js?v=2 HTTP/1.1", 304, page, ua))
	}
	visit("192.0.2.1", browser)
	visit("192.0.2.2", browser) // and then a folder trap, which the site answers itself
	plain.WriteString(combined("192.0.2.2", 9, "GET /files/old/list HTTP/1.1", 200, page, browser))
	visit("192.0.2.3", google)
	// Two addresses of one IPv6 network are one client: a scanner, split over both files.
	for i := range 6 {
		plain.WriteString(combined("2001:db8::1", 20+i, fmt.Sprintf("GET /no%d HTTP/1.1", i), 404, "-", browser))
	}
	zipped.WriteString(combined("2001:db8::2", 10, "GET /.env HTTP/1.1", 404, "-", browser))
	plain.WriteString("not a log line\n")

	log := filepath.Join(dir, "a.log")
	if err := os.WriteFile(log, []byte(plain.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "b.log.gz"))
	if err != nil {
		t.Fatal(err)
	}
	z := gzip.NewWriter(f)
	z.Write([]byte(zipped.String()))
	z.Close()
	f.Close()
	plans := filepath.Join(dir, "plans")
	os.MkdirAll(filepath.Join(plans, "more"), 0o700)
	for name, body := range map[string]string{
		"one.json":       `{"decoys":[{"id":"env","path":"/.env","content_type":"text/plain","body":"A=1"}]}`,
		"more/two.json":  `{"decoys":[{"id":"env","path":"/files/*","content_type":"text/plain","body":"no","status":401,"closed":true}]}`,
		"more/omit.json": `{"omit":["/.env"]}`,
	} {
		if err := os.WriteFile(filepath.Join(plans, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}

	o := DefaultReplay()
	o.StaticPaths, o.PlanDir = []string{"/.env*"}, plans
	rep, err := Weblog([]string{log, f.Name()}, o)
	if err != nil {
		t.Fatal(err)
	}
	if rep.lines != 18 || rep.unread != 1 || rep.clients[classOrdinary] != 2 || rep.clients[classCrawler] != 1 || rep.clients[classOther] != 1 {
		t.Errorf("%d lines, %d unread, clients %v", rep.lines, rep.unread, rep.clients)
	}
	want := map[string][2]int{ // ordinary, other
		"first-trap any of 2 paths": {1, 1}, "first-trap one": {0, 1}, "first-trap more/two": {1, 0},
		"static-list 1 patterns": {0, 1}, "404-count 5 in 10m0s": {0, 1}, "crowdsec-probing capacity 10, leak 10s": {0, 0}, "rate over 300 in 1m0s": {0, 0},
	}
	if len(rep.policies) != len(want) {
		t.Errorf("%d policies, want %d", len(rep.policies), len(want))
	}
	for i, p := range rep.policies {
		w, ok := want[p.name+" "+p.params]
		if got := [2]int{rep.flagged[i][classOrdinary], rep.flagged[i][classOther]}; !ok || got != w || rep.flagged[i][classCrawler] != 0 {
			t.Errorf("%s %s flagged %v, want %v", p.name, p.params, rep.flagged[i], w)
		}
	}
	if c := rep.traps[classOrdinary]["/files/*"]; c == nil || c.clients != 1 || c.found != 1 {
		t.Errorf("the folder trap: %+v", c)
	}
	text := rep.Text()
	for _, never := range []string{"192.0.2.", "2001:db8", "/no1", "/files/old"} {
		if strings.Contains(text, never) {
			t.Errorf("the report holds %q, which came from the log", never)
		}
	}
}

func TestShareText(t *testing.T) {
	for _, c := range []struct {
		k, n int
		want string
	}{
		{0, 0, "-"}, {0, 92, "0 of 92: 0% (0% to 3.9%)"}, {23, 92, "23 of 92: 25% (17% to 35%)"},
		{92, 92, "92 of 92: 100% (96% to 100%)"}, {3, 200000, "3 of 200000: 0.002% (<0.001% to 0.004%)"},
	} {
		if got := shareText(c.k, c.n); got != c.want {
			t.Errorf("%d of %d: %q, want %q", c.k, c.n, got, c.want)
		}
	}
}
