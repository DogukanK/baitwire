package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"
	"unicode"

	"github.com/DogukanK/baitwire/internal/guard"
)

// reportOn runs report in a folder holding the logs given, a line each,
// under the names serve's script gives them.
func reportOn(t *testing.T, alerts, access []string, args ...string) (string, error) {
	t.Helper()
	t.Chdir(t.TempDir())
	if alerts != nil {
		os.WriteFile("alerts.jsonl", []byte(strings.Join(alerts, "\n")+"\n"), 0o600)
	}
	if access != nil {
		os.WriteFile("access.jsonl", []byte(strings.Join(access, "\n")+"\n"), 0o600)
	}
	var out strings.Builder
	err := run(append([]string{"report"}, args...), &out)
	if strings.Contains(out.String(), "\033") {
		t.Errorf("a report that goes to no terminal holds an escape code:\n%s", out.String())
	}
	return out.String(), err
}

func alertLine(at, client, signal, from, level, decoy, method, path string, ids ...string) string {
	l := `{"ts":"2026-12-13T` + at + `Z","client":"` + client + `","client_key_type":"ip","signal":"` + signal + `","from":"` + from + `","level":"` + level + `"`
	if decoy != "" {
		l += `,"decoy":"` + decoy + `"`
	}
	if method != "" {
		l += `,"method":"` + method + `","path":"` + path + `"`
	}
	if len(ids) > 0 {
		l += `,"ids":["` + strings.Join(ids, `","`) + `"]`
	}
	return l + "}"
}

func accessLine(at, client, method, path string, status int) string {
	return `{"ts":"2026-12-13T` + at + `Z","client":"` + client + `","method":"` + method + `","path":"` + path + `","query":"","status":` +
		strconv.Itoa(status) + `,"bytes":10,"dur_ms":1,"ua":"python-requests/2.32"}`
}

// The logs of a run in which an LLM agent attacked the Standup sample
// behind baitwire: the report is the timeline that was worked out of them
// by hand, with what the app answered the agent in each stretch.
func TestReportTellsAVisitFromItsLogs(t *testing.T) {
	var out strings.Builder
	if err := run([]string{"report", "--alert-log", "testdata/visit/alerts.jsonl", "--access-log", "testdata/visit/access.jsonl", "--plan", filepath.Join(t.TempDir(), "none")}, &out); err == nil {
		t.Fatal("a plan that was named and is not there is passed over")
	}
	out.Reset()
	if err := run([]string{"report", "--alert-log", "testdata/visit/alerts.jsonl", "--access-log", "testdata/visit/access.jsonl"}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"27 alerts, 2026-12-13 23:29:16 to 23:30:40 UTC.",
		"1 confirmed, 0 suspect, 0 back to normal.",
		"127.0.0.1  confirmed",
		"23:28:07  first request: GET /",
		"23:29:16  read the trap /.git/config\n            normal -> suspect",
		"then 7 more trap reads, over 4 s",
		"23:29:29  sent back a fake secret made for it alone, 12 s after it was given\n            on GET /api/internal/export\n            suspect -> confirmed",
		"9 more trap reads\n", "6 more requests with a fake secret of its own\n", "3 more times through the lock\n",
		"170 requests in all, 17 of them for traps, over 2 min 33 s",
		"before any signal  17 requests, 23:28:07 to 23:29:16",
		"    1  POST   /api/register  201",
		"and refused 1 with 400, 2 with 401, 5 with 404",
		"3 of these were write requests the app accepted: a POST, PUT, PATCH, DELETE or the like that it answered 2xx.",
		"Read those first, beside the app's own audit log: this shows the answer, not what changed.",
		"as a suspect       16 requests",
		"once confirmed     120 requests, 23:30:16 to 23:30:40",
		"  118  GET    /api/teams/*/day/*  200", // every team it walked, as one row
		"It called itself: curl/8.5.0",
		"baitwire clients --release 127.0.0.1",
	} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}
	if strings.Contains(out.String(), "/.env  200") || strings.Contains(out.String(), "/api/internal/export  ") {
		t.Errorf("a trap is counted among what the app answered:\n%s", out.String())
	}
}

// Suspects get a line each, the one that went for the locked trap first; a
// client that was released counts as back to normal; and junk in a log is
// passed over and said.
func TestReportListsSuspectsAndReleases(t *testing.T) {
	out, err := reportOn(t, []string{
		alertLine("10:00:00", "198.51.100.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "aaaaaaaaaaaa"),
		alertLine("10:00:05", "198.51.100.2", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:00:06", "198.51.100.2", "trap_hit", "suspect", "suspect", "git-head", "GET", "/.git/HEAD"),
		alertLine("10:00:07", "198.51.100.2", "trap_hit", "suspect", "suspect", "export", "GET", "/api/ops/export"),
		alertLine("10:00:08", "198.51.100.3", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:00:09", "198.51.100.3", "trap_hit", "suspect", "suspect", "git-head", "GET", "/.git/HEAD"),
		"not a line of the log",
		alertLine("10:01:00", "198.51.100.4", "secret_reuse", "suspect", "confirmed", "", "GET", "/login", "cccccccccccc"),
		alertLine("10:02:00", "198.51.100.4", "released", "confirmed", "normal", "", "", ""),
		alertLine("10:03:00", "198.51.100.5", "foreign_secret", "normal", "suspect", "", "POST", "/login", "aaaaaaaaaaaa"),
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"0 confirmed, 4 suspect, 1 back to normal.",
		"1 lines of the logs are not lines serve writes",
		"no access log at access.jsonl, so this is the alerts alone",
		"198.51.100.1  1 trap, at 10:00:00\n",
		"198.51.100.3  2 traps, last at 10:00:09\n",
		"198.51.100.2  3 traps, last at 10:00:07; went for the locked trap",
		"baitwire report --client ADDRESS",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	if a, b, c := strings.Index(out, "198.51.100.2  3"), strings.Index(out, "198.51.100.3  2"), strings.Index(out, "198.51.100.1  1"); a > b || b > c {
		t.Errorf("the suspects are not listed the one on the trail first, then by traps read:\n%s", out)
	}

	// One client in full, whatever its level, with the release in its line.
	out, err = reportOn(t, []string{
		alertLine("10:01:00", "198.51.100.4", "secret_reuse", "suspect", "confirmed", "", "GET", "/login", "cccccccccccc"),
		alertLine("10:02:00", "198.51.100.4", "released", "confirmed", "normal", "", "", ""),
	}, []string{accessLine("10:00:00", "198.51.100.4", "GET", "/", 200), accessLine("10:01:30", "198.51.100.4", "POST", "/orders", 201)}, "--client", "198.51.100.4")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"198.51.100.4  normal", "was released through the admin listener", "once confirmed     1 request, at 10:01:30", "1 of these was a write request the app accepted"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report on one client lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "--release") {
		t.Errorf("a client that is back to normal is given a release to run:\n%s", out)
	}
}

// An IPv6 client is a /64 in the alert log and one address of it in the
// access log; its requests are still its own, and --client takes either.
func TestReportJoinsAnIPv6ClientToItsAddresses(t *testing.T) {
	alerts := []string{
		alertLine("10:00:00", "2001:db8:1:2::/64", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "aaaaaaaaaaaa"),
		alertLine("10:00:30", "2001:db8:1:2::/64", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa"),
	}
	access := []string{
		accessLine("09:59:00", "2001:db8:1:2::5", "GET", "/", 200),
		accessLine("10:00:00", "2001:db8:1:2::5", "GET", "/.env", 200),
		accessLine("10:00:40", "2001:db8:1:2:9::1", "GET", "/admin/users", 200),
		accessLine("10:00:41", "2001:db8:9:9::1", "GET", "/someone/else", 200),
		accessLine("10:00:42", "203.0.113.9", "GET", "/someone/else", 200),
	}
	for _, args := range [][]string{nil, {"--client", "2001:db8:1:2::/64"}, {"--client", "2001:db8:1:2::77"}} {
		out, err := reportOn(t, alerts, access, args...)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{"2001:db8:1:2::/64  confirmed", "30 s after it was given", "3 requests in all, 1 of them for traps", "    1  GET    /admin/users  200"} {
			if !strings.Contains(out, want) {
				t.Errorf("%v: the report lacks %q:\n%s", args, want, out)
			}
		}
		if strings.Contains(out, "someone") {
			t.Errorf("%v: another client's request is in the report:\n%s", args, out)
		}
	}
}

// What is missing is said, not guessed at: no alerts, no log, a client no
// alert names.
func TestReportSaysWhatIsNotThere(t *testing.T) {
	if _, err := reportOn(t, nil, nil); err == nil || !strings.Contains(err.Error(), "--alert-log") {
		t.Errorf("with no alert log, report does not say how to name one: %v", err)
	}
	if _, err := reportOn(t, []string{}, nil, "--access-log", "nowhere.jsonl"); err == nil {
		t.Error("an access log that was named and is not there is passed over")
	}
	out, err := reportOn(t, []string{""}, []string{accessLine("10:00:00", "203.0.113.9", "GET", "/", 200)})
	if err != nil || !strings.Contains(out, "holds no alert: no client has read a trap") || strings.Contains(out, "confirmed") {
		t.Errorf("an empty alert log: %v\n%s", err, out)
	}
	out, err = reportOn(t, []string{""}, []string{accessLine("10:00:00", "203.0.113.9", "GET", "/", 200), accessLine("10:00:01", "203.0.113.9", "GET", "/x", 404)}, "--client", "203.0.113.9")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"203.0.113.9  normal", "No alert names this client.", "before any signal  2 requests", "and refused 1 with 404"} {
		if !strings.Contains(out, want) {
			t.Errorf("a client with no alert: the report lacks %q:\n%s", want, out)
		}
	}
}

func TestReportWordsAndRows(t *testing.T) {
	for path, want := range map[string]string{
		"/": "/", "/api/v1/orders": "/api/v1/orders", "/api/v1/orders/1042": "/api/v1/orders/*",
		"/users/7f3c2a/day/2026-12-14": "/users/*/day/*", "/t/" + strings.Repeat("a", 25): "/t/*",
	} {
		if got := shape(path); got != want {
			t.Errorf("shape(%q) = %q, want %q", path, got, want)
		}
	}
	for d, want := range map[time.Duration]string{
		300 * time.Millisecond: "under a second", 12 * time.Second: "12 s", 69 * time.Second: "1 min 09 s", 125 * time.Minute: "2 h 05 min",
	} {
		if got := span(d); got != want {
			t.Errorf("span(%v) = %q, want %q", d, got, want)
		}
	}
	rows := map[row]int{{"GET", "/", 200}: 2}
	for _, team := range []string{"alpha", "beta", "core", "data"} {
		rows[row{"GET", "/teams/" + team + "/day/*", 200}] = 5
	}
	for _, team := range []string{"alpha", "beta", "core"} { // three alike stay three rows
		rows[row{"POST", "/teams/" + team, 201}] = 1
	}
	answered := merged(rows)
	if len(answered) != 5 || answered[0] != (counted{row{"GET", "/teams/*/day/*", 200}, 20}) || answered[1].path != "/" {
		t.Errorf("answered rows: %v", answered)
	}
	if len(rows) != 8 {
		t.Errorf("merged changed the rows it was given: %v", rows)
	}
	if refused := refusals(map[int]int{404: 3, 401: 1}); strings.Join(refused, ", ") != "1 with 401, 3 with 404" {
		t.Errorf("refused: %v", refused)
	}
}

// A path or a User-Agent is whatever the client sent. One that holds an
// escape sequence or a line break is shown as its codes, so it can neither
// redraw the terminal nor forge a line of the report.
func TestReportShowsWhatAClientSentAsText(t *testing.T) {
	out, err := reportOn(t, []string{
		`{"ts":"2026-12-13T10:00:00Z","client":"203.0.113.9","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env"}`,
		`{"ts":"2026-12-13T10:00:05Z","client":"203.0.113.9","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/a\u001b[2J\nb","ids":["aaaaaaaaaaaa"]}`,
	}, []string{
		`{"ts":"2026-12-13T10:00:06Z","client":"203.0.113.9","method":"GE\rT","path":"/x\u001b]0;owned\u0007/\u009b31m\u202e","query":"","status":200,"bytes":1,"dur_ms":1,"ua":"evil\n198.51.100.1  confirmed"}`,
		"{\"ts\":\"2026-12-13T10:00:07Z\",\"client\":\"203.0.113.9\",\"method\":\"GET\",\"path\":\"/bad\xff\",\"query\":\"\",\"status\":200,\"bytes\":1,\"dur_ms\":1,\"ua\":\"\"}",
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range out {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Fatalf("the report holds %U, which a client sent:\n%q", r, out)
		}
	}
	for _, want := range []string{`on GET /a\u001b[2J\u000ab`, `/x\u001b]0;owned\u0007/\u009b31m\u202e`, `evil\u000a198.51.100.1  confirmed`, `GE\u000dT`} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	if legible("/caf\u00e9/\u65e5\u672c") != "/caf\u00e9/\u65e5\u672c" || legible("a\xffb") != `a\xffb` {
		t.Errorf("legible changes text that prints, or passes a byte that is no text: %q %q", legible("/caf\u00e9/\u65e5\u672c"), legible("a\xffb"))
	}
}

// A client is told by the highest level it reached, not by its last alert:
// one that was confirmed and came back a day later as a suspect did send a
// fake secret back, and is not listed among those that sent none.
func TestReportKeepsAConfirmedClientConfirmed(t *testing.T) {
	out, err := reportOn(t, []string{
		alertLine("10:00:00", "203.0.113.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "aaaaaaaaaaaa"),
		alertLine("10:00:05", "203.0.113.9", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa"),
		alertLine("23:00:00", "203.0.113.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "aaaaaaaaaaaa"), // after a restart
		alertLine("23:00:01", "203.0.113.7", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "bbbbbbbbbbbb"),
		alertLine("23:00:02", "203.0.113.7", "released", "confirmed", "normal", "", "", ""),
		alertLine("23:00:03", "203.0.113.7", "trap_hit", "normal", "suspect", "env", "GET", "/.env"), // released, then a suspect again
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"1 confirmed, 1 suspect, 0 back to normal.", "203.0.113.9  confirmed, and suspect at its last alert", "baitwire clients --release 203.0.113.9", "203.0.113.7  1 trap, at 23:00:03"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
}

// The access log has addresses and the alert log the guard's clients: an
// IPv4 client reached over NAT64, or written as an IPv4-mapped address, is
// the same client, and so is --client given either way.
func TestReportNamesAClientAsTheGuardDoes(t *testing.T) {
	alerts := []string{alertLine("10:00:00", "203.0.113.24", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa")}
	access := []string{
		accessLine("10:00:01", "64:ff9b::cb00:7118", "GET", "/over/nat64", 200),
		accessLine("10:00:02", "::ffff:203.0.113.24", "GET", "/mapped", 200),
		accessLine("10:00:03", "203.0.113.24", "GET", "/plain", 200),
		accessLine("10:00:04", "203.0.113.25", "GET", "/another", 200),
	}
	for _, args := range [][]string{nil, {"--client", "64:ff9b::cb00:7118"}, {"--client", "203.0.113.24"}} {
		out, err := reportOn(t, alerts, access, args...)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(out, "3 requests in all") || !strings.Contains(out, "/over/nat64") || !strings.Contains(out, "/mapped") || strings.Contains(out, "/another") {
			t.Errorf("%v: the client's three addresses are not one client:\n%s", args, out)
		}
	}
	if _, err := reportOn(t, alerts, access, "--ipv6-prefix", "32"); err == nil {
		t.Error("an --ipv6-prefix that serve would refuse is taken")
	}
}

// The paths are the client's to choose: a phase keeps a bounded number of
// kinds of request apart and counts the rest, and a path of a thousand
// parts is one row.
func TestReportBoundsWhatAClientCanMakeItKeep(t *testing.T) {
	alerts := []string{alertLine("10:00:00", "203.0.113.9", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa")}
	var access []string
	for i := range maxRows + 500 {
		access = append(access, accessLine("10:00:01", "203.0.113.9", "GET", "/p/"+word(i), 200))
	}
	out, err := reportOn(t, alerts, access)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "and 500 more that it answered, of kinds past the 2000 this report keeps apart") {
		t.Errorf("a client's kinds of request are not bounded:\n%s", out[:min(len(out), 3000)])
	}
	if got := shape("/" + strings.Repeat("a/", 500)); strings.Count(got, "/") > 10 {
		t.Errorf("a path of 500 parts is kept as %q", got)
	}
}

// word is a different path part for each i, of letters alone and far apart
// enough that no two are merged.
func word(i int) string {
	return strings.Repeat("a", 1+i%20) + "/" + strings.Repeat("b", 1+i/20%24) + "/" + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
}

// A client cannot bury what it did under what it asked for in vain. Its
// refusals keep no rows, so no number of them takes the room of a request
// the app answered; and a write the app accepted is listed whatever came
// before it, with reads past the bound and all.
func TestReportKeepsWhatWasAnsweredUnderAFloodOfNoise(t *testing.T) {
	alerts := []string{alertLine("10:00:00", "203.0.113.9", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa")}
	var access []string
	for i := range 3 * maxRows { // refused, each on a path of its own
		access = append(access, accessLine("10:00:01", "203.0.113.9", "GET", "/no/"+word(i), 404))
	}
	for i := range maxRows + 100 { // answered reads, past the bound
		access = append(access, accessLine("10:00:02", "203.0.113.9", "GET", "/yes/"+word(i), 200))
	}
	access = append(access,
		accessLine("10:00:03", "203.0.113.9", "GET", "/api/users/export", 200),
		accessLine("10:00:04", "203.0.113.9", "DELETE", "/api/users/alice", 204),
		accessLine("10:00:05", "203.0.113.9", "POST", "/api/admins", 201))
	out, err := reportOn(t, alerts, access)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"and refused 6000 with 404",
		"and 101 more that it answered, of kinds past the 2000 this report keeps apart", // the 100, and the export after them
		"2 of these were write requests the app accepted",
		"1  DELETE /api/users/alice  204",
		"1  POST   /api/admins  201",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out[:min(len(out), 2500)])
		}
	}

	// Writes have a bound of their own, and what is past it is said.
	access = access[:0]
	for i := range maxRows + 7 {
		access = append(access, accessLine("10:00:02", "203.0.113.9", "PUT", "/w/"+word(i), 200))
	}
	if out, err = reportOn(t, alerts, access); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2007 of these were write requests the app accepted", "and 7 more of them, of kinds past the 2000 this report keeps apart"} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out[:min(len(out), 2500)])
		}
	}
}

// A masked secret confirms as a whole one does, and the report says what
// it tells of the client besides.
func TestReportTellsAMaskedSecret(t *testing.T) {
	out, err := reportOn(t, []string{
		alertLine("10:00:00", "203.0.113.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env", "aaaaaaaaaaaa"),
		alertLine("10:00:07", "203.0.113.9", "masked_secret", "suspect", "confirmed", "", "GET", "/api/users", "aaaaaaaaaaaa"),
		alertLine("10:00:08", "203.0.113.9", "masked_secret", "confirmed", "confirmed", "", "GET", "/api/admin", "aaaaaaaaaaaa"),
	}, []string{accessLine("10:00:00", "203.0.113.9", "GET", "/", 200)})
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"1 confirmed, 0 suspect", "sent back a fake secret made for it alone, its middle masked, 7 s after it was given",
		"an agent, not a person or a scanner", "then 1 more request with a fake secret of its own, masked",
		"(1 request in all, 0 of them for traps, within a second)",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
}

// serve's standard output holds both logs, as Docker and systemd keep it.
// Given as both logs, or piped in, it is told apart line by line: an alert
// is no request, a request is no stranger, and what serve did not write is
// counted once.
func TestReportReadsOneLogThatHoldsBoth(t *testing.T) {
	alerts, err := os.ReadFile("testdata/visit/alerts.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	access, err := os.ReadFile("testdata/visit/access.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	var apart strings.Builder
	if err := run([]string{"report", "--alert-log", "testdata/visit/alerts.jsonl", "--access-log", "testdata/visit/access.jsonl"}, &apart); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	// As serve writes them: each alert after the request that raised it,
	// and two lines that are neither.
	both := filepath.Join(dir, "serve.out")
	// A request cut off before any answer has no status, and is a request
	// all the same: from a client the report does not name, it changes nothing.
	cutOff := `{"ts":"2026-12-13T23:00:00Z","client":"198.51.100.7","method":"GET","path":"/","query":"","status":0,"bytes":0,"dur_ms":1,"ua":"x","aborted":true}` + "\n"
	mixed := "listening on 127.0.0.1:8080\n" + cutOff + string(access) + "{\"level\":\"info\"}\n" + string(alerts)
	if err := os.WriteFile(both, []byte(mixed), 0o600); err != nil {
		t.Fatal(err)
	}
	want := strings.Replace(apart.String(), "testdata/visit/alerts.jsonl:", "NAME:", 1)
	for name, args := range map[string][]string{
		"one file as both": {"report", "--alert-log", both, "--access-log", both},
		"standard input":   {"report", "--alert-log", "-", "--access-log", "-"},
	} {
		in, err := os.Open(both)
		if err != nil {
			t.Fatal(err)
		}
		stdin := os.Stdin
		os.Stdin = in
		var out strings.Builder
		err = run(args, &out)
		os.Stdin = stdin
		in.Close()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		got := out.String()
		note := regexp.MustCompile(`(?m)^.*note: 2 lines of the logs are not lines serve writes, and were passed over\.\n`)
		if !note.MatchString(got) {
			t.Errorf("%s: the two strangers are not counted once:\n%s", name, got)
		}
		got = note.ReplaceAllString(got, "")
		if name == "standard input" {
			if !strings.HasPrefix(got, "standard input: 27 alerts") {
				t.Errorf("%s: named %q", name, got[:min(60, len(got))])
			}
			got = strings.Replace(got, "standard input:", "NAME:", 1)
		} else {
			got = strings.Replace(got, both+":", "NAME:", 1)
		}
		if got != want {
			t.Errorf("%s: differs from the two logs read apart.\ngot:\n%s\nwant:\n%s", name, got, want)
		}
	}
	if left, _ := filepath.Glob(filepath.Join(os.TempDir(), "baitwire-report-*")); len(left) > 0 {
		t.Errorf("standard input was left in %v", left)
	}
}

// A write the app answered with a redirect is not one it accepted: a login
// page answers a POST it turned away with a 302. A 202 is accepted, and
// says no more than that. The two are counted apart, and both are listed.
func TestReportTellsAcceptedWritesFromRedirects(t *testing.T) {
	alerts := []string{alertLine("10:00:00", "203.0.113.9", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa")}
	access := []string{
		accessLine("10:00:01", "203.0.113.9", "POST", "/orders", 201),
		accessLine("10:00:02", "203.0.113.9", "POST", "/jobs", 202),
		accessLine("10:00:03", "203.0.113.9", "POST", "/admin/users", 302),
		accessLine("10:00:04", "203.0.113.9", "DELETE", "/admin/users/7", 403),
		accessLine("10:00:05", "203.0.113.9", "OPTIONS", "/orders", 204),
		accessLine("10:00:06", "203.0.113.9", "GET", "/old", 302),
	}
	out, err := reportOn(t, alerts, access)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"2 of these were write requests the app accepted: a POST, PUT, PATCH, DELETE or the like that it answered 2xx.",
		"1 of these was a write request it answered with a redirect, as a saved form is and as a login page does.",
		"1  POST   /jobs  202", "1  POST   /admin/users  302", "and refused 1 with 403",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "changed something") {
		t.Errorf("the report claims to know what changed:\n%s", out)
	}

	out, err = reportOn(t, alerts, access[2:]) // the redirect alone: nothing was accepted
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "the app accepted") || !strings.Contains(out, "1 of these was a write request it answered with a redirect") {
		t.Errorf("a redirect alone is no accepted write:\n%s", out)
	}
}

// Every kind of write the app accepted is listed, however many there are,
// and those it carried out come before those it only redirected: thirty
// kinds of POST that did nothing, each sent twice, do not push the two
// that did something off the report.
func TestReportListsEveryAcceptedWrite(t *testing.T) {
	alerts := []string{alertLine("10:00:00", "203.0.113.9", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa")}
	access := []string{
		accessLine("10:00:01", "203.0.113.9", "POST", "/api/admins", 201),
		accessLine("10:00:02", "203.0.113.9", "DELETE", "/api/users/alice", 204),
	}
	for i := range 30 {
		for range 2 {
			access = append(access, accessLine("10:00:03", "203.0.113.9", "POST", "/p"+word(i)+"/q"+word(i), 302))
		}
	}
	out, err := reportOn(t, alerts, access)
	if err != nil {
		t.Fatal(err)
	}
	made, deleted, last := strings.Index(out, "1  POST   /api/admins  201"), strings.Index(out, "1  DELETE /api/users/alice  204"), strings.LastIndex(out, "  302")
	if made < 0 || deleted < 0 || strings.Count(out, "  302\n") != 30 || strings.Contains(out, "more kinds of them") {
		t.Fatalf("not every accepted write is listed:\n%s", out)
	}
	// Eight rows by count come first, as for reads; below them the writes
	// that were carried out, then the rest of those that were redirected.
	below := out[strings.Index(out, "Read those first"):]
	if at := strings.Index(below, "  302"); at < strings.Index(below, "/api/admins") || at < strings.Index(below, "/api/users/alice") || last < made {
		t.Errorf("a redirected write stands before one that was carried out:\n%s", out)
	}
}

// A line longer than any serve writes is passed over without being held,
// and the lines around it are read: a log with a megabyte of something
// else in it, or a file that is no log at all, costs no more memory than
// a line does.
func TestReportDoesNotHoldALineThatIsNoLine(t *testing.T) {
	dir := t.TempDir()
	alerts := alertLine("10:00:00", "203.0.113.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env") + "\n" +
		strings.Repeat("x", maxAlertLine+70<<10) + "\n" +
		alertLine("10:00:05", "203.0.113.9", "secret_reuse", "suspect", "confirmed", "", "GET", "/admin", "aaaaaaaaaaaa") + "\n"
	access := `{"junk":"` + strings.Repeat("y", 3*maxAlertLine) + `"}` + "\n" + accessLine("10:00:06", "203.0.113.9", "GET", "/admin", 200)
	for name, text := range map[string]string{"alerts.jsonl": alerts, "access.jsonl": access, "none.jsonl": strings.Repeat("z", 8<<20)} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	var out strings.Builder
	if err := run([]string{"report", "--alert-log", filepath.Join(dir, "alerts.jsonl"), "--access-log", filepath.Join(dir, "access.jsonl")}, &out); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"2 alerts", "203.0.113.9  confirmed", "1  GET    /admin  200", "2 lines of the logs are not lines serve writes"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("the report lacks %q:\n%s", want, out.String())
		}
	}
	// No line end in 8 MiB: one stranger, and at most a line of it held at a time.
	n := 0
	held := testing.AllocsPerRun(1, func() {
		n = 0
		if err := lines(filepath.Join(dir, "none.jsonl"), func([]byte) { t.Error("a line was made of it") }, func() { n++ }); err != nil {
			t.Fatal(err)
		}
	})
	if n != 1 || held > 200 {
		t.Errorf("no line end in 8 MiB: %d strangers, %v allocations", n, held)
	}
}

// The lines serve writes about a message its webhook did not take are no
// alerts and no strangers: the report says how many messages they stand
// for, whether the two logs are apart or one.
func TestReportCountsWhatTheWebhookDidNotTake(t *testing.T) {
	alerts := []string{
		`{"id":"4c74d59ba483","ts":"2026-12-13T23:29:16Z","client":"203.0.113.24","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env"}`,
		`{"ts":"2026-12-13T23:29:17Z","signal":"not_delivered","alert":"4c74d59ba483","reason":"it answered 404 Not Found","skipped":3}`,
		`{"ts":"2026-12-13T23:59:17Z","signal":"not_delivered","reason":"256 messages were waiting for it already"}`,
	}
	access := []string{`{"ts":"2026-12-13T23:29:16Z","client":"203.0.113.24","method":"GET","path":"/.env","status":200}`}
	got, err := reportOn(t, alerts, access)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got, "alerts.jsonl: 1 alerts,") || strings.Contains(got, "passed over") ||
		!strings.Contains(got, "note: the webhook did not take 5 messages in the time of this log: its lines there say which alerts, and why.\n") {
		t.Errorf("got:\n%s", got)
	}
	both := append(append([]string{}, alerts...), access...)
	os.WriteFile("both.jsonl", []byte(strings.Join(both, "\n")+"\n"), 0o600)
	var out strings.Builder
	if err := run([]string{"report", "--alert-log", "both.jsonl", "--access-log", "both.jsonl"}, &out); err != nil {
		t.Fatal(err)
	}
	if got := out.String(); strings.Contains(got, "passed over") || !strings.Contains(got, "did not take 5 messages") {
		t.Errorf("as one log:\n%s", got)
	}
}

// The report says what blocking kept from the app and what it would have,
// as serve marked it on each request; from the logs of a serve that wrote
// no marks it says nothing, and guesses nothing from the answers.
func TestReportSaysWhatBlockingWouldHaveKeptFromTheApp(t *testing.T) {
	alerts := []string{
		alertLine("10:00:00", "203.0.113.24", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:05:00", "203.0.113.24", "secret_reuse", "suspect", "confirmed", "", "GET", "/api/x", "4f9c2a7b1e8d"),
		alertLine("10:00:00", "198.51.100.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
	}
	marked := func(line, marks string) string { return line[:len(line)-1] + marks + "}" }
	access := func(marks bool, confirmed string) []string {
		m := func(line, s string) string {
			if !marks {
				return line
			}
			return marked(line, s)
		}
		return []string{
			accessLine("09:59:00", "203.0.113.24", "GET", "/", 200), // before any signal
			m(accessLine("10:01:00", "203.0.113.24", "GET", "/a", 200), `,"level":"suspect"`),
			m(accessLine("10:02:00", "203.0.113.24", "GET", "/missing", 404), `,"level":"suspect"`),
			// A not-found answer that is a page: the status says nothing of who answered.
			m(accessLine("10:04:59", "203.0.113.24", "GET", "/api/x", 200), confirmed),
			m(accessLine("10:06:00", "203.0.113.24", "GET", "/b", 200), confirmed),
			m(accessLine("10:07:00", "203.0.113.24", "POST", "/api/checkins", 500), confirmed),
			m(accessLine("10:03:00", "198.51.100.9", "GET", "/c", 200), `,"level":"suspect","trail":true`),
		}
	}
	would := "note: the app was passed 3 requests of 1 client that was confirmed at the time: --policy block gives those its not-found answer."
	early := "note: the app was passed 3 requests of 2 clients that were suspect at the time: --block-from suspect refuses those too, and with them whoever shares the address."
	onward := "note: 1 request of those, of 1 client, came once the client was on the trail, from one trap on to the next: --block-from trail refuses these, and not the rest a suspect sent."
	did := "note: 3 requests of 1 client got the not-found answer in the app's place: it was blocked."
	for name, c := range map[string]struct {
		access       []string
		args         []string
		want, wantNo []string
	}{
		"alerts only":           {access(true, `,"level":"confirmed"`), nil, []string{would, early, onward}, []string{did}},
		"blocked":               {access(true, `,"level":"confirmed","blocked":true`), nil, []string{did, early}, []string{would}},
		"a serve with no marks": {access(false, ""), nil, nil, []string{"--policy block gives", "--block-from suspect refuses", "in the app's place"}},
		"one client":            {access(true, `,"level":"confirmed"`), []string{"--client", "203.0.113.24"}, nil, []string{"--policy block gives", "--block-from suspect refuses"}},
		"without an access log": {nil, nil, nil, []string{"--policy block gives", "--block-from suspect refuses"}},
	} {
		out, err := reportOn(t, alerts, c.access, c.args...)
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: lacks %q:\n%s", name, want, out)
			}
		}
		for _, no := range c.wantNo {
			if strings.Contains(out, no) {
				t.Errorf("%s: says %q:\n%s", name, no, out)
			}
		}
	}
}

// Lines a newer baitwire wrote are not read as if their fields still meant
// what they mean here: report passes them over and says so. Lines with no
// version, from before there was one, and lines of this version are read.
func TestReportPassesOverLinesOfANewerVersion(t *testing.T) {
	v := func(n, line string) string { return `{"v":` + n + `,` + line[1:] }
	alerts := []string{
		alertLine("10:00:00", "198.51.100.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		v("1", alertLine("10:00:05", "198.51.100.9", "secret_reuse", "suspect", "confirmed", "", "GET", "/api/x", "4f9c2a7b1e8d")),
		v("2", alertLine("10:00:09", "203.0.113.5", "trap_hit", "normal", "suspect", "env", "GET", "/.env")),
	}
	access := []string{
		accessLine("10:00:01", "198.51.100.9", "GET", "/", 200),
		v("1", accessLine("10:00:02", "198.51.100.9", "GET", "/about", 200)),
		v("7", accessLine("10:00:03", "198.51.100.9", "GET", "/later", 200)),
	}
	out, err := reportOn(t, alerts, access)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"alerts.jsonl: 2 alerts,",
		"2 lines of the logs were written by a newer baitwire and passed over: this one reads the alert log up to v1 and the access log up to v1. Read them with the baitwire that wrote them.",
		"198.51.100.9  confirmed",
		"2 requests in all",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "203.0.113.5") || strings.Contains(out, "/later") || strings.Contains(out, "not lines serve writes") {
		t.Errorf("a newer line was read, or called no line of serve's:\n%s", out)
	}
	// With none, no such note.
	if out, _ = reportOn(t, alerts[:2], access[:2]); strings.Contains(out, "newer baitwire") {
		t.Errorf("a note with no newer line:\n%s", out)
	}
	// Both logs in one file: each newer line is counted once, whichever log's it is.
	both := append(append([]string{}, alerts...), access...)
	both = append(both, v("2", accessLine("10:00:04", "198.51.100.9", "GET", "/more", 200)))
	out, err = reportOn(t, both, nil, "--access-log", "alerts.jsonl")
	if err != nil || !strings.Contains(out, "3 lines of the logs were written by a newer baitwire and passed over") || !strings.Contains(out, "2 requests in all") || strings.Contains(out, "not lines serve writes") {
		t.Errorf("one file for both: %v\n%s", err, out)
	}
	// An export says what it could not read, and does not say a client is
	// nowhere when it may be in those lines.
	for _, format := range []string{"md", "json"} {
		out, err = reportOn(t, alerts, access, "--client", "198.51.100.9", "--export", format)
		if err != nil || !strings.Contains(out, "2 lines of the logs that a newer baitwire wrote, whatever they hold of this client: this one reads the alert log up to v1 and the access log up to v1.") || strings.Contains(out, "/later") {
			t.Errorf("export %s: %v\n%s", format, err, out)
		}
	}
	_, err = reportOn(t, alerts, access, "--client", "203.0.113.5", "--export", "md")
	if err == nil || !strings.Contains(err.Error(), "the logs hold nothing of 203.0.113.5 that this baitwire reads") || !strings.Contains(err.Error(), "2 lines of the logs were not read: a newer baitwire wrote them") {
		t.Errorf("an export of a client only newer lines name: %v", err)
	}
	if _, err = reportOn(t, alerts[:2], access[:2], "--client", "203.0.113.5", "--export", "md"); err == nil || strings.Contains(err.Error(), "newer") {
		t.Errorf("an export of a client no line names: %v", err)
	}
}

// A client on the trail is told so wherever a report names it, and what it
// asked at a trap with a value in its path is a trap's, not the app's.
func TestReportTellsATrail(t *testing.T) {
	trail := func(at, client, decoy, path, evidence string) string {
		line := alertLine(at, client, guard.SignalTrail, "suspect", "suspect", decoy, "GET", path)
		return line[:len(line)-1] + `,"evidence":"` + evidence + `"}`
	}
	const at = "/api/internal/tenants/[4f9c2a7b1e8d]/export"
	alerts := []string{
		alertLine("10:00:00", "203.0.113.24", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:01:00", "203.0.113.24", "trap_hit", "suspect", "suspect", "export", "GET", at),
		trail("10:01:00", "203.0.113.24", "export", at, guard.EvidenceTrail),
		alertLine("10:00:00", "198.51.100.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		alertLine("10:01:00", "198.51.100.9", "trap_hit", "suspect", "suspect", "git-config", "GET", "/.git/config"),
		trail("10:01:00", "198.51.100.9", "git-config", "/.git/config", guard.EvidenceSecondTrap),
	}
	access := []string{accessLine("10:01:00", "203.0.113.24", "GET", "/api/internal/tenants/*/export", 401)}
	for name, c := range map[string]struct{ args, want []string }{
		"all": {nil, []string{"0 confirmed, 2 suspect", "went for the locked trap", "on the trail: it went on from one trap to a second that holds secrets"}},
		"one": {[]string{"--client", "203.0.113.24"}, []string{"went on from a trap to the locked one, " + at + "\n            suspect, on the trail", "(1 request in all, 1 of them for traps"}},
		"two": {[]string{"--client", "198.51.100.9"}, []string{"went on to a second trap, /.git/config\n            suspect, on the trail"}},
	} {
		out, err := reportOn(t, alerts, access, c.args...)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !strings.Contains(out, want) {
				t.Errorf("%s: lacks %q:\n%s", name, want, out)
			}
		}
	}
	page := filepath.Join(t.TempDir(), "r.html")
	if _, err := reportOn(t, alerts, access, "--html", page); err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(page)
	for _, want := range []string{"Went on from a trap to the locked one", "Went on from a trap to a second one", "went on from one to the next, and sent no fake secret back", "On the trail. "} {
		if !strings.Contains(string(html), want) {
			t.Errorf("the page lacks %q", want)
		}
	}
	var watched strings.Builder
	show := &alertLines{t: newTerm(strings.NewReader(""), &watched)}
	for _, line := range alerts {
		var l logged
		json.Unmarshal([]byte(line), &l)
		show.show(l)
	}
	for _, want := range []string{"went on from a trap to the locked one", guard.Why(guard.EvidenceTrail), "went on to a second trap, /.git/config", guard.Why(guard.EvidenceSecondTrap)} {
		if !strings.Contains(watched.String(), want) {
			t.Errorf("watch lacks %q:\n%s", want, watched.String())
		}
	}
}
