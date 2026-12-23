package main

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// allowAdmin answers POST /allow/reload as serve does, by reading the file.
func allowAdmin(t *testing.T, file string, released ...string) (addr string, asked *int) {
	asked = new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method+" "+r.URL.Path != "POST /allow/reload" {
			http.NotFound(w, r)
			return
		}
		*asked++
		s := guard.AllowState{File: file, Entries: []guard.Allowed{}, Released: released, Flag: []string{"10.9.0.0/16"}}
		raw, _ := os.ReadFile(file)
		entries, err := guard.ParseAllow(raw)
		if err != nil {
			s.Error = err.Error()
			w.WriteHeader(http.StatusUnprocessableEntity)
		} else if entries != nil {
			s.Entries = entries
		}
		json.NewEncoder(w).Encode(s)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), asked
}

func TestAllowAddsAClientWithItsNote(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allow.txt")
	admin, asked := allowAdmin(t, file, "203.0.113.7")
	today := time.Now().Format("2006-01-02")
	var out strings.Builder
	if err := run([]string{"allow", "--file", file, "--admin", admin, "--add", "203.0.113.7", "--note", " the  uptime\tcheck "}, &out); err != nil {
		t.Fatal(err)
	}
	line := "203.0.113.7\tthe uptime check, added " + today + "\n"
	if raw, _ := os.ReadFile(file); string(raw) != line {
		t.Errorf("the file holds %q, want %q", raw, line)
	}
	want := "added to " + file + ": " + line +
		file + " lets these through, with no traps and no alerts:\n  203.0.113.7  the uptime check, added " + today + "\n" +
		"and from serve's --allow: 10.9.0.0/16\n" +
		"released, since the list now covers it: 203.0.113.7\n"
	if out.String() != want || *asked != 1 {
		t.Errorf("said %q, want %q; serve was asked %d times", out.String(), want, *asked)
	}
	if info, _ := os.Stat(file); info.Mode().Perm()&0o600 != 0o600 {
		t.Errorf("the file's mode is %v", info.Mode())
	}

	// What the file covers already is not written twice; a range that is
	// new is added, and an editor's open last line is ended first.
	os.WriteFile(file, []byte(line+"# by hand\n2001:db8:1:2::/64 the office"), 0o644)
	out.Reset()
	if err := run([]string{"allow", "--file", file, "--admin", admin, "--add", "2001:db8:1:2::9", "--note", "a desk"}, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(out.String(), file+" already has it: 2001:db8:1:2::/64  the office\n") {
		t.Errorf("for a client the file covers: %q", out.String())
	}
	if err := run([]string{"allow", "--file", file, "--admin", admin, "--add", "::ffff:10.20.0.0/112", "--note", "scanners"}, &out); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(file)
	if want := line + "# by hand\n2001:db8:1:2::/64 the office\n10.20.0.0/16\tscanners, added " + today + "\n"; string(raw) != want {
		t.Errorf("the file holds %q, want %q", raw, want)
	}

	// Without --add, serve reads the file again and the list is told.
	out.Reset()
	if err := run([]string{"allow", "--file", file, "--admin", admin}, &out); err != nil || strings.Count(out.String(), "\n  ") != 3 || *asked != 4 {
		t.Errorf("without --add: %v %q, asked %d", err, out.String(), *asked)
	}
	// And with no serve to ask, the file itself is.
	out.Reset()
	if err := run([]string{"allow", "--file", file, "--admin", ""}, &out); err != nil || !strings.Contains(out.String(), "  10.20.0.0/16       scanners, added "+today+"\n") {
		t.Errorf("with no serve: %v %q", err, out.String())
	}
	out.Reset()
	if err := run([]string{"allow", "--file", filepath.Join(t.TempDir(), "none"), "--admin", ""}, &out); err != nil || !strings.HasSuffix(out.String(), "none lets nobody through: it is empty, or not there\n") {
		t.Errorf("with no file: %v %q", err, out.String())
	}
}

func TestAllowRefusesWhatItCannotStandFor(t *testing.T) {
	file := filepath.Join(t.TempDir(), "allow.txt")
	admin, asked := allowAdmin(t, file)
	for _, c := range []struct {
		args []string
		why  string
	}{
		{[]string{"--add", "203.0.113.7"}, `--add needs --note: say what the client is`},
		{[]string{"--add", "203.0.113.7", "--note", " \t "}, `--add needs --note`},
		{[]string{"--add", "monitor.example", "--note", "x"}, `--add: "monitor.example" is neither an address nor a CIDR range`},
		{[]string{"--add", "203.0.113.7", "--note", strings.Repeat("n", 201)}, "--note is at most 200 bytes, got 201"},
		{[]string{"--add", "203.0.113.7", "--note", "a\x1b[2Jb"}, "--note has a character that does not print"},
		{[]string{"--note", "the uptime check"}, "--note says what a client is, so it needs --add ADDRESS"},
		{[]string{"--file", "-"}, "--file - writes the line --add makes, so it needs --add"},
		{[]string{"203.0.113.7"}, `allow takes only flags, got "203.0.113.7"`},
		// A range is named as it is: this one is sixteen million addresses.
		{[]string{"--add", "203.0.113.7/8", "--note", "x"}, "--add: 203.0.113.7/8 is the range 203.0.0.0/8, 16777216 addresses: name the range so, or the address alone"},
		{[]string{"--add", "2001:db8:1:2::9/32", "--note", "x"}, "is the range 2001:db8::/32, 2^96 addresses"},
		{[]string{"--add", "0.0.0.0/0", "--note", "x"}, "--add: 0.0.0.0/0 is every client; to serve without traps, run serve without --plan"},
		{[]string{"--add", "::/0", "--note", "x"}, "is every client"},
	} {
		var out strings.Builder
		err := run(append([]string{"allow", "--file", file, "--admin", admin}, c.args...), &out)
		if err == nil || !strings.Contains(err.Error(), c.why) {
			t.Errorf("%q: %v, want %s", c.args, err, c.why)
		}
	}
	if _, err := os.Stat(file); err == nil || *asked != 0 {
		t.Errorf("a refused call wrote the file, or asked serve (%d)", *asked)
	}

	// A file with a mistake is left as it is: the line would wait behind it.
	broken := "203.0.113.7 the uptime check\nmonitor.example the other\n"
	os.WriteFile(file, []byte(broken), 0o644)
	var out strings.Builder
	err := run([]string{"allow", "--file", file, "--admin", admin, "--add", "198.51.100.4", "--note", "x"}, &out)
	if err == nil || !strings.Contains(err.Error(), `allow.txt: line 2: "monitor.example" is neither an address nor a CIDR range`+"\nNothing was added") {
		t.Errorf("a file with a mistake: %v", err)
	}
	if raw, _ := os.ReadFile(file); string(raw) != broken {
		t.Errorf("it was changed: %q", raw)
	}
	// serve says the same of it, and that its list is as before.
	if err := run([]string{"allow", "--file", file, "--admin", admin}, &out); err == nil || !strings.Contains(err.Error(), "serve did not take the file, and its list is as before: line 2") {
		t.Errorf("serve with the mistake: %v", err)
	}
}

func TestAllowWhenServeIsNotThereOrHasNoFile(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "allow.txt")
	// No serve: the line is written, and the call fails with what follows from it.
	var out strings.Builder
	err := run([]string{"allow", "--file", file, "--admin", "127.0.0.1:1", "--add", "203.0.113.7", "--note", "the uptime check"}, &out)
	if err == nil || status(err, &strings.Builder{}) != 2 || !strings.Contains(err.Error(), "no answer from serve's admin listener at 127.0.0.1:1") || !strings.Contains(err.Error(), "The file is written: serve reads it when it starts, and when it is sent SIGHUP") {
		t.Errorf("with no serve: %v", err)
	}
	if raw, _ := os.ReadFile(file); !strings.HasPrefix(string(raw), "203.0.113.7\tthe uptime check, added ") || !strings.HasPrefix(out.String(), "added to ") {
		t.Errorf("the file holds %q; said %q", raw, out.String())
	}
	// Told to leave serve alone, it does, and says when the file is read.
	out.Reset()
	if err := run([]string{"allow", "--file", file, "--admin", "", "--add", "198.51.100.4", "--note", "a scanner"}, &out); err != nil || !strings.HasSuffix(out.String(), "serve reads the file when it starts, and when it is sent SIGHUP.\n") {
		t.Errorf("with --admin empty: %v %q", err, out.String())
	}
	// A serve without --allow-file lets nobody through for the file: said, not passed over.
	bare := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "serve runs without --allow-file", http.StatusNotFound)
	}))
	defer bare.Close()
	err = run([]string{"allow", "--file", file, "--admin", strings.TrimPrefix(bare.URL, "http://")}, &out)
	if err == nil || !strings.Contains(err.Error(), "runs without --allow-file, so it lets nobody through for this file: start it with --allow-file "+file) {
		t.Errorf("a serve with no allow file: %v", err)
	}
	// A serve that reads another file than the one written: the client is
	// not let through, and the call does not pass for done.
	other, asked := allowAdmin(t, filepath.Join(dir, "serves.txt"))
	out.Reset()
	err = run([]string{"allow", "--file", file, "--admin", other, "--add", "192.0.2.77", "--note", "a desk"}, &out)
	if err == nil || status(err, &strings.Builder{}) != 2 || *asked != 1 || !strings.Contains(err.Error(), "serves.txt, and 192.0.2.77 is not in it: it is not let through. Name serve's file with --file") {
		t.Errorf("a serve with another file: %v", err)
	}
	// --file - makes the line and nothing else, for a file kept elsewhere.
	out.Reset()
	if err := run([]string{"allow", "--file", "-", "--admin", "127.0.0.1:1", "--add", "2001:db8::/48", "--note", "the lab"}, &out); err != nil || out.String() != "2001:db8::/48\tthe lab, added "+time.Now().Format("2006-01-02")+"\n" {
		t.Errorf("--file -: %v %q", err, out.String())
	}
}

// reads makes a client's trap reads: one every gap, n times, from 00:00:00.
func reads(client, decoy, path string, gap time.Duration, n int) (lines []string) {
	for i := range n {
		at := time.Date(2026, 12, 13, 0, 0, 0, 0, time.UTC).Add(time.Duration(i) * gap)
		from := "suspect"
		if i == 0 {
			from = "normal"
		}
		lines = append(lines, fmt.Sprintf(`{"ts":%q,"client":%q,"signal":"trap_hit","from":%q,"level":"suspect","decoy":%q,"method":"GET","path":%q}`, at.Format(time.RFC3339Nano), client, from, decoy, path))
	}
	return lines
}

func TestSteady(t *testing.T) {
	events := func(lines []string) (out []guard.Event) {
		for _, l := range lines {
			var e guard.Event
			if err := json.Unmarshal([]byte(l), &e); err != nil {
				t.Fatal(err)
			}
			out = append(out, e)
		}
		return out
	}
	locked := map[string]bool{"export": true}
	every5 := events(reads("c", "env", "/.env", 5*time.Minute, 12))
	if p, ok := steady(every5, locked); !ok || p.path != "/.env" || p.every != 5*time.Minute || p.reads != 12 {
		t.Errorf("every five minutes: %+v %v", p, ok)
	}
	// A beat missed, and the reads a little off the beat: still a schedule.
	jitter := parts(every5, 0, 4, 5, 12)
	for i := range jitter {
		jitter[i].TS = jitter[i].TS.Add(time.Duration(i%3) * 4 * time.Second)
	}
	if p, ok := steady(jitter, locked); !ok || p.reads != 11 {
		t.Errorf("with a beat missed: %+v %v", p, ok)
	}
	// Lines left out are reads all the same: one a minute that each stand for six.
	thinned := events(reads("c", "env", "/.env", time.Minute, 8))
	for i := range thinned[1:] {
		thinned[i+1].Skipped = 5
	}
	if p, ok := steady(thinned, locked); !ok || p.every != 10*time.Second || p.reads != 43 || about(p.every) != "10 s" {
		t.Errorf("thinned: %+v %v", p, ok)
	}
	// A hundred reads in ten seconds, as serve thins them: twenty-one lines,
	// and one ten minutes later that stands for the seventy-nine left out.
	thinnedBurst := events(reads("c", "env", "/.env", 100*time.Millisecond, 22))
	thinnedBurst[21].TS, thinnedBurst[21].Skipped = thinnedBurst[20].TS.Add(10*time.Minute), 79
	nightly := events(append(reads("c", "env", "/.env", 24*time.Hour, 6), reads("c", "backup", "/backup/", 24*time.Hour, 5)...))
	if p, ok := steady(nightly, locked); !ok || p.path != "/.env" || about(p.every) != "24 h" || p.others != 1 {
		t.Errorf("nightly: %+v %v", p, ok)
	}
	for name, es := range map[string][]guard.Event{
		"a burst":                 events(reads("c", "env", "/.env", time.Second, 40)),
		"a burst of six minutes":  events(reads("c", "env", "/.env", time.Second, 400)),
		"a burst and a late read": pacedSec(every5, 0, 1, 2, 3, 360),
		"three bursts":            pacedSec(every5, 0, 1, 2, 3, 4, 420, 421, 422, 423, 424, 1860, 1861),
		"a thinned burst":         thinnedBurst,
		"faster than ten seconds": events(reads("c", "env", "/.env", 9*time.Second, 60)),
		"a pace and a long pause": pacedAt(every5, 0, 5, 10, 15, 20, 25, 600, 605, 610, 1200),
		"four reads":              events(reads("c", "env", "/.env", 5*time.Minute, 4)),
		"no pace":                 pacedAt(every5, 0, 1, 2, 30, 31, 55, 140, 141, 200, 290),
		"a locked trap too":       append(events(reads("c", "export", "/api/internal/export", time.Hour, 1)), every5...),
		"a secret sent back":      append(parts(every5, 0, 12), guard.Event{Client: "c", Signal: "secret_reuse", Level: "confirmed"}),
		"a foreign secret":        append(parts(every5, 0, 12), guard.Event{Client: "c", Signal: "foreign_secret", Level: "suspect"}),
		"nothing":                 nil,
	} {
		if p, ok := steady(es, locked); ok {
			t.Errorf("%s is taken for a schedule: %+v", name, p)
		}
	}
	for d, want := range map[time.Duration]string{400 * time.Millisecond: "1 s", 90 * time.Second: "90 s", 5 * time.Minute: "5 min", 61 * time.Minute: "61 min", 23*time.Hour + 58*time.Minute: "24 h"} {
		if got := about(d); got != want {
			t.Errorf("about(%s) = %q, want %q", d, got, want)
		}
	}
}

// parts copies the events of the half-open ranges given as pairs.
func parts(es []guard.Event, pairs ...int) (out []guard.Event) {
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, es[pairs[i]:pairs[i+1]]...)
	}
	return out
}

// pacedSec is as many of the events, moved to the given seconds.
func pacedSec(es []guard.Event, seconds ...int) (out []guard.Event) {
	for i, s := range seconds {
		e := es[i]
		e.TS = es[0].TS.Add(time.Duration(s) * time.Second)
		out = append(out, e)
	}
	return out
}

// pacedAt is as many of the events, moved to the given minutes.
func pacedAt(es []guard.Event, minutes ...int) (out []guard.Event) {
	for i, m := range minutes {
		e := es[i]
		e.TS = es[0].TS.Add(time.Duration(m) * time.Minute)
		out = append(out, e)
	}
	return out
}

func TestReportNamesClientsOnASchedule(t *testing.T) {
	var alerts []string
	alerts = append(alerts, reads("203.0.113.7", "env", "/.env", 5*time.Minute, 30)...)
	alerts = append(alerts, reads("2001:db8:1:2::/64", "backup", "/backup/", time.Hour, 6)...)
	alerts = append(alerts, reads("198.51.100.4", "env", "/.env", time.Second, 9)...)   // a scanner's burst
	alerts = append(alerts, reads("192.0.2.200", "env", "/.env", 10*time.Minute, 7)...) // in the allow file since
	alerts = append(alerts, alertLine("09:00:00", "192.0.2.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env"))
	alerts = append(alerts, reads("198.51.100.50", "env", "/.env", time.Minute, 8)...) // at a pace, and it deletes things
	alerts = append(alerts, reads("198.51.100.60", "env", "/.env", time.Hour, 6)...)   // a scanner on a timer: more traps, more paths
	alerts = append(alerts, reads("198.51.100.60", "backup", "/backup/", 24*time.Hour, 1)...)
	access := []string{
		accessLine("00:00:00", "203.0.113.7", "GET", "/.env", 200),
		accessLine("00:00:01", "198.51.100.50", "GET", "/.env", 200),
		accessLine("00:00:02", "198.51.100.50", "DELETE", "/api/users/7", 204),
		accessLine("00:00:03", "198.51.100.60", "GET", "/.env", 200),
		accessLine("00:00:04", "198.51.100.60", "GET", "/wp-login.php", 404),
		accessLine("00:00:05", "198.51.100.60", "POST", "/xmlrpc.php", 404),
	}
	file := write(t, "allow.txt", "192.0.2.0/24 the lab\n")
	out, err := reportOn(t, alerts, access, "--allow-file", file)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"0 confirmed, 7 suspect, 0 back to normal.",
		"On a schedule  suspects that came back to one trap at a steady pace, as a monitor or a scanner on a timer does",
		"  203.0.113.7        /.env every 5 min, 30 times, last at 02:25:00; asked the app for nothing else",
		"  2001:db8:1:2::/64  /backup/ every 60 min, 6 times, last at 05:00:00; asked the app for nothing else",
		"  198.51.100.60      /.env every 60 min, 6 times, last at 05:00:00; read 1 other trap; sent 2 other requests, no write the app took",
		`  If one is yours, let it through for good: baitwire allow --add ADDRESS --note "what it is"`,
		"  If you do not know whose it is, leave it: a client let through meets no trap and raises no alert.",
		"  1 client that " + file + " names left out.",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
	at := strings.Index(out, "On a schedule")
	if at < 0 || strings.Contains(out[at:], "198.51.100.4") || strings.Contains(out[at:], "192.0.2.") || strings.Contains(out[at:], "198.51.100.50") {
		t.Errorf("the schedule part names a client it should not:\n%s", out)
	}
	// With nothing on a schedule the report is as it was.
	out, err = reportOn(t, alerts[len(alerts)-1:], nil)
	if err != nil || strings.Contains(out, "On a schedule") {
		t.Errorf("one trap read: %v\n%s", err, out)
	}
	// With no access log it says that the rest is not known; and an allow
	// file that is not there yet is an empty one, as it is to serve.
	out, err = reportOn(t, alerts, nil, "--allow-file", "nowhere.txt")
	if err != nil || !strings.Contains(out, "  With no access log, what else they asked the app for is not known.") || !strings.Contains(out, "  198.51.100.50      /.env every 60 s, 8 times") || !strings.Contains(out, "  192.0.2.200  ") {
		t.Errorf("with no access log and no allow file: %v\n%s", err, out)
	}
	if _, err := reportOn(t, alerts, nil, "--allow-file", write(t, "allow.txt", "what\n")); err == nil || !strings.Contains(err.Error(), "line 1") {
		t.Errorf("an allow file with a mistake: %v", err)
	}
	// One nobody named, with a mistake, does not stop the report.
	t.Chdir(t.TempDir())
	os.WriteFile(allowFile, []byte("what\n"), 0o644)
	os.WriteFile("alerts.jsonl", []byte(strings.Join(alerts, "\n")+"\n"), 0o600)
	var b strings.Builder
	if err := run([]string{"report"}, &b); err != nil || !strings.Contains(b.String(), "192.0.2.200") {
		t.Errorf("with a default allow file that cannot be read: %v\n%s", err, b.String())
	}
}

// serve reads the allow file at start and when it is sent SIGHUP, and does
// not start with one it cannot read.
func TestServeReadsTheAllowFile(t *testing.T) {
	withTerminal(t, false)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/account" {
			io.WriteString(w, "the account")
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()
	dir := t.TempDir()
	plan, secret := write(t, "plan.json", testPlan), write(t, "secret", strings.Repeat("k", 40))
	file := filepath.Join(dir, "allow.txt")
	args := func(listen string) []string {
		return []string{"serve", "--listen", listen, "--upstream", up.URL, "--plan", plan, "--secret-file", secret,
			"--alert-log", filepath.Join(dir, "alerts.jsonl"), "--access-log", filepath.Join(dir, "access.jsonl"), "--allow-file", file}
	}
	os.WriteFile(file, []byte("127.0.0.1 this test\nmonitor.example\n"), 0o644)
	if err := run(args("127.0.0.1:0"), io.Discard); err == nil || !strings.Contains(err.Error(), `--allow-file: `+file+`: line 2: "monitor.example" is neither an address nor a CIDR range`) {
		t.Fatalf("a file with a mistake at start: %v", err)
	}
	os.WriteFile(file, []byte("127.0.0.1 this test\n"), 0o644)

	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	out := &shared{}
	log.SetOutput(out)
	defer log.SetOutput(os.Stderr)
	done := make(chan error, 1)
	go func() { done <- run(args(addr), io.Discard) }()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	get := func(path string) string {
		resp, err := c.Get("http://" + addr + path)
		if err != nil {
			return "no answer: " + err.Error()
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return fmt.Sprintf("%d %.4s", resp.StatusCode, body)
	}
	for i := 0; get("/account") != "200 the "; i++ { // serve learns the app before it listens
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
		if i == 400 {
			t.Fatal("serve never listened")
		}
	}
	waitFor := func(said string) {
		t.Helper()
		for i := 0; !strings.Contains(out.String(), said); i++ {
			if i == 200 {
				t.Fatalf("serve never said %q:\n%s", said, out.String())
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	waitFor("1 line of " + file + " let through\n")
	if got := get("/.env"); !strings.HasPrefix(got, "404") {
		t.Errorf("let through, this client got %q for a trap's path, not the app's answer", got)
	}
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	// A mistake, and the list stays; then nobody in it, and the trap answers.
	os.WriteFile(file, []byte("what\n"), 0o644)
	if err := self.Signal(syscall.SIGHUP); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}
	waitFor(`line 1: "what" is neither an address nor a CIDR range; the list is as before, 1 line`)
	if got := get("/.env"); !strings.HasPrefix(got, "404") {
		t.Errorf("after a file with a mistake this client got %q", got)
	}
	os.WriteFile(file, []byte("# nobody\n"), 0o644)
	self.Signal(syscall.SIGHUP)
	waitFor("allow file: read again, 0 lines of " + file + " let through")
	if got := get("/.env"); got != "200 KEY=" {
		t.Errorf("taken out of the file this client got %q, not the trap", got)
	}
	self.Signal(os.Interrupt)
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
}
