package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode"
)

// shared is a buffer the watcher writes and the test reads.
type shared struct {
	mu sync.Mutex
	b  strings.Builder
}

func (s *shared) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *shared) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// until waits for the watcher to have written want.
func until(t *testing.T, out *shared, want string) {
	t.Helper()
	for i := 0; !strings.Contains(out.String(), want); i++ {
		if i == 2000 { // ten seconds: a busy machine is slow, not wrong
			t.Fatalf("watch never wrote %q:\n%s", want, out.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// watch waits for a log that is not there, shows the last alerts of one
// that is, then each new line as it is written, whole lines only, and
// starts over when the log is rotated.
func TestWatchFollowsTheAlertLog(t *testing.T) {
	file := filepath.Join(t.TempDir(), "alerts.jsonl")
	out := &shared{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- watch(ctx, file, 2, &term{w: out}, 5*time.Millisecond)
	}()
	until(t, out, "is not there yet: waiting for serve to write it")

	add := func(s string) {
		t.Helper()
		f, err := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(s)
	}
	// The log appears with its first lines in it: made empty and then
	// written, watch may look in between and count none of them as there.
	first := alertLine("10:00:00", "198.51.100.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env") + "\n" +
		alertLine("10:00:01", "198.51.100.1", "trap_hit", "suspect", "suspect", "git-head", "GET", "/.git/HEAD") + "\n" +
		"junk\n" +
		alertLine("10:00:02", "198.51.100.1", "trap_hit", "suspect", "suspect", "git-config", "GET", "/.git/config") + "\n"
	if err := os.WriteFile(file+".new", []byte(first), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(file+".new", file); err != nil {
		t.Fatal(err)
	}
	until(t, out, "3 alerts so far, the last 2 below")
	until(t, out, "10:00:02  198.51.100.1     suspect               read the trap /.git/config\n")
	if strings.Contains(out.String(), "/.env") || !strings.Contains(out.String(), "/.git/HEAD") {
		t.Errorf("--last 2 did not show the last two alerts and no more:\n%s", out.String())
	}

	// Half a line is not an alert yet.
	whole := alertLine("10:00:30", "198.51.100.1", "secret_reuse", "suspect", "confirmed", "", "POST", "/login", "aaaaaaaaaaaa")
	add(whole[:40])
	time.Sleep(30 * time.Millisecond)
	if strings.Contains(out.String(), "10:00:30") {
		t.Fatalf("half a line was shown:\n%s", out.String())
	}
	add(whole[40:] + "\n")
	until(t, out, "10:00:30  198.51.100.1     suspect -> confirmed  sent back a fake secret made for it alone, on POST /login\n")
	until(t, out, "baitwire report --client 198.51.100.1")

	// Rotated: the new file is read from its start.
	if err := os.Rename(file, file+".1"); err != nil {
		t.Fatal(err)
	}
	add(alertLine("11:00:00", "2001:db8:1:2::/64", "released", "confirmed", "normal", "", "", "") + "\n")
	until(t, out, "11:00:00  2001:db8:1:2::/64  confirmed -> normal   was released through the admin listener\n")

	// Cut short in place, as logrotate's copytruncate does: the same.
	if err := os.Truncate(file, 0); err != nil {
		t.Fatal(err)
	}
	time.Sleep(40 * time.Millisecond)
	add(alertLine("12:00:00", "198.51.100.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env") + "\n")
	until(t, out, "12:00:00  198.51.100.9       normal -> suspect     read the trap /.env\n")

	// A line longer than any alert is let go, and the alert after it shown.
	add(strings.Repeat("x", maxAlertLine+70000))
	time.Sleep(30 * time.Millisecond)
	add(`","signal":"trap_hit"}` + "\n" + alertLine("12:30:00", "198.51.100.9", "trap_hit", "suspect", "suspect", "git-head", "GET", "/.git/HEAD") + "\n")
	until(t, out, "12:30:00  198.51.100.9       suspect               read the trap /.git/HEAD\n")

	// A path is the client's to write: it is shown as text.
	add(`{"ts":"2026-12-13T13:00:00Z","client":"198.51.100.9","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/a\u001b[2J\r\n13:00:01  10.0.0.1  normal  nothing to see"}` + "\n")
	until(t, out, `on GET /a\u001b[2J\u000d\u000a13:00:01  10.0.0.1  normal  nothing to see`)

	cancel()
	if err := <-done; err != nil {
		t.Errorf("watch ended with %v, want nothing: Ctrl-C is how it ends", err)
	}
	for _, r := range out.String() {
		if r != '\n' && !unicode.IsPrint(r) {
			t.Fatalf("what watch wrote holds %U, which a client sent:\n%q", r, out.String())
		}
	}
}

func TestWatchShowsAllThatIsThereAndTakesACount(t *testing.T) {
	out := &shared{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- watch(ctx, "testdata/visit/alerts.jsonl", 100, &term{w: out}, 5*time.Millisecond)
	}()
	until(t, out, "27 alerts so far. Ctrl-C stops.")
	until(t, out, "23:29:29  127.0.0.1        suspect -> confirmed  sent back a fake secret made for it alone, on GET /api/internal/export")
	until(t, out, "on GET /api/checkins")
	cancel()
	<-done
	if n := strings.Count(out.String(), "\n"); n != 27+5 { // a title, the header, what the evidence is worth under each of the two rises, and the hint under the confirmation
		t.Errorf("%d lines for 27 alerts:\n%s", n, out.String())
	}
	if err := run([]string{"watch", "--last", "-1"}, &strings.Builder{}); err == nil {
		t.Error("a negative --last is taken")
	}

	// --last 0: none of what is there, and what comes after.
	file := filepath.Join(t.TempDir(), "alerts.jsonl")
	line := alertLine("10:00:00", "198.51.100.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env") + "\n"
	if err := os.WriteFile(file, []byte(strings.Repeat(line, 3)), 0o600); err != nil {
		t.Fatal(err)
	}
	out = &shared{}
	ctx, cancel = context.WithCancel(context.Background())
	go func() {
		done <- watch(ctx, file, 0, &term{w: out}, 5*time.Millisecond)
	}()
	until(t, out, "3 alerts so far, and the new ones below as they come")
	until(t, out, "what it did\n")
	f, err := os.OpenFile(file, os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	f.WriteString(alertLine("10:00:09", "198.51.100.1", "trap_hit", "suspect", "suspect", "git-head", "GET", "/.git/HEAD") + "\n")
	f.Close()
	until(t, out, "10:00:09")
	cancel()
	<-done
	if strings.Contains(out.String(), "/.env") {
		t.Errorf("--last 0 showed what was there:\n%s", out.String())
	}
}

// serve's standard output, piped in: every alert in it is shown, the
// access log's lines and what is no line at all are passed over, and a
// line too long to be an alert does not take the next one with it.
// Under the line that confirms a client watch says how far it got, in the
// words a message uses: what the app accepted, and apart from it what it
// only redirected.
func TestWatchSaysHowFarAConfirmedClientGot(t *testing.T) {
	in := `{"ts":"2026-12-13T23:29:29Z","client":"203.0.113.24","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/api/export","since":"2026-12-13T23:29:16Z","served":43,"writes":2,"redirected":1}
{"ts":"2026-12-13T23:30:00Z","client":"203.0.113.25","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/x","since":"2026-12-13T23:29:16Z","served":3}
{"ts":"2026-12-13T23:31:00Z","client":"203.0.113.26","signal":"secret_reuse","from":"normal","level":"confirmed","method":"GET","path":"/x"}
{"ts":"2026-12-13T23:32:00Z","client":"203.0.113.27","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/x","since":"2026-12-13T23:31:59Z"}
{"ts":"2026-12-13T23:33:00Z","client":"203.0.113.28","signal":"trap_hit","evidence":"a_later_kind","from":"normal","level":"suspect","method":"GET","path":"/.env"}`
	var out strings.Builder
	if err := stream(strings.NewReader(in), newTerm(strings.NewReader(""), &out)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"          since its first alert the app answered 43 of its requests, 2 of them write requests it accepted and 1 more it answered with a redirect\n",
		"          since its first alert the app answered 3 of its requests\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Count(got, "since its first alert") != 2 { // a client confirmed at its first alert, or right after it, got nowhere before
		t.Errorf("says how far a client got that the app answered nothing:\n%s", got)
	}
	for _, line := range strings.Split(got, "\n") { // a kind of evidence this version does not know adds no line
		if line != "" && strings.TrimSpace(line) == "" {
			t.Errorf("an empty line under an alert:\n%q", got)
		}
	}
}

func TestWatchReadsServesOutputFromStandardInput(t *testing.T) {
	in := `listening on 127.0.0.1:8080
{"ts":"2026-12-13T23:28:07Z","client":"203.0.113.24","method":"GET","path":"/","status":200}
{"ts":"2026-12-13T23:29:16Z","client":"203.0.113.24","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env"}
{"junk":"` + strings.Repeat("x", 200<<10) + `"}
{"ts":"2026-12-13T23:29:29Z","client":"203.0.113.24","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/api/\u001b[2Jexport"}`
	var out strings.Builder
	if err := stream(strings.NewReader(in), newTerm(strings.NewReader(""), &out)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"23:29:16  203.0.113.24     normal -> suspect     read the trap /.env",
		"23:29:29  203.0.113.24     suspect -> confirmed  sent back a fake secret made for it alone",
		"read the trap /.env\n          A hint: scanners and crawlers ask for such paths too.\n", // what each rise rests on, under it
		"export\n          Proof: that value was made for this client alone.\n          what it did",
		"baitwire report --client 203.0.113.24",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") || strings.Contains(got, "23:28:07") || strings.Count(got, "\n") != 7 {
		t.Errorf("shows what is no alert, or an escape:\n%q", got)
	}
}

// The line that says the webhook did not take a message is shown as what
// it is, with the alert's id, and whatever the webhook answered as text.
func TestWatchShowsAMessageThatWasNotDelivered(t *testing.T) {
	in := `{"id":"4c74d59ba483","ts":"2026-12-13T23:29:16Z","client":"203.0.113.24","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env"}
{"ts":"2026-12-13T23:29:17Z","signal":"not_delivered","alert":"4c74d59ba483","reason":"it answered 404 Not\u001b[2J Found","skipped":3}
{"ts":"2026-12-13T23:59:17Z","signal":"not_delivered","reason":"256 messages were waiting for it already"}`
	var out strings.Builder
	if err := stream(strings.NewReader(in), newTerm(strings.NewReader(""), &out)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	for _, want := range []string{
		"23:29:16  203.0.113.24     normal -> suspect     read the trap /.env",
		"the webhook did not take a message: it answered 404 Not",
		" Found (alert 4c74d59ba483), and 3 more since the last line like this\n",
		"23:59:17                                         the webhook did not take a message: 256 messages were waiting for it already\n",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("lacks %q:\n%s", want, got)
		}
	}
	if strings.Contains(got, "\x1b") || strings.Contains(got, "baitwire report --client \n") {
		t.Errorf("an escape, or a client that is none:\n%q", got)
	}
}

// watch shows no line of a version above its own, and says once that it
// passes them over.
func TestWatchPassesOverLinesOfANewerVersion(t *testing.T) {
	in := `{"v":1,"id":"a","ts":"2026-12-13T23:29:16Z","client":"203.0.113.24","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env"}
{"v":2,"id":"b","ts":"2026-12-13T23:29:17Z","client":"203.0.113.99","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env"}
{"v":2,"id":"c","ts":"2026-12-13T23:29:18Z","client":"203.0.113.99","signal":"secret_reuse","from":"suspect","level":"confirmed"}
{"id":"d","ts":"2026-12-13T23:29:19Z","client":"203.0.113.25","signal":"trap_hit","from":"normal","level":"suspect","decoy":"env","method":"GET","path":"/.env"}`
	var out strings.Builder
	if err := stream(strings.NewReader(in), newTerm(strings.NewReader(""), &out)); err != nil {
		t.Fatal(err)
	}
	got := out.String()
	if !strings.Contains(got, "203.0.113.24 ") || !strings.Contains(got, "203.0.113.25 ") || strings.Contains(got, "203.0.113.99") ||
		strings.Count(got, "A newer baitwire writes this log (v2). This one reads alerts up to v1 and passes its lines over.") != 1 {
		t.Errorf("%s", got)
	}
}

// On a file, lines a newer baitwire wrote are not counted as alerts and
// do not crowd the readable ones out of the last few; how many there are
// is said, whether or not any alert is shown, and a line that has lost its
// signal in the newer version is one of them.
func TestWatchOnAFileSetsNewerLinesAsideBeforeItCounts(t *testing.T) {
	v2 := func(line string) string { return `{"v":2,` + line[1:] }
	var lines []string
	for i := range 3 {
		lines = append(lines, alertLine(fmt.Sprintf("10:00:0%d", i), fmt.Sprintf("198.51.100.%d", i+1), "trap_hit", "normal", "suspect", "env", "GET", "/.env"))
	}
	for i := range 4 {
		lines = append(lines, v2(alertLine(fmt.Sprintf("10:01:0%d", i), "203.0.113.99", "trap_hit", "suspect", "suspect", "env", "GET", "/.env")))
	}
	lines = append(lines, `{"v":2,"ts":"2026-12-13T10:01:09Z","client":"203.0.113.99","kind":"trap_hit"}`)
	file := write(t, "alerts.jsonl", strings.Join(lines, "\n")+"\n")
	for last, want := range map[int]string{
		3: "3 alerts so far. Ctrl-C stops.",
		2: "3 alerts so far, the last 2 below. Ctrl-C stops.",
		0: "3 alerts so far, and the new ones below as they come. Ctrl-C stops.",
	} {
		out := &shared{}
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() { done <- watch(ctx, file, last, &term{w: out}, 5*time.Millisecond) }()
		until(t, out, "what it did")
		cancel()
		if err := <-done; err != nil {
			t.Fatal(err)
		}
		got := out.String()
		if !strings.Contains(got, want) || strings.Contains(got, "203.0.113.99") || strings.Count(got, "198.51.100.") != last ||
			strings.Count(got, "5 lines of it are a newer baitwire's (v2) and passed over: this one reads alerts up to v1.") != 1 {
			t.Errorf("--last %d:\n%s", last, got)
		}
	}
}

// A log that goes away while it is watched, as rotation can leave it, is said
// to be gone once.
func TestWatchSaysThatTheLogIsGone(t *testing.T) {
	file := write(t, "alerts.jsonl", alertLine("10:00:00", "198.51.100.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env")+"\n")
	out := &shared{}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- watch(ctx, file, 10, &term{w: out}, 5*time.Millisecond) }()
	until(t, out, "read the trap /.env")
	if err := os.Remove(file); err != nil {
		t.Fatal(err)
	}
	until(t, out, "is not there yet: waiting for serve to write it")
	time.Sleep(30 * time.Millisecond)
	cancel()
	if err := <-done; err != nil || strings.Count(out.String(), "is not there yet") != 1 {
		t.Errorf("%v:\n%s", err, out.String())
	}
}
