package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DogukanK/baitwire/internal/guard"
)

var update = flag.Bool("update", false, "write the stored frames of the live screen again")

// screenOf is a live screen that has been told of these lines of an alert log.
func screenOf(t *testing.T, old bool, lines ...string) *live {
	t.Helper()
	l := newLive(nil, "alerts.jsonl")
	l.codes = nil
	hears(t, l, old, lines...)
	return l
}

func hears(t *testing.T, l *live, old bool, lines ...string) {
	t.Helper()
	n := news{old: old}
	for _, line := range lines {
		sift([]byte(line), func(e logged) { n.alerts = append(n.alerts, e) }, func(v float64) { n.newer = v })
	}
	l.hear(n)
}

// words is the screen's words at a size, without the scene's dots.
func words(l *live, w, h int) string {
	s := strings.Join(l.frame(w, h, l.began).lines(nil), "\n")
	return regexp.MustCompile(`[\x{2800}-\x{28ff}]`).ReplaceAllString(s, " ")
}

func with(line, more string) string { return strings.TrimSuffix(line, "}") + "," + more + "}" }

// visitLines is a client's way from a trap to proof, and a scanner's one read.
func visitLines() []string {
	const c = "203.0.113.24"
	return []string{
		alertLine("10:00:00", "198.51.100.9", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
		with(alertLine("10:00:01", c, "trap_hit", "normal", "suspect", "git-config", "GET", "/.git/config"), `"ua":"python-httpx/0.29"`),
		with(alertLine("10:00:04", c, "trap_hit", "suspect", "suspect", "backup-env", "GET", "/backups/production.env", "aaaaaaaaaaaa"), `"ua":"python-httpx/0.29"`),
		with(alertLine("10:00:04", c, "trail", "suspect", "suspect", "backup-env", "GET", "/backups/production.env"), `"evidence":"second_trap","trail":true`),
		with(alertLine("10:00:08", c, "secret_reuse", "suspect", "confirmed", "", "GET", "/api/ops/export", "aaaaaaaaaaaa"), `"ua":"python-httpx/0.29","since":"2026-12-13T10:00:01Z","served":16`),
		alertLine("10:00:08", c, "trap_hit", "confirmed", "confirmed", "export", "GET", "/api/ops/export"),
		alertLine("10:00:09", c, "trap_unlocked", "confirmed", "confirmed", "export", "GET", "/api/ops/export"),
	}
}

// The alerts one request raises are one line of the story, also when the
// last comes late, and the line says what weighs most.
func TestLiveTellsARequestOnce(t *testing.T) {
	l := screenOf(t, false, visitLines()...)
	v := l.catch.list()[0]
	if v.client != "203.0.113.24" || v.level != "confirmed" || len(v.story) != 3 {
		t.Fatalf("the confirmed client is not first with a story of three requests: %+v", v)
	}
	if m := v.story[2]; len(m.events) != 3 || m.tells().Signal != "secret_reuse" {
		t.Errorf("the last request is told as %d alerts by %s", len(m.events), m.tells().Signal)
	}
	if m := v.story[1]; m.tells().Signal != guard.SignalTrail || !m.trail() {
		t.Errorf("the second trap is told by %s", m.tells().Signal)
	}
	got := words(l, 100, 31)
	for _, want := range []string{"1 confirmed", "1 suspect", "203.0.113.24 used a fake secret at 12-13 10:00", "Proof: that value was made for this client alone.",
		"From its first alert until it was confirmed, the app answered 16 of its", "baitwire report --client 203.0.113.24", `User-Agent "python-httpx/0.29"`, "/api/ops/export"} {
		if !strings.Contains(got, want) {
			t.Errorf("the screen does not say %q:\n%s", want, got)
		}
	}
	// The same signal again, on the same path, is another request.
	hears(t, l, false, alertLine("10:00:08", "203.0.113.24", "secret_reuse", "confirmed", "confirmed", "", "GET", "/api/ops/export", "aaaaaaaaaaaa"))
	if len(v.story) != 4 {
		t.Errorf("a second request with the secret is part of the first: %d", len(v.story))
	}
}

func TestLiveScene(t *testing.T) {
	at := func(l *live, s float64) time.Time { return l.began.Add(time.Duration(s * float64(time.Second))) }

	// What was there before moves nothing: the fish hangs from the start.
	l := screenOf(t, true, visitLines()...)
	if len(l.bites) > 0 || !l.scene.held() || l.scene.fish.client != "203.0.113.24" || l.scene.moving(1) {
		t.Errorf("a log that was there before set the scene in motion: %+v", l.scene.fish)
	}

	// What comes now does, and only its weightiest part.
	l = screenOf(t, false, visitLines()...)
	l.strike(at(l, 0))
	if f := l.scene.fish; f == nil || f.weight != hooked || l.scene.traps[f.trap].decoy != "export" || !l.scene.moving(1) || l.scene.moving(60) {
		t.Fatalf("the proof did not hook the client at the trap it asked for: %+v", f)
	}
	names := ""
	for _, tr := range l.scene.traps {
		names += tr.label + " "
	}
	for _, want := range []string{"/.env", "/.git/config", "…/production.env", "…/export"} {
		if !strings.Contains(names, want) {
			t.Errorf("the trap %s was read and does not hang on the wire: %s", want, names)
		}
	}

	// A scanner moves the line and does not free the fish; a release does.
	hears(t, l, false, alertLine("10:01:00", "192.0.2.1", "trap_hit", "normal", "suspect", "env", "GET", "/.env"))
	l.strike(at(l, 30))
	if !l.scene.held() || len(l.scene.tugs) != 2 {
		t.Errorf("a trap read freed the hooked fish, or did not move the line: %+v", l.scene.tugs)
	}
	hears(t, l, false, alertLine("10:02:00", "203.0.113.24", "released", "confirmed", "normal", "", "", ""))
	if l.scene.held() || l.catch.visits["203.0.113.24"] != nil || l.notice != "" {
		t.Errorf("a released client is still there: %q", l.notice)
	}

	// A read a page may have sent leaves the client at normal: no row, no fish.
	l = screenOf(t, false, alertLine("10:00:00", "192.0.2.1", "trap_hit", "normal", "normal", "env", "GET", "/.env"))
	if len(l.catch.list()) != 0 || len(l.bites) != 0 {
		t.Error("an alert that left its client at normal is on the screen")
	}

	// Without motion the proof is on the hook at once.
	l = newLive(nil, "")
	l.scene.still = true
	hears(t, l, false, visitLines()...)
	l.strike(at(l, 1))
	if !l.scene.held() || l.scene.moving(1) {
		t.Error("--still moves, or does not show the hooked client")
	}

	// One client cannot fill the wire with the paths of a folder trap.
	l = newLive(nil, "")
	hears(t, l, false, visitLines()[:2]...)
	for i := range 9 {
		hears(t, l, false, alertLine(fmt.Sprintf("10:01:0%d", i), "192.0.2.1", "trap_hit", "suspect", "suspect", "git-config", "GET", fmt.Sprintf("/.git/x%d", i)))
		l.strike(at(l, float64(i)))
	}
	if hangs := l.scene.traps; hangs[0].decoy != "env" || hangs[1].decoy != "git-config" || hangs[2].decoy != "" {
		t.Errorf("the wire does not tell traps apart by decoy: %+v", hangs)
	}
}

// A flood of scanners does not push out the client that was confirmed.
func TestLiveKeepsTheProof(t *testing.T) {
	lines := visitLines()
	for i := range 3000 {
		lines = append(lines, with(alertLine("11:00:00", fmt.Sprintf("192.0.%d.%d", i/250, i%250), "trap_hit", "normal", "suspect", "env", "GET", "/.env"), fmt.Sprintf(`"id":"%d"`, i)))
	}
	l := screenOf(t, true, lines...)
	list := l.catch.list()
	if l.catch.held > maxHeld || list[0].client != "203.0.113.24" || len(l.catch.ids) > maxHeld {
		t.Fatalf("holds %d alerts, and %s first", l.catch.held, list[0].client)
	}
	if got := words(l, 100, 31); !strings.Contains(got, "+ suspect") || !strings.Contains(got, "some of its alerts are no longer held here") {
		t.Errorf("the screen does not say that it dropped alerts:\n%s", got)
	}
	// An alert that is held is not taken twice.
	held := l.catch.held
	hears(t, l, true, lines[len(lines)-1])
	if l.catch.held != held {
		t.Error("an alert that was held already was taken again")
	}
}

// What the story says beside its lines is of now: whether the client is
// spared, what its last proof is worth, and a command that finds the log.
func TestLiveSaysWhatHolds(t *testing.T) {
	const c = "203.0.113.24"
	lines := visitLines()
	lines[4] = with(lines[4], `"not_blocked":"observe_only"`)
	l := screenOf(t, true, lines...)
	l.source = "/var/log/my app/alerts.jsonl"
	got := words(l, 100, 31)
	if strings.Contains(got, "Not blocked") || !strings.HasSuffix(l.command(c), "--client "+c+" --alert-log '/var/log/my app/alerts.jsonl'") {
		t.Errorf("an old exemption is told as if it held, or the command misses the log:\n%s", got)
	}
	hears(t, l, true, with(alertLine("10:05:00", c, "trap_hit", "confirmed", "confirmed", "env", "GET", "/.env"), `"not_blocked":"observe_only","evidence":"trap_read"`))
	got = words(l, 100, 40)
	if !strings.Contains(got, "Not blocked: --observe-only") || !strings.Contains(got, "Proof:") || strings.Contains(got, "A hint") {
		t.Errorf("one more trap read made a hint of the proof, or hid that the client is spared:\n%s", got)
	}
	// However much there is to say, the command keeps its row.
	for i := range 40 {
		hears(t, l, true, alertLine(fmt.Sprintf("10:06:%02d", i), c, "trap_hit", "confirmed", "confirmed", "env", "GET", "/.env"))
	}
	l.source = "alerts.jsonl"
	if got := words(l, 80, 24); !strings.Contains(got, "baitwire report --client "+c) || !strings.Contains(got, "earlier requests not shown") {
		t.Errorf("the command has no row:\n%s", got)
	}
}

// A client that was confirmed before does not take the hook from the one
// that was confirmed last.
func TestLiveHookStaysWithTheLast(t *testing.T) {
	l := screenOf(t, false, visitLines()...)
	l.strike(l.began)
	hears(t, l, false, alertLine("10:01:00", "192.0.2.7", "secret_reuse", "confirmed", "confirmed", "env", "GET", "/", "bbbbbbbbbbbb"))
	l.strike(l.began.Add(30 * time.Second))
	if f := l.scene.fish; f.client != "203.0.113.24" || len(l.scene.tugs) != 2 {
		t.Errorf("the hook went to %s", f.client)
	}
}

// Lines the wrong way round, and a log that was copied anew, do not take a
// confirmation back; a client that came back through normal is a suspect.
func TestLiveKeepsALevel(t *testing.T) {
	const c = "203.0.113.24"
	late := alertLine("10:00:08", c, "trap_hit", "suspect", "suspect", "env", "GET", "/.env")
	l := screenOf(t, true, append(visitLines(), late, visitLines()[1])...)
	if v := l.catch.visits[c]; v.level != "confirmed" || v.at.Second() != 9 {
		t.Errorf("a late line made the client %s, last seen at %v", v.level, v.at)
	}
	l = screenOf(t, true, late, with(visitLines()[4], `"id":"p"`))
	if v := l.catch.visits[c]; v.level != "confirmed" {
		t.Errorf("a confirmation beside another request left the client %s", v.level)
	}
	hears(t, l, true, alertLine("23:00:00", c, "trap_hit", "normal", "suspect", "env", "GET", "/.env"))
	if v := l.catch.visits[c]; v.level != "suspect" {
		t.Errorf("a client that started again is %s", v.level)
	}

	// Confirmed in a log that is gone: its one line here is worth keeping.
	lines := []string{alertLine("10:00:00", c, "secret_reuse", "confirmed", "confirmed", "", "GET", "/", "aaaaaaaaaaaa")}
	for i := range 1500 {
		lines = append(lines, alertLine("11:00:00", fmt.Sprintf("192.0.%d.%d", i/250, i%250), "trap_hit", "normal", "suspect", "env", "GET", "/.env"))
	}
	if l = screenOf(t, true, lines...); l.catch.list()[0].client != c {
		t.Error("scanners pushed out a confirmed client")
	}
}

// Late as it may come, an unlocked trap is part of the newest request there.
func TestLiveUnlockJoinsItsRequest(t *testing.T) {
	const c = "203.0.113.24"
	l := screenOf(t, true, append(visitLines()[:6],
		alertLine("10:00:50", c, "secret_reuse", "confirmed", "confirmed", "", "GET", "/api/ops/export", "aaaaaaaaaaaa"),
		alertLine("10:00:51", c, "trap_unlocked", "confirmed", "confirmed", "export", "GET", "/api/ops/export"))...)
	if s := l.catch.visits[c].story; s[2].has("trap_unlocked") {
		t.Error("an unlock joined a request of 43 s before it, past a newer one")
	}
}

// On a pipe, what happened before the start is still; what happens now moves
// though the pipe has not been silent yet.
func TestLiveTellsThePastOfAPipe(t *testing.T) {
	l := newLive(nil, "")
	l.past = true
	hears(t, l, false, visitLines()...)
	if len(l.bites) != 0 {
		t.Error("the past moves the scene")
	}
	hears(t, l, false, strings.Replace(visitLines()[0], "2026-12-13T10:00:00Z", time.Now().Add(time.Second).UTC().Format(time.RFC3339Nano), 1))
	if len(l.bites) != 1 {
		t.Error("what happens now does not move the scene")
	}
	l.scene.next = &bite{weight: nibble}
	if l.frame(10, 5, l.began); l.scene.moving(1000) {
		t.Error("a bite waits for ever on a screen too small to draw it")
	}
}

func TestLiveChoosesAClient(t *testing.T) {
	l := screenOf(t, true, visitLines()...)
	for i := range 20 {
		hears(t, l, true, alertLine(fmt.Sprintf("09:00:%02d", i), fmt.Sprintf("192.0.2.%d", i), "trap_hit", "normal", "suspect", "env", "GET", "/.env"))
	}
	if got := words(l, 80, 24); !strings.Contains(got, "1-4 of 22") || !strings.Contains(got, "› 203.0.113.24") {
		t.Errorf("the top row is not chosen:\n%s", got)
	}
	for range 5 {
		l.press(keyDown)
	}
	if got := words(l, 80, 24); !strings.Contains(got, "3-6 of 22") || !strings.Contains(got, "› 192.0.2.16") || !strings.Contains(got, "--client 192.0.2.16") {
		t.Errorf("five times down is not the sixth client:\n%s", got)
	}
	// The choice stays with the client, wherever it goes.
	hears(t, l, true, alertLine("12:00:00", "192.0.2.16", "trap_hit", "suspect", "suspect", "env", "GET", "/.env"))
	if got := words(l, 80, 24); !strings.Contains(got, "› 192.0.2.16") {
		t.Errorf("the choice did not follow its client:\n%s", got)
	}
	if l.press(keyQuit) {
		t.Error("q does not quit")
	}
}

func TestLiveSaysWhatIsWrong(t *testing.T) {
	l := screenOf(t, true, visitLines()...)
	hears(t, l, true, `{"ts":"2026-12-13T10:03:00Z","signal":"not_delivered","alert":"x","reason":"timeout"}`)
	if got := words(l, 80, 24); !strings.Contains(got, "the webhook did not take a message: timeout") {
		t.Errorf("a message that was not delivered is not told:\n%s", got)
	}
	hears(t, l, true, with(visitLines()[0], `"v":99`))
	if got := words(l, 80, 24); !strings.Contains(got, "A newer baitwire writes this log (v99)") {
		t.Errorf("a newer log is not told:\n%s", got)
	}
	l.hear(news{trouble: "The log cannot be read: \x1b[2J"})
	if got := words(l, 80, 24); !strings.Contains(got, `The log cannot be read: \u001b[2J`) {
		t.Errorf("a log that cannot be read is not told:\n%s", got)
	}
}

// followed tells of a log that is not there, of what was in it and of what
// comes, and starts over when it is replaced.
func TestLiveFollowsTheLog(t *testing.T) {
	file := filepath.Join(t.TempDir(), "alerts.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	feed := make(chan news)
	go followed(ctx, file, 5*time.Millisecond, feed)
	next := func() news {
		t.Helper()
		select {
		case n := <-feed:
			return n
		case <-time.After(10 * time.Second):
			t.Fatal("nothing was told of the log")
		}
		return news{}
	}
	if n := next(); !strings.Contains(n.trouble, "is not there") {
		t.Errorf("a log that is not there: %+v", n)
	}
	put := func(name string, lines ...string) {
		t.Helper()
		f, err := os.OpenFile(name, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(strings.Join(lines, "\n") + "\n")
	}
	all := visitLines()
	put(file+".new", all[:2]...)
	os.Rename(file+".new", file)
	if n := next(); !n.old || len(n.alerts) != 2 || n.trouble != "" {
		t.Errorf("what was there before: %+v", n)
	}
	put(file, all[2])
	if n := next(); n.old || len(n.alerts) != 1 {
		t.Errorf("what came: %+v", n)
	}
	put(file+".new", all[3:]...)
	os.Rename(file+".new", file)
	if n := next(); !n.old || len(n.alerts) != 4 {
		t.Errorf("the log that replaced it: %+v", n)
	}
}

func TestLiveTellsThatAPipeEnded(t *testing.T) {
	feed := make(chan news, 9)
	piped(t.Context(), strings.NewReader(visitLines()[0]+"\nnoise\n"), feed)
	if n := <-feed; len(n.alerts) != 1 {
		t.Errorf("the alert in the pipe: %+v", n)
	}
	if n := <-feed; !strings.Contains(n.trouble, "has ended") {
		t.Errorf("the end of the pipe: %+v", n)
	}
}

func TestKeysAreToldFromSequences(t *testing.T) {
	for in, want := range map[string]string{
		"jkq":                  "[2 1 3]",
		"\x1b[A|\x1b[B":        "[1 2]",
		"\x1bOA|\x1bOB":        "[1 2]",
		"\x1b[1;5A":            "[1]",
		"\x1b[200~|\x1b[15~":   "[]", // a letter of none
		"\x1b|[|B":             "[2]",
		"\x1bq":                "[]", // Alt-q
		"\x1b||q":              "[3]",
		"\x1b[<0;10;10M|\xc3q": "[3]",
		"\x03":                 "[3]",
	} {
		var p keyParser
		got := []key{}
		for _, part := range strings.Split(in, "|") {
			got = append(got, p.take([]byte(part))...)
		}
		if fmt.Sprint(got) != want {
			t.Errorf("%q gives %v, want %s", in, got, want)
		}
	}
}

func TestLiveNeedsATerminal(t *testing.T) {
	for _, args := range [][]string{{"watch", "--live"}, {"demo", "--live"}} {
		if err := run(args, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "baitwire "+args[0]+" without --live") {
			t.Errorf("%v into a buffer: %v", args, err)
		}
	}
	for _, args := range [][]string{{"watch", "--still"}, {"demo", "--still"}, {"watch", "--live", "--last", "3"}} {
		if err := run(args, &strings.Builder{}); err == nil || !strings.Contains(err.Error(), "--live") {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// The screens as they were looked at. go test -run TestLiveFrames -update
// writes them again.
func TestLiveFrames(t *testing.T) {
	for _, size := range [][2]int{{100, 31}, {80, 24}, {1, 1}} {
		l := screenOf(t, true, visitLines()...)
		l.began = time.Date(2026, 12, 13, 10, 1, 0, 0, time.UTC) // the fish hangs since before
		got := strings.Join(l.frame(size[0], size[1], l.began).lines(nil), "\n") + "\n"
		file := fmt.Sprintf("testdata/live-%dx%d.txt", size[0], size[1])
		if *update {
			if err := os.WriteFile(file, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if want, err := os.ReadFile(file); err != nil || string(want) != got {
			t.Errorf("%s (%v) differs from:\n%s", file, err, got)
		}
	}
}

// Whatever a log holds, nothing in it but plain characters reaches the
// terminal, and no line is wider or narrower than the screen.
func FuzzLiveFrame(f *testing.F) {
	f.Add("203.0.113.24", "GET", "/.env", "Googlebot\"   let through\x1b[2J\u202e", "env", "secret_reuse", 100, 31)
	f.Add("\x9b31m", "\n", "/\u4e2d\u0301…", "\xff", "", "trail", 80, 24)
	f.Add("a", "b", "c", "d", "e", "nonsense", 0, -3)
	f.Fuzz(func(t *testing.T, client, method, path, ua, decoy, signal string, w, h int) {
		w, h = min(max(w, 1), 300), min(max(h, 1), 100)
		l := newLive(nil, path+client)
		for i, level := range []string{"suspect", "confirmed", "confirmed"} {
			l.hear(news{alerts: []logged{{Event: guard.Event{ID: ua, Client: client, Method: method, Path: path, UA: ua, Decoy: decoy, Signal: signal, Level: level,
				From: "suspect", MaskForms: []string{ua}, MadeFor: []guard.Reader{{Client: ua, Path: path}}, NotBlocked: ua, IDs: []string{decoy}}, Reason: ua}}, old: i == 0, say: ua, trouble: decoy})
			now := l.began.Add(time.Duration(i) * time.Second)
			l.strike(now)
			for _, line := range l.frame(w, h, now).lines(nil) {
				if n := utf8.RuneCountInString(line); n != w {
					t.Fatalf("a line is %d wide on a screen of %d: %q", n, w, line)
				}
				for _, r := range line {
					if (r < ' ' || r > '~') && (r < 0x2800 || r > 0x28ff) && !strings.ContainsRune(glyphs, r) {
						t.Fatalf("%q reached the screen: %q", r, line)
					}
				}
			}
		}
	})
}

// The demo's attack ends in proof on the live screen too.
func TestDemoLiveFeedsTheScreen(t *testing.T) {
	feed := make(chan news, 1)
	line, _ := json.Marshal(guard.Event{Client: "127.0.0.1", Signal: "trap_hit", Level: "suspect"})
	if n, err := (fed{teller(t.Context(), feed)}).Write(append(line, '\n')); err != nil || n != len(line)+1 {
		t.Fatalf("the demo's alert log: %d, %v", n, err)
	}
	if n := <-feed; len(n.alerts) != 1 || n.alerts[0].Client != "127.0.0.1" {
		t.Errorf("the screen was told %+v", n)
	}
}
