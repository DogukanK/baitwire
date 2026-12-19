package main

import (
	"bytes"
	"fmt"
	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// tailFrom finds where the lines of the wanted time begin without reading
// what is before them, and never starts in the middle of a line.
func TestTailFromFindsWhereTheWantedLinesBegin(t *testing.T) {
	start := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var b bytes.Buffer
	const n = 60_000
	for i := range n {
		fmt.Fprintf(&b, `{"id":"%012x","ts":%q,"client":"10.0.%d.%d","signal":"trap_hit","from":"normal","level":"suspect","path":"/.env"}`+"\n",
			i, start.Add(time.Duration(i)*time.Second).Format(time.RFC3339Nano), i/250%250, i%250)
	}
	if b.Len() < 5*tailStep {
		t.Fatalf("the log is %d bytes: too small to step through", b.Len())
	}
	file := write(t, "alerts.jsonl", b.String())
	f, err := os.Open(file)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, want := range []int{n - 10, n / 2, 3, 0} {
		since := start.Add(time.Duration(want) * time.Second)
		at, err := tailFrom(f, since)
		if err != nil {
			t.Fatal(err)
		}
		raw := b.Bytes()
		if at != 0 && raw[at-1] != '\n' {
			t.Fatalf("since line %d: it starts in the middle of a line, at %d", want, at)
		}
		// the first line with the wanted time is not before where it starts
		first := bytes.Index(raw, []byte(since.Format(time.RFC3339Nano)))
		if line := bytes.LastIndexByte(raw[:first], '\n') + 1; int64(line) < at {
			t.Fatalf("since line %d: it starts at %d, after that line at %d", want, at, line)
		}
		if want > n/4 && at == 0 {
			t.Errorf("since line %d: it reads the whole log", want)
		} else if skipped := first - int(at); want > n/4 && skipped > (tailSure+2)*tailStep {
			t.Errorf("since line %d: it reads %d bytes it has no use for", want, skipped)
		}
	}

	// A clock that was behind for a while leaves a stretch of lines with an
	// old time among newer ones: it is not taken for where the old ones end.
	var c bytes.Buffer
	stamp := func(at time.Time, upTo int) {
		for c.Len() < upTo {
			fmt.Fprintf(&c, `{"id":"a","ts":%q,"client":"10.0.0.1","signal":"trap_hit","from":"normal","level":"suspect","path":"/.env"}`+"\n", at.Format(time.RFC3339Nano))
		}
	}
	stamp(start.Add(time.Hour), 2*tailStep)                        // wanted
	stamp(time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC), 4*tailStep) // the clock was behind: under three steps of it
	stamp(start.Add(2*time.Hour), 7*tailStep)                      // wanted
	behind, err := os.Open(write(t, "behind.jsonl", c.String()))
	if err != nil {
		t.Fatal(err)
	}
	defer behind.Close()
	if at, err := tailFrom(behind, start); at != 0 || err != nil {
		t.Errorf("with a stretch from a clock that was behind it starts at %d, past the wanted lines before it: %v", at, err)
	}

	// A file that is no log costs no more, and is read from its start.
	junk := write(t, "junk", strings.Repeat("x", 3*tailStep))
	j, err := os.Open(junk)
	if err != nil {
		t.Fatal(err)
	}
	defer j.Close()
	if at, err := tailFrom(j, start); at != 0 || err != nil {
		t.Errorf("a file with no line: %d, %v", at, err)
	}
	empty, err := os.Open(write(t, "empty", ""))
	if err != nil {
		t.Fatal(err)
	}
	defer empty.Close()
	if at, err := tailFrom(empty, start); at != 0 || err != nil {
		t.Errorf("an empty log: %d, %v", at, err)
	}
}

// serve with --keep-levels blocks from its first request the client its
// alert log says was confirmed, and without the flag serves it as before.
func TestServeKeepsLevelsAcrossARestart(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/account" {
			io.WriteString(w, "the account")
			return
		}
		http.NotFound(w, r)
	}))
	defer up.Close()
	now := time.Now().UTC()
	line := func(client, signal, level string, ago time.Duration) string {
		return fmt.Sprintf(`{"id":"a","ts":%q,"client":%q,"client_key_type":"ip","signal":%q,"from":"suspect","level":%q}`, now.Add(-ago).Format(time.RFC3339Nano), client, signal, level)
	}
	// In front, more of last month's lines than serve steps over to find
	// where today's begin, one of them a confirmation that is long over.
	var old strings.Builder
	for old.Len() < (tailSure+3)*tailStep {
		old.WriteString(line("127.0.0.1", "secret_reuse", "confirmed", 30*24*time.Hour) + "\n")
	}
	alerts := write(t, "alerts.jsonl", old.String()+strings.Join([]string{
		line("127.0.0.1", "secret_reuse", "confirmed", time.Hour),
		line("10.0.0.7", "trap_hit", "suspect", time.Hour),
		line("10.0.0.8", "secret_reuse", "confirmed", 2*time.Hour),
		line("10.0.0.8", "released", "normal", time.Hour),
	}, "\n")+"\n")
	plan, secret := write(t, "plan.json", testPlan), write(t, "secret", strings.Repeat("k", 40))

	serveOnce := func(extra ...string) (status int, said string) {
		t.Helper()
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
		go func() {
			done <- run(append([]string{"serve", "--listen", addr, "--upstream", up.URL, "--plan", plan, "--secret-file", secret,
				"--alert-log", alerts, "--access-log", filepath.Join(t.TempDir(), "access.jsonl"), "--policy", "block"}, extra...), io.Discard)
		}()
		c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
		for i := 0; ; i++ { // serve learns the app before it listens
			resp, err := c.Get("http://" + addr + "/account")
			if err == nil {
				status = resp.StatusCode
				resp.Body.Close()
				break
			} else if i == 400 { // twenty seconds: a busy machine is slow, not wrong
				t.Fatalf("serve never listened: %v", err)
			}
			select {
			case err := <-done:
				t.Fatalf("serve returned: %v", err)
			case <-time.After(50 * time.Millisecond):
			}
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
		return status, out.String()
	}

	status, said := serveOnce("--keep-levels")
	if status != http.StatusNotFound || !strings.Contains(said, "policy block, 1 confirmed and 1 suspect from the alert log\n") {
		t.Errorf("with --keep-levels the confirmed client got %d, and serve said:\n%s", status, said)
	}
	if status, said := serveOnce(); status != http.StatusOK || strings.Contains(said, "from the alert log") {
		t.Errorf("without it the client got %d, and serve said:\n%s", status, said)
	}
	// A level that has run out is not taken up: with --ttl 30m the hour-old ones are over.
	if status, said := serveOnce("--keep-levels", "--ttl", "30m"); status != http.StatusOK || !strings.Contains(said, "0 confirmed and 0 suspect from the alert log\n") {
		t.Errorf("with a ttl that is over the client got %d, and serve said:\n%s", status, said)
	}
}

// A log killed in the middle of a line gets that line ended, so the next
// one written stands alone.
func TestAnUnfinishedLastLineIsEnded(t *testing.T) {
	for body, want := range map[string]string{"": "", "{\"id\":\"a\"}\n": "", "{\"id\":\"a\"}\n{\"id\":\"b\",\"ts\":\"20": "\n"} {
		var out bytes.Buffer
		if err := endLastLine(write(t, "alerts.jsonl", body), &out); err != nil || out.String() != want {
			t.Errorf("%q: wrote %q, %v", body, out.String(), err)
		}
	}
	var out bytes.Buffer
	if err := endLastLine(os.DevNull, &out); err != nil || out.Len() != 0 {
		t.Errorf("a device: wrote %q, %v", out.String(), err)
	}
}

func TestKeepLevelsNeedsALogItCanRead(t *testing.T) {
	plan, secret := write(t, "plan.json", testPlan), write(t, "secret", strings.Repeat("k", 40))
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	// A device that never ends is refused, not read for ever.
	err := run([]string{"serve", "--listen", "127.0.0.1:0", "--upstream", up.URL, "--plan", plan, "--secret-file", secret, "--keep-levels", "--alert-log", "/dev/zero"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--keep-levels: /dev/zero is not a file") {
		t.Errorf("a device as the log: %v", err)
	}
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--plan", plan, "--secret-file", secret, "--keep-levels"}, "--keep-levels reads the levels from the alert log, so it needs --alert-log FILE"},
		{[]string{"--plan", plan, "--secret-file", secret, "--keep-levels", "--alert-log", "-"}, "--keep-levels reads the levels from the alert log, so it needs --alert-log FILE"},
		{[]string{"--keep-levels"}, "without --plan serve only forwards, so --keep-levels would do nothing"},
	} {
		err := run(append([]string{"serve", "--upstream", "http://127.0.0.1:1"}, c.args...), io.Discard)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: %v", c.args, err)
		}
	}
}

// After a step back to an older baitwire the alert log holds lines of a
// version this one does not read: their levels are not taken up, and they
// are counted, so that serve can say that a block may be missing.
func TestRecallCountsLinesOfANewerVersion(t *testing.T) {
	plan, err := guard.ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard})
	at := time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano)
	line := func(v, client string) string {
		return `{` + v + `"id":"a","ts":"` + at + `","client":"` + client + `","client_key_type":"ip","signal":"secret_reuse","from":"suspect","level":"confirmed"}`
	}
	// A request a newer baitwire wrote, in a log that holds both, holds no level: it is not counted.
	request := `{"v":2,"ts":"` + at + `","client":"10.0.0.9","method":"GET","path":"/","status":200}`
	file := write(t, "alerts.jsonl", strings.Join([]string{line(``, "10.0.0.1"), line(`"v":1,`, "10.0.0.2"), line(`"v":2,`, "10.0.0.3"), line(`"v":3,`, "not a client"), request}, "\n")+"\n")
	unknown, newer, err := recall(g, file, time.Now().Add(-time.Hour))
	if _, confirmed := g.Recalled(); err != nil || unknown != 0 || newer != 2 || confirmed != 2 {
		t.Errorf("%d unknown, %d newer, %d confirmed, %v", unknown, newer, confirmed, err)
	}
}
