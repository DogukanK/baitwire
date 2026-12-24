package guard

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// disk is an alert log on a disk that, while cut is above zero, takes that
// many bytes of a line and fails.
type disk struct {
	syncBuf
	cut int
}

func (d *disk) Write(p []byte) (int, error) {
	if d.cut > 0 {
		d.syncBuf.Write(p[:d.cut])
		return d.cut, errors.New("no space left on device")
	}
	return d.syncBuf.Write(p)
}

func hush(t *testing.T) *syncBuf {
	said := &syncBuf{}
	log.SetOutput(said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	return said
}

func (s *syncBuf) text() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// An alert after a write that stopped in the middle of a line is a line of
// its own: the confirmation is there for --keep-levels to read back.
func TestAnAlertAfterATornLineIsWhole(t *testing.T) {
	said := hush(t)
	d := &disk{cut: 30}
	g, _, _, m := setupWith(t, func(c *Config) { c.Alerts = d })
	do(g, "10.0.0.2", "GET", "/.env", "")
	if !strings.Contains(said.text(), `the alert was {"v":1,`) || !strings.Contains(said.text(), `"client":"10.0.0.2"`) {
		t.Errorf("the alert that could not be written is not in the process log: %s", said.text())
	}
	code, h := health(t, g)
	if want := "the last line for the alert log could not be written, and is in the process log: no space left on device"; code != 503 || len(h.Problems) != 1 || h.Problems[0] != want || h.Logs.Alerts.WriteErrors != 1 {
		t.Errorf("while the disk is full: %d %+v", code, h)
	}

	d.cut = 0
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/api/x", "", "Authorization", "Bearer "+tok)
	after, _, _, _ := setupWith(t, func(*Config) {})
	for _, line := range strings.Split(d.text(), "\n") {
		after.Recall([]byte(line))
	}
	if l := after.state.level("10.0.0.1"); l != Confirmed {
		t.Errorf("after a restart the client is %v; the log is\n%s", l, d.text())
	}
	// Written again, the loss is still told: a monitor asks every few minutes.
	if code, h := health(t, g); code != 503 || len(h.Problems) != 1 || !strings.HasPrefix(h.Problems[0], "the alert log lost lines in the last 5 minutes") {
		t.Errorf("just after: %d %+v", code, h)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	if !strings.Contains(b.String(), "baitwire_log_write_errors_total{log=\"alerts\"} 1\n") {
		t.Errorf("the metrics: %s", b.String())
	}
}

func TestALossIsAProblemForAWhile(t *testing.T) {
	for _, c := range []struct {
		h    proxy.LogHealth
		want string
	}{
		{proxy.LogHealth{}, ""},
		{proxy.LogHealth{WriteErrors: 2, LastError: "x", LastLoss: time.Now().Add(-lossTold - time.Second)}, ""},
		{proxy.LogHealth{WriteErrors: 2, Dropped: 7, LastLoss: time.Now()}, "the access log lost lines in the last 5 minutes: since serve started 2 could not be written and 7 were dropped"},
		{proxy.LogHealth{Dropped: 7, LastLoss: time.Now(), Stalled: 12}, "the access log takes no line: a write has waited 12 s, as when whoever reads it has stopped"},
	} {
		if got := logProblem("access log", "", c.h); got != c.want {
			t.Errorf("%+v: %q, want %q", c.h, got, c.want)
		}
	}
}

// The access log's errors turn the health too, where the guard is told of it.
func TestHealthAndMetricsTellOfTheAccessLog(t *testing.T) {
	hush(t)
	a := proxy.NewAccessLog(&disk{cut: 1})
	g, _, _, _ := setupWith(t, func(c *Config) { c.AccessLog = a })
	if code, h := health(t, g); code != 200 || h.Logs.Access == nil {
		t.Fatalf("before any request: %d %+v", code, h)
	}
	do(proxy.Logged(g, a, false), "10.0.0.1", "GET", "/page", "")
	a.Close(5 * time.Second)
	a.Write([]byte("{}\n")) // dropped: the log is closed
	code, h := health(t, g)
	if want := "the last line for the access log could not be written: no space left on device"; code != 503 || len(h.Problems) != 1 || h.Problems[0] != want {
		t.Errorf("%d %+v", code, h)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	for _, want := range []string{`baitwire_log_write_errors_total{log="access"} 1`, `baitwire_log_write_errors_total{log="alerts"} 0`, `baitwire_log_lines_dropped_total{log="access"} 1`} {
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("lacks %q", want)
		}
	}
}

// The headers of an upgrade are the client's word. A suspect that puts them
// on every request, to an app that answers each as any other, does not hide
// from its confirmation what the app answered it.
func TestUpgradeHeadersHideNoAnswer(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if reMadeUp.MatchString(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		if r.URL.Path == "/ws" {
			conn, brw, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
			brw.Flush()
			conn.Close()
			return
		}
		io.WriteString(w, "saved")
	}))
	defer app.Close()
	p, m := plainSetup(t)
	alerts := &syncBuf{}
	front := httptest.NewServer(New(through(t, app.URL), Config{Plan: p, Minter: m, Alerts: alerts}))
	defer front.Close()
	ask := func(method, path, upgrade string, hdr ...string) {
		t.Helper()
		req, _ := http.NewRequest(method, front.URL+path, nil)
		if upgrade != "" {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", upgrade)
		}
		for i := 0; i+1 < len(hdr); i += 2 {
			req.Header.Set(hdr[i], hdr[i+1])
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
	}
	ask("GET", "/.env", "")
	ask("POST", "/orders", "h2c")
	ask("POST", "/orders", "websocket")
	ask("GET", "/account", "foo")
	ask("GET", "/ws", "websocket") // the one the app does upgrade is not counted
	tok, _ := m.Mint(canary.Hex, "127.0.0.1", "", "ADMIN_API_TOKEN")
	ask("GET", "/account", "", "Authorization", "Bearer "+tok)
	es := alerts.events(t)
	if e := es[len(es)-1]; e.Level != "confirmed" || e.Served != 3 || e.Writes != 2 {
		t.Errorf("the confirming line: %+v", e)
	}
}

// slow is a webhook that takes a while for each message.
type slow struct {
	*httptest.Server
	mu  sync.Mutex
	got []string
}

func (s *slow) seen() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return strings.Join(s.got, ", ")
}

func newSlow(t *testing.T, each time.Duration) *slow {
	s := &slow{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		select {
		case <-time.After(each):
		case <-r.Context().Done():
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		for _, c := range []string{"10.0.0.1", "10.0.0.2", "10.0.0.3", "10.0.0.4", "10.0.0.5", "10.0.0.6"} {
			if bytes.Contains(body, []byte("`"+c+"`")) {
				s.got = append(s.got, c)
			}
		}
	}))
	t.Cleanup(s.Close)
	return s
}

// A confirmation that waits for a slow webhook when serve is told to stop
// still goes, ahead of what else waits; what does not go gets its line.
func TestCloseSendsTheConfirmationsFirst(t *testing.T) {
	hush(t)
	hook := newSlow(t, 200*time.Millisecond)
	g, _, alerts, m := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL, FormatSlack })
	do(g, "10.0.0.3", "GET", "/.env", "") // on its way, or waiting
	do(g, "10.0.0.4", "GET", "/.env", "") // waits for the chat's pace, which ends with serve
	do(g, "10.0.0.5", "GET", "/.env", "") // and more than one does
	do(g, "10.0.0.6", "GET", "/.env", "")
	for _, c := range []string{"10.0.0.1", "10.0.0.2"} {
		tok, _ := m.Mint(canary.Hex, c, "", "ADMIN_API_TOKEN")
		do(g, c, "GET", "/api/x", "", "Authorization", "Bearer "+tok)
	}
	start := time.Now()
	g.Close(5 * time.Second)
	if d := time.Since(start); d > 4*time.Second {
		t.Errorf("took %s, with little to send", d)
	}
	got := hook.seen()
	for i := range 6 {
		if c := fmt.Sprintf("10.0.0.%d", i+1); strings.Count(got, c) != 1 {
			t.Errorf("%s was sent %d times: the webhook got %s", c, strings.Count(got, c), got)
		}
	}
	// Two at most go before the last confirmation: the one on its way, and
	// one beside the confirmation this side of stop sends.
	if at := max(strings.Index(got, "10.0.0.1"), strings.Index(got, "10.0.0.2")); strings.Count(got[:max(at, 0)], ",") > 3 {
		t.Errorf("the confirmations did not go first: %s", got)
	}
	if lost := lostIn(alerts); lost != 0 {
		t.Errorf("%d noted as lost, with time left", lost)
	}
	// An alert raised later, by a handler that was cut, is noted at once.
	tok, _ := m.Mint(canary.Hex, "10.0.0.9", "", "ADMIN_API_TOKEN")
	before := lostIn(alerts)
	do(g, "10.0.0.9", "GET", "/api/x", "", "Authorization", "Bearer "+tok)
	if n := lostIn(alerts); n != before+1 {
		t.Errorf("a confirmation after the end: %d lines more", n-before)
	}
	do(g, "10.0.0.8", "GET", "/.env", "") // no timer outlives serve to count it
	if n := lostIn(alerts); n != before+2 {
		t.Errorf("a trap read after the end: %d lines more, want one", n-before-1)
	}
}

// Where the webhook takes nothing in the time there is, every confirmation
// gets a line of its own, and the others are counted.
func TestCloseNotesWhatTheWebhookDidNotTake(t *testing.T) {
	hush(t)
	hook := newSlow(t, time.Minute)
	g, _, alerts, m := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL, FormatSlack })
	ids := map[string]bool{}
	for i := range 6 {
		c := fmt.Sprintf("10.0.1.%d", i+1)
		tok, _ := m.Mint(canary.Hex, c, "", "ADMIN_API_TOKEN")
		do(g, c, "GET", "/api/x", "", "Authorization", "Bearer "+tok)
		do(g, fmt.Sprintf("10.0.2.%d", i+1), "GET", "/.env", "")
	}
	for _, e := range alerts.events(t) {
		if e.Level == "confirmed" {
			ids[e.ID] = true
		}
	}
	start := time.Now()
	g.Close(300 * time.Millisecond)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s, and had 300ms", d)
	}
	// Close stops waiting a second after its time; on a loaded machine the
	// line that counts the rest can come after that, and it is what is
	// counted here, not how soon.
	n := lostIn(alerts)
	for deadline := time.Now().Add(10 * time.Second); n != 12 && time.Now().Before(deadline); n = lostIn(alerts) {
		time.Sleep(10 * time.Millisecond)
	}
	if n != 12 {
		t.Errorf("the log accounts for %d lost messages, want 12", n)
	}
	for _, l := range alerts.lines() {
		if id, _ := l["alert"].(string); l["signal"] == SignalNotDelivered && ids[id] {
			if delete(ids, id); l["reason"] != whyStopped {
				t.Errorf("the reason is %v", l["reason"])
			}
		}
	}
	if len(ids) != 0 {
		t.Errorf("confirmations with no line: %d; the log:\n%s", len(ids), alerts.text())
	}
}

// An alert log whose reader has stopped does not keep serve from ending.
func TestCloseDoesNotWaitForAStalledAlertLog(t *testing.T) {
	hush(t)
	hook := newSlow(t, time.Minute)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Webhook = hook.URL })
	do(g, "10.0.0.3", "GET", "/.env", "")
	g.mu.Lock() // as a write that does not end holds it
	defer g.mu.Unlock()
	start := time.Now()
	g.Close(50 * time.Millisecond)
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("took %s", d)
	}
}

// An answer counts before the client has it: one that sends its secret the
// moment its write is answered, or breaks the answer off, does not keep that
// write out of its confirmation.
func TestAnAnswerCountsBeforeTheClientHasIt(t *testing.T) {
	for _, hdr := range [][]string{nil, {"Connection", "Upgrade", "Upgrade", "h2c"}} {
		p, m := plainSetup(t)
		alerts := &syncBuf{}
		tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
		var g *Guard
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/orders" {
				http.NotFound(w, r)
				return
			}
			w.WriteHeader(http.StatusCreated)
			// The client has the answer, and the app's handler has not ended.
			do(g, "10.0.0.1", "GET", "/account", "", "Authorization", "Bearer "+tok)
		})
		g = New(app, Config{Plan: p, Minter: m, Alerts: alerts})
		do(g, "10.0.0.1", "GET", "/.env", "")
		do(g, "10.0.0.1", "POST", "/orders", "x", hdr...)
		es := alerts.events(t)
		if e := es[len(es)-1]; e.Level != "confirmed" || e.Served != 1 || e.Writes != 1 {
			t.Errorf("with headers %v the confirming line: %+v", hdr, e)
		}
	}
}
