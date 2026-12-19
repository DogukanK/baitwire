package guard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/DogukanK/baitwire/internal/canary"
)

// hookServer is a webhook that refuses every message while down is set,
// and keeps what it took.
type hookServer struct {
	*httptest.Server
	down atomic.Bool
	mu   sync.Mutex
	got  []string
}

func newHook(t *testing.T) *hookServer {
	h := &hookServer{}
	h.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if h.down.Load() {
			http.Error(w, "gone", http.StatusNotFound)
			return
		}
		h.mu.Lock()
		h.got = append(h.got, string(body))
		h.mu.Unlock()
	}))
	t.Cleanup(h.Close)
	return h
}

func (h *hookServer) taken() []string {
	h.mu.Lock()
	defer h.mu.Unlock()
	return append([]string(nil), h.got...)
}

// lines is the alert log as it is, line by line.
func (s *syncBuf) lines() []map[string]any {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(s.b.String()), "\n") {
		var m map[string]any
		if json.Unmarshal([]byte(l), &m) == nil {
			out = append(out, m)
		}
	}
	return out
}

func adminDo(t *testing.T, g *Guard, method, path string, v any) int {
	t.Helper()
	admin := httptest.NewServer(g.Admin())
	defer admin.Close()
	req, _ := http.NewRequest(method, admin.URL+path, nil)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if v != nil {
		json.NewDecoder(res.Body).Decode(v)
	}
	return res.StatusCode
}

func TestEveryAlertHasAnIDTheWebhookGetsToo(t *testing.T) {
	hook := newHook(t)
	g, _, alerts, m := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL, FormatJSON })
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.2", "GET", "/.env", "")
	do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	waitFor(t, func() bool { return len(hook.taken()) == 3 })

	inLog := map[string]bool{}
	for _, e := range alerts.events(t) {
		if !regexp.MustCompile(`^[0-9a-f]{12}$`).MatchString(e.ID) || inLog[e.ID] {
			t.Fatalf("id %q is no twelve hex digits of its own", e.ID)
		}
		inLog[e.ID] = true
	}
	for _, line := range hook.taken() {
		var e Event
		if json.Unmarshal([]byte(line), &e) != nil || !inLog[e.ID] {
			t.Errorf("the webhook got %s, whose id is in no line of the log", line)
		}
	}
}

// While the webhook is down, the log says which alerts it did not take:
// the first, each that confirmed a client, and a count of the rest. Once it
// is up they are sent again, the confirmation first.
func TestALostMessageIsWrittenDownAndSentAgain(t *testing.T) {
	hook := newHook(t)
	hook.down.Store(true)
	g, _, alerts, m := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL+"/services/secret-token", FormatJSON })
	for i := 1; i <= 3; i++ {
		do(g, fmt.Sprintf("10.0.0.%d", i), "GET", "/.env", "")
	}
	waitFor(t, func() bool { return g.hook.health().Failed == 3 })
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+tok)
	waitFor(t, func() bool { return g.hook.health().Failed == 4 })

	var notes []map[string]any
	ids := map[string]string{} // id -> signal
	for _, l := range alerts.lines() {
		if l["signal"] == SignalNotDelivered {
			notes = append(notes, l)
		} else {
			ids[l["id"].(string)] = l["signal"].(string) + " " + l["level"].(string)
		}
	}
	if len(ids) != 4 || len(notes) != 2 {
		t.Fatalf("the log has %d alerts and %d notes: %v", len(ids), len(notes), notes)
	}
	first, second := notes[0], notes[1]
	if ids[first["alert"].(string)] != "trap_hit suspect" || first["reason"] != "it answered 404 Not Found" || first["skipped"] != nil {
		t.Errorf("the first note: %v", first)
	}
	if ids[second["alert"].(string)] != "secret_reuse confirmed" || second["skipped"] != float64(2) {
		t.Errorf("the note for the confirmation: %v", second)
	}
	for _, n := range notes {
		if raw, _ := json.Marshal(n); strings.Contains(string(raw), "secret-token") || strings.Contains(string(raw), "10.0.0") {
			t.Errorf("a note holds the address or a client: %s", raw)
		}
	}
	var k HookHealth
	if code := adminDo(t, g, "GET", "/webhook", &k); code != 200 || k.Held != 4 || k.Failed != 4 || k.LastError != "it answered 404 Not Found" {
		t.Fatalf("GET /webhook: %d %+v", code, k)
	}

	hook.down.Store(false)
	var r Resent
	if code := adminDo(t, g, "POST", "/webhook/resend", &r); code != 200 || r.Queued != 4 || r.Held != 0 {
		t.Fatalf("resend: %d %+v", code, r)
	}
	waitFor(t, func() bool { return len(hook.taken()) == 4 })
	if got := hook.taken(); !strings.Contains(got[0], `"secret_reuse"`) {
		t.Errorf("the confirmation did not go first: %s", got[0])
	}
	for _, line := range hook.taken() {
		var e Event
		if json.Unmarshal([]byte(line), &e) != nil || ids[e.ID] == "" {
			t.Errorf("sent again as %s, which is no alert of the log", line)
		}
	}
	if code := adminDo(t, g, "POST", "/webhook/resend", &r); code != 200 || r.Queued != 0 || r.Held != 0 {
		t.Fatalf("a second resend: %d %+v", code, r)
	}
	if code := adminDo(t, g, "GET", "/webhook/resend", nil); code != http.StatusMethodNotAllowed {
		t.Fatalf("a GET must not resend, got %d", code)
	}
}

func TestATestMessageSaysWhetherTheWebhookTakesIt(t *testing.T) {
	hook := newHook(t)
	hook.down.Store(true)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL+"/services/secret-token", FormatSlack })
	var r TestResult
	if code := adminDo(t, g, "POST", "/webhook/test", &r); code != http.StatusBadGateway || r.Delivered || r.Error != "it answered 404 Not Found" {
		t.Fatalf("a test the webhook refused: %d %+v", code, r)
	}
	if _, h := health(t, g); h.OK() {
		t.Fatalf("a refused test message is no problem: %+v", h)
	}
	hook.down.Store(false)
	r = TestResult{}
	if code := adminDo(t, g, "POST", "/webhook/test", &r); code != 200 || !r.Delivered || r.Error != "" {
		t.Fatalf("a test the webhook took: %d %+v", code, r)
	}
	if got := hook.taken(); len(got) != 1 || got[0] != `{"text":"baitwire: a test message, sent by its operator. Alerts arrive here."}` {
		t.Fatalf("the webhook got %q", got)
	}
	// A test that arrives ends the problem the failed one made.
	if _, h := health(t, g); !h.OK() || h.Webhook.Held != 0 {
		t.Fatalf("after a test that arrived: %+v", h)
	}

	plain, _, _, _ := setupWith(t, func(*Config) {})
	for _, path := range []string{"/webhook/test", "/webhook/resend"} {
		if code := adminDo(t, plain, "POST", path, nil); code != http.StatusNotFound {
			t.Errorf("%s without a webhook: %d", path, code)
		}
	}
}

func TestTheDigestCountsWhatDidNotArrive(t *testing.T) {
	hook := newHook(t)
	hook.down.Store(true)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL, FormatJSON })
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.2", "GET", "/.env", "")
	waitFor(t, func() bool { return g.hook.health().Failed == 2 })
	d := g.digest(time.Hour)
	if d.NotDelivered != 2 || d.Alerts != 2 {
		t.Fatalf("%+v", d)
	}
	want := " 2 messages did not reach this address in that time; the alert log has every alert, and baitwire webhook --resend sends again what serve still holds."
	if got := d.note().plain(); !strings.HasSuffix(got, want) {
		t.Errorf("the digest reads %q", got)
	}
	if got := (Digest{Seconds: 3600, Requests: 5, NotDelivered: 1}).note().plain(); got != "baitwire, the last 1h: 5 requests, no alerts. 1 message did not reach this address in that time; the alert log has every alert, and baitwire webhook --resend sends again what serve still holds." {
		t.Errorf("a quiet digest reads %q", got)
	}
	if d := g.digest(time.Hour); d.NotDelivered != 0 { // counted once
		t.Fatalf("counted again: %+v", d)
	}
	if got := (Digest{Seconds: 3600, Requests: 5}).note().plain(); strings.Contains(got, "did not reach") {
		t.Errorf("a digest with nothing lost reads %q", got)
	}
}

// What is held to send again is bounded, and a confirmation is the last to go.
func TestTheHeldAlertsAreBoundedAndKeepTheConfirmations(t *testing.T) {
	confirmation := func(i int) []byte {
		return fmt.Appendf(nil, `{"client":"10.9.%d.%d","signal":"secret_reuse","from":"suspect","level":"confirmed"}`, i/250, i%250)
	}
	read := func(i int) []byte {
		return fmt.Appendf(nil, `{"client":"10.1.%d.%d","signal":"trap_hit","from":"normal","level":"suspect"}`, i/250, i%250)
	}
	w := webhookTo("http://127.0.0.1:1/", FormatJSON)
	w.miss(confirmation(0), "x")
	for i := range 2 * maxHeldLines {
		w.miss(read(i), "x")
	}
	w.miss([]byte(`{"signal":"digest"}`), "x") // nothing to send again
	if len(w.held) != maxHeldLines || !w.held[0].urgent || w.lostSince.Load() != int64(2*maxHeldLines+2) {
		t.Fatalf("held %d, the first a confirmation: %v, counted %d", len(w.held), w.held[0].urgent, w.lostSince.Load())
	}
	if last := string(w.held[len(w.held)-1].line); !strings.Contains(last, fmt.Sprintf("10.1.%d.%d", (2*maxHeldLines-1)/250, (2*maxHeldLines-1)%250)) {
		t.Errorf("the newest is not the last held: %s", last)
	}

	// Full of confirmations, it takes no trap read in place of one, and
	// another confirmation in place of the oldest.
	for i := 1; i < maxHeldLines; i++ {
		w.miss(confirmation(i), "x")
	}
	w.miss(read(9999), "x")
	for i, l := range w.held {
		if !l.urgent {
			t.Fatalf("a trap read took a confirmation's place, at %d of %d", i, len(w.held))
		}
	}
	w.miss(confirmation(maxHeldLines), "x")
	if first, last := string(w.held[0].line), string(w.held[len(w.held)-1].line); len(w.held) != maxHeldLines ||
		!strings.Contains(first, `"10.9.0.1"`) || !strings.Contains(last, fmt.Sprintf(`"10.9.%d.%d"`, maxHeldLines/250, maxHeldLines%250)) {
		t.Fatalf("held %d, from %s to %s", len(w.held), first, last)
	}
}

// Sending again while more are lost does not let the held ones outgrow
// their bound: what the queue had no room for comes back to a list that
// filled meanwhile.
func TestSendingAgainKeepsTheBound(t *testing.T) {
	w := webhookTo("http://127.0.0.1:1/", FormatJSON) // nothing takes from its queues
	for range cap(w.queue) {
		w.queue <- []byte(`{}`)
	}
	stop, flooded := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(flooded)
		for i := 0; ; i++ {
			select {
			case <-stop:
				return
			default:
				w.miss(fmt.Appendf(nil, `{"client":"10.1.%d.%d","signal":"trap_hit","from":"normal","level":"suspect"}`, i/250%250, i%250), "x")
			}
		}
	}()
	for range 200 {
		if queued, held := w.resend(); queued != 0 || held > maxHeldLines {
			t.Errorf("queued %d into a full queue, and holds %d", queued, held)
			break
		}
	}
	close(stop)
	<-flooded
	if n := w.health().Held; n > maxHeldLines {
		t.Fatalf("holds %d, more than %d", n, maxHeldLines)
	}
}

// A digest that does not arrive takes its count of lost messages with it:
// the next one says them, and that one too.
func TestALostDigestsCountIsNotLost(t *testing.T) {
	hook := newHook(t)
	hook.down.Store(true)
	g, _, alerts, _ := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL, FormatJSON })
	g.lostEvery = 300 * time.Millisecond
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.2", "GET", "/.env", "")
	waitFor(t, func() bool { return g.hook.health().Failed == 2 })
	line, _ := json.Marshal(g.digest(time.Hour))
	g.hook.tell(line)
	waitFor(t, func() bool { return g.hook.health().Failed == 3 })
	if d := g.digest(time.Hour); d.NotDelivered != 3 {
		t.Fatalf("the next digest counts %d lost messages, want the 2 alerts and the digest", d.NotDelivered)
	}
	if n := g.hook.health().Held; n != 2 {
		t.Errorf("holds %d: a digest is not sent again", n)
	}
	// And the log accounts for all three, the digest under no alert's id.
	waitFor(t, func() bool { return lostIn(alerts) == 3 })
}

// lostIn is how many lost messages the alert log's lines stand for.
func lostIn(alerts *syncBuf) int {
	n := 0
	for _, l := range alerts.lines() {
		if l["signal"] == SignalNotDelivered {
			skipped, _ := l["skipped"].(float64)
			n += 1 + int(skipped)
		}
	}
	return n
}

// The lost messages that got no line of their own are counted in the log
// when their minute is over, also when nothing is lost after them.
func TestTheLastLostMessagesAreCountedToo(t *testing.T) {
	hook := newHook(t)
	hook.down.Store(true)
	g, _, alerts, _ := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat = hook.URL, FormatJSON })
	g.lostEvery = 300 * time.Millisecond
	for i := range 5 {
		do(g, fmt.Sprintf("10.0.0.%d", i+1), "GET", "/.env", "")
	}
	waitFor(t, func() bool { return g.hook.health().Failed == 5 })
	waitFor(t, func() bool { return lostIn(alerts) == 5 })
	var last map[string]any
	ids := map[any]bool{}
	for _, l := range alerts.lines() {
		if l["signal"] == SignalNotDelivered {
			last = l
		} else {
			ids[l["id"]] = true
		}
	}
	if !ids[last["alert"]] || last["reason"] != "it answered 404 Not Found" {
		t.Errorf("the line that counts the rest names no alert of the log: %v", last)
	}
	hook.down.Store(false) // and nothing is counted twice once it is over
	time.Sleep(2 * g.lostEvery)
	if n := lostIn(alerts); n != 5 {
		t.Errorf("the log accounts for %d lost messages, want 5", n)
	}
}

// A mail server's reply is as long as it likes; the reason is not.
func TestAReasonIsBrief(t *testing.T) {
	got := reason(errors.New(strings.Repeat("é", 400) + "\xff"))
	if len(got) > 303 || !utf8.ValidString(got) || !strings.HasSuffix(got, "...") {
		t.Errorf("%d bytes, valid: %v", len(got), utf8.ValidString(got))
	}
	if got := reason(&url.Error{Op: "Post", URL: "https://hooks.example/services/SECRET", Err: errors.New("it broke")}); got != "it broke" {
		t.Errorf("got %q", got)
	}
}
