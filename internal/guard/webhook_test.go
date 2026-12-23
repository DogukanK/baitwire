package guard

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

func TestWebhookGetsEveryAlert(t *testing.T) {
	got := make(chan Event, 8)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e Event
		if r.Header.Get("Content-Type") == "application/json" && json.NewDecoder(r.Body).Decode(&e) == nil {
			got <- e
		}
	}))
	defer hook.Close()
	p, m := plainSetup(t)
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Webhook: hook.URL})
	do(h, "10.0.0.1", "GET", "/.env", "")
	select {
	case e := <-got:
		if e.Signal != "trap_hit" || e.Client != "10.0.0.1" || e.Level != "suspect" {
			t.Fatalf("webhook got %+v", e)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("the webhook received nothing")
	}
}

func TestASlowWebhookNeverHoldsRequests(t *testing.T) {
	release := make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer hook.Close()
	defer close(release)
	p, m := plainSetup(t)
	alerts := &syncBuf{}
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: alerts, Webhook: hook.URL})
	start := time.Now()
	for i := 0; i < 400; i++ { // a client each: repeats of one are counted, not written
		do(h, fmt.Sprintf("10.0.%d.%d", i/250, i%250+1), "GET", "/.env", "")
	}
	// A request that waited for the webhook would wait out its timeout, so
	// all of them together taking less than one timeout says none did. A
	// tighter bound says no more, and fails on a busy machine.
	if d := time.Since(start); d >= webhookTimeout {
		t.Fatalf("400 trap requests took %s behind a stuck webhook", d)
	}
	// The queue takes 256, so some were lost to the webhook: the log has
	// them all, each with an id of its own, and one line that says so.
	ids, lost := map[string]bool{}, 0
	for _, e := range alerts.events(t) {
		if e.Signal == SignalNotDelivered {
			lost++
			continue
		}
		ids[e.ID] = true
	}
	if len(ids) != 400 || lost != 1 {
		t.Fatalf("the alert log has %d alerts and %d lines for the lost ones; it must not depend on the webhook", len(ids), lost)
	}
}

// Anyone can read a trap hundreds of times while the webhook is slow and
// fill its queue. A line that confirms a client still reaches it, before
// the lines queued ahead of it; a confirmed client's further lines, which
// it can also send by the hundred, wait with the rest.
func TestAFloodOfTrapHitsCannotCrowdAConfirmationOffTheWebhook(t *testing.T) {
	var mu sync.Mutex
	var got []string
	entered, release := make(chan struct{}, 1), make(chan struct{})
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var e Event
		json.NewDecoder(r.Body).Decode(&e)
		mu.Lock()
		got = append(got, e.Signal+" "+e.Client)
		mu.Unlock()
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	}))
	defer hook.Close()
	defer close(release)
	p, m := plainSetup(t)
	h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Webhook: hook.URL})
	do(h, "10.0.0.9", "GET", "/.env", "")
	<-entered // the webhook is stuck from here on
	early, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	for range 100 {
		do(h, "10.0.0.1", "GET", "/api/Users", "", "Authorization", "Bearer "+early)
	}
	for range 300 {
		do(h, "10.0.0.9", "GET", "/.env", "")
	}
	late, _ := m.Mint(canary.Hex, "10.0.0.2", "", "ADMIN_API_TOKEN")
	do(h, "10.0.0.2", "GET", "/api/Users", "", "Authorization", "Bearer "+late)
	for range 3 { // the stuck line, then the two confirmations
		release <- struct{}{}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		n := len(got)
		mu.Unlock()
		if n >= 4 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if want := []string{"trap_hit 10.0.0.9", "secret_reuse 10.0.0.1", "secret_reuse 10.0.0.2"}; len(got) < 3 || !slices.Equal(got[:3], want) {
		t.Fatalf("the webhook got %v first, want %v", got[:min(len(got), 4)], want)
	}
}

// A chat webhook gets a message, and nothing the client sent can mention
// anyone, add a link or a line, or close the code span it sits in.
func TestAChatWebhookGetsAMessageTheClientCannotSteer(t *testing.T) {
	for _, format := range []string{FormatSlack, FormatDiscord} {
		t.Run(format, func(t *testing.T) {
			got := make(chan map[string]any, 8)
			hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var m map[string]any
				if r.Header.Get("Content-Type") == "application/json" && json.NewDecoder(r.Body).Decode(&m) == nil {
					got <- m
				}
			}))
			defer hook.Close()
			p, m := plainSetup(t)
			h := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Webhook: hook.URL, WebhookFormat: format})
			own, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
			do(h, "10.0.0.1", "GET", "/x/%3C%21channel%3E/@here/%3Chttps://evil.example%7Cclick%3E/%0A*ok*/%60/%E2%80%AE", "", "Authorization", "Bearer "+own)
			var msg map[string]any
			select {
			case msg = <-got:
			case <-time.After(30 * time.Second):
				t.Fatal("the webhook received nothing")
			}
			key := "text"
			if format == FormatDiscord {
				key = "content"
				if am, ok := msg["allowed_mentions"].(map[string]any); !ok || fmt.Sprint(am["parse"]) != "[]" || len(msg) != 2 {
					t.Fatalf("a Discord message must allow no mentions: %v", msg)
				}
			} else if len(msg) != 1 {
				t.Fatalf("a Slack message holds only its text: %v", msg)
			}
			text, _ := msg[key].(string)
			if !strings.HasPrefix(text, "baitwire: `10.0.0.1` (now confirmed, was normal) sent back a fake secret it was given: `GET /x/") {
				t.Fatalf("message %q", text)
			}
			if strings.ContainsAny(text, "<>@\n|\u202e") || strings.Count(text, "`") != 4 {
				t.Fatalf("the client's path steers the message: %q", text)
			}
		})
	}
}

// The alert log keeps a long path whole; a chat message cuts it.
func TestAChatMessageCutsALongPath(t *testing.T) {
	line, _ := json.Marshal(Event{Client: "10.0.0.1", Signal: "secret_reuse", From: "suspect", Level: "confirmed", Method: "GET", Path: "/" + strings.Repeat("a", 1000)})
	var msg map[string]string
	if err := json.Unmarshal(chat(FormatSlack, line), &msg); err != nil {
		t.Fatal(err)
	}
	if n := len(msg["text"]); n > 520 || !strings.Contains(msg["text"], "...`") {
		t.Fatalf("a %d-byte message: %q", n, msg["text"])
	}
}

// stillServed ends the message that confirms a client, where the proxy only alerts.
const stillServed = ". It is still served: baitwire only alerts until serve runs with --policy block. baitwire report tells what it did."

// chatHook is a chat service's webhook: it answers as answer says and passes
// on the text of each message it took.
func chatHook(t *testing.T, answer func(n int) int) (*webhook, chan string) {
	t.Helper()
	got := make(chan string, 64)
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct{ Text string }
		json.NewDecoder(r.Body).Decode(&m)
		w.Header().Set("Retry-After", "0.01")
		code := answer(int(n.Add(1)))
		w.WriteHeader(code)
		if code < 300 {
			got <- m.Text
		}
	}))
	t.Cleanup(srv.Close)
	w := webhookTo(srv.URL, FormatSlack)
	w.retry = 10 * time.Millisecond
	return w, got
}

func event(client, signal, from, level string) []byte {
	b, _ := json.Marshal(Event{Client: client, Signal: signal, From: from, Level: level, Method: "GET", Path: "/.env"})
	return b
}

func next(t *testing.T, got chan string) string {
	t.Helper()
	select {
	case m := <-got:
		return m
	case <-time.After(30 * time.Second):
		t.Fatal("no message came")
		return ""
	}
}

// A chat channel hears of a client when its level changes, and of each
// signal it raises once an hour, not of every trap it reads, which an agent
// does by the dozen. An agent whose Sec-Fetch-Site header keeps its level
// normal is heard of too.
func TestAChatWebhookHearsEachSignalOnce(t *testing.T) {
	w, got := chatHook(t, func(int) int { return 200 })
	w.pace = 0
	go w.run()
	w.send(event("10.0.0.1", "trap_hit", "normal", "suspect"))
	for range 20 {
		w.send(event("10.0.0.1", "trap_hit", "suspect", "suspect"))
	}
	w.send(event("10.0.0.1", "secret_reuse", "suspect", "confirmed"))
	w.send(event("10.0.0.1", "secret_reuse", "confirmed", "confirmed"))
	w.send(event("10.0.0.1", "released", "confirmed", "normal"))
	for range 5 {
		w.send(event("10.0.0.2", "trap_hit", "normal", "normal"))
	}
	w.send(event("10.0.0.2", "foreign_secret", "normal", "normal"))
	var seen []string
	for range 5 {
		seen = append(seen, next(t, got))
	}
	slices.Sort(seen) // the confirmation goes first when it waits beside the others
	want := []string{
		"baitwire: `10.0.0.1` (now confirmed, was suspect) sent back a fake secret it was given: `GET /.env`. Proof: that value was made for this client alone" + stillServed,
		"baitwire: `10.0.0.1` (now normal, was confirmed) was released by the operator: `GET /.env`",
		"baitwire: `10.0.0.1` (now suspect, was normal) read a trap: `GET /.env`. A hint: scanners and crawlers ask for such paths too.",
		"baitwire: `10.0.0.2` (normal) read a trap: `GET /.env`",
		"baitwire: `10.0.0.2` (normal) sent back a fake secret given to another client: `GET /.env`",
	}
	if !slices.Equal(seen, want) {
		t.Fatalf("got %q", seen)
	}
	select {
	case m := <-got:
		t.Fatalf("a repeated signal made a message: %q", m)
	case <-time.After(50 * time.Millisecond):
	}
}

// A message that never reached the chat does not mute the client's next one
// like it: the endpoint failed, or the queue was full.
func TestALostChatMessageIsToldAgain(t *testing.T) {
	w, got := chatHook(t, func(n int) int { return []int{500, 500, 500, 200}[min(n, 4)-1] })
	w.pace = 0
	go w.run()
	w.send(event("10.0.0.1", "secret_reuse", "suspect", "confirmed")) // lost after three tries
	deadline := time.After(30 * time.Second)
	for {
		w.send(event("10.0.0.1", "secret_reuse", "confirmed", "confirmed"))
		select {
		case m := <-got:
			if !strings.Contains(m, "sent back a fake secret") {
				t.Fatalf("message %q", m)
			}
		case <-time.After(10 * time.Millisecond):
			continue
		case <-deadline:
			t.Fatal("the client's later alerts stayed muted")
		}
		break
	}

	full := webhookTo("http://127.0.0.1:1", FormatSlack) // nothing empties its queue
	for i := range cap(full.queue) {
		full.send(event(fmt.Sprintf("10.0.1.%d", i), "trap_hit", "normal", "suspect"))
	}
	line := event("10.0.0.2", "foreign_secret", "normal", "normal")
	full.send(line) // dropped
	<-full.queue
	full.send(line)
	if n := len(full.queue); n != cap(full.queue) {
		t.Fatalf("%d lines wait, want the dropped one again among %d", n, cap(full.queue))
	}
}

// A redirect is not followed: it would turn the alert into an empty GET and
// its 200 into a delivery.
func TestAWebhookTakesARedirectForAFailure(t *testing.T) {
	logged := captureLog(t)
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" {
			gets.Add(1)
			return
		}
		http.Redirect(w, r, "/elsewhere", http.StatusMovedPermanently)
	}))
	defer srv.Close()
	webhookTo(srv.URL, FormatJSON).deliver(event("10.0.0.1", "trap_hit", "normal", "suspect"), 1)
	if gets.Load() != 0 || !strings.Contains(logged(), "301") {
		t.Fatalf("%d GETs, log %q", gets.Load(), logged())
	}
}

// A chat webhook's URL is a secret: an error that keeps the endpoint from
// answering must not write it to the log.
func TestAWebhookErrorKeepsItsAddressOutOfTheLog(t *testing.T) {
	logged := captureLog(t)
	w := webhookTo("http://127.0.0.1:1/services/T000/B000/SECRETTOKEN", FormatSlack)
	w.deliver(event("10.0.0.1", "trap_hit", "normal", "suspect"), 1)
	if got := logged(); !strings.Contains(got, "alert webhook: ") || strings.Contains(got, "SECRETTOKEN") {
		t.Fatalf("log: %q", got)
	}
}

// A flood of new suspects is paced below a chat service's rate limit, and a
// confirmation does not wait behind it.
func TestAConfirmationDoesNotWaitBehindAPacedFlood(t *testing.T) {
	w, got := chatHook(t, func(int) int { return 200 })
	w.pace = time.Minute
	for i := range 50 {
		w.send(event(fmt.Sprintf("10.0.1.%d", i), "trap_hit", "normal", "suspect"))
	}
	go w.run()
	if m := next(t, got); !strings.Contains(m, "10.0.1.0` (now suspect") {
		t.Fatalf("first message %q", m)
	}
	w.send(event("10.0.0.1", "secret_reuse", "suspect", "confirmed"))
	if m := next(t, got); !strings.Contains(m, "10.0.0.1` (now confirmed") {
		t.Fatalf("second message %q, want the confirmation", m)
	}
}

// A busy endpoint (429, 5xx) gets a confirmation again, up to three times,
// and any other line once.
func TestAConfirmationIsTriedAgainWhenTheWebhookIsBusy(t *testing.T) {
	var calls atomic.Int32
	w, got := chatHook(t, func(n int) int {
		calls.Store(int32(n))
		return []int{429, 503, 200, 429, 200}[min(n, 5)-1]
	})
	w.pace = 0
	go w.run()
	w.send(event("10.0.0.1", "secret_reuse", "suspect", "confirmed"))
	if m := next(t, got); !strings.Contains(m, "10.0.0.1` (now confirmed") || calls.Load() != 3 {
		t.Fatalf("got %q after %d posts", m, calls.Load())
	}
	w.send(event("10.0.0.2", "trap_hit", "normal", "suspect")) // 429, not sent again
	w.send(event("10.0.0.3", "trap_hit", "normal", "suspect"))
	if m := next(t, got); !strings.Contains(m, "10.0.0.3") || calls.Load() != 5 {
		t.Fatalf("got %q after %d posts", m, calls.Load())
	}
}

// A chat service is posted to no faster than its limit allows, and no sooner
// than it asks; an operator's own endpoint gets every line at once.
func TestAChatWebhookKeepsToTheServicesLimit(t *testing.T) {
	for format, want := range map[string]time.Duration{FormatJSON: 0, FormatSlack: chatPace, FormatDiscord: chatPace} {
		if got := webhookTo("http://127.0.0.1:1", format).pace; got != want {
			t.Errorf("%s: a line every %v, want %v", format, got, want)
		}
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "7")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	if got := webhookTo(srv.URL, FormatSlack).deliver(event("10.0.0.1", "trap_hit", "normal", "suspect"), 1); got != 7*time.Second {
		t.Errorf("waits %v after a Retry-After of 7 s", got)
	}
}

// A service that asks for a short wait does not undo the pace.
func TestAShortRetryAfterKeepsThePace(t *testing.T) {
	w, got := chatHook(t, func(n int) int { return []int{429, 200}[min(n, 2)-1] })
	w.pace = time.Minute
	go w.run()
	w.send(event("10.0.0.1", "trap_hit", "normal", "suspect")) // 429, Retry-After 0.01
	w.send(event("10.0.0.2", "trap_hit", "normal", "suspect"))
	select {
	case m := <-got:
		t.Fatalf("a message went before its time: %q", m)
	case <-time.After(300 * time.Millisecond):
	}
}

// An address can carry a zone, which is any text (RealIP drops it; this is
// the second lock).
func TestAChatMessageEncodesTheClientsAddress(t *testing.T) {
	var msg map[string]string
	if err := json.Unmarshal(chat(FormatSlack, event("fe80::1%<!channel>", "trap_hit", "normal", "suspect")), &msg); err != nil {
		t.Fatal(err)
	}
	if strings.ContainsAny(msg["text"], "<>") {
		t.Fatalf("the address steers the message: %q", msg["text"])
	}
	json.Unmarshal(chat(FormatSlack, event("2001:db8:a:100::/64", "trap_hit", "normal", "suspect")), &msg)
	if !strings.Contains(msg["text"], "`2001:db8:a:100::/64`") { // outside a code span :a: and :100: are emoji
		t.Fatalf("message %q", msg["text"])
	}
}

// What a chat was told is remembered for a bounded number of clients.
func TestAChatWebhookForgetsRatherThanGrows(t *testing.T) {
	w := webhookTo("http://127.0.0.1:1", FormatSlack)
	for i := range maxTold + 10 {
		w.news(event(fmt.Sprintf("10.%d.%d.%d", i>>16, i>>8&255, i&255), "trap_hit", "normal", "suspect"))
	}
	if n := len(w.told); n > maxTold {
		t.Fatalf("%d signals remembered, at most %d meant", n, maxTold)
	}
}

func TestRetryAfterIsBounded(t *testing.T) {
	for h, want := range map[string]time.Duration{
		"": time.Second, "soon": time.Second, "-1": time.Second, "NaN": time.Second,
		"0": 0, "1.5": 1500 * time.Millisecond, "3600": maxRetryAfter, "Inf": maxRetryAfter,
		"Wed, 21 Oct 2026 07:28:00 GMT": time.Second,
	} {
		if got := retryAfter(h, time.Second); got != want {
			t.Errorf("Retry-After %q: waits %v, want %v", h, got, want)
		}
	}
}
