package guard

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// taken is a request a webhook's endpoint took.
type taken struct {
	path, query, body string
	head              http.Header
}

// endpoint is a webhook's endpoint that passes on what it takes.
func endpoint(t *testing.T) (string, chan taken) {
	t.Helper()
	got := make(chan taken, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- taken{r.URL.Path, r.URL.RawQuery, string(b), r.Header.Clone()}
	}))
	t.Cleanup(srv.Close)
	return srv.URL, got
}

func took(t *testing.T, got chan taken) taken {
	t.Helper()
	select {
	case m := <-got:
		return m
	case <-time.After(30 * time.Second):
		t.Fatal("the webhook received nothing")
		return taken{}
	}
}

// What the app accepted is told by its answer: a 2xx to a write, a 202
// among them, is a write it accepted; a 302, which a login page gives a
// request it turned away, is counted apart; a refusal and a read are
// neither. The message and the alert line say the same.
func TestAConfirmationTellsAcceptedWritesFromRedirects(t *testing.T) {
	for _, c := range []struct {
		method string
		status int
		want   Took
	}{
		{"POST", 200, TookWrite}, {"POST", 201, TookWrite}, {"PUT", 202, TookWrite}, {"DELETE", 204, TookWrite}, {"PATCH", 299, TookWrite},
		{"POST", 302, TookRedirect}, {"POST", 303, TookRedirect}, {"DELETE", 307, TookRedirect},
		{"POST", 400, TookNothing}, {"POST", 401, TookNothing}, {"POST", 500, TookNothing}, {"POST", 101, TookNothing}, {"POST", 0, TookNothing},
		{"GET", 200, TookNothing}, {"HEAD", 200, TookNothing}, {"OPTIONS", 204, TookNothing}, {"GET", 302, TookNothing}, {"TRACE", 200, TookNothing},
		{"POST", 304, TookNothing},                             // not modified: the client is sent nowhere
		{"PROPFIND", 207, TookWrite}, {"post", 200, TookWrite}, // whatever it is called, the app accepted it
	} {
		if got := Wrote(c.method, c.status); got != c.want {
			t.Errorf("Wrote(%s, %d) = %d, want %d", c.method, c.status, got, c.want)
		}
	}

	url, got := endpoint(t)
	p, err := ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		status := map[string]int{"/orders": 201, "/api/jobs": 202, "/login": 302, "/admin": 403}[r.URL.Path]
		switch {
		case reMadeUp.MatchString(r.URL.Path):
			status = 404
		case status == 0 || r.Method == "OPTIONS":
			status = 200
		}
		w.WriteHeader(status)
	})
	alerts := &syncBuf{}
	g := New(app, Config{Plan: p, Minter: m, Alerts: alerts, Webhook: url, WebhookFormat: FormatSlack})
	t.Cleanup(g.Shutdown)
	do(g, "10.0.0.1", "GET", "/.env", "")       // suspect
	do(g, "10.0.0.1", "POST", "/orders", "x")   // 201: accepted
	do(g, "10.0.0.1", "POST", "/api/jobs", "x") // 202: accepted
	do(g, "10.0.0.1", "POST", "/login", "x")    // 302: a redirect
	do(g, "10.0.0.1", "DELETE", "/admin", "")   // 403: refused
	do(g, "10.0.0.1", "OPTIONS", "/orders", "") // a read
	own, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/account", "", "Authorization", "Bearer "+own)
	var text string
	for !strings.Contains(text, "now confirmed") {
		var msg struct{ Text string }
		json.Unmarshal([]byte(took(t, got).body), &msg)
		text = msg.Text
	}
	if want := " the app answered 5 of its requests, 2 of them write requests it accepted and 1 more it answered with a redirect."; !strings.Contains(text, want) {
		t.Errorf("the message should say %q: %q", want, text)
	}
	es := alerts.events(t)
	if last := es[len(es)-1]; last.Served != 5 || last.Writes != 2 || last.Redirected != 1 {
		t.Errorf("the confirming line: %+v", last)
	}
}

// The message that confirms a client says how far it got since its first
// alert and what becomes of it, and the alert line holds the same counts.
func TestAConfirmationTellsHowFarTheClientGot(t *testing.T) {
	for _, block := range []bool{false, true} {
		url, got := endpoint(t)
		g, _, alerts, m := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat, c.Block = url, FormatSlack, block })
		do(g, "10.0.0.1", "GET", "/account", "")  // before any alert: not counted
		do(g, "10.0.0.1", "GET", "/.env", "")     // suspect
		do(g, "10.0.0.1", "GET", "/account", "")  // answered
		do(g, "10.0.0.1", "POST", "/orders", "x") // answered, a write the app took
		do(g, "10.0.0.1", "GET", "/robots.txt", "")
		own, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
		do(g, "10.0.0.1", "GET", "/account", "", "Authorization", "Bearer "+own)
		var text string
		for !strings.Contains(text, "now confirmed") {
			var msg struct{ Text string }
			json.Unmarshal([]byte(took(t, got).body), &msg)
			text = msg.Text
		}
		if !strings.Contains(text, " Since its first alert, a moment ago, the app answered 2 of its requests, 1 of them a write request it accepted.") {
			t.Errorf("block %v: the message does not say how far the client got: %q", block, text)
		}
		end := " It is still served: baitwire only alerts until serve runs with --policy block. baitwire report tells what it did."
		if block {
			end = " It is blocked from now on. baitwire report tells what it did."
		}
		if !strings.HasSuffix(text, end) {
			t.Errorf("block %v: the message ends %q", block, text)
		}
		var last Event
		for _, e := range alerts.events(t) {
			if e.Level == "suspect" && (!e.Since.IsZero() || e.Served != 0) {
				t.Errorf("only the line that confirms holds the counts: %+v", e)
			}
			last = e
		}
		if last.Level != "confirmed" || last.Served != 2 || last.Writes != 1 || last.Since.IsZero() {
			t.Errorf("block %v: the confirming line: %+v", block, last)
		}
	}
}

// With the level at confirmed, a channel hears of no trap read, and of the
// confirmation and its release.
func TestAWebhookAtConfirmedHearsOfNoSuspect(t *testing.T) {
	url, got := endpoint(t)
	g, _, _, m := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat, c.WebhookLevel = url, FormatSlack, Confirmed })
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.2", "GET", "/.env", "")
	own, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/account", "", "Authorization", "Bearer "+own)
	if first := took(t, got).body; !strings.Contains(first, "now confirmed, was suspect") {
		t.Fatalf("the first message is not the confirmation: %s", first)
	}
	g.Release("10.0.0.2") // a suspect's release is not told either
	g.Release("10.0.0.1")
	if second := took(t, got).body; !strings.Contains(second, "`10.0.0.1` (now normal, was confirmed) was released") {
		t.Fatalf("the second message is not the release: %s", second)
	}
	select {
	case m := <-got:
		t.Fatalf("a suspect made a message: %s", m.body)
	case <-time.After(50 * time.Millisecond):
	}
}

func TestADigestCountsWhatHappened(t *testing.T) {
	var ta tally
	ta.requests.Add(5812)
	for i, c := range []string{"10.0.0.1", "10.0.0.1", "10.0.0.2", "10.0.0.3"} {
		ta.count(Event{Client: c, Signal: "trap_hit", Level: "suspect", Decoy: "d", Path: []string{"/.env", "/.env", "/.env", "/.git/config"}[i]})
	}
	ta.count(Event{Client: "10.0.0.1", Signal: "secret_reuse", From: "suspect", Level: "confirmed"})
	ta.count(Event{Client: "10.0.0.9", Signal: "foreign_secret", From: "normal", Level: "normal"})
	d := ta.take(time.Unix(0, 0), 24*time.Hour)
	want := "baitwire, the last 24h: 5,812 requests, 6 alerts. 2 clients read a trap and did no more (suspect). Confirmed: `10.0.0.1`. Most read: `/.env` (3), `/.git/config` (1)."
	if got := d.note().marked(); got != want {
		t.Errorf("got  %q\nwant %q", got, want)
	}
	if d.Seconds != 86400 || d.Signal != "digest" || d.Suspect != 2 || d.Confirmed != 1 {
		t.Errorf("the digest: %+v", d)
	}
	quiet := ta.take(time.Unix(0, 0), time.Hour)
	if got := quiet.note().plain(); got != "baitwire, the last 1h: 0 requests, no alerts." {
		t.Errorf("a digest of nothing: %q", got)
	}
}

func TestADigestGoesToTheWebhookWhateverItsLevel(t *testing.T) {
	url, got := endpoint(t)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Webhook, c.WebhookFormat, c.WebhookLevel = url, FormatSlack, Confirmed })
	defer g.Shutdown()
	do(g, "10.0.0.1", "GET", "/.env", "")
	go g.digests(20 * time.Millisecond)
	if m := took(t, got).body; !strings.Contains(m, ": 1 request, 1 alert. 1 client read a trap and did no more (suspect). None was confirmed. Most read: `/.env` (1).") {
		t.Fatalf("the digest: %s", m)
	}
}

func TestSpan(t *testing.T) {
	for d, want := range map[time.Duration]string{24 * time.Hour: "24h", 72 * time.Second: "1m12s", 90 * time.Minute: "1h30m", 7 * 24 * time.Hour: "7d", time.Hour: "1h", 10 * time.Minute: "10m", 20 * time.Second: "20s", 0: "0s"} {
		if got := span(d); got != want {
			t.Errorf("span(%v) = %q, want %q", d, got, want)
		}
	}
}

// What a client sent stays code in Telegram too, its marks escaped, and the
// chat goes from the address into the body.
func TestATelegramMessage(t *testing.T) {
	url, got := endpoint(t)
	w := webhookTo(url+"/botTOKEN/sendMessage?chat_id=-100123&message_thread_id=7", FormatTelegram)
	line, _ := json.Marshal(Event{Client: "10.0.0.1", Signal: "trap_hit", From: "normal", Level: "suspect", Decoy: "/.env", Method: "GET", Path: "/.env"})
	if status, _, err := w.post(line); err != nil || status != 200 {
		t.Fatal(status, err)
	}
	m := took(t, got)
	var msg map[string]any
	if err := json.Unmarshal([]byte(m.body), &msg); err != nil {
		t.Fatal(err)
	}
	if m.path != "/botTOKEN/sendMessage" || m.query != "" || msg["chat_id"] != "-100123" || msg["message_thread_id"] != "7" || msg["parse_mode"] != "MarkdownV2" {
		t.Errorf("sent to %s?%s: %v", m.path, m.query, msg)
	}
	if want := "baitwire: `10.0.0.1` \\(now suspect, was normal\\) read a trap `/.env`: `GET /.env`\\. A hint: scanners and crawlers ask for such paths too\\."; msg["text"] != want {
		t.Errorf("text %q, want %q", msg["text"], want)
	}
	if got := (note{parts: []part{{"a_b*c.d!e-f (g) [h] ~`>#+=|{}\\", false}, {"x`y\\z", true}}}).telegram(); got != "a\\_b\\*c\\.d\\!e\\-f \\(g\\) \\[h\\] \\~\\`\\>\\#\\+\\=\\|\\{\\}\\\\`x\\`y\\\\z`" {
		t.Errorf("escaped %q", got)
	}
}

// ntfy shows text as it is: no backticks, a title, and a priority that
// wakes someone only for a confirmation.
func TestAnNtfyMessage(t *testing.T) {
	url, got := endpoint(t)
	w := webhookTo(url+"/alerts", FormatNtfy)
	w.post(event("10.0.0.1", "trap_hit", "normal", "suspect"))
	m := took(t, got)
	if m.body != "baitwire: 10.0.0.1 (now suspect, was normal) read a trap: GET /.env. A hint: scanners and crawlers ask for such paths too." || m.head.Get("Title") != "baitwire: 10.0.0.1 is suspect" || m.head.Get("Priority") != "default" || m.head.Get("Tags") != "" {
		t.Errorf("a trap read: %q %v", m.body, m.head)
	}
	w.post(event("10.0.0.1", "secret_reuse", "suspect", "confirmed"))
	if m = took(t, got); m.head.Get("Priority") != "urgent" || m.head.Get("Title") != "baitwire: 10.0.0.1 is confirmed" || strings.Contains(m.body, "`") {
		t.Errorf("a confirmation: %q %v", m.body, m.head)
	}
	line, _ := json.Marshal(Digest{Signal: "digest", Seconds: 86400, Requests: 3})
	w.post(line)
	if m = took(t, got); m.head.Get("Priority") != "low" || m.body != "baitwire, the last 24h: 3 requests, no alerts." {
		t.Errorf("a digest: %q %v", m.body, m.head)
	}
}

// mailServer is an SMTP server that takes one message at a time and passes
// on what it was told.
func mailServer(t *testing.T) (addr string, got chan []string) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	got = make(chan []string, 4)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				r, said, data := bufio.NewReader(c), []string{}, false
				io.WriteString(c, "220 mail.test ESMTP\r\n")
				for {
					line, err := r.ReadString('\n')
					if err != nil {
						return
					}
					line = strings.TrimRight(line, "\r\n")
					said = append(said, line)
					switch {
					case data && line == ".":
						data = false
						io.WriteString(c, "250 taken\r\n")
					case data:
					case strings.HasPrefix(line, "EHLO"):
						io.WriteString(c, "250-mail.test\r\n250 AUTH PLAIN\r\n")
					case line == "DATA":
						data = true
						io.WriteString(c, "354 go on\r\n")
					case line == "QUIT":
						io.WriteString(c, "221 bye\r\n")
						got <- said
						return
					case strings.HasPrefix(line, "AUTH"):
						io.WriteString(c, "235 ok\r\n")
					default:
						io.WriteString(c, "250 ok\r\n")
					}
				}
			}()
		}
	}()
	return l.Addr().String(), got
}

func TestAnAlertByMail(t *testing.T) {
	addr, got := mailServer(t)
	url := "smtp://bot:s3cret@" + addr + "/?from=baitwire@shop.example&to=ops@shop.example&to=me@shop.example"
	if err := CheckWebhook(url, FormatEmail); err != nil {
		t.Fatal(err)
	}
	w := webhookTo(url, FormatEmail)
	if status, _, err := w.post(event("10.0.0.1", "secret_reuse", "suspect", "confirmed")); err != nil || status != 200 {
		t.Fatal(status, err)
	}
	var said []string
	select {
	case said = <-got:
	case <-time.After(30 * time.Second):
		t.Fatal("no mail arrived")
	}
	all := strings.Join(said, "\n")
	for _, want := range []string{
		"AUTH PLAIN " + base64.StdEncoding.EncodeToString([]byte("\x00bot\x00s3cret")),
		"MAIL FROM:<baitwire@shop.example>", "RCPT TO:<ops@shop.example>", "RCPT TO:<me@shop.example>",
		"From: baitwire <baitwire@shop.example>", "To: ops@shop.example, me@shop.example",
		"Subject: baitwire: 10.0.0.1 is confirmed", "Content-Type: text/plain; charset=utf-8",
		"\n\nbaitwire: 10.0.0.1 (now confirmed, was suspect) sent back a fake secret it was given: GET /.env. Proof: that value was made for this client alone. It is still served",
	} {
		if !strings.Contains(all, want) {
			t.Errorf("the mail lacks %q:\n%s", want, all)
		}
	}
}

func TestCheckWebhook(t *testing.T) {
	for _, c := range []struct{ url, format, wrong string }{
		{"https://hooks.slack.com/services/T/B/x", FormatSlack, ""},
		{"https://example.com/hook", FormatJSON, ""},
		{"https://api.telegram.org/botT/sendMessage?chat_id=1", FormatTelegram, ""},
		{"https://api.telegram.org/botT/sendMessage", FormatTelegram, "chat_id"},
		{"https://ntfy.sh/topic", FormatNtfy, ""},
		{"smtps://u:p@mail.example/?from=a@x.example&to=b@x.example", FormatEmail, ""},
		{"smtp://mail.example/?to=b@x.example", FormatEmail, "from="},
		{"smtp://mail.example/?from=a@x.example", FormatEmail, "to="},
		{"smtp://mail.example/?from=a@x.example&to=b@x.example", FormatSlack, "email"},
		{"https://example.com/hook", FormatEmail, "smtp://"},
		{"ftp://example.com/hook", FormatJSON, "http(s)"},
		{"not a url", FormatJSON, "URL"},
		{"https://example.com/hook", "pager", "one of"},
	} {
		err := CheckWebhook(c.url, c.format)
		if (err == nil) != (c.wrong == "") || err != nil && !strings.Contains(err.Error(), c.wrong) {
			t.Errorf("CheckWebhook(%q, %q) = %v, want %q", c.url, c.format, err, c.wrong)
		}
		if err != nil && (strings.Contains(err.Error(), "example") || strings.Contains(err.Error(), "u:p")) {
			t.Errorf("the error quotes the address: %v", err)
		}
	}
}

func TestFormatOf(t *testing.T) {
	for url, want := range map[string]string{
		"https://hooks.slack.com/services/T/B/x":               FormatSlack,
		"https://discord.com/api/webhooks/1/abc":               FormatDiscord,
		"https://discord.com/api/webhooks/1/abc/slack":         FormatSlack,
		"https://api.telegram.org/botT/sendMessage?chat_id=1":  FormatTelegram,
		"https://ntfy.sh/my-topic":                             FormatNtfy,
		"smtp://mail.example/?from=a@x.example&to=b@x.example": FormatEmail,
		"https://example.com/hook":                             FormatJSON,
	} {
		if got := FormatOf(url); got != want {
			t.Errorf("FormatOf(%q) = %q, want %q", url, got, want)
		}
	}
}

func TestHello(t *testing.T) {
	url, got := endpoint(t)
	if err := Hello(url, FormatDiscord); err != nil {
		t.Fatal(err)
	}
	if m := took(t, got); !strings.Contains(m.body, `"content":"baitwire is set up: its alerts arrive here."`) {
		t.Errorf("the greeting: %s", m.body)
	}
	refused := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) }))
	defer refused.Close()
	if err := Hello(refused.URL+"/services/SECRET", FormatSlack); err == nil || !strings.Contains(err.Error(), "404") || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("a refused greeting: %v", err)
	}
	if err := Hello("http://127.0.0.1:1/services/SECRET", FormatSlack); err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Errorf("an unreachable webhook: %v", err)
	}
}
