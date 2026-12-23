package guard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"
)

// What a webhook is sent: the alert line as it is, or a message for a chat
// service to show.
const (
	FormatJSON     = "json"
	FormatSlack    = "slack" // {"text"}: Slack, Mattermost, Rocket.Chat, and Discord's /slack address
	FormatDiscord  = "discord"
	FormatTelegram = "telegram" // a bot's sendMessage address, with the chat in its query: ?chat_id=
	FormatNtfy     = "ntfy"     // a topic's address, on ntfy.sh or a server of one's own
	FormatEmail    = "email"    // smtp:// or smtps://, with ?from= and ?to=
)

// Formats are the formats by name, as --webhook-format takes them.
var Formats = []string{FormatJSON, FormatSlack, FormatDiscord, FormatTelegram, FormatNtfy, FormatEmail}

// CheckWebhook says what is wrong with a webhook's address for a format, or
// nil. It never quotes the address: the token in it lets anyone post there.
func CheckWebhook(addr, format string) error {
	u, err := url.Parse(addr)
	if err != nil || u.Host == "" {
		return errors.New("the webhook must be a URL")
	}
	if !slices.Contains(Formats, format) {
		return fmt.Errorf("the webhook format is one of %s, got %q", strings.Join(Formats, ", "), format)
	}
	mail := u.Scheme == "smtp" || u.Scheme == "smtps"
	switch {
	case format == FormatEmail && !mail:
		return errors.New("the email format takes an smtp:// or smtps:// URL, as smtp://USER:PASSWORD@HOST:587/?from=ADDRESS&to=ADDRESS")
	case format == FormatEmail:
		_, err := mailerOf(u)
		return err
	case mail:
		return errors.New("an smtp:// URL sends email: give the format email with it")
	case u.Scheme != "http" && u.Scheme != "https":
		return errors.New("the webhook must be an http(s) URL")
	case format == FormatTelegram && u.Query().Get("chat_id") == "":
		return errors.New("the telegram format takes the bot's sendMessage URL with the chat in it, as https://api.telegram.org/botTOKEN/sendMessage?chat_id=ID")
	}
	return nil
}

// FormatOf is the format a webhook's address asks for where its host or
// scheme says so, and json where it does not.
func FormatOf(addr string) string {
	u, err := url.Parse(addr)
	if err != nil {
		return FormatJSON
	}
	host := strings.ToLower(u.Hostname())
	switch {
	case u.Scheme == "smtp" || u.Scheme == "smtps":
		return FormatEmail
	case host == "hooks.slack.com":
		return FormatSlack
	case (host == "discord.com" || host == "discordapp.com" || strings.HasSuffix(host, ".discord.com")) && strings.HasPrefix(u.Path, "/api/webhooks/"):
		if strings.HasSuffix(u.Path, "/slack") {
			return FormatSlack
		}
		return FormatDiscord
	case host == "api.telegram.org":
		return FormatTelegram
	case host == "ntfy.sh":
		return FormatNtfy
	}
	return FormatJSON
}

// webhook posts alert lines to an operator's endpoint. It never holds up a
// request: lines wait in bounded queues, and when a queue is full they are
// dropped from the webhook only: the alert log keeps them. A line
// that confirms a client waits in a queue of its own and goes first, and is
// tried again when the endpoint is busy, so trap reads, which anyone can
// send by the hundred, cannot crowd it out or use up a chat service's rate
// limit before it.
type webhook struct {
	url     string
	format  string
	blocks  bool    // the proxy blocks a confirmed client: a message says what becomes of it
	mail    *mailer // for FormatEmail
	queue   chan []byte
	urgent  chan []byte // lines that raise a client to confirmed
	client  *http.Client
	dropped atomic.Int64
	pace    time.Duration // least time between two lines that are not urgent; zero for none
	retry   time.Duration // wait before a line is tried again, if the endpoint does not say
	mu      sync.Mutex
	told    map[string]time.Time // when each client's signal last made a chat message

	blocksTrail bool // and one on the trail

	// For a flood of confirmations, under mu: see flood.go.
	oneByOne  []toldOf           // those of the last foldWindow that got a message each
	folds     map[string]*Folded // the summaries that wait, by network
	foldEvery time.Duration
	ending    bool // stop has begun: a summary would wait for nothing

	// What Health and the metrics tell of the deliveries.
	delivered, failed atomic.Int64
	lastOK, lastFail  atomic.Int64 // Unix nanoseconds
	lastErr           atomic.Pointer[string]
	failing           atomic.Bool // the last message was not delivered

	lost      func(line []byte, why string) // told of each alert that was not delivered, if set
	lostSince atomic.Int64                  // messages not delivered since the last digest
	held      []heldLine                    // the alerts not delivered, for Resend; under mu

	// For stop: see there.
	stopping chan struct{}      // closed when serve ends
	ctx      context.Context    // done when the time for the last messages is over
	cancel   context.CancelFunc // ends ctx
	ran      chan struct{}      // closed when run has ended
	gate     sync.RWMutex       // held for writing while closed is set, for reading while a line is queued
	closed   bool               // nobody reads the queues any more
}

// Why a message did not go, where it is not the endpoint that says.
const (
	whyFull    = "256 messages were waiting for it already"
	whyStopped = "serve stopped before it took the message"
)

// heldLine is an alert that was not delivered, kept to be sent again.
type heldLine struct {
	line   []byte
	urgent bool // it confirmed a client
}

// maxHeldLines is how many undelivered alerts are kept to send again. When
// there are more, the oldest that confirmed no client goes; one that
// confirmed a client goes only for another that did.
const maxHeldLines = 256

// miss is what becomes of a message that was not delivered: it is counted
// for the next digest, told to lost and, if it is an alert, kept to send
// again.
func (w *webhook) miss(line []byte, why string) {
	var e struct {
		Client, Signal string
		NotDelivered   int64 `json:"not_delivered"`
	}
	json.Unmarshal(line, &e)
	n := int64(1)
	if e.Signal == signalFolded { // it has no alert's id for the log's line to name
		var f Folded
		json.Unmarshal(line, &f)
		why += "; it told of " + plural(f.Count, "confirmed client") + " " + f.of()
	}
	if e.Signal == signalDigest {
		n += max(e.NotDelivered, 0) // the count it carried did not arrive either: the next digest says it
	}
	w.lostSince.Add(n)
	if e.Client != "" || e.Signal == signalFolded { // not a digest: that is stale by the time it could go again
		w.mu.Lock()
		w.held = append(w.held, heldLine{line, confirms(line)})
		w.trim()
		w.mu.Unlock()
	}
	if w.lost != nil {
		w.lost(line, why)
	}
}

// trim brings the held alerts down to maxHeldLines, under mu.
func (w *webhook) trim() {
	for len(w.held) > maxHeldLines {
		drop := 0
		for i, l := range w.held {
			if !l.urgent {
				drop = i
				break
			}
		}
		w.held = append(w.held[:drop], w.held[drop+1:]...)
	}
}

// Resend queues the held alerts again, those that confirm a client first,
// and says how many it queued and how many it still holds, for which the
// queue had no room.
func (w *webhook) resend() (queued, held int) {
	w.mu.Lock()
	lines := w.held
	w.held = nil
	w.mu.Unlock()
	var kept []heldLine
	for _, urgent := range []bool{true, false} {
		for _, l := range lines {
			if l.urgent != urgent {
				continue
			}
			to := w.queue
			if urgent {
				to = w.urgent
			}
			if w.put(to, l.line) {
				queued++
			} else {
				kept = append(kept, l)
			}
		}
	}
	w.mu.Lock()
	w.held = append(kept, w.held...) // those missed meanwhile are the newer
	w.trim()
	held = len(w.held)
	w.mu.Unlock()
	return queued, held
}

// test sends one message that says so, now, and says whether the webhook
// took it. It counts as a delivery: one that arrives ends the problem a
// failed one made.
func (w *webhook) test() error {
	line, _ := json.Marshal(struct {
		V      int       `json:"v"`
		TS     time.Time `json:"ts"`
		Signal string    `json:"signal"`
	}{AlertSchema, time.Now().UTC(), signalTest})
	status, _, err := w.post(line)
	why := ""
	switch {
	case err != nil:
		why = reason(err)
	case status >= 300:
		why = fmt.Sprintf("it answered %d %s", status, http.StatusText(status))
	}
	w.done(why)
	if why != "" {
		return errors.New(why)
	}
	return nil
}

// health is how the deliveries went so far.
func (w *webhook) health() HookHealth {
	k := HookHealth{LastDelivery: unixNano(w.lastOK.Load()), LastFailure: unixNano(w.lastFail.Load()), Failing: w.failing.Load(),
		Delivered: w.delivered.Load(), Failed: w.failed.Load(), Dropped: w.dropped.Load()}
	w.mu.Lock()
	k.Held = len(w.held)
	w.mu.Unlock()
	if e := w.lastErr.Load(); e != nil {
		k.LastError = *e
	}
	return k
}

// done notes how a message's delivery ended, with why if it failed.
func (w *webhook) done(why string) {
	w.failing.Store(why != "")
	if why == "" {
		w.delivered.Add(1)
		w.lastOK.Store(time.Now().UnixNano())
		return
	}
	w.failed.Add(1)
	w.lastErr.Store(&why)
	w.lastFail.Store(time.Now().UnixNano())
}

// A chat service limits how many messages a webhook may post, Discord 30 a
// minute in a channel. At one line every three seconds, lines that are not
// urgent leave room for those that are.
const chatPace = 3 * time.Second

const (
	maxRetryAfter = 30 * time.Second // an endpoint may ask for longer
	chatRepeat    = time.Hour        // a client's signal makes one chat message in this time, unless its level changes
	maxTold       = 10_000           // signals remembered for that; all forgotten when there are more
)

func webhookTo(addr, format string) *webhook {
	w := &webhook{url: addr, format: format, queue: make(chan []byte, 256), urgent: make(chan []byte, 64), client: webhookClient(), retry: 2 * time.Second, foldEvery: foldEvery,
		stopping: make(chan struct{}), ran: make(chan struct{})}
	w.ctx, w.cancel = context.WithCancel(context.Background())
	if w.chats() {
		w.pace = chatPace
	}
	if format == FormatEmail {
		if u, err := url.Parse(addr); err == nil {
			w.mail, _ = mailerOf(u) // CheckWebhook has passed it
		}
	}
	return w
}

// webhookTimeout is how long one POST to the webhook may take.
const webhookTimeout = 5 * time.Second

// webhookClient follows no redirect: a 301 or 302 turns the POST into a GET
// without the alert, whose 200 would pass for a delivery. The redirect is
// then the answer, and is logged.
func webhookClient() *http.Client {
	return &http.Client{Timeout: webhookTimeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// confirms says whether a line raises its client to confirmed, or is the
// summary of several that do. A
// confirmed client's further lines do not: each needs a client of its own,
// a new address or /64, to make.
func confirms(line []byte) bool {
	var e struct{ Signal, From, Level string }
	return json.Unmarshal(line, &e) == nil && (e.Signal == signalFolded || e.Level == Confirmed.String() && e.From != Confirmed.String())
}

// chats says whether the webhook writes to a person, who is told each thing
// once, and not to a program, which is sent every line.
func (w *webhook) chats() bool { return w.format != FormatJSON }

func (w *webhook) send(line []byte) {
	if w.chats() && (!w.news(line) || confirms(line) && w.fold(line)) {
		return
	}
	w.enqueue(line)
}

// enqueue puts a line in the queue it belongs to, or misses it.
func (w *webhook) enqueue(line []byte) {
	if confirms(line) && w.put(w.urgent, line) {
		return
	} // with no room there, after the others
	if !w.put(w.queue, line) {
		w.forget(line)
		if n := w.dropped.Add(1); n == 1 || n%1000 == 0 {
			log.Printf("alert webhook is not keeping up: %d alerts not delivered to it so far (all are in the alert log)", n)
		}
		w.miss(line, w.noRoom())
	}
}

// put queues a line, and says false where the queue has no room, or is no
// longer read.
func (w *webhook) put(queue chan []byte, line []byte) bool {
	w.gate.RLock()
	defer w.gate.RUnlock()
	if w.closed {
		return false
	}
	select {
	case queue <- line:
		return true
	default:
		return false
	}
}

// noRoom is why put said false.
func (w *webhook) noRoom() string {
	w.gate.RLock()
	defer w.gate.RUnlock()
	if w.closed {
		return whyStopped
	}
	return whyFull
}

// tell queues a line that is no alert of a client's, a digest, so nothing
// of what holds alerts back applies to it.
func (w *webhook) tell(line []byte) {
	if !w.put(w.queue, line) {
		w.dropped.Add(1)
		w.miss(line, w.noRoom())
	}
}

// Lines that are no alert: what a digest and a first greeting are told by.
const (
	signalDigest = "digest"
	signalHello  = "hello"
	signalTest   = "test"
)

// Hello sends one message that says baitwire is set up, and says whether
// the webhook took it: the way to learn that an address works before the
// first alert needs it. An error never quotes the address.
func Hello(addr, format string) error {
	if err := CheckWebhook(addr, format); err != nil {
		return err
	}
	line, _ := json.Marshal(struct {
		V      int       `json:"v"`
		TS     time.Time `json:"ts"`
		Signal string    `json:"signal"`
	}{AlertSchema, time.Now().UTC(), signalHello})
	status, _, err := webhookTo(addr, format).post(line)
	switch {
	case err != nil:
		return cause(err)
	case status >= 300:
		return fmt.Errorf("it answered %d %s", status, http.StatusText(status))
	}
	return nil
}

// news says whether an alert line is worth a chat message: it changes its
// client's level, as a release does, or is the first of that signal from
// the client in an hour. An agent reads traps by the dozen,
// which would fill the channel; and one that writes Sec-Fetch headers on
// its requests, as a page's requests carry them, raises no level by a trap read,
// so that alone must not decide.
func (w *webhook) news(line []byte) bool {
	var e struct{ Client, Signal, From, Level string }
	if err := json.Unmarshal(line, &e); err != nil {
		return true
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	key, now := e.Client+" "+e.Signal, time.Now()
	last, seen := w.told[key]
	if e.From == e.Level && seen && now.Sub(last) < chatRepeat {
		return false
	}
	if w.told == nil || len(w.told) >= maxTold {
		w.told = map[string]time.Time{}
	}
	w.told[key] = now
	return true
}

// forget takes back what news remembered of a line that never reached the
// chat, so the client's next one like it is told.
func (w *webhook) forget(line []byte) {
	var e struct{ Client, Signal string }
	if json.Unmarshal(line, &e) == nil {
		w.mu.Lock()
		delete(w.told, e.Client+" "+e.Signal)
		w.mu.Unlock()
	}
}

func (w *webhook) run() {
	defer close(w.ran)
	var next time.Time // when a line that is not urgent may go
	for w.ctx.Err() == nil {
		select { // an urgent line first, even when both wait
		case line := <-w.urgent:
			w.deliver(line, 3)
			continue
		default:
		}
		queue, wait := w.queue, (<-chan time.Time)(nil)
		if d := time.Until(next); d > 0 {
			queue, wait = nil, time.After(d)
		}
		select {
		case <-w.stopping: // the pace keeps room for confirmations to come: none will
			select {
			case line := <-w.queue:
				w.deliver(line, 1)
			default:
				return
			}
			continue
		default:
		}
		select {
		case <-w.stopping:
		case line := <-w.urgent:
			w.deliver(line, 3)
		case line := <-queue:
			after := w.deliver(line, 1)
			next = time.Now().Add(max(after, w.pace))
		case <-wait:
		}
	}
}

// stop sends what waits, for at most the time given, and then tells miss of
// each message that is left; it says how many those were. The lines that
// confirm a client go first, and from here too, so that an answer run waits
// for does not hold them up. Nothing is queued after it.
func (w *webhook) stop(within time.Duration) (left int) {
	defer time.AfterFunc(within, w.cancel).Stop()
	w.unfoldAll()
	close(w.stopping)
	for w.ctx.Err() == nil {
		select {
		case line := <-w.urgent:
			w.deliver(line, 3)
			continue
		default:
		}
		break
	}
	<-w.ran // done with ctx at the latest
	w.gate.Lock()
	w.closed = true
	w.gate.Unlock()
	for _, queue := range []chan []byte{w.urgent, w.queue} {
		for len(queue) > 0 {
			w.miss(<-queue, whyStopped)
			left++
		}
	}
	return left
}

// deliver posts a line, up to tries times while the endpoint is busy, and
// says how long the endpoint asked to wait before the next, if it did.
func (w *webhook) deliver(line []byte, tries int) (after time.Duration) {
	for ; ; tries-- {
		after = 0
		status, wait, err := w.post(line)
		busy, failed, why := err != nil, err != nil, ""
		if err != nil {
			if why = reason(err); w.ctx.Err() != nil {
				why, tries = whyStopped, 1
			}
			log.Printf("alert webhook: %s", why)
		} else {
			if busy = status == http.StatusTooManyRequests || status >= 500; busy {
				after = retryAfter(wait, w.retry)
			}
			if failed = status >= 300; failed {
				why = fmt.Sprintf("it answered %d %s", status, http.StatusText(status))
				log.Printf("alert webhook answered %d %s", status, http.StatusText(status))
			}
		}
		if !busy || tries <= 1 {
			if failed { // before it is counted: who sees the count finds the line held
				w.forget(line)
				w.miss(line, why)
			}
			w.done(why)
			return after
		}
		select {
		case <-time.After(max(after, w.retry)):
		case <-w.ctx.Done(): // the next try fails at once, and says why
		}
	}
}

// post sends a line once, as the format has it, and gives the endpoint's
// status and its Retry-After. A mail that was taken counts as a 200.
func (w *webhook) post(line []byte) (status int, wait string, err error) {
	n := w.note(line)
	if w.format == FormatEmail {
		if w.mail == nil {
			return 0, "", errors.New("no mail server to send through")
		}
		sent := make(chan error, 1)
		go func() { sent <- w.mail.send(n.title, n.plain()) }()
		select {
		case err := <-sent:
			return http.StatusOK, "", err
		case <-w.ctx.Done(): // serve ends, and a mail may take longer than it has
			return 0, "", w.ctx.Err()
		}
	}
	target, kind, head, body := w.url, "application/json", map[string]string{}, line
	switch w.format {
	case FormatSlack:
		body, _ = json.Marshal(map[string]string{"text": n.marked()})
	case FormatDiscord: // and it pings no one, whatever the content says
		body, _ = json.Marshal(map[string]any{"content": n.marked(), "allowed_mentions": map[string][]string{"parse": {}}})
	case FormatTelegram:
		// The chat is named in the address and goes in the body, where the
		// bot API reads a JSON request's fields. No link is made of what a
		// client sent: it is code, and the preview is off.
		u, perr := url.Parse(w.url)
		if perr != nil {
			return 0, "", errors.New("the webhook's address does not parse")
		}
		q := u.Query()
		msg := map[string]any{"chat_id": q.Get("chat_id"), "text": n.telegram(), "parse_mode": "MarkdownV2", "link_preview_options": map[string]bool{"is_disabled": true}}
		if t := q.Get("message_thread_id"); t != "" {
			msg["message_thread_id"] = t
		}
		u.RawQuery = ""
		target = u.String()
		body, _ = json.Marshal(msg)
	case FormatNtfy:
		kind, body = "text/plain; charset=utf-8", []byte(n.plain())
		head["Title"], head["Priority"] = n.title, "default"
		switch {
		case n.urgent:
			head["Priority"], head["Tags"] = "urgent", "rotating_light"
		case n.quiet:
			head["Priority"] = "low"
		}
	}
	req, err := http.NewRequestWithContext(w.ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return 0, "", errors.New("the webhook's address does not parse")
	}
	req.Header.Set("Content-Type", kind)
	for k, v := range head {
		req.Header.Set(k, v)
	}
	res, err := w.client.Do(req)
	if err != nil {
		return 0, "", err
	}
	res.Body.Close()
	return res.StatusCode, res.Header.Get("Retry-After"), nil
}

// cause is a request's error without its address: a chat service's webhook
// URL holds the token that lets anyone post to the channel.
func cause(err error) error {
	for {
		var u *url.Error
		if !errors.As(err, &u) {
			return err
		}
		err = u.Err
	}
}

// reason is why a message did not go, as Health and the alert log tell it:
// without the address, and no longer than a line a person reads, since a
// mail server's reply is as long as that server likes.
func reason(err error) string {
	s := strings.ToValidUTF8(cause(err).Error(), "?")
	const most = 300
	if len(s) <= most {
		return s
	}
	cut := most
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "..."
}

// retryAfter reads a Retry-After in seconds, as chat services send it, or
// takes fallback, and never more than maxRetryAfter.
func retryAfter(h string, fallback time.Duration) time.Duration {
	s, err := strconv.ParseFloat(strings.TrimSpace(h), 64)
	switch {
	case err != nil || !(s >= 0): // also NaN
		return fallback
	case s > maxRetryAfter.Seconds():
		return maxRetryAfter
	}
	return time.Duration(s * float64(time.Second))
}

// note is a message for a person: words, and among them what a client sent,
// which is set as code so that no service reads markup, a mention or a link
// in it.
type note struct {
	title  string // short, for a subject line
	urgent bool   // it confirms a client
	quiet  bool   // it is a digest, and wakes no one
	parts  []part
}

type part struct {
	s    string
	code bool
}

func (n *note) say(format string, a ...any) {
	n.parts = append(n.parts, part{fmt.Sprintf(format, a...), false})
}
func (n *note) code(s string) { n.parts = append(n.parts, part{s, true}) }

// marked is the note with its code in backticks, as Slack and Discord read it.
func (n note) marked() string {
	var b strings.Builder
	for _, p := range n.parts {
		if p.code {
			b.WriteString("`" + p.s + "`")
		} else {
			b.WriteString(p.s)
		}
	}
	return b.String()
}

// plain is the note's words alone, for a service that shows text as it is.
func (n note) plain() string {
	var b strings.Builder
	for _, p := range n.parts {
		b.WriteString(p.s)
	}
	return b.String()
}

// telegram is the note in Telegram's MarkdownV2, which wants every mark of
// its own escaped outside code, and the backtick and backslash inside.
func (n note) telegram() string {
	var b strings.Builder
	for _, p := range n.parts {
		if p.code {
			b.WriteString("`" + strings.NewReplacer("\\", "\\\\", "`", "\\`").Replace(p.s) + "`")
			continue
		}
		for _, r := range p.s {
			if strings.ContainsRune("_*[]()~`>#+-=|{}.!\\", r) {
				b.WriteByte('\\')
			}
			b.WriteRune(r)
		}
	}
	return b.String()
}

// note makes a line into a message. The method and the path are what the
// client sent, so they are written as a URL carries them (see shown): a
// client cannot mention anyone, add a link or a line, or close the code
// they sit in.
func (w *webhook) note(line []byte) note {
	var kind struct{ Signal string }
	json.Unmarshal(line, &kind)
	switch kind.Signal {
	case signalDigest:
		var d Digest
		if json.Unmarshal(line, &d) == nil {
			return d.note()
		}
	case signalFolded:
		var f Folded
		if json.Unmarshal(line, &f) == nil {
			return f.note(w.blocks)
		}
	case signalHello:
		n := note{title: "baitwire is set up", quiet: true}
		n.say("baitwire is set up: its alerts arrive here.")
		return n
	case signalTest:
		n := note{title: "baitwire: a test message", quiet: true}
		n.say("baitwire: a test message, sent by its operator. Alerts arrive here.")
		return n
	}
	var e Event
	if err := json.Unmarshal(line, &e); err != nil {
		n := note{title: "baitwire"}
		n.say("%s", bytes.TrimSpace(line))
		return n
	}
	level := e.Level
	if e.From != e.Level {
		level = "now " + e.Level + ", was " + e.From
	}
	what := map[string]string{
		"trap_hit":        "read a trap",
		"secret_reuse":    "sent back a fake secret it was given",
		"masked_secret":   "sent back a fake secret it was given, with the middle masked: an agent whose tools hide secrets from its model",
		"foreign_secret":  "sent back a fake secret given to another client",
		"stale_secret":    "sent back a fake secret its address was given long ago, which has expired",
		"trap_unlocked":   "opened the locked endpoint with its fake secret",
		"body_unsearched": "sent a body that was not searched whole for fake secrets, since the search budget was used up",
		SignalTrail:       "went on from a trap it had read to another",
		"released":        "was released by the operator",
	}[e.Signal]
	if what == "" {
		what = shown(e.Signal)
	}
	n := note{title: "baitwire: " + shown(e.Client) + " is " + e.Level, urgent: confirms(line)}
	// As code the address too: Slack reads the :a: of an IPv6 one as an emoji.
	n.say("baitwire: ")
	n.code(shown(e.Client))
	n.say(" (%s) %s", level, what)
	if e.Decoy != "" {
		n.say(" ")
		n.code(shown(e.Decoy))
	}
	if e.Path != "" {
		n.say(": ")
		n.code(shown(e.Method) + " " + shown(e.Path))
	}
	// On the line that raises a client, what the evidence is worth: a trap
	// read and a secret sent back look alike in a channel, and are not.
	why := ""
	if e.Rises() {
		why = " " + Why(e.Rests())
	}
	// Whose the secret was, or how it was masked: what the line alone knows.
	told := func() {
		if len(e.MadeFor) > 0 {
			n.say(" The value was ")
			for _, p := range e.whose() {
				if p.code {
					p.s = shown(p.s)
				}
				n.parts = append(n.parts, p)
			}
			n.say(".")
		}
		if len(e.MaskForms) > 0 {
			n.say(" The mask: %s.", strings.Join(e.MaskForms, ", "))
		}
	}
	if !n.urgent {
		if why != "" || len(e.MadeFor)+len(e.MaskForms) > 0 {
			n.say(".%s", why)
			told()
			if why != "" && e.NotBlocked != "" {
				n.say(" %s", WhyNotBlocked(e.NotBlocked))
			} else if e.Signal == SignalTrail && w.blocksTrail {
				n.say(" It is blocked from now on.")
			}
		}
		return n
	}
	// What a confirmation is read for: how far the client got, what becomes
	// of it now, and where the rest is.
	n.say(".%s", why)
	told()
	if e.Tap {
		n.say(" The request went straight to the app, and baitwire read a copy of it.")
	}
	if !e.Since.IsZero() {
		ago := "a moment"
		if d := e.TS.Sub(e.Since); d >= time.Second {
			ago = span(d)
		}
		n.say(" Since its first alert, %s ago, %s.", ago, e.Reach())
	}
	if e.NotBlocked != "" {
		n.say(" %s", WhyNotBlocked(e.NotBlocked))
	} else if w.blocks {
		n.say(" It is blocked from now on.")
	} else if e.Sensor {
		n.say(" It is still served: a sensor cannot block. Block it at the edge, or put serve in front of every request and run it with --policy block.")
	} else {
		n.say(" It is still served: baitwire only alerts until serve runs with --policy block.")
	}
	n.say(" baitwire report tells what it did.")
	return n
}

// chat makes a line into the text a chat service is sent.
func chat(format string, line []byte) []byte {
	w := &webhook{format: format}
	b, _ := json.Marshal(map[string]string{"text": w.note(line).marked()})
	return b
}

// span is a length of time as a person says it: 1m12s, 24h, 3d.
func span(d time.Duration) string {
	d = d.Round(time.Second)
	if d >= 48*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	s := d.String()
	for _, zero := range []string{"0s", "0m"} { // 24h0m0s is 24h
		if cut := strings.TrimSuffix(s, zero); cut != s && cut != "" && cut[len(cut)-1] > '9' {
			s = cut
		}
	}
	return s
}

// shown writes what a client sent percent-encoded past letters, digits and
// -._~$+,/:;=, so no chat service reads markup, a mention or a link in
// it, cut at 200 bytes. The alert log keeps it whole.
func shown(s string) string {
	s = strings.NewReplacer("&", "%26", "@", "%40").Replace((&url.URL{Path: s}).EscapedPath())
	if len(s) > 200 {
		s = s[:200] + "..."
	}
	return s
}
