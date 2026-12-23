package guard

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

// metrics.go holds what the admin listener tells of the proxy itself: its
// health, and its counts as Prometheus reads them. No count carries a
// client, a path or anything else a request chose: a label a client can
// write is a series a client can add.

// counts is what the guard has done since it started.
type counts struct {
	started time.Time
	// Requests, by who answered them.
	app, trap, blocked, allowed atomic.Int64
	unlisted                    atomic.Int64 // those of them from a proxy that --trusted-proxies does not name
	// passed are the requests for the app passed on from a suspect client
	// and from a confirmed one: those blocking would have refused.
	passed      [2]atomic.Int64
	passedTrail atomic.Int64    // those of passed[0] whose client was on the trail
	last        atomic.Int64    // when the last request came, in Unix nanoseconds
	answered    atomic.Int64    // when the app last answered one
	classes     [4]atomic.Int64 // the app's answers: 2xx, 3xx, 4xx, 5xx
	confirmed   atomic.Int64    // clients raised to confirmed
	alerts      [len(alertSignals) + 1]atomic.Int64
	added       histogram
	// unsearched are the bodies the search had no time for, or not for
	// every way it reads one: see budget.
	unsearched atomic.Int64
	// The copies the tap was sent: those searched, those of a trap's path,
	// which came through serve too, and those from a peer not trusted, and those
	// Go's server could not read.
	copies, copiesOfTraps, copiesRefused, copiesUnread atomic.Int64
}

// alertSignals are the alert signals, in the order their counts are told; a
// signal that is none of them is counted as "other".
var alertSignals = [...]string{"trap_hit", "secret_reuse", "masked_secret", "foreign_secret", "stale_secret", "trap_unlocked", SignalTrail, "body_unsearched", "released"}

func (c *counts) alert(signal string) {
	for i, s := range alertSignals {
		if s == signal {
			c.alerts[i].Add(1)
			return
		}
	}
	c.alerts[len(alertSignals)].Add(1)
}

// answer counts an answer that came from next: its class, and when it
// started, unless the proxy made it for an app that gave none.
func (c *counts) answer(r *http.Request, fw *firstWrite) {
	if fw.at.IsZero() {
		return
	}
	if !proxy.NoAnswer(r) {
		c.answered.Store(fw.at.UnixNano())
	}
	c.class(fw.code)
}

func (c *counts) class(code int) {
	if i := code/100 - 2; i >= 0 && i < len(c.classes) {
		c.classes[i].Add(1)
	}
}

// addedBounds are the histogram's upper bounds: what baitwire adds to a
// request is the search of its target and headers, tens of microseconds.
var addedBounds = [...]time.Duration{
	10 * time.Microsecond, 25 * time.Microsecond, 50 * time.Microsecond, 100 * time.Microsecond,
	250 * time.Microsecond, 500 * time.Microsecond, time.Millisecond, 2500 * time.Microsecond,
	5 * time.Millisecond, 10 * time.Millisecond, 25 * time.Millisecond, 100 * time.Millisecond,
}

// histogram counts durations by the first bound they fit under.
type histogram struct {
	buckets [len(addedBounds) + 1]atomic.Int64
	sum     atomic.Int64 // nanoseconds
}

func (h *histogram) observe(d time.Duration) {
	i := 0
	for i < len(addedBounds) && d > addedBounds[i] {
		i++
	}
	h.buckets[i].Add(1)
	h.sum.Add(int64(d))
}

// Health is what GET /health answers: whether the proxy, the app behind it
// and the webhook are in order, and whether a proxy in front was left out of
// --trusted-proxies, as far as the proxy can tell.
type Health struct {
	Status   string      `json:"status"` // "ok", or "degraded" with Problems
	Problems []string    `json:"problems,omitempty"`
	Version  string      `json:"version,omitempty"`
	Started  time.Time   `json:"started"`
	Uptime   int64       `json:"uptime_seconds"`
	Proxy    ProxyHealth `json:"proxy"`
	App      *AppHealth  `json:"app,omitempty"`     // absent when the guard was not told where the app is
	Webhook  *HookHealth `json:"webhook,omitempty"` // absent without a webhook
	Logs     LogsHealth  `json:"logs"`
}

// LogsHealth is how the writing of the two logs goes.
type LogsHealth struct {
	Alerts proxy.LogHealth  `json:"alerts"`
	Access *proxy.LogHealth `json:"access,omitempty"` // absent when the guard was not told of it
}

// lossTold is how long a lost line is a problem after the log is written
// again: on a busy site the next line follows at once, and whoever asks for
// the health every few minutes would never hear of it.
const lossTold = 5 * time.Minute

// logProblem says what is wrong with the writing of a log, or "".
func logProblem(name, instead string, h proxy.LogHealth) string {
	switch {
	case h.Stalled > 0:
		return fmt.Sprintf("the %s takes no line: a write has waited %d s, as when whoever reads it has stopped", name, h.Stalled)
	case h.Failing:
		return fmt.Sprintf("the last line for the %s could not be written%s: %s", name, instead, h.LastError)
	case !h.LastLoss.IsZero() && time.Since(h.LastLoss) < lossTold:
		return fmt.Sprintf("the %s lost lines in the last %d minutes%s: since serve started %d could not be written and %d were dropped", name, lossTold/time.Minute, instead, h.WriteErrors, h.Dropped)
	}
	return ""
}

// ProxyHealth is the proxy's own side: that it answers is that it is up.
type ProxyHealth struct {
	Requests    int64     `json:"requests"`
	LastRequest time.Time `json:"last_request,omitzero"`
}

// AppHealth says whether the app takes a connection, asked at most once a
// second, when it last answered a client's request, and whether serve has
// learned how it answers.
type AppHealth struct {
	Reachable  bool      `json:"reachable"`
	Checked    time.Time `json:"checked"`
	Error      string    `json:"error,omitempty"`
	LastAnswer time.Time `json:"last_answer,omitzero"`
	Learned    bool      `json:"learned"`
}

// HookHealth is how the webhook's deliveries went. Dropped lines found the
// queue full; all of them are in the alert log.
type HookHealth struct {
	LastDelivery time.Time `json:"last_delivery,omitzero"`
	LastFailure  time.Time `json:"last_failure,omitzero"`
	Failing      bool      `json:"failing"`              // the last message was not delivered
	LastError    string    `json:"last_error,omitempty"` // of the last failure; never the webhook's path or query, where its token is
	Delivered    int64     `json:"delivered"`
	Failed       int64     `json:"failed"`
	Dropped      int64     `json:"dropped"`
	Held         int       `json:"held"` // alerts not delivered that serve still holds, to send again
}

// OK is false when Health names a problem.
func (h Health) OK() bool { return len(h.Problems) == 0 }

// Health looks at the app and the webhook now.
func (g *Guard) Health(ctx context.Context) Health {
	// Not in UTC: a time as the clock gave it also counts what has passed
	// when the clock is set back.
	h := Health{Status: "ok", Version: g.Version, Started: g.n.started.UTC(), Uptime: int64(g.Now().Sub(g.n.started) / time.Second)}
	h.Proxy.Requests = g.n.app.Load() + g.n.trap.Load() + g.n.blocked.Load() + g.n.allowed.Load()
	h.Proxy.LastRequest = unixNano(g.n.last.Load())
	if g.Upstream != nil {
		app := g.probe.ask(ctx, g.Upstream)
		app.LastAnswer = unixNano(g.n.answered.Load())
		app.Learned = g.parity.Load() != nil
		h.App = &app
		if !app.Reachable {
			h.Problems = append(h.Problems, fmt.Sprintf("the app takes no connection at %s: %s", hostPort(g.Upstream), app.Error))
		}
	}
	if why := g.unlearned.Load(); why != nil {
		h.Problems = append(h.Problems, "serve has not learned yet how the app answers, so the traps and a blocked client's not-found answer do not look like the app's; it goes on asking: "+*why)
	}
	if g.hook != nil {
		k := g.hook.health()
		h.Webhook = &k
		if k.Failing {
			h.Problems = append(h.Problems, "the last message to the webhook was not delivered: "+k.LastError)
		}
	}
	h.Problems = append(h.Problems, g.unlisted.problems(g.Now(), g.TTL, g.Block && g.SpareUnlisted)...)
	h.Logs.Alerts = g.log.Health()
	if p := logProblem("alert log", ", and is in the process log", h.Logs.Alerts); p != "" {
		h.Problems = append(h.Problems, p)
	}
	if g.AccessLog != nil {
		a := g.AccessLog.Health()
		h.Logs.Access = &a
		if p := logProblem("access log", "", a); p != "" {
			h.Problems = append(h.Problems, p)
		}
	}
	if !h.OK() {
		h.Status = "degraded"
	}
	return h
}

func unixNano(n int64) time.Time {
	if n == 0 {
		return time.Time{}
	}
	return time.Unix(0, n).UTC()
}

// hostPort is where the app's connections go: its host, and the port its
// scheme has when the URL names none.
func hostPort(u *url.URL) string {
	if u.Port() != "" {
		return u.Host
	}
	port := "80"
	if u.Scheme == "https" {
		port = "443"
	}
	return net.JoinHostPort(u.Hostname(), port)
}

// probe asks whether the app takes a connection. An answer is kept for a
// second, so that whoever asks for the health often makes the app no more
// connections than that.
type probe struct {
	mu   sync.Mutex
	last AppHealth
	at   time.Time // when it was asked, as the clock gave it: see Health
}

const (
	probeTimeout = 2 * time.Second
	probeKeep    = time.Second
)

func (p *probe) ask(ctx context.Context, u *url.URL) AppHealth {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.at.IsZero() && time.Since(p.at) < probeKeep {
		return p.last
	}
	// The answer is kept for whoever asks next, so it must not be that the
	// one who asked now went away.
	d := net.Dialer{Timeout: probeTimeout}
	conn, err := d.DialContext(context.WithoutCancel(ctx), "tcp", hostPort(u))
	p.at = time.Now()
	p.last = AppHealth{Reachable: err == nil, Checked: p.at.UTC()}
	if err != nil {
		p.last.Error = dialError(err)
	} else {
		conn.Close()
	}
	return p.last
}

// dialError is why a connection could not be made, without the address,
// which the line that quotes it names already.
func dialError(err error) string {
	if op, ok := err.(*net.OpError); ok && op.Err != nil {
		if op.Timeout() {
			return "no answer in " + probeTimeout.String()
		}
		return op.Err.Error()
	}
	return err.Error()
}

// labelValue escapes what the text format wants escaped in a label's value.
var labelValue = strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`)

// WriteMetrics writes the counts in the Prometheus text format.
func (g *Guard) WriteMetrics(w io.Writer) {
	n := &g.n
	metric := func(name, kind, help string) {
		fmt.Fprintf(w, "# HELP %s %s\n# TYPE %s %s\n", name, help, name, kind)
	}
	metric("baitwire_build_info", "gauge", "The version that runs.")
	fmt.Fprintf(w, "baitwire_build_info{version=\"%s\"} 1\n", labelValue.Replace(g.Version))
	metric("baitwire_start_time_seconds", "gauge", "When serve started, in Unix time.")
	fmt.Fprintf(w, "baitwire_start_time_seconds %d\n", n.started.Unix())

	metric("baitwire_requests_total", "counter", "Requests, by who answered: the app, a trap, the not-found answer a blocked client gets, or the app for an address in --allow.")
	for _, c := range []struct {
		by string
		n  *atomic.Int64
	}{{"app", &n.app}, {"trap", &n.trap}, {"blocked", &n.blocked}, {"allowed", &n.allowed}} {
		fmt.Fprintf(w, "baitwire_requests_total{handled=%q} %d\n", c.by, c.n.Load())
	}
	metric("baitwire_unlisted_proxy_requests_total", "counter", "Requests from a private address that sent X-Forwarded-For or Forwarded, as a proxy in front does, and that --trusted-proxies does not name: every visitor through it is one client.")
	fmt.Fprintf(w, "baitwire_unlisted_proxy_requests_total %d\n", n.unlisted.Load())
	metric("baitwire_app_requests_above_normal_total", "counter", "Requests for the app that were passed on from a client above normal, by its level then. --policy block would have refused those of level confirmed, --block-from suspect those of both: this is their dry run. What is refused is handled=\"blocked\" above, and not here.")
	fmt.Fprintf(w, "baitwire_app_requests_above_normal_total{level=\"suspect\"} %d\nbaitwire_app_requests_above_normal_total{level=\"confirmed\"} %d\n", n.passed[0].Load(), n.passed[1].Load())
	metric("baitwire_app_requests_on_trail_total", "counter", "Those of level suspect above whose client had gone on from one trap to the next: --block-from trail would have refused these and those of level confirmed.")
	fmt.Fprintf(w, "baitwire_app_requests_on_trail_total %d\n", n.passedTrail.Load())
	metric("baitwire_app_responses_total", "counter", "The app's answers to forwarded requests, by status class. A 502 is also what the proxy answers when the app gives none.")
	for i := range n.classes {
		fmt.Fprintf(w, "baitwire_app_responses_total{code=\"%dxx\"} %d\n", i+2, n.classes[i].Load())
	}
	learned := 0
	if g.parity.Load() != nil {
		learned = 1
	}
	metric("baitwire_app_learned", "gauge", "Whether serve has learned how the app answers: until it is 1, the traps and a blocked client's not-found answer do not look like the app's.")
	fmt.Fprintf(w, "baitwire_app_learned %d\n", learned)
	metric("baitwire_bodies_unsearched_total", "counter", "Request bodies that were not searched for fake secrets, or not in every way, since --search-budget was used up. They went to the app as any other.")
	fmt.Fprintf(w, "baitwire_bodies_unsearched_total %d\n", n.unsearched.Load())
	metric("baitwire_tap_copies_total", "counter", "Copies of requests sent to --tap, by what became of them: searched for fake secrets, passed over as a trap's, since that request came through serve too, refused, since --trusted-proxies does not name who sent them, or unreadable, no request as the server takes one. None is in baitwire_requests_total.")
	fmt.Fprintf(w, "baitwire_tap_copies_total{result=\"searched\"} %d\nbaitwire_tap_copies_total{result=\"trap\"} %d\nbaitwire_tap_copies_total{result=\"refused\"} %d\nbaitwire_tap_copies_total{result=\"unreadable\"} %d\n", n.copies.Load(), n.copiesOfTraps.Load(), n.copiesRefused.Load(), n.copiesUnread.Load())
	metric("baitwire_alerts_total", "counter", "Alert lines written, by signal.")
	for i, s := range alertSignals {
		fmt.Fprintf(w, "baitwire_alerts_total{signal=%q} %d\n", s, n.alerts[i].Load())
	}
	fmt.Fprintf(w, "baitwire_alerts_total{signal=\"other\"} %d\n", n.alerts[len(alertSignals)].Load())
	metric("baitwire_confirmations_total", "counter", "Clients raised to confirmed.")
	fmt.Fprintf(w, "baitwire_confirmations_total %d\n", n.confirmed.Load())
	metric("baitwire_clients", "gauge", "Clients above normal now, by level.")
	suspect, confirmed := g.state.count()
	fmt.Fprintf(w, "baitwire_clients{level=\"suspect\"} %d\nbaitwire_clients{level=\"confirmed\"} %d\n", suspect, confirmed)

	metric("baitwire_clients_on_trail", "gauge", "Suspect clients now that went on from one trap to the next.")
	fmt.Fprintf(w, "baitwire_clients_on_trail %d\n", g.OnTrail())

	var k HookHealth
	if g.hook != nil {
		k = g.hook.health()
	}
	metric("baitwire_webhook_messages_total", "counter", "Messages for the webhook, by what became of them: delivered, failed (refused, or no answer), or dropped (its queue was full). All alerts are in the alert log.")
	fmt.Fprintf(w, "baitwire_webhook_messages_total{result=\"delivered\"} %d\n", k.Delivered)
	fmt.Fprintf(w, "baitwire_webhook_messages_total{result=\"failed\"} %d\n", k.Failed)
	fmt.Fprintf(w, "baitwire_webhook_messages_total{result=\"dropped\"} %d\n", k.Dropped)
	metric("baitwire_webhook_last_delivery_timestamp_seconds", "gauge", "When the webhook last took a message, in Unix time; 0 if never.")
	fmt.Fprintf(w, "baitwire_webhook_last_delivery_timestamp_seconds %d\n", max(k.LastDelivery.Unix(), 0))

	alerts, access := g.log.Health(), proxy.LogHealth{}
	if g.AccessLog != nil {
		access = g.AccessLog.Health()
	}
	metric("baitwire_log_write_errors_total", "counter", "Lines a log could not be written, by log. An alert is then in the process log.")
	fmt.Fprintf(w, "baitwire_log_write_errors_total{log=\"alerts\"} %d\nbaitwire_log_write_errors_total{log=\"access\"} %d\n", alerts.WriteErrors, access.WriteErrors)
	metric("baitwire_log_lines_dropped_total", "counter", "Access-log lines dropped, since the log did not take them as fast as they came. No alert is dropped.")
	fmt.Fprintf(w, "baitwire_log_lines_dropped_total{log=\"access\"} %d\n", access.Dropped)

	metric("baitwire_added_latency_seconds", "histogram", "What the proxy spent on a forwarded request before the app got it: the search of its target and headers.")
	var total int64
	for i, bound := range addedBounds {
		total += n.added.buckets[i].Load()
		fmt.Fprintf(w, "baitwire_added_latency_seconds_bucket{le=%q} %d\n", strconv.FormatFloat(bound.Seconds(), 'g', -1, 64), total)
	}
	total += n.added.buckets[len(addedBounds)].Load()
	fmt.Fprintf(w, "baitwire_added_latency_seconds_bucket{le=\"+Inf\"} %d\n", total)
	fmt.Fprintf(w, "baitwire_added_latency_seconds_sum %s\n", strconv.FormatFloat(time.Duration(n.added.sum.Load()).Seconds(), 'g', -1, 64))
	fmt.Fprintf(w, "baitwire_added_latency_seconds_count %d\n", total)
}
