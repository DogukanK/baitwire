package guard

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// health asks the admin listener, as a monitor does.
func health(t *testing.T, g *Guard) (int, Health) {
	t.Helper()
	g.probe = probe{} // ask the app anew, not the answer of a second ago
	admin := httptest.NewServer(g.Admin())
	defer admin.Close()
	res, err := http.Get(admin.URL + "/health")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var h Health
	if err := json.NewDecoder(res.Body).Decode(&h); err != nil {
		t.Fatal(err)
	}
	return res.StatusCode, h
}

func TestHealthSaysWhenTheAppTakesNoConnection(t *testing.T) {
	app := httptest.NewServer(http.NotFoundHandler())
	u, _ := url.Parse(app.URL)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Upstream, c.Version = u, "v9.9.9" })
	do(g, "10.0.0.1", "GET", "/api/Products", "")

	code, h := health(t, g)
	if code != 200 || h.Status != "ok" || len(h.Problems) != 0 || h.App == nil || !h.App.Reachable || h.Webhook != nil {
		t.Fatalf("with the app up: %d %+v", code, h)
	}
	if h.Version != "v9.9.9" || h.Proxy.Requests != 1 || h.Proxy.LastRequest.IsZero() || h.App.LastAnswer.IsZero() || h.Started.IsZero() {
		t.Fatalf("what it tells of itself: %+v, app %+v", h, h.App)
	}

	app.Close()
	code, h = health(t, g)
	if code != 503 || h.Status != "degraded" || h.App.Reachable || len(h.Problems) != 1 {
		t.Fatalf("with the app gone: %d %+v", code, h)
	}
	if p := h.Problems[0]; !strings.HasPrefix(p, "the app takes no connection at "+u.Host+": ") || strings.Count(p, u.Host) != 1 {
		t.Fatalf("the problem reads %q", p)
	}
}

// Asked often, the health makes the app one connection a second, not one a question.
func TestHealthAsksTheAppAtMostOnceASecond(t *testing.T) {
	l := httptest.NewUnstartedServer(http.NotFoundHandler())
	var conns atomic.Int32
	l.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			conns.Add(1)
		}
	}
	l.Start()
	defer l.Close()
	u, _ := url.Parse(l.URL)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Upstream = u })
	for range 50 {
		if h := g.Health(context.Background()); !h.OK() {
			t.Fatalf("%+v", h)
		}
	}
	waitFor(t, func() bool { return conns.Load() >= 1 }) // the server counts a connection after the dial returns
	if n := conns.Load(); n != 1 {
		t.Fatalf("50 questions made the app %d connections", n)
	}
}

func TestHealthTellsAWebhookThatRefusesWithoutItsAddress(t *testing.T) {
	var refuse atomic.Bool
	refuse.Store(true)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if refuse.Load() {
			http.Error(w, "gone", http.StatusNotFound)
		}
	}))
	defer hook.Close()
	p, m := plainSetup(t)
	g := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Webhook: hook.URL + "/services/T0/B0/secret-token"})
	if _, h := health(t, g); !h.OK() || h.Webhook == nil || !h.Webhook.LastDelivery.IsZero() {
		t.Fatalf("before any alert: %+v", h)
	}

	do(g, "10.0.0.1", "GET", "/.env", "")
	waitFor(t, func() bool { return g.hook.health().Failed == 1 })
	code, h := health(t, g)
	if code != 503 || len(h.Problems) != 1 || h.Problems[0] != "the last message to the webhook was not delivered: it answered 404 Not Found" {
		t.Fatalf("after a refusal: %d %+v", code, h)
	}
	if raw, _ := json.Marshal(h); strings.Contains(string(raw), "secret-token") || strings.Contains(string(raw), hook.URL) {
		t.Fatalf("the health quotes the webhook's address: %s", raw)
	}

	refuse.Store(false)
	do(g, "10.0.0.2", "GET", "/.env", "")
	waitFor(t, func() bool { return g.hook.health().Delivered == 1 })
	if code, h := health(t, g); code != 200 || !h.OK() || h.Webhook.Failed != 1 || h.Webhook.LastError == "" {
		t.Fatalf("after a delivery: %d %+v", code, h.Webhook)
	}
}

func waitFor(t *testing.T, ok func() bool) {
	t.Helper()
	for end := time.Now().Add(30 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("waited 30s")
		}
	}
}

// sample is a line of the metrics: a name, labels of a fixed set, a number.
var sample = regexp.MustCompile(`^(baitwire_[a-z_]+)(\{(?:handled|code|signal|level|result|log|le|version)="[^"]*"\})? (\d+|\d+\.\d+|\d(?:\.\d+)?e-\d+)$`)

func TestMetricsCountWhatHappened(t *testing.T) {
	g, _, _, m := setupWith(t, func(c *Config) {
		blocking(c)
		c.Version = "v9.9.9"
		c.Allow = []netip.Prefix{netip.MustParsePrefix("10.9.9.9/32")}
	})
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.7", "GET", "/api/Products", "")
	do(g, "10.0.0.7", "POST", "/api/Products", "{}")
	do(g, "10.9.9.9", "GET", "/.env", "") // allowed: the app's, and no trap
	do(g, "10.0.0.1", "GET", "/.env", "")
	do(g, "10.0.0.2", "GET", "/.env", "")
	do(g, "10.0.0.1", "GET", "/api/Users?secret-in-a-query=1", "", "Authorization", "Bearer "+tok) // confirms, and is blocked
	do(g, "10.0.0.1", "GET", "/api/Users", "")

	admin := httptest.NewServer(g.Admin())
	defer admin.Close()
	res, err := http.Get(admin.URL + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if ct := res.Header.Get("Content-Type"); res.StatusCode != 200 || !strings.HasPrefix(ct, "text/plain; version=0.0.4") {
		t.Fatalf("%d %q", res.StatusCode, ct)
	}
	got, typed := map[string]string{}, map[string]bool{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if name, ok := strings.CutPrefix(line, "# TYPE "); ok {
			typed[strings.Fields(name)[0]] = true
			continue
		}
		if strings.HasPrefix(line, "# HELP ") {
			continue
		}
		s := sample.FindStringSubmatch(line)
		if s == nil {
			t.Fatalf("not a sample with the labels we set: %q", line)
		}
		family := s[1]
		for _, end := range []string{"_bucket", "_sum", "_count"} {
			if base, ok := strings.CutSuffix(family, end); ok && typed[base] {
				family = base
			}
		}
		if !typed[family] {
			t.Errorf("%s has no TYPE line before it", s[1])
		}
		got[s[1]+s[2]] = s[3]
	}
	for name, want := range map[string]string{
		`baitwire_build_info{version="v9.9.9"}`:            "1",
		`baitwire_requests_total{handled="app"}`:           "2",
		`baitwire_requests_total{handled="trap"}`:          "2",
		`baitwire_requests_total{handled="blocked"}`:       "2",
		`baitwire_requests_total{handled="allowed"}`:       "1",
		`baitwire_app_responses_total{code="2xx"}`:         "2",
		`baitwire_app_responses_total{code="5xx"}`:         "0",
		`baitwire_alerts_total{signal="trap_hit"}`:         "2",
		`baitwire_alerts_total{signal="secret_reuse"}`:     "1",
		`baitwire_alerts_total{signal="other"}`:            "0",
		`baitwire_confirmations_total`:                     "1",
		`baitwire_clients{level="suspect"}`:                "1",
		`baitwire_clients{level="confirmed"}`:              "1",
		`baitwire_webhook_messages_total{result="failed"}`: "0",
		`baitwire_webhook_last_delivery_timestamp_seconds`: "0",
		`baitwire_added_latency_seconds_count`:             "2",
		`baitwire_added_latency_seconds_bucket{le="+Inf"}`: "2",
	} {
		if got[name] != want {
			t.Errorf("%s is %q, want %s", name, got[name], want)
		}
	}
	// Nothing a client chose is in it: not its address, its path or its query.
	for _, theirs := range []string{"10.0.0", "/api", ".env", "secret-in-a-query", tok} {
		if strings.Contains(string(raw), theirs) {
			t.Errorf("the metrics hold %q", theirs)
		}
	}
}

// A duration falls in the first bucket whose bound it does not pass, and
// the buckets are told as running totals.
func TestTheLatencyHistogramAddsUp(t *testing.T) {
	g, _, _, _ := setupWith(t, func(*Config) {})
	for _, d := range []time.Duration{5 * time.Microsecond, 10 * time.Microsecond, 11 * time.Microsecond, time.Second} {
		g.n.added.observe(d)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	for _, want := range []string{
		`baitwire_added_latency_seconds_bucket{le="1e-05"} 2`,
		`baitwire_added_latency_seconds_bucket{le="2.5e-05"} 3`,
		`baitwire_added_latency_seconds_bucket{le="0.1"} 3`,
		`baitwire_added_latency_seconds_bucket{le="+Inf"} 4`,
		`baitwire_added_latency_seconds_sum 1.000026`,
		`baitwire_added_latency_seconds_count 4`,
	} {
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("lacks %q in\n%s", want, b.String())
		}
	}
}

// The 502 the proxy makes for an app that gives no answer is counted as a
// 5xx, and is not taken for an answer of the app's.
func TestTheProxysOwn502IsNoAnswerOfTheApp(t *testing.T) {
	app := httptest.NewServer(http.NotFoundHandler())
	u, _ := url.Parse(app.URL)
	p, m := plainSetup(t)
	g := New(proxy.Forward(u), Config{Plan: p, Minter: m, Alerts: io.Discard, Upstream: u})
	served := proxy.Logged(g, io.Discard, false) // as serve wraps it: the log's record is where the proxy says so
	if w := do(served, "10.0.0.1", "GET", "/page", ""); w.Code != 404 {
		t.Fatalf("with the app up: %d", w.Code)
	}
	_, h := health(t, g)
	first := h.App.LastAnswer
	if first.IsZero() {
		t.Fatal("the app's answer was not noted")
	}

	app.Close()
	time.Sleep(2 * time.Millisecond)
	if w := do(served, "10.0.0.1", "GET", "/page", ""); w.Code != 502 {
		t.Fatalf("with the app gone: %d", w.Code)
	}
	if _, h := health(t, g); h.App.Reachable || !h.App.LastAnswer.Equal(first) {
		t.Fatalf("the proxy's 502 moved last_answer from %s: %+v", first, h.App)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	for _, want := range []string{`baitwire_app_responses_total{code="4xx"} 1`, `baitwire_app_responses_total{code="5xx"} 1`, `baitwire_requests_total{handled="app"} 2`} {
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("lacks %q", want)
		}
	}
}

// Where the app refuses at a trap's path, a rate limit as here, the client
// gets the app's answer: that request is the app's, not a trap's.
func TestATrapPathTheAppAnswersIsCountedAsTheApps(t *testing.T) {
	p, m := plainSetup(t)
	limited := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "slow down", http.StatusTooManyRequests) })
	g := New(limited, Config{Plan: p, Minter: m, Alerts: io.Discard})
	if w := do(g, "10.0.0.1", "GET", "/.env", ""); w.Code != http.StatusTooManyRequests {
		t.Fatalf("got %d, want the app's 429", w.Code)
	}
	var b strings.Builder
	g.WriteMetrics(&b)
	for _, want := range []string{`baitwire_requests_total{handled="trap"} 0`, `baitwire_requests_total{handled="app"} 1`, `baitwire_app_responses_total{code="4xx"} 1`} {
		if !strings.Contains(b.String(), want+"\n") {
			t.Errorf("lacks %q in\n%s", want, b.String())
		}
	}
}

// Whoever asks and goes away before the app answered leaves no "the app is
// gone" behind for the next to read.
func TestAnAskerThatLeftLeavesNoWrongAnswer(t *testing.T) {
	app := httptest.NewServer(http.NotFoundHandler())
	defer app.Close()
	u, _ := url.Parse(app.URL)
	g, _, _, _ := setupWith(t, func(c *Config) { c.Upstream = u })
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	if h := g.Health(gone); !h.OK() {
		t.Fatalf("asked by one that left: %+v", h.Problems)
	}
	if h := g.Health(context.Background()); !h.OK() {
		t.Fatalf("the next to ask: %+v", h.Problems)
	}
}

// A version is written by the build: whatever it holds, the line stays one
// the text format takes.
func TestAVersionCannotBreakTheMetrics(t *testing.T) {
	g, _, _, _ := setupWith(t, func(c *Config) { c.Version = "v1 \"x\"\\y\nbaitwire_requests_total 9" })
	var b strings.Builder
	g.WriteMetrics(&b)
	if want := `baitwire_build_info{version="v1 \"x\"\\y\nbaitwire_requests_total 9"} 1` + "\n"; !strings.Contains(b.String(), want) || strings.Contains(b.String(), "\nbaitwire_requests_total 9") {
		t.Errorf("the version is written as\n%s", strings.SplitN(b.String(), "# HELP baitwire_start", 2)[0])
	}
}

// A webhook that cannot be reached is told with its host, which the operator
// needs, and without the path that holds its token.
func TestAWebhookNobodyListensAtIsToldWithoutItsToken(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	p, m := plainSetup(t)
	g := New(&upstream{}, Config{Plan: p, Minter: m, Alerts: io.Discard, Webhook: "http://" + addr + "/services/T0/B0/secret-token?key=also-secret"})
	do(g, "10.0.0.1", "GET", "/.env", "")
	waitFor(t, func() bool { return g.hook.health().Failed == 1 })
	_, h := health(t, g)
	raw, _ := json.Marshal(h)
	if !h.Webhook.Failing || !strings.Contains(h.Webhook.LastError, "connection refused") || strings.Contains(string(raw), "secret") || strings.Contains(string(raw), "/services") {
		t.Fatalf("%s", raw)
	}
}
