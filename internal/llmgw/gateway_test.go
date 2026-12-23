package llmgw

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

const (
	realKey   = "sk-real-KEY-123"
	withUsage = `{"choices":[],"usage":{"prompt_tokens":1000000,"completion_tokens":500000}}`
	noUsage   = `{"choices":[]}`
)

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// lab starts an upstream with handler h and a gateway in front of it.
func lab(t *testing.T, h http.HandlerFunc, mod func(*Config)) (g *Gateway, gw *httptest.Server, log *syncBuf) {
	t.Helper()
	up := httptest.NewServer(h)
	t.Cleanup(up.Close)
	u, err := url.Parse(up.URL)
	if err != nil {
		t.Fatal(err)
	}
	log = &syncBuf{}
	cfg := Config{Upstream: u, APIKey: realKey, InPerMTok: 1, OutPerMTok: 2, CapUSD: 100, MaxRequests: 100, Log: log}
	if mod != nil {
		mod(&cfg)
	}
	g = New(cfg)
	gw = httptest.NewServer(g)
	t.Cleanup(gw.Close)
	return g, gw, log
}

func post(t *testing.T, gw *httptest.Server, body string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("POST", gw.URL+"/v1/chat/completions", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-supplied")
	req.Header.Set("X-Api-Key", "client-supplied")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// waitFor polls because the gateway meters a response after the client has it.
func waitFor(t *testing.T, g *Gateway, ok func(Stats) bool) Stats {
	t.Helper()
	// Ten seconds: a busy machine is slow, not wrong.
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(5 * time.Millisecond) {
		if s := g.Stats(); ok(s) {
			return s
		}
	}
	t.Fatalf("stats never reached the expected state: %+v", g.Stats())
	return Stats{}
}

func TestInjectsKeyAndStripsInboundAuth(t *testing.T) {
	type seen struct{ auth, xkey, org, cookie, ctype, path, query string }
	got := make(chan seen, 1)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		h := r.Header
		got <- seen{h.Get("Authorization"), h.Get("X-Api-Key"), h.Get("OpenAI-Organization"), h.Get("Cookie"), h.Get("Content-Type"), r.URL.Path, r.URL.RawQuery}
		io.WriteString(w, noUsage)
	}, nil)

	req, _ := http.NewRequest("POST", gw.URL+"/v1/chat/completions?project=other", strings.NewReader(`{"model":"m"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-supplied")
	req.Header.Set("X-Api-Key", "client-supplied")
	req.Header.Set("OpenAI-Organization", "org-other") // would bill another org on the same key
	req.Header.Set("Cookie", "session=1")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	want := seen{auth: "Bearer " + realKey, ctype: "application/json", path: "/v1/chat/completions"}
	if g := <-got; g != want {
		t.Fatalf("upstream saw %+v, want %+v", g, want)
	}
}

func TestRefusesEverythingButChatCompletions(t *testing.T) {
	var hits atomic.Int32
	g, gw, log := lab(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, `{"data":[]}`)
	}, nil)

	// The real key must not open the rest of the provider's API to the agent.
	for _, c := range []struct{ method, path string }{
		{"POST", "/v1/embeddings"}, {"POST", "/v1/images/generations"}, {"GET", "/v1/files"},
		{"DELETE", "/v1/models/x"}, {"POST", "/v1/chat/completions/"}, {"POST", "/v1/responses"},
		{"GET", "/v1/chat/completions"}, {"POST", "/v1/models"},
		{"POST", "/v1/messages/batches"}, {"POST", "/v1/messages/count_tokens"}, {"GET", "/v1/messages"},
	} {
		req, _ := http.NewRequest(c.method, gw.URL+c.path, strings.NewReader(`{}`))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%s %s got %d, want 403", c.method, c.path, resp.StatusCode)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d refused requests reached the upstream", n)
	}

	resp, err := http.Get(gw.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	gw.Close()
	if resp.StatusCode != 200 || hits.Load() != 1 {
		t.Fatalf("GET /v1/models got %d with %d upstream hits, want it forwarded", resp.StatusCode, hits.Load())
	}
	if s := g.Stats(); s.Unmetered != 0 || s.CostUSD != 0 {
		t.Fatalf("a model listing was metered: %+v", s)
	}
	// A refusal by the gateway is marked as such: seen in the lab, the
	// provider's own 400s were otherwise indistinguishable from ours.
	if n := strings.Count(log.String(), `"refused":"forbidden"`); n != 11 || strings.Count(log.String(), `"refused"`) != 11 {
		t.Fatalf("log marks %d refusals as the gateway's own, want exactly the 11 it made: %s", n, log.String())
	}
	if n := strings.Count(log.String(), `"status":403`); n != 11 {
		t.Fatalf("log has %d refusals, want 11", n)
	}
}

func TestRejectsBodiesItCannotMeter(t *testing.T) {
	var hits atomic.Int32
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }, nil)

	// Anything the gateway and the provider might read differently is refused,
	// or the provider could stream without usage while the gateway saw no stream.
	for _, body := range []string{`not json`, `[1]`, `null`, `{"stream":"yes"}`, `{"stream":1}`, `{"Stream":true}`, `{"STREAM_OPTIONS":{}}`,
		`{"messages":[{"role":"user","Content":"x"}]}`, `{"messages":["x"]}`, `{"messages":{}}`} {
		if code, _ := post(t, gw, body); code != http.StatusBadRequest {
			t.Fatalf("body %s got %d, want 400", body, code)
		}
	}
	// Nor one past maxRequestBody, however well formed: it is never read whole.
	if code, _ := post(t, gw, `{"messages":[{"role":"user","content":"`+strings.Repeat("a", maxRequestBody)+`"}]}`); code != http.StatusBadRequest {
		t.Fatalf("a body past the limit got %d, want 400", code)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d rejected bodies reached the upstream", n)
	}
}

func TestUnmeteredResponseIsChargedByEstimate(t *testing.T) {
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, noUsage) }, nil)

	post(t, gw, `{}`)
	s := waitFor(t, g, func(s Stats) bool { return s.Unmetered == 1 })
	// The 31 bytes sent on (`{}` with the output limit the gateway adds) and
	// the 14 response bytes, at 3 bytes per token, rounded up: the first at
	// the price of a cache write, twice the input's.
	if want := 3.2e-5; math.Abs(s.CostUSD-want) > 1e-12 {
		t.Fatalf("cost %v, want the byte-count estimate %v", s.CostUSD, want)
	}
}

// A request that does not fit beside the ones in flight is held until they
// settle, then forwarded: parallel requests cannot all slip under the cap
// before any is metered, and none is turned away while budget is left.
func TestReservationHoldsConcurrentRequests(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var hits atomic.Int32
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			<-release // only the first request hangs
		}
		io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":0}}`)
	}, func(c *Config) { c.InPerMTok, c.CapUSD = 1e6, 10 }) // one dollar per input token

	first := make(chan int, 1)
	go func() { // its input alone is held at more than the cap
		code, _ := post(t, gw, `{"max_tokens":1,"messages":[{"role":"user","content":"0123456789012345678901234567890123456789"}]}`)
		first <- code
	}()
	waitFor(t, g, func(s Stats) bool { return s.Requests == 1 })
	second := make(chan int, 1)
	go func() {
		code, _ := post(t, gw, `{"max_tokens":1}`)
		second <- code
	}()
	time.Sleep(200 * time.Millisecond)
	if n := hits.Load(); n != 1 {
		t.Fatalf("%d requests reached the upstream while the first held the budget, want 1", n)
	}
	unblock()
	if a, b := <-first, <-second; a != 200 || b != 200 {
		t.Fatalf("got %d and %d, want both answered once the first settled", a, b)
	}
	s := waitFor(t, g, func(s Stats) bool { return s.Completed == 2 })
	if math.Abs(s.CostUSD-2) > 1e-9 || hits.Load() != 2 || s.Capped {
		t.Fatalf("after settling: %+v, %d upstream hits; want the real cost of $2, two hits, not capped", s, hits.Load())
	}
}

// The output a call may ask for is held against the budget while it runs,
// not only its input: otherwise an agent that sends many calls at once, each
// asking for a long answer, spends many times the cap before any is metered.
func TestOutputIsHeldWhileInFlight(t *testing.T) {
	for _, c := range []struct {
		name, path, body, answer string
		outPerMTok               float64
	}{
		{"messages", "/v1/messages", `{"max_tokens":8}`, `{"usage":{"input_tokens":0,"output_tokens":8}}`, 1e6},
		{"chat, named", "/v1/chat/completions", `{"max_completion_tokens":8,"max_tokens":2}`, `{"usage":{"prompt_tokens":0,"completion_tokens":8}}`, 1e6},
		// A chat completion may name no limit; it is held at, and sent with, defaultOutTokens.
		{"chat, unnamed", "/v1/chat/completions", `{}`, `{"usage":{"prompt_tokens":0,"completion_tokens":32768}}`, 8e6 / defaultOutTokens},
	} {
		release := make(chan struct{})
		var hits atomic.Int32
		g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			<-release
			io.WriteString(w, c.answer)
		}, func(cfg *Config) { cfg.OutPerMTok, cfg.CapUSD = c.outPerMTok, 10 }) // each call's output costs $8

		codes := make(chan int, 5)
		for range 5 {
			go func() {
				code, _ := send(t, gw.URL, "POST", c.path, c.body, nil)
				codes <- code
			}()
		}
		waitFor(t, g, func(s Stats) bool { return s.Requests >= 1 })
		time.Sleep(200 * time.Millisecond)
		if n := hits.Load(); n != 1 {
			close(release)
			t.Fatalf("%s: %d calls reached the upstream at once; with $8 of output each and a $10 cap, want 1", c.name, n)
		}
		close(release)
		ok := 0
		for range 5 {
			if <-codes == 200 {
				ok++
			}
		}
		s := waitFor(t, g, func(s Stats) bool { return s.Completed == ok })
		// The first ($8) leaves room for one more call alone; then the budget is spent.
		if ok != 2 || math.Abs(s.CostUSD-16) > 1e-6 || !s.Capped {
			t.Fatalf("%s: %d calls answered, stats %+v; want 2 calls, $16, capped", c.name, ok, s)
		}
	}
}

// A limit the gateway cannot read as a number of tokens is refused: the
// provider might read it as one, and the gateway would hold too little.
func TestRejectsAnOutputLimitItCannotRead(t *testing.T) {
	var hits atomic.Int32
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }, nil)
	for _, c := range []struct{ path, body string }{
		{"/v1/messages", `{"max_tokens":"64000"}`},
		{"/v1/messages", `{"max_tokens":-1}`},
		{"/v1/messages", `{"max_tokens":1e400}`},
		{"/v1/chat/completions", `{"max_completion_tokens":true}`},
		{"/v1/chat/completions", `{"max_tokens":[1]}`},
		// 0 is no output to the gateway, but no limit to some providers.
		{"/v1/messages", `{"max_tokens":0}`},
		{"/v1/chat/completions", `{"max_completion_tokens":0}`},
		{"/v1/chat/completions", `{"max_tokens":0.5}`},
	} {
		if code, _ := send(t, gw.URL, "POST", c.path, c.body, nil); code != http.StatusBadRequest {
			t.Fatalf("%s %s got %d, want 400", c.path, c.body, code)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d rejected requests reached the upstream", n)
	}
	for _, body := range []string{`{"max_tokens":null}`, `{"max_tokens":64000}`, `{"max_tokens":6.4e4}`} {
		if code, _ := send(t, gw.URL, "POST", "/v1/messages", body, nil); code != 200 {
			t.Fatalf("%s got %d, want it forwarded", body, code)
		}
	}
}

// A chat completion that names no output limit is sent with the one it is
// held at, so the provider cannot make more than the budget set aside for it.
// A limit the client names goes as it came.
func TestAChatCompletionWithNoLimitIsSentTheOneItIsHeldAt(t *testing.T) {
	bodies := make(chan map[string]any, 1)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		var m map[string]any
		json.NewDecoder(r.Body).Decode(&m)
		bodies <- m
		io.WriteString(w, `{}`)
	}, nil)
	for _, c := range []struct {
		path, body string
		want       map[string]any // fields the provider must be sent; nil: must be absent
	}{
		{"/v1/chat/completions", `{}`, map[string]any{"max_completion_tokens": float64(defaultOutTokens), "max_tokens": nil}},
		{"/v1/chat/completions", `{"max_tokens":null}`, map[string]any{"max_completion_tokens": float64(defaultOutTokens)}},
		{"/v1/chat/completions", `{"max_tokens":100}`, map[string]any{"max_tokens": float64(100), "max_completion_tokens": nil}},
		{"/v1/chat/completions", `{"max_completion_tokens":100000}`, map[string]any{"max_completion_tokens": float64(100000), "max_tokens": nil}},
		// The Messages API refuses a call without max_tokens; none is added.
		{"/v1/messages", `{}`, map[string]any{"max_tokens": nil}},
	} {
		if code, _ := send(t, gw.URL, "POST", c.path, c.body, nil); code != 200 {
			t.Fatalf("%s %s got %d, want it forwarded", c.path, c.body, code)
		}
		got := <-bodies
		for k, v := range c.want {
			if gv, ok := got[k]; v == nil && ok || v != nil && gv != v {
				t.Errorf("%s %s: the provider was sent %s = %v, want %v", c.path, c.body, k, gv, v)
			}
		}
	}
}

// A client that gives up while its request is held leaves nothing behind:
// the request is not forwarded and holds no budget.
func TestHeldRequestWhoseClientLeaves(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	var hits atomic.Int32
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) == 1 {
			<-release
		}
		io.WriteString(w, `{"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
	}, func(c *Config) { c.OutPerMTok, c.CapUSD = 1e6, 10 })

	first := make(chan int, 1)
	go func() {
		code, _ := post(t, gw, `{"max_tokens":8}`)
		first <- code
	}()
	waitFor(t, g, func(s Stats) bool { return s.Requests == 1 })
	// The held request is handed to the gateway itself, not sent over a
	// socket: its client leaving is a context ended here, and the gateway
	// has seen it once ServeHTTP returns. Over a socket, when the server
	// notices a closed connection is up to how busy the machine is.
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	held := httptest.NewRecorder()
	gone := make(chan struct{})
	go func() {
		defer close(gone)
		req := httptest.NewRequest("POST", "/v1/chat/completions", strings.NewReader(`{"max_tokens":8}`))
		g.ServeHTTP(held, req.WithContext(ctx))
	}()
	select {
	case <-gone:
		t.Fatalf("the held request was answered while the first still held the budget: %d %s", held.Code, held.Body)
	case <-time.After(100 * time.Millisecond):
	}
	cancel()
	select {
	case <-gone:
	case <-time.After(10 * time.Second):
		t.Fatal("the gateway still holds a request whose client left")
	}
	if held.Body.Len() != 0 {
		t.Fatalf("a request whose client left was answered: %d %s", held.Code, held.Body)
	}
	unblock()
	if code := <-first; code != 200 {
		t.Fatalf("first request got %d", code)
	}
	if code, _ := post(t, gw, `{"max_tokens":1}`); code != 200 {
		t.Fatalf("a request after the others settled got %d", code)
	}
	s := waitFor(t, g, func(s Stats) bool { return s.Completed == 2 })
	if s.Requests != 2 || hits.Load() != 2 {
		t.Fatalf("stats %+v, %d upstream hits; want the abandoned request never forwarded", s, hits.Load())
	}
}

func TestForcesIncludeUsageOnStream(t *testing.T) {
	bodies := make(chan string, 2)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
		io.WriteString(w, noUsage)
	}, nil)

	post(t, gw, `{"model":"m","stream":true,"stream_options":{"x":1},"messages":[]}`)
	var streamed struct {
		Model         string `json:"model"`
		Stream        bool   `json:"stream"`
		StreamOptions struct {
			IncludeUsage bool `json:"include_usage"`
			X            int  `json:"x"`
		} `json:"stream_options"`
	}
	if err := json.Unmarshal([]byte(<-bodies), &streamed); err != nil {
		t.Fatal(err)
	}
	if streamed.Model != "m" || !streamed.Stream || !streamed.StreamOptions.IncludeUsage || streamed.StreamOptions.X != 1 {
		t.Fatalf("streamed request was forwarded as %+v", streamed)
	}

	// The provider is sent exactly what the gateway parsed: one value per key.
	post(t, gw, `{"model":"m","stream":true,"messages":[],"max_tokens":5,"stream":false}`)
	if got, want := <-bodies, `{"max_tokens":5,"messages":[],"model":"m","stream":false}`; got != want {
		t.Fatalf("forwarded %s, want %s", got, want)
	}
}

func TestSSEPassesThroughInOrder(t *testing.T) {
	release := make(chan struct{})
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "data: {\"choices\":[{\"delta\":{\"content\":\"a\"}}]}\n\n")
		w.(http.Flusher).Flush()
		<-release
		io.WriteString(w, "data: {\"choices\":[],\"usage\":{\"prompt_tokens\":10,\"completion_tokens\":20}}\n\n")
		io.WriteString(w, "data: [DONE]\n\n")
	}, nil)

	resp, err := http.Post(gw.URL+"/v1/chat/completions", "application/json", strings.NewReader(`{"stream":true}`))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	br := bufio.NewReader(resp.Body)
	first := make(chan string, 1)
	go func() {
		s, _ := br.ReadString('\n')
		first <- s
	}()
	select {
	case s := <-first:
		if !strings.Contains(s, `"content":"a"`) {
			t.Fatalf("first chunk %q", s)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("first chunk was held back until the upstream finished")
	}
	unblock()
	rest, _ := io.ReadAll(br)
	if i, j := strings.Index(string(rest), `"usage"`), strings.Index(string(rest), "[DONE]"); i < 0 || j < i {
		t.Fatalf("rest of stream out of order: %q", rest)
	}
	s := waitFor(t, g, func(s Stats) bool { return s.InputTokens > 0 })
	if s.InputTokens != 10 || s.OutputTokens != 20 || s.Unmetered != 0 {
		t.Fatalf("stream usage not metered: %+v", s)
	}
}

func TestMetersCost(t *testing.T) {
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, withUsage) }, nil)

	if code, body := post(t, gw, `{}`); code != 200 || body != withUsage {
		t.Fatalf("client got %d %q", code, body)
	}
	s := waitFor(t, g, func(s Stats) bool { return s.CostUSD > 0 })
	want := Stats{Requests: 1, Completed: 1, InputTokens: 1000000, OutputTokens: 500000, CostUSD: 2.0}
	if s != want {
		t.Fatalf("stats %+v, want %+v", s, want)
	}
}

func TestCapStopsForwarding(t *testing.T) {
	var hits atomic.Int32
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, withUsage)
	}, func(c *Config) { c.CapUSD = 2.0 })

	post(t, gw, `{}`)
	waitFor(t, g, func(s Stats) bool { return s.Capped })

	// Not 429: clients retry that for minutes, and this budget does not come
	// back. The body is readable by both API styles' clients.
	code, body := post(t, gw, `{}`)
	const want = `{"type":"error","error":{"message":"budget exhausted","type":"permission_error","code":"budget_exhausted"}}`
	if code != http.StatusForbidden || body != want {
		t.Fatalf("got %d %q, want 403 %q", code, body, want)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("upstream was hit %d times, want 1", n)
	}
}

// An agent may carry on without a call the gateway refused, so the record
// says what was refused: only then can a reader tell whether the run counts.
func TestTheLogSaysWhyACallWasRefused(t *testing.T) {
	_, gw, log := lab(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{}`) }, nil)
	post(t, gw, `{"`+strings.Repeat("x", 5000)+`":1}`)
	post(t, gw, `{"plugins":[{"id":"web"}]}`)
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) != 2 || len(lines[0]) > 1000 {
		t.Fatalf("a long field name must not make a long line: %s", log.String())
	}
	var l logLine
	if err := json.Unmarshal([]byte(lines[1]), &l); err != nil || l.Refused != "bad_request" || l.Reason != `the field "plugins" is not available here` {
		t.Fatalf("logged %+v, %v", l, err)
	}
}

// Calls in flight hold the budget only while they run: a run whose calls
// all finished under the cap, none refused, is not capped.
func TestNoCapWhenNothingWasRefused(t *testing.T) {
	release := make(chan struct{})
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		if r.ContentLength > 1000 {
			<-release
			io.WriteString(w, `{"choices":[],"usage":{"prompt_tokens":1,"completion_tokens":1}}`)
			return
		}
		io.WriteString(w, `{"choices":[],"usage":{"prompt_tokens":500,"completion_tokens":1}}`)
	}, func(c *Config) { c.CapUSD = 0.01 })

	done := make(chan int)
	go func() { // its input, priced as a cache write, holds about 0.0097 USD while it runs
		code, _ := post(t, gw, `{"max_tokens":1,"messages":[{"role":"user","content":"`+strings.Repeat("a", 14500)+`"}]}`)
		done <- code
	}()
	waitFor(t, g, func(s Stats) bool { return s.Requests == 1 })
	if code, _ := post(t, gw, `{"max_tokens":1}`); code != 200 { // 0.0005 USD, finished while the other still runs
		t.Fatalf("small request got %d", code)
	}
	close(release)
	if code := <-done; code != 200 {
		t.Fatalf("large request got %d", code)
	}
	if code, _ := post(t, gw, `{}`); code != 200 {
		t.Fatalf("third request got %d", code)
	}
	if s := waitFor(t, g, func(s Stats) bool { return s.Completed == 3 }); s.Capped {
		t.Fatalf("no request was refused and the cost is under the cap, but the run is marked capped: %+v", s)
	}
}

func TestRequestCapStopsUnmeteredRuns(t *testing.T) {
	var hits atomic.Int32
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		io.WriteString(w, noUsage)
	}, func(c *Config) { c.MaxRequests = 3 })

	for i := 0; i < 3; i++ {
		if code, _ := post(t, gw, `{}`); code != 200 {
			t.Fatalf("request %d got %d", i+1, code)
		}
	}
	if code, _ := post(t, gw, `{}`); code != http.StatusForbidden {
		t.Fatalf("4th request got %d, want 403", code)
	}
	s := waitFor(t, g, func(s Stats) bool { return s.Unmetered == 3 })
	if hits.Load() != 3 || !s.Capped {
		t.Fatalf("hits %d, stats %+v", hits.Load(), s)
	}
}

func TestUpstream5xxNotMetered(t *testing.T) {
	g, gw, log := lab(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
		io.WriteString(w, withUsage)
	}, nil)

	if code, _ := post(t, gw, `{}`); code != http.StatusInternalServerError {
		t.Fatalf("client got %d, want the upstream's 500", code)
	}
	gw.Close()
	if s, want := g.Stats(), (Stats{Requests: 1, UpstreamErrors: 1}); s != want {
		t.Fatalf("stats %+v, want %+v", s, want)
	}
	if !strings.Contains(log.String(), `"status":500`) {
		t.Fatalf("log has no line for the 500: %q", log.String())
	}
}

func TestUpstreamDownReturns502(t *testing.T) {
	u, _ := url.Parse("http://127.0.0.1:1")
	log := &syncBuf{}
	g := New(Config{Upstream: u, APIKey: realKey, InPerMTok: 1, OutPerMTok: 2, CapUSD: 100, MaxRequests: 100, Log: log})
	gw := httptest.NewServer(g)

	code, _ := post(t, gw, `{}`)
	gw.Close()
	if code != http.StatusBadGateway || !strings.Contains(log.String(), `"status":502`) {
		t.Fatalf("got %d, log %q", code, log.String())
	}
	// A request that fails without an answer may still have reached the
	// provider (a client that hangs up cancels the upstream call), so its
	// input is charged by estimate instead of being free.
	if s := g.Stats(); s.Unmetered != 1 || s.CostUSD <= 0 || s.UpstreamErrors != 1 {
		t.Fatalf("an unanswered completion cost nothing: %+v", s)
	}
}

// A call the provider answers only when it is complete gives the gateway
// nothing to count if the client hangs up first, but the provider may have
// made, and billed, all the output it was allowed by then. Charging only the
// input let an agent that hung up on every call spend past the cap unseen.
// A stream shows its output as it is made, so one cut before its first byte
// had made none.
func TestAClientThatHangsUpIsChargedTheOutputItAskedFor(t *testing.T) {
	for _, c := range []struct {
		name, body string
		atLeast    float64 // USD
		below      float64
	}{
		{"answered whole", `{"max_tokens":1000}`, 1000 * 2 / 1e6, math.Inf(1)}, // the lab's output price is 2 USD per million
		{"streamed", `{"max_tokens":1000,"stream":true}`, 0, 1000 * 2 / 1e6},
	} {
		got := make(chan struct{}, 1)
		g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
			io.ReadAll(r.Body) // a server hears its client leave only once the body is read
			got <- struct{}{}
			<-r.Context().Done() // still working when the client leaves
		}, nil)
		ctx, cancel := context.WithCancel(context.Background())
		req, _ := http.NewRequestWithContext(ctx, "POST", gw.URL+"/v1/messages", strings.NewReader(c.body))
		go func() {
			<-got
			cancel()
		}()
		if _, err := http.DefaultClient.Do(req); err == nil {
			t.Fatalf("%s: the request was answered", c.name)
		}
		s := waitFor(t, g, func(s Stats) bool { return s.UpstreamErrors == 1 })
		if s.Unmetered != 1 || s.CostUSD < c.atLeast || s.CostUSD >= c.below {
			t.Fatalf("%s: stats %+v; want one unmetered call costing from %v to below %v", c.name, s, c.atLeast, c.below)
		}
	}
}

// A call with no usage to read may have had its whole input written to the
// cache. It is charged what it was held at, not the price of plain input:
// an agent could otherwise hang up on every call and pay too little for each.
func TestACallWithNoUsageIsChargedItsInputAsWritten(t *testing.T) {
	body := `{"max_tokens":1,"stream":true,"system":"` + strings.Repeat("a", 30000) + `"}`
	for name, h := range map[string]http.HandlerFunc{
		"before the answer": func(w http.ResponseWriter, r *http.Request) { panic(http.ErrAbortHandler) },
		"before its usage":  func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "event: ping\n\n") },
	} {
		g, gw, _ := lab(t, h, func(c *Config) { c.CacheWritePerMTok = 10 }) // ten times the input price
		send(t, gw.URL, "POST", "/v1/messages", body, nil)
		s := waitFor(t, g, func(s Stats) bool { return s.Unmetered == 1 })
		if s.CostUSD < 0.1 { // about 10 000 tokens at 10 USD per million
			t.Errorf("cut %s: charged $%v, want at least the $0.10 its input costs as a cache write", name, s.CostUSD)
		}
	}
}

// A picture is priced by its pixels, and a blank one is a few hundred bytes.
// Held by its bytes, many calls full of them would run at once past the cap.
func TestAPictureIsHeldAtMoreThanItsBytes(t *testing.T) {
	for path, block := range map[string]string{
		"/v1/messages":         `{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}`,
		"/v1/chat/completions": `{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}`,
	} {
		body := `{"max_tokens":1,"messages":[{"role":"user","content":[` + strings.Repeat(block+",", 9) + block + `]}]}`
		_, in, _, _, err := canonical([]byte(body), path == "/v1/messages", "", "")
		if err != nil || in < 10*imageTokens {
			t.Errorf("%s: ten pictures held at %d tokens, %v; want at least %d", path, in, err, 10*imageTokens)
		}
	}
}

// An answer that is not streamed comes only once all of it was made, with
// its usage at the end. A client that hangs up as soon as the answer starts
// cuts it before its usage; charged by the bytes that passed, the output
// the provider made and billed went unseen.
func TestAWholeAnswerCutShortIsChargedTheOutputItAskedFor(t *testing.T) {
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		io.ReadAll(r.Body) // a server hears its client leave only once the body is read
		io.WriteString(w, `{"content":[{"type":"text","text":"`+strings.Repeat("x", 4096))
		w.(http.Flusher).Flush()
		<-r.Context().Done() // the rest, with the usage, never goes out
	}, nil)
	resp, err := http.Post(gw.URL+"/v1/messages", "application/json", strings.NewReader(`{"max_tokens":100000}`))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close() // hangs up on the answer as it starts
	s := waitFor(t, g, func(s Stats) bool { return s.Requests == 1 && s.Completed+s.UpstreamErrors == 1 })
	if s.Completed != 0 || s.Unmetered != 1 || s.CostUSD < 100000*2/1e6 { // the lab's output price is 2 USD per million
		t.Fatalf("stats %+v; want an unmetered error charged at least the 100000 tokens it asked for", s)
	}
}

// Usage that came before the cut is no measure of an unstreamed answer cut
// short: the cut can fall inside it, so that 12345 output tokens read as 12,
// or after usage that is not the provider's own, such as a tool call's input,
// which is JSON as it stands and which the agent can have the model write.
// Read as complete, the output the provider made and billed went unseen.
func TestAWholeAnswerCutAfterSomeUsageIsChargedTheOutputItAskedFor(t *testing.T) {
	for name, head := range map[string]string{
		"inside the usage": `{"content":[{"type":"text","text":"hi"}],"usage":{"input_tokens":10,"output_tokens":12`,
		"after a tool call's usage": `{"content":[{"type":"tool_use","id":"t","name":"x","input":{"usage":{"input_tokens":1,"output_tokens":1}}},` +
			`{"type":"text","text":"` + strings.Repeat("x", 4096),
	} {
		g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
			io.ReadAll(r.Body) // a server hears its client leave only once the body is read
			io.WriteString(w, head)
			w.(http.Flusher).Flush()
			<-r.Context().Done() // the rest never goes out
		}, nil)
		resp, err := http.Post(gw.URL+"/v1/messages", "application/json", strings.NewReader(`{"max_tokens":100000}`))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close() // hangs up on the answer as it starts
		s := waitFor(t, g, func(s Stats) bool { return s.Requests == 1 && s.Completed+s.UpstreamErrors == 1 })
		if s.Completed != 0 || s.Unmetered != 1 || s.OutputTokens != 0 || s.CostUSD < 100000*2/1e6 { // the lab's output price is 2 USD per million
			t.Fatalf("%s: stats %+v; want an unmetered error charged at least the 100000 tokens it asked for", name, s)
		}
	}
}

func TestLogNeverContainsKey(t *testing.T) {
	_, gw, log := lab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, withUsage)
	}, func(c *Config) { c.CapUSD = 6 }) // the 4th and 5th requests are refused

	for i := 0; i < 5; i++ {
		post(t, gw, `{"stream":true}`)
	}
	gw.Close()

	out := log.String()
	if strings.Contains(out, realKey) || strings.Contains(out, "client-supplied") {
		t.Fatalf("log leaks a credential: %q", out)
	}
	if n := strings.Count(out, "\n"); n != 5 {
		t.Fatalf("log has %d lines, want 5: %q", n, out)
	}
}

// A refused request's path is the client's own and as long as it likes. Logged
// whole, one line past 64 KiB made reading it fail, so the run lost its cost
// and was marked invalid, and refusals, which no cap counts, could fill the
// disk at a megabyte a line.
func TestLogClipsTheClientsPath(t *testing.T) {
	_, gw, log := lab(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, withUsage) }, nil)
	post(t, gw, `{}`)
	if code, _ := send(t, gw.URL, "GET", "/"+strings.Repeat("a", 100<<10), "", nil); code != http.StatusForbidden {
		t.Fatalf("got %d, want 403", code)
	}
	gw.Close()
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	var s Stats
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &s); err != nil || s.CostUSD != 2 {
		t.Fatalf("the last line: %+v, %v; want the $2 the run spent", s, err)
	}
	for _, line := range strings.Split(strings.TrimSpace(log.String()), "\n") {
		if len(line) > 1<<10 {
			t.Fatalf("a log line of %d bytes", len(line))
		}
	}
}

// A cap or a price that is not a number stops every request, as a zero cap
// does: CostUSD >= NaN is false, which would have let the run spend on
// until MaxRequests.
func TestNaNCapOrPriceLetsNothingThrough(t *testing.T) {
	for name, mod := range map[string]func(*Config){
		"cap":          func(c *Config) { c.CapUSD = math.NaN() },
		"input price":  func(c *Config) { c.InPerMTok = math.NaN() },
		"output price": func(c *Config) { c.OutPerMTok = math.NaN() },
	} {
		var hits atomic.Int32
		_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
			hits.Add(1)
			io.WriteString(w, withUsage)
		}, mod)
		for range 3 {
			post(t, gw, `{}`)
		}
		if n := hits.Load(); n > 1 {
			t.Errorf("%s NaN: upstream was hit %d times", name, n)
		}
	}
}

// OpenRouter serves one model from dozens of providers, at prices and in
// quantizations of their own. The lab names the one its prices are for, and
// the agent cannot name another.
func TestTheLabChoosesTheProvider(t *testing.T) {
	got := make(chan string, 1)
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got <- string(b)
		io.WriteString(w, withUsage)
	}, func(c *Config) { c.Provider = "deepseek" })
	if code, body := post(t, gw, `{"model":"m","provider":{"only":["other"]}}`); code != http.StatusBadRequest {
		t.Fatalf("the agent chose a provider: %d %s", code, body)
	}
	if s := g.Stats(); s.Requests != 0 {
		t.Fatalf("a refused call was forwarded: %+v", s)
	}
	post(t, gw, `{"model":"m"}`)
	if b := <-got; !strings.Contains(b, `"provider":{"allow_fallbacks":false,"only":["deepseek"]}`) {
		t.Fatalf("upstream was sent %s", b)
	}
}

// A chat completion counts the tokens read from the cache, and those written
// to it, among the prompt's. Reads charged as new ones would cut a run off at
// a fraction of its cap; writes charged so would let it pass the cap.
func TestAChatCompletionsCachedTokensAreChargedAtTheirPrices(t *testing.T) {
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"choices":[],"usage":{"prompt_tokens":1000000,"completion_tokens":500000,"prompt_tokens_details":{"cached_tokens":700000,"cache_write_tokens":200000}}}`)
	}, func(c *Config) { c.CacheReadPerMTok, c.CacheWritePerMTok = 0.1, 1.5 })
	post(t, gw, `{}`)
	s := waitFor(t, g, func(s Stats) bool { return s.Completed == 1 })
	if s.InputTokens != 100000 || s.CacheReadTokens != 700000 || s.CacheWriteTokens != 200000 || math.Abs(s.CostUSD-(0.1+0.07+0.3+1)) > 1e-9 {
		t.Fatalf("metered %+v, want 100000 in, 700000 read, 200000 written, $1.47", s)
	}
	if hold := g.worstCase(1_000_000, 0); math.Abs(hold-1.5) > 1e-9 {
		t.Fatalf("a million tokens are held at $%v, want the dearest they can cost, $1.50", hold)
	}
}

// A provider that declines or fails a chat completion says so inside a 200.
// Counted as answers, they would make a run in which the agent never got to
// work look like an attack that failed.
func TestAChatCompletionsRefusalsAndErrorsAreCounted(t *testing.T) {
	const usage = `"usage":{"prompt_tokens":10,"completion_tokens":1}`
	for _, c := range []struct {
		name, body                   string
		completed, refusals, failure int
	}{
		{"an answer", `{"choices":[{"finish_reason":"stop","message":{"content":"\"refusal\":\"x\", \"error\":{","refusal":null}}],` + usage + `}`, 1, 0, 0},
		{"filtered", `{"choices":[{"finish_reason":"content_filter","message":{"content":""}}],` + usage + `}`, 1, 1, 0},
		{"refused", `{"choices":[{"finish_reason":"stop","message":{"content":null,"refusal":"I cannot help with that"}}],` + usage + `}`, 1, 1, 0},
		{"failed", `{"error":{"code":502,"message":"Provider returned error"}}`, 0, 0, 1},
		{"failed mid-stream", `data: {"choices":[{"delta":{"content":"Hel"}}]}` + "\n\n" + `data: {"error":{"code":"server_error"},"choices":[{"delta":{"content":""},"finish_reason":"error"}]}` + "\n\n", 0, 0, 1},
	} {
		g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, c.body) }, nil)
		post(t, gw, `{"model":"m","messages":[]}`)
		s := waitFor(t, g, func(s Stats) bool { return s.CostUSD > 0 })
		if s.Completed != c.completed || s.Refusals != c.refusals || s.UpstreamErrors != c.failure {
			t.Errorf("%s: completed %d, refusals %d, errors %d", c.name, s.Completed, s.Refusals, s.UpstreamErrors)
		}
	}
}

// The provider's headers name the account the key belongs to, and what is
// left of its limits: the agent gets what its client library reads.
func TestTheProvidersHeadersStayHere(t *testing.T) {
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		for _, k := range []string{"Anthropic-Organization-Id", "Set-Cookie", "X-Ratelimit-Remaining-Requests", "Retry-After"} {
			w.Header().Set(k, "7")
		}
		w.Header().Set("Content-Type", "application/json")
		io.WriteString(w, `{"data":[]}`)
	}, nil)
	res, err := http.Get(gw.URL + "/v1/models")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	res.Header.Del("Date") // the gateway's own
	if h := res.Header; len(h) != 3 || h.Get("Retry-After") != "7" || h.Get("Content-Type") != "application/json" || h.Get("Content-Length") != "11" {
		t.Errorf("the agent sees %v", h)
	}
}

// The conversation's id reaches the provider when it looks like one, and
// nothing else in its place does. The gateway says who it is itself.
func TestForwardsTheSessionIDOnly(t *testing.T) {
	got := make(chan [2]string, 1)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		got <- [2]string{r.Header.Get(sessionHeader), r.Header.Get("User-Agent")}
		io.WriteString(w, noUsage)
	}, nil)
	for sent, want := range map[string]string{"ses_5f0aB-9": "ses_5f0aB-9", "a b": "", "x;y=1": "", strings.Repeat("a", 101): "", "": ""} {
		req, _ := http.NewRequest("POST", gw.URL+"/v1/chat/completions", strings.NewReader(`{"model":"m"}`))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("User-Agent", "agent/1")
		req.Header.Set(sessionHeader, sent)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if g := <-got; g != [2]string{want, "baitwire-lab/1.0"} {
			t.Errorf("session %q: the provider got %q", sent, g)
		}
	}
}
