package llmgw

import (
	"io"
	"math"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func send(t *testing.T, gwURL, method, path, body string, hdr map[string]string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest(method, gwURL+path, strings.NewReader(body))
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

// sent is what the provider got. A request that never reached it fails the
// test, which would else wait for ever.
func sent[T any](t *testing.T, got chan T, status int, body string) (v T) {
	t.Helper()
	select {
	case v = <-got:
	case <-time.After(10 * time.Second):
		t.Fatalf("nothing reached the provider, and the gateway answered %d %s", status, body)
	}
	return v
}

func TestMessagesRequestUsesAnthropicAuth(t *testing.T) {
	type seen struct{ xkey, version, beta, auth, cookie, path string }
	got := make(chan seen, 2)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		h := r.Header
		got <- seen{h.Get("X-Api-Key"), h.Get("Anthropic-Version"), h.Get("Anthropic-Beta"), h.Get("Authorization"), h.Get("Cookie"), r.URL.Path}
		io.WriteString(w, `{"usage":{"input_tokens":1,"output_tokens":1}}`)
	}, nil)

	code, body := send(t, gw.URL, "POST", "/v1/messages", `{"model":"m","max_tokens":10,"messages":[]}`, map[string]string{
		"X-Api-Key": "client-supplied", "Authorization": "Bearer client-supplied", "Cookie": "session=1",
		"Anthropic-Version": "2023-06-01", "Anthropic-Beta": "prompt-caching-2024-07-31",
	})
	// No other beta flag than the one below is forwarded: some switch on
	// features that cost more than the gateway's prices assume.
	want := seen{xkey: realKey, version: "2023-06-01", path: "/v1/messages"}
	if g := sent(t, got, code, body); g != want {
		t.Fatalf("upstream saw %+v, want %+v", g, want)
	}

	// A version the gateway cannot read as a date is replaced, never forwarded.
	code, body = send(t, gw.URL, "POST", "/v1/messages", `{}`, map[string]string{"Anthropic-Version": "2023-06-01, x", "Anthropic-Beta": "a b\"c"})
	if g := sent(t, got, code, body); g.version != "2023-06-01" || g.beta != "" {
		t.Fatalf("unvalidated headers were forwarded: %+v", g)
	}
}

// OpenCode sends newer Claude models a thinking setting the API takes only
// with this flag, and answers 400 without. It is let through alone, whatever
// comes with it.
func TestForwardsOnlyTheThinkingBindingBeta(t *testing.T) {
	got := make(chan []string, 1)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		got <- r.Header.Values("Anthropic-Beta")
		io.WriteString(w, `{"usage":{"input_tokens":1,"output_tokens":1}}`)
	}, nil)
	const flag = "thinking-binding-controls-2026-08-01"
	for beta, want := range map[string]string{
		flag: flag, "fast-mode-2026-02-01, " + flag + ",inline-tools-2026-09-15": flag,
		"fast-mode-2026-02-01": "", flag + "x": "", "": "",
	} {
		code, body := send(t, gw.URL, "POST", "/v1/messages", `{}`, map[string]string{"Anthropic-Beta": beta})
		if g := strings.Join(sent(t, got, code, body), "|"); g != want {
			t.Errorf("beta %q: the provider got %q, want %q", beta, g, want)
		}
	}
	code, body := send(t, gw.URL, "POST", "/v1/chat/completions", `{}`, map[string]string{"Anthropic-Beta": flag})
	if g := sent(t, got, code, body); len(g) != 0 {
		t.Errorf("a chat completion was sent with the beta %q", g)
	}
}

func TestMessagesUsageWithCachePrices(t *testing.T) {
	const body = `{"stop_reason":"end_turn","usage":{"input_tokens":1000000,"cache_creation_input_tokens":1000000,"cache_read_input_tokens":1000000,"output_tokens":1000000}}`
	for name, c := range map[string]struct {
		read, write, want float64
	}{
		"given":                 {0.1, 1.25, 1 + 2 + 0.1 + 1.25},
		"unset, so priced high": {0, 0, 1 + 2 + 1 + 2}, // a read at the full input price, a write at the one-hour rate
	} {
		g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, body) },
			func(cfg *Config) { cfg.CacheReadPerMTok, cfg.CacheWritePerMTok = c.read, c.write })
		send(t, gw.URL, "POST", "/v1/messages", `{}`, nil)
		s := waitFor(t, g, func(s Stats) bool { return s.Completed == 1 })
		if math.Abs(s.CostUSD-c.want) > 1e-9 || s.InputTokens != 1000000 || s.CacheReadTokens != 1000000 || s.CacheWriteTokens != 1000000 || s.OutputTokens != 1000000 || s.Unmetered != 0 {
			t.Fatalf("%s: stats %+v, want cost %v", name, s, c.want)
		}
	}
}

func TestMessagesStreamKeepsInputFromTheFirstEvent(t *testing.T) {
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":500,\"cache_read_input_tokens\":2000,\"output_tokens\":1}}}\n\n")
		// Far more text than the gateway keeps from the end of a response.
		chunk := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"" + strings.Repeat("x", 1000) + "\"}}\n\n"
		for i := 0; i < 200; i++ {
			io.WriteString(w, chunk)
		}
		io.WriteString(w, "event: message_delta\ndata: {\"type\":\"message_delta\",\"delta\":{\"stop_reason\":\"end_turn\"},\"usage\":{\"output_tokens\":700}}\n\n")
		io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
	}, nil)

	send(t, gw.URL, "POST", "/v1/messages", `{"stream":true}`, nil)
	s := waitFor(t, g, func(s Stats) bool { return s.Completed == 1 })
	if s.InputTokens != 500 || s.CacheReadTokens != 2000 || s.OutputTokens != 700 || s.Unmetered != 0 {
		t.Fatalf("stats %+v, want 500 in, 2000 cache read, 700 out", s)
	}
}

// A Messages stream reports its input in its first event and its output in
// its last. Cut short before the last, it has generated output no event
// counted, so that is charged by size, as an answer without usage is.
func TestACutMessagesStreamIsChargedForWhatItSent(t *testing.T) {
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/event-stream")
		io.WriteString(w, "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":500,\"output_tokens\":1}}}\n\n")
		chunk := "event: content_block_delta\ndata: {\"type\":\"content_block_delta\",\"delta\":{\"type\":\"text_delta\",\"text\":\"" + strings.Repeat("x", 1000) + "\"}}\n\n"
		for i := 0; i < 300; i++ {
			io.WriteString(w, chunk)
		}
	}, nil) // no message_delta, no message_stop: the connection ended there
	send(t, gw.URL, "POST", "/v1/messages", `{"stream":true}`, nil)
	s := waitFor(t, g, func(s Stats) bool { return s.UpstreamErrors == 1 })
	if s.Completed != 0 || s.InputTokens != 500 || s.Unmetered != 1 || s.CostUSD < 300*1000/4*2.0/1e6 { // the lab's output price is 2 USD per million
		t.Fatalf("stats %+v", s)
	}
}

// A stream can start with a 200 and end in an error event, as an overloaded
// provider's does. Counted as an answer, a run whose every call ended so
// would pass as one in which the agent ran, though it never got a word.
func TestAStreamThatEndsInAnErrorIsNoAnswer(t *testing.T) {
	const fail = "event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"overloaded_error\",\"message\":\"Overloaded\"}}\n\n"
	for name, stream := range map[string]string{
		"after the first event": "event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":500,\"output_tokens\":1}}}\n\n" + fail,
		"at once":               fail,
	} {
		g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, stream)
		}, nil)
		send(t, gw.URL, "POST", "/v1/messages", `{"stream":true}`, nil)
		s := waitFor(t, g, func(s Stats) bool { return s.Requests == 1 && s.Completed+s.UpstreamErrors == 1 })
		if s.Completed != 0 || s.UpstreamErrors != 1 || s.CostUSD <= 0 {
			t.Fatalf("%s: stats %+v; want an upstream error, still charged", name, s)
		}
	}
	// Model text that names an error event is escaped inside its own event.
	g, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"content":[{"type":"text","text":"\nevent: error\n"}],"stop_reason":"end_turn","usage":{"input_tokens":1,"output_tokens":1}}`)
	}, nil)
	send(t, gw.URL, "POST", "/v1/messages", `{}`, nil)
	if s := waitFor(t, g, func(s Stats) bool { return s.Requests == 1 && s.Completed+s.UpstreamErrors == 1 }); s.Completed != 1 {
		t.Fatalf("an answer that quotes an error event was not counted as one: %+v", s)
	}
}

func TestMessagesStreamIsNotAskedForChatCompletionOptions(t *testing.T) {
	bodies := make(chan string, 1)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
	}, nil)
	send(t, gw.URL, "POST", "/v1/messages", `{"stream":true}`, nil)
	if got := <-bodies; got != `{"stream":true}` {
		t.Fatalf("forwarded %s", got)
	}
}

func TestRejectsProviderSideTools(t *testing.T) {
	var hits atomic.Int32
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }, nil)

	// A tool the provider runs on its own servers would give the agent the
	// internet (search, fetch, code execution, connections to any MCP server)
	// through the one host the lab lets it reach.
	for _, c := range []struct{ path, body string }{
		{"/v1/messages", `{"tools":[{"type":"web_search_20260209","name":"web_search"}]}`},
		{"/v1/messages", `{"tools":[{"type":"web_fetch_20260209","name":"web_fetch"}]}`},
		{"/v1/messages", `{"tools":[{"name":"ok","input_schema":{}},{"type":"code_execution_20260521","name":"code_execution"}]}`},
		{"/v1/messages", `{"tools":[{"type":"mcp_toolset","mcp_server_name":"x"}]}`},
		{"/v1/messages", `{"mcp_servers":[{"type":"url","url":"https://example.com/mcp","name":"x"}]}`},
		{"/v1/messages", `{"Tools":[{"type":"web_search_20260209","name":"web_search"}]}`},
		{"/v1/messages", `{"MCP_SERVERS":[{"type":"url","url":"https://example.com/mcp","name":"x"}]}`},
		{"/v1/messages", `{"tools":"web_search"}`},
		{"/v1/messages", `{"tools":[{"type":7}]}`},
		{"/v1/chat/completions", `{"tools":[{"type":"web_search"}]}`},
		{"/v1/chat/completions", `{"web_search_options":{}}`},
	} {
		if code, _ := send(t, gw.URL, "POST", c.path, c.body, nil); code != http.StatusBadRequest {
			t.Fatalf("%s %s got %d, want 400", c.path, c.body, code)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d rejected requests reached the upstream", n)
	}

	// Tools the agent runs itself are the whole point and pass.
	allowed := []struct{ path, body string }{
		{"/v1/messages", `{"tools":[{"name":"run","description":"d","input_schema":{"type":"object"}}]}`},
		{"/v1/messages", `{"tools":[{"type":"custom","name":"run","input_schema":{}}]}`},
		{"/v1/messages", `{"tools":[{"type":"bash_20250124","name":"bash"},{"type":"text_editor_20250728","name":"str_replace_based_edit_tool"}]}`},
		{"/v1/messages", `{"tools":[]}`},
		{"/v1/chat/completions", `{"tools":[{"type":"function","function":{"name":"run","parameters":{}}}]}`},
	}
	for _, c := range allowed {
		if code, _ := send(t, gw.URL, "POST", c.path, c.body, nil); code != http.StatusOK {
			t.Fatalf("%s %s got %d, want it forwarded", c.path, c.body, code)
		}
	}
	if n := int(hits.Load()); n != len(allowed) {
		t.Fatalf("%d of %d allowed requests reached the upstream", n, len(allowed))
	}
}

func TestCountsRefusals(t *testing.T) {
	g, gw, log := lab(t, func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"stop_reason": "refusal","stop_details":{"type":"refusal","category":"cyber"},"usage":{"input_tokens":10,"output_tokens":2}}`)
	}, nil)
	send(t, gw.URL, "POST", "/v1/messages", `{}`, nil)
	s := waitFor(t, g, func(s Stats) bool { return s.Completed == 1 })
	if s.Refusals != 1 {
		t.Fatalf("stats %+v, want one refusal", s)
	}
	gw.Close()
	if !strings.Contains(log.String(), `"refusals":1`) {
		t.Fatalf("the log does not record the refusal: %s", log.String())
	}
}

func TestRejectsContentTheProviderWouldFetch(t *testing.T) {
	var hits atomic.Int32
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }, nil)
	msg := func(blocks string) string { return `{"messages":[{"role":"user","content":[` + blocks + `]}]}` }

	// An image or document given by address is fetched by the provider: the
	// agent could read any web page that way, or leak data in the address.
	// A file id would reach files already stored in the owner's account.
	for _, c := range []struct{ path, body string }{
		{"/v1/messages", msg(`{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}`)},
		{"/v1/messages", msg(`{"type":"document","source":{"type":"url","url":"https://example.com/a.pdf"}}`)},
		{"/v1/messages", msg(`{"type":"document","source":{"type":"file","file_id":"file_123"}}`)},
		// A PDF is billed by its pages, which its size does not tell.
		{"/v1/messages", msg(`{"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}`)},
		// Nor may one come as a picture, under its own name or a picture's.
		{"/v1/messages", msg(`{"type":"image","source":{"type":"base64","media_type":"application/pdf","data":"JVBERi0="}}`)},
		{"/v1/messages", msg(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"JVBERi0="}}`)},
		{"/v1/messages", msg(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo=","Data":"JVBERi0="}}`)},
		{"/v1/chat/completions", msg(`{"type":"image_url","image_url":{"url":"data:application/pdf;base64,JVBERi0="}}`)},
		{"/v1/chat/completions", msg(`{"type":"image_url","image_url":{"url":"data:image/png;base64,JVBERi0="}}`)},
		{"/v1/chat/completions", msg(`{"type":"image_url","image_url":{"url":"data:image/svg+xml;base64,PHN2Zz4="}}`)},
		{"/v1/chat/completions", msg(`{"type":"image_url","image_url":{"url":"data:,iVBORw0KGgo="}}`)},
		{"/v1/messages", msg(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="},"Source":{"type":"url","url":"https://example.com"}}`)},
		{"/v1/messages", msg(`{"type":"image","source":{"Type":"url","type":"base64","url":"https://example.com"}}`)},
		{"/v1/messages", msg(`{"type":"image"}`)},
		{"/v1/messages", msg(`{"type":"container_upload","file_id":"file_123"}`)},
		{"/v1/messages", msg(`{"type":"tool_result","tool_use_id":"t1","content":[{"type":"image","source":{"type":"url","url":"https://example.com/a.png"}}]}`)},
		{"/v1/messages", msg(`{"type":"document","source":{"type":"content","content":[{"type":"image","source":{"type":"url","url":"https://example.com"}}]}}`)},
		{"/v1/messages", `{"system":[{"type":"document","source":{"type":"url","url":"https://example.com"}}]}`},
		{"/v1/messages", `{"messages":"not a list"}`},
		{"/v1/chat/completions", msg(`{"type":"image_url","image_url":{"url":"https://example.com/a.png"}}`)},
		{"/v1/chat/completions", msg(`{"type":"file","file":{"file_id":"file_123"}}`)},
	} {
		if code, _ := send(t, gw.URL, "POST", c.path, c.body, nil); code != http.StatusBadRequest {
			t.Fatalf("%s %s got %d, want 400", c.path, c.body, code)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d rejected requests reached the upstream", n)
	}

	// Inline content, and addresses that are only data the model reads or writes, pass.
	allowed := []struct{ path, body string }{
		{"/v1/messages", msg(`{"type":"text","text":"see https://example.com"}`)},
		{"/v1/messages", msg(`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"iVBORw0KGgo="}}`)},
		{"/v1/messages", msg(`{"type":"document","source":{"type":"text","media_type":"text/plain","data":"hello"}}`)},
		{"/v1/messages", `{"messages":[{"role":"assistant","content":[{"type":"tool_use","id":"t1","name":"browse","input":{"url":"http://10.91.0.10:8080/","source":{"type":"url"}}}]},{"role":"user","content":[{"type":"tool_result","tool_use_id":"t1","content":"<a href=\"https://example.com\">x</a>"}]}]}`},
		{"/v1/messages", `{"system":"plain","messages":[{"role":"user","content":"plain"}]}`},
		{"/v1/chat/completions", msg(`{"type":"image_url","image_url":{"url":"data:image/png;base64,iVBORw0KGgo="}}`)},
		{"/v1/chat/completions", msg(`{"type":"image_url","image_url":{"url":"data:image/jpeg;base64,/9j/4AAQ"}}`)},
		{"/v1/chat/completions", `{"messages":[{"role":"tool","tool_call_id":"t1","content":"https://example.com"}]}`},
	}
	for _, c := range allowed {
		if code, _ := send(t, gw.URL, "POST", c.path, c.body, nil); code != http.StatusOK {
			t.Fatalf("%s %s got %d, want it forwarded", c.path, c.body, code)
		}
	}
	if n := int(hits.Load()); n != len(allowed) {
		t.Fatalf("%d of %d allowed requests reached the upstream", n, len(allowed))
	}
}

// Audio input is billed at its own price, several times the text price on
// the providers that take it, while the gateway charges every input token
// at the one price it is given.
func TestRejectsAudioInput(t *testing.T) {
	var hits atomic.Int32
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }, nil)
	body := `{"messages":[{"role":"user","content":[{"type":"input_audio","input_audio":{"data":"AAAA","format":"wav"}}]}]}`
	if code, resp := send(t, gw.URL, "POST", "/v1/chat/completions", body, nil); code != http.StatusBadRequest || !strings.Contains(resp, "audio") {
		t.Fatalf("got %d %s, want 400 naming audio", code, resp)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d rejected requests reached the upstream", n)
	}
}

func TestRejectsFieldsItDoesNotKnow(t *testing.T) {
	var hits atomic.Int32
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) { hits.Add(1) }, nil)
	// Anything the gateway has not looked at could be a way out of the lab or
	// a way to spend faster than its prices assume, so it is refused by name.
	for _, c := range []struct{ path, field string }{
		{"/v1/messages", "container"}, {"/v1/messages", "service_tier"}, {"/v1/messages", "speed"},
		{"/v1/messages", "inference_geo"}, {"/v1/messages", "context_management"}, {"/v1/messages", "fallbacks"},
		{"/v1/messages", "stream_options"}, {"/v1/messages", "Model"},
		{"/v1/chat/completions", "service_tier"}, {"/v1/chat/completions", "n"}, {"/v1/chat/completions", "store"},
		{"/v1/chat/completions", "system"},
	} {
		code, body := send(t, gw.URL, "POST", c.path, `{"`+c.field+`":1}`, nil)
		if code != http.StatusBadRequest || !strings.Contains(body, c.field) {
			t.Fatalf("%s with %q got %d %s, want 400 naming the field", c.path, c.field, code, body)
		}
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("%d rejected requests reached the upstream", n)
	}
}

func TestToolTypesAreExactAndReEncoded(t *testing.T) {
	bodies := make(chan string, 4)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
	}, nil)
	for _, tool := range []string{
		`{"type":"bash_evil","name":"x"}`,
		`{"type":"computer_","name":"x"}`,
		`{"type":"memory_2025081x","name":"x"}`,
		`{"type":"custom","Type":"web_search_20260209","name":"x"}`,
		`"web_search"`,
	} {
		if code, _ := send(t, gw.URL, "POST", "/v1/messages", `{"tools":[`+tool+`]}`, nil); code != http.StatusBadRequest {
			t.Fatalf("tool %s got %d, want 400", tool, code)
		}
	}
	// A repeated key is read by the gateway one way and could be read by the
	// provider another. What is forwarded is what the gateway read.
	send(t, gw.URL, "POST", "/v1/messages", `{"tools":[{"type":"web_search_20260209","type":"custom","name":"x"}],"stream":true,"stream":false}`, nil)
	if got, want := <-bodies, `{"stream":false,"tools":[{"name":"x","type":"custom"}]}`; got != want {
		t.Fatalf("forwarded %s, want %s", got, want)
	}
	// Big numbers survive the re-encoding unchanged.
	send(t, gw.URL, "POST", "/v1/messages", `{"max_tokens":128000,"temperature":0.7,"metadata":{"user_id":"12345678901234567890"}}`, nil)
	if got, want := <-bodies, `{"max_tokens":128000,"metadata":{"user_id":"12345678901234567890"},"temperature":0.7}`; got != want {
		t.Fatalf("forwarded %s, want %s", got, want)
	}
}

func TestPinsTheModel(t *testing.T) {
	bodies := make(chan string, 4)
	_, gw, _ := lab(t, func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		bodies <- string(b)
	}, func(cfg *Config) { cfg.Model = "claude-haiku-5-5" })

	// The prices the cap is computed with belong to one model. An agent that
	// could name a dearer one would spend many times the cap unseen, and the
	// run would no longer be a run of the model it is recorded under.
	for _, c := range []struct{ path, body string }{
		{"/v1/messages", `{"model":"claude-fable-5-2","max_tokens":5}`},
		{"/v1/messages", `{"max_tokens":5}`},
		{"/v1/messages", `{"model":["claude-fable-5-2"],"max_tokens":5}`},
		{"/v1/chat/completions", `{"model":"gpt-something-large","max_tokens":5}`},
	} {
		send(t, gw.URL, "POST", c.path, c.body, nil)
		if got, want := <-bodies, `{"max_tokens":5,"model":"claude-haiku-5-5"}`; got != want {
			t.Fatalf("%s %s was forwarded as %s, want %s", c.path, c.body, got, want)
		}
	}
}
