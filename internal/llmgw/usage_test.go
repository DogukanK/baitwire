package llmgw

import "testing"

func TestUsageFromJSON(t *testing.T) {
	u, ok := Usage([]byte(`{"id":"x","choices":[],"usage":{"prompt_tokens":1200,"completion_tokens":300,"total_tokens":1500}}`), false)
	if !ok || u != (Tokens{In: 1200, Out: 300}) {
		t.Fatalf("got %+v, %v; want 1200 in, 300 out", u, ok)
	}
}

func TestUsageFromSSE(t *testing.T) {
	body := "data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":null}\n\n" +
		"data: {\"choices\":[],\"usage\":{\"prompt_tokens\": 42, \"completion_tokens\": 7,\"completion_tokens_details\":{\"reasoning_tokens\":3},\"prompt_tokens_details\":{\"cached_tokens\":40}}}\n\n" +
		"data: [DONE]\n\n"
	u, ok := Usage([]byte(body), false)
	if !ok || u != (Tokens{In: 2, Out: 7, CacheRead: 40}) {
		t.Fatalf("got %+v, %v; want 2 in, 40 read from the cache, 7 out", u, ok)
	}
}

func TestUsageMissing(t *testing.T) {
	for _, body := range []string{
		``,
		`{"choices":[]}`,
		// Model output that merely talks about usage is JSON-escaped and must not count.
		`{"choices":[{"message":{"content":"{\"usage\":{\"prompt_tokens\": 1, \"completion_tokens\": 1}}"}}]}`,
	} {
		if u, ok := Usage([]byte(body), false); ok {
			t.Fatalf("Usage(%q) = %+v, true; want not found", body, u)
		}
	}
	// Each API's field names count only on that API's path.
	if u, ok := Usage([]byte(`{"usage":{"prompt_tokens":1,"completion_tokens":1}}`), true); ok {
		t.Fatalf("chat-completions fields were read as Messages usage: %+v", u)
	}
}

func TestUsageTakesTheLastCounts(t *testing.T) {
	// The gateway keeps only the two ends of a large body, so it may start mid-document.
	tail := `rt_tokens":1,"completion_tokens":1}} ... "usage":{"prompt_tokens":5,"completion_tokens":6}}`
	u, ok := Usage([]byte(tail), false)
	if !ok || u != (Tokens{In: 5, Out: 6}) {
		t.Fatalf("got %+v, %v; want 5 in, 6 out", u, ok)
	}
}

func TestUsageFromMessagesAPI(t *testing.T) {
	body := `{"type":"message","stop_reason":"end_turn","usage":{"input_tokens":10,"cache_creation_input_tokens":200,"cache_read_input_tokens":3000,"output_tokens":40}}`
	u, ok := Usage([]byte(body), true)
	if !ok || u != (Tokens{In: 10, Out: 40, CacheRead: 3000, CacheWrite: 200}) {
		t.Fatalf("got %+v, %v", u, ok)
	}
	// "input_tokens" must not be found inside the longer cache field names.
	u, ok = Usage([]byte(`{"usage":{"cache_read_input_tokens":3000,"output_tokens":40}}`), true)
	if ok {
		t.Fatalf("a body without input_tokens was metered: %+v", u)
	}
}
