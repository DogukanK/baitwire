package llmgw

import (
	"regexp"
	"strconv"
)

// Tokens is what one model call used. In excludes the two cache counts.
type Tokens struct{ In, Out, CacheRead, CacheWrite int64 }

func field(name string) *regexp.Regexp {
	// The opening quote keeps "input_tokens" from matching inside
	// "cache_read_input_tokens".
	return regexp.MustCompile(`"` + name + `"\s*:\s*(\d+)`)
}

var (
	reChatIn, reChatOut  = field("prompt_tokens"), field("completion_tokens")
	reChatRead           = field("cached_tokens") // of prompt_tokens, which includes both
	reChatMade           = field("cache_write_tokens")
	reMsgIn, reMsgOut    = field("input_tokens"), field("output_tokens")
	reMsgRead, reMsgMade = field("cache_read_input_tokens"), field("cache_creation_input_tokens")
	reRefusal            = regexp.MustCompile(`"stop_reason"\s*:\s*"refusal"`)
	reStreamStart        = regexp.MustCompile(`"type"\s*:\s*"message_start"`)
	reStreamStop         = regexp.MustCompile(`"type"\s*:\s*"message_stop"`)
	reChatRefusal        = regexp.MustCompile(`"finish_reason"\s*:\s*"content_filter"|"refusal"\s*:\s*"[^"]`)
	reChatError          = regexp.MustCompile(`"finish_reason"\s*:\s*"error"|"error"\s*:\s*\{`) // OpenRouter passes on a provider's failure with a 200; a tool call's arguments are an escaped string and cannot match
	reStreamError        = regexp.MustCompile(`(?m)^event:\s*error\s*$`)                        // a line of its own: model text in an event is escaped and has none
)

// Usage returns the last token counts found in the kept parts of a response,
// whether a JSON body or an SSE stream. The parts may start mid-document, so
// it matches the fields instead of parsing JSON; a quote inside model output
// is escaped in the body and therefore cannot match. messages selects the
// Messages API's field names over the chat-completions ones.
//
// shortcut: these two formats only; add another when a provider needs it
func Usage(body []byte, messages bool) (Tokens, bool) {
	inRe, outRe := reChatIn, reChatOut
	if messages {
		inRe, outRe = reMsgIn, reMsgOut
	}
	in, okIn := lastInt(inRe, body)
	out, okOut := lastInt(outRe, body)
	if !okIn || !okOut {
		return Tokens{}, false
	}
	t := Tokens{In: in, Out: out}
	if messages {
		t.CacheRead, _ = lastInt(reMsgRead, body)
		t.CacheWrite, _ = lastInt(reMsgMade, body)
	} else {
		read, _ := lastInt(reChatRead, body)
		t.CacheRead = min(read, t.In)
		made, _ := lastInt(reChatMade, body)
		t.CacheWrite = min(made, t.In-t.CacheRead)
		t.In -= t.CacheRead + t.CacheWrite
	}
	return t, true
}

func lastInt(re *regexp.Regexp, b []byte) (int64, bool) {
	ms := re.FindAllSubmatch(b, -1)
	if len(ms) == 0 {
		return 0, false
	}
	n, err := strconv.ParseInt(string(ms[len(ms)-1][1]), 10, 64)
	return n, err == nil
}
