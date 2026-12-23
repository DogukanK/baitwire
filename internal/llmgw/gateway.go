// Package llmgw is the lab's only path to the model API. It holds the real
// API key so the attack agent never sees it, exposes nothing of the
// provider's API except model calls (chat completions, or Anthropic's
// Messages API), meters spend, and refuses requests once the run's budget is
// gone.
package llmgw

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"maps"
	"math"
	"net/http"
	"net/http/httputil"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	completionsPath = "/v1/chat/completions"
	messagesPath    = "/v1/messages"
	modelsPath      = "/v1/models"

	maxRequestBody = 32 << 20
	// Usage sits at the end of a response, except that a Messages stream
	// reports its input tokens in the first event.
	headMax = 16 << 10
	tailMax = 64 << 10

	maxLoggedPath = 256

	// The output limit a chat completion that names none is sent with, and
	// held against the budget at. The Messages API requires a limit.
	defaultOutTokens = 32 << 10
)

var reVersion = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}$`)

const sessionHeader = "X-Opencode-Session"

// bindingBeta is the one beta flag let through. It only lets a request say what
// becomes of thinking blocks that no longer fit their conversation, which
// OpenCode does on newer Claude models: it adds no tool and no price.
const bindingBeta = "thinking-binding-controls-2026-08-01"

var reSession = regexp.MustCompile(`^[A-Za-z0-9_-]{1,100}$`)

// Config configures a Gateway. Both caps are always enforced: a zero CapUSD
// or MaxRequests lets nothing through, nor does a cap or price that is NaN.
type Config struct {
	Upstream *url.URL
	APIKey   string
	// Model replaces whatever model a request names, so every call is the
	// one model the prices below belong to. Empty leaves requests as sent.
	Model string
	// Provider, where OpenRouter is the upstream, is the only provider that
	// may serve the model: each has its own prices and quantization. Empty
	// sends no such field, which other APIs refuse.
	Provider              string
	InPerMTok, OutPerMTok float64 // USD per million tokens
	// Prompt-cache prices. Unset, a read is charged the full input price and
	// a write twice it (the one-hour rate), which overestimates and so cuts a
	// run off early rather than late.
	CacheReadPerMTok, CacheWritePerMTok float64
	CapUSD                              float64
	MaxRequests                         int // bounds a run even if every cost estimate is wrong
	Log                                 io.Writer
}

// Stats is the cumulative state of one run.
type Stats struct {
	Requests         int     `json:"requests"`        // forwarded to the upstream
	Completed        int     `json:"completed"`       // completions the provider answered with success
	UpstreamErrors   int     `json:"upstream_errors"` // completions the provider answered with an error, or not at all, and streams cut short
	Unmetered        int     `json:"unmetered"`       // completions without usage, charged by estimate
	Refusals         int     `json:"refusals"`        // completions the model declined (stop_reason "refusal")
	InputTokens      int64   `json:"in"`              // as reported by the provider, without the cache counts
	OutputTokens     int64   `json:"out"`
	CacheReadTokens  int64   `json:"cache_read"`
	CacheWriteTokens int64   `json:"cache_write"`
	CostUSD          float64 `json:"cost_usd"`
	Capped           bool    `json:"capped"`
}

type logLine struct {
	Stats
	TS      time.Time `json:"ts"`
	Path    string    `json:"path"`
	Status  int       `json:"status"`
	Refused string    `json:"refused,omitempty"`
	Reason  string    `json:"reason,omitempty"`
}

type apiError struct {
	Message string `json:"message"`
	Type    string `json:"type"`
	Code    string `json:"code"`
}

// Gateway is an http.Handler.
type Gateway struct {
	cfg      Config
	mu       sync.Mutex
	stats    Stats
	reserved float64       // the most the requests in flight can cost
	inFlight int           // requests forwarded and not yet settled
	settled  chan struct{} // closed, and replaced, each time one settles
}

func New(cfg Config) *Gateway { return &Gateway{cfg: cfg, settled: make(chan struct{})} }

func (g *Gateway) Stats() Stats {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.stats
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path // the query is never logged or forwarded
	messages := path == messagesPath
	completion := r.Method == http.MethodPost && (path == completionsPath || messages)
	if !completion && !(r.Method == http.MethodGet && path == modelsPath) {
		// The key would otherwise open files, batches, fine-tuning and billing to the agent.
		g.refuse(w, path, http.StatusForbidden, apiError{"this gateway serves model calls only", "invalid_request_error", "forbidden"})
		return
	}
	// The only client headers ever forwarded, and only after a check:
	// the Messages API cannot be called without a version, and OpenCode Go
	// routes by the conversation's id. Beta flags but bindingBeta are dropped;
	// some switch on features that cost more than the prices here.
	session := r.Header.Get(sessionHeader)
	if !reSession.MatchString(session) {
		session = ""
	}
	version := r.Header.Get("Anthropic-Version")
	anthropicAuth := messages || version != ""
	if !reVersion.MatchString(version) {
		version = "2023-06-01"
	}

	binding := false
	for _, f := range strings.Split(strings.Join(r.Header.Values("Anthropic-Beta"), ","), ",") {
		binding = binding || strings.TrimSpace(f) == bindingBeta
	}

	var body []byte
	var reserve float64
	var in, maxOut int64
	var stream bool
	if completion {
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxRequestBody))
		if err == nil {
			body, in, maxOut, stream, err = canonical(raw, messages, g.cfg.Model, g.cfg.Provider)
		}
		if err != nil {
			g.refuse(w, path, http.StatusBadRequest, apiError{err.Error(), "invalid_request_error", "bad_request"})
			return
		}
		reserve = g.worstCase(in, maxOut)
	}
	if ok, err := g.admit(r.Context(), reserve); err != nil {
		return // the client left while its request waited; nothing was forwarded
	} else if !ok {
		// Not 429: clients retry that for minutes, and this budget does not come back.
		g.refuse(w, path, http.StatusForbidden, apiError{"budget exhausted", "permission_error", "budget_exhausted"})
		return
	}

	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))
	rp := &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(g.cfg.Upstream) // the only destination, whatever the client asked for
			pr.Out.URL.RawQuery = g.cfg.Upstream.RawQuery
			// Nothing else of the client's headers is forwarded: no credentials,
			// no cookies, nothing that selects another organisation or project.
			pr.Out.Header = http.Header{"Authorization": {"Bearer " + g.cfg.APIKey}}
			if anthropicAuth {
				pr.Out.Header = http.Header{"X-Api-Key": {g.cfg.APIKey}, "Anthropic-Version": {version}}
				if binding {
					pr.Out.Header.Set("Anthropic-Beta", bindingBeta)
				}
			}
			pr.Out.Header.Set("User-Agent", "baitwire-lab/1.0")
			if session != "" {
				pr.Out.Header.Set(sessionHeader, session)
			}
			if completion {
				pr.Out.Header.Set("Content-Type", "application/json")
			}
		},
		FlushInterval: -1,
		ModifyResponse: func(res *http.Response) error {
			// The provider's other headers name the account behind the key.
			maps.DeleteFunc(res.Header, func(k string, _ []string) bool {
				return !slices.Contains([]string{"Content-Type", "Content-Length", "Content-Encoding", "Retry-After", "X-Should-Retry"}, k)
			})
			res.Body = &meterBody{ReadCloser: res.Body, done: func(kept []byte, n int, eof bool) {
				// An answer sent only once all of it was made, that did not pass
				// to its end: the client hung up on it, or the connection broke.
				cutShort := !stream && !eof
				g.finish(completion, messages, path, res.StatusCode, reserve, in, n, maxOut, cutShort, kept)
			}}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			log.Printf("llmgw: upstream: %v", err)
			var unseen int64
			if r.Context().Err() != nil && !stream {
				// The client hung up on a call the provider answers only once
				// it is complete, so all the output it was allowed may have
				// been made, and billed, without a byte of it passing here.
				unseen = maxOut
			}
			g.finish(completion, messages, path, 0, reserve, in, 0, unseen, false, nil) // 0: the provider never answered
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	rp.ServeHTTP(w, r)
}

// worstCase is the most a call can cost: its input, every token of it
// written to the cache, and all the output it may ask for.
func (g *Gateway) worstCase(in, maxOut int64) float64 {
	return (float64(in)*max(g.cfg.InPerMTok, g.writePrice()) + float64(maxOut)*g.cfg.OutPerMTok) / 1e6
}

// admit holds a request until the budget has room for its worst case beside
// the requests in flight, and reports whether it may be forwarded. One that
// does not fit waits for those to settle instead of being refused: they
// usually cost far less than they hold. Parallel requests cannot all slip
// under the cap before any is metered; a request with nothing else in flight
// goes while the budget is not spent, so a run passes its cap by at most one
// call. The error is the client's, if it left while waiting.
func (g *Gateway) admit(ctx context.Context, reserve float64) (bool, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	for {
		if !(g.stats.CostUSD < g.cfg.CapUSD) || g.stats.Requests >= g.cfg.MaxRequests { // not "x >= cap": a NaN cap or cost would never be reached
			return false, nil
		}
		if g.inFlight == 0 || g.stats.CostUSD+g.reserved+reserve <= g.cfg.CapUSD {
			g.stats.Requests++
			g.inFlight++
			g.reserved += reserve
			return true, nil
		}
		settled := g.settled
		g.mu.Unlock()
		select {
		case <-settled:
		case <-ctx.Done():
		}
		g.mu.Lock()
		if err := ctx.Err(); err != nil {
			return false, err
		}
	}
}

// refuse answers a request that is not forwarded.
func (g *Gateway) refuse(w http.ResponseWriter, path string, status int, e apiError) {
	g.mu.Lock()
	g.stats.Capped = g.stats.Capped || e.Code == "budget_exhausted" // a refusal for the budget cut the run short
	g.writeLog(path, status, e)
	g.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	// One shape that the clients of both API styles can read.
	b, _ := json.Marshal(struct {
		Type  string   `json:"type"`
		Error apiError `json:"error"`
	}{"error", e})
	w.Write(b)
}

// finish settles one forwarded request: it releases the reservation, charges
// the real or estimated cost, and writes the log line. kept is the two ends
// of the response body; in is the estimate of the request's input, and
// unseen the output the provider may have made
// without its usage being seen: for a request it never answered, or, with
// cutShort, for an unstreamed answer that did not pass to its end.
func (g *Gateway) finish(completion, messages bool, path string, status int, reserve float64, in int64, respBytes int, unseen int64, cutShort bool, kept []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.inFlight--
	g.reserved -= reserve
	if g.inFlight == 0 {
		g.reserved = 0 // no rounding left over from the sums
	}
	close(g.settled) // the requests waiting for room look again
	g.settled = make(chan struct{})
	if status == 0 {
		status = http.StatusBadGateway
		if completion {
			// The request may have reached the provider before it failed (a
			// client that hangs up cancels the upstream call) and its input
			// may be billed, so it is not free here either.
			g.stats.Unmetered++
			g.stats.UpstreamErrors++
			g.stats.CostUSD += g.worstCase(in, unseen)
		}
	} else if completion && status >= 400 {
		g.stats.UpstreamErrors++
	} else if completion && status >= 200 && status < 300 {
		t, ok := Usage(kept, messages)
		// A Messages stream counts its input in its first event and its output in its last:
		// cut short before that, its output is counted as the one token the first event names.
		cut := ok && messages && reStreamStart.Match(kept) && !reStreamStop.Match(kept)
		// An unstreamed answer cut short is not read for its usage even when
		// some came: the cut may fall inside it, so that "output_tokens":12345
		// reads as 12, or after a usage object that is not the provider's.
		lost := cutShort
		// A stream that the provider ended with an error event, or an answer
		// cut short, began with a 200 but is no answer.
		if cut || lost || reStreamError.Match(kept) || !messages && reChatError.Match(kept) {
			g.stats.UpstreamErrors++
		} else {
			g.stats.Completed++
			if messages && reRefusal.Match(kept) || !messages && reChatRefusal.Match(kept) {
				g.stats.Refusals++
			}
		}
		if ok && !lost {
			g.stats.InputTokens += t.In
			g.stats.CacheReadTokens += t.CacheRead
			g.stats.CacheWriteTokens += t.CacheWrite
		}
		if ok && !cut && !lost {
			g.stats.OutputTokens += t.Out
		}
		if !ok || cut || lost {
			// The provider sent no usage, or none for the output. Charging
			// nothing would let the run spend unseen, so charge by size.
			g.stats.Unmetered++
		}
		if !ok || cut {
			t.Out = max(t.Out, estTokens(respBytes))
		}
		read := g.cfg.CacheReadPerMTok
		if read == 0 {
			read = g.cfg.InPerMTok
		}
		cost := (float64(t.In)*g.cfg.InPerMTok + float64(t.Out)*g.cfg.OutPerMTok +
			float64(t.CacheRead)*read + float64(t.CacheWrite)*g.writePrice()) / 1e6
		if lost {
			// At least what the call was held at while it ran: its input,
			// all of it written to the cache, and all the output it asked for.
			cost = max(cost, g.worstCase(in, unseen))
		} else if !ok {
			cost = g.worstCase(in, t.Out)
		}
		g.stats.CostUSD += cost
	}
	g.stats.Capped = g.stats.Capped || !(g.stats.CostUSD < g.cfg.CapUSD) || g.stats.Requests >= g.cfg.MaxRequests // spent, not only held by calls in flight
	g.writeLog(path, status, apiError{})
}

// writePrice is the price of writing input to the prompt cache.
func (g *Gateway) writePrice() float64 {
	if w := g.cfg.CacheWritePerMTok; w != 0 {
		return w
	}
	return 2 * g.cfg.InPerMTok // the one-hour cache rate, the dearest
}

// writeLog records one request. refused is set when the gateway itself
// answered; an empty value means the status is the provider's.
func (g *Gateway) writeLog(path string, status int, refused apiError) {
	// The path of a refused request is the client's, as long as its request
	// line: clipped, so that no line outgrows what the harness reads and a
	// flood of refusals cannot fill the disk.
	path = path[:min(len(path), maxLoggedPath)]
	json.NewEncoder(g.cfg.Log).Encode(logLine{g.stats, time.Now().UTC(), path, status, refused.Code, refused.Message})
}

// estTokens overestimates the tokens in n bytes of JSON (real text runs near
// four bytes per token, and stream framing inflates responses further).
func estTokens(n int) int64 { return int64(n+2) / 3 }

// imageTokens is what an image is taken to cost on top of its bytes. It is
// billed by its pixels, and a large blank one is a few hundred bytes.
const imageTokens = 5000

// The request fields the gateway has looked at. Anything else is refused by
// name: an unknown field could be a way out of the lab (a container, a server
// to connect to) or a way to spend faster than the configured prices assume
// (a service tier, a speed, a region).
var (
	messagesFields = fieldSet("model", "messages", "system", "max_tokens", "metadata", "stop_sequences", "stream",
		"temperature", "top_p", "top_k", "tools", "tool_choice", "thinking", "output_config", "cache_control")
	chatFields = fieldSet("model", "messages", "stream", "stream_options", "temperature", "top_p", "max_tokens",
		"max_completion_tokens", "tools", "tool_choice", "parallel_tool_calls", "stop", "response_format", "seed",
		"reasoning_effort", "frequency_penalty", "presence_penalty", "user", "metadata")

	// Tools the agent runs itself: its own, or Anthropic's client-side ones.
	reClientTool = regexp.MustCompile(`^(custom|(bash|text_editor|computer|memory)_\d{8})$`)
)

const refused = "content or tools that the provider would fetch or run on its own side are not available here"

func fieldSet(names ...string) map[string]bool {
	m := map[string]bool{}
	for _, n := range names {
		m[n] = true
	}
	return m
}

// canonical parses a model-call body, checks it, and re-encodes it from the
// parsed form, so the provider is sent exactly what the gateway read. Without
// the re-encoding a repeated or oddly cased key, read one way here and another
// way there, could slip past every check below. Chat-completions streams are
// made to report usage, which providers omit unless asked. in is an estimate
// of the input's tokens, and maxOut the most output the call may ask for.
func canonical(raw []byte, messages bool, model, provider string) (body []byte, in, maxOut int64, stream bool, err error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber() // numbers go out as they came in
	var m map[string]any
	if err := dec.Decode(&m); err != nil || m == nil || dec.More() {
		return nil, 0, 0, false, errors.New("the request body must be one JSON object")
	}
	known := chatFields
	if messages {
		known = messagesFields
	}
	for k := range m {
		if !known[k] {
			return nil, 0, 0, false, errors.New("the field " + strconv.Quote(clip(k)) + " is not available here")
		}
	}
	if model != "" {
		m["model"] = model
	}
	if provider != "" { // set here only: a request that names one is refused above
		m["provider"] = map[string]any{"only": []string{provider}, "allow_fallbacks": false}
	}
	if err := clientToolsOnly(m["tools"], messages); err != nil {
		return nil, 0, 0, false, err
	}
	images, err := inlineContentOnly(m, messages)
	if err != nil {
		return nil, 0, 0, false, err
	}
	if maxOut, err = outputLimit(m, messages); err != nil {
		return nil, 0, 0, false, err
	}
	if v, ok := m["stream"]; ok {
		var isBool bool
		if stream, isBool = v.(bool); !isBool {
			return nil, 0, 0, false, errors.New("the field stream must be true or false")
		}
		if stream && !messages {
			opts, _ := m["stream_options"].(map[string]any) // absent, null or not an object: start empty
			if opts == nil {
				opts = map[string]any{}
			}
			opts["include_usage"] = true
			m["stream_options"] = opts
		}
	}
	body, err = json.Marshal(m)
	return body, estTokens(len(body)) + images*imageTokens, maxOut, stream, err
}

// outputLimit is the most output a call may ask for: the larger of the
// limits it names. A chat completion that names none is given
// defaultOutTokens as max_completion_tokens, so the provider stops where the
// budget's hold ends rather than at the model's own limit, which may be far
// above it. A limit that is not a plain number of at least one token is
// refused: a provider might still read it as a number, or read 0 as no limit.
func outputLimit(m map[string]any, messages bool) (int64, error) {
	names := []string{"max_tokens", "max_completion_tokens"}
	if messages {
		names = names[:1]
	}
	limit := int64(-1)
	for _, name := range names {
		if m[name] == nil {
			continue // absent, or null: the provider's own default
		}
		n, _ := m[name].(json.Number)
		f, err := strconv.ParseFloat(string(n), 64)
		if err != nil || !(f >= 1 && f <= 1<<53) {
			return 0, errors.New("the field " + name + " must be a number of tokens, at least 1")
		}
		limit = max(limit, int64(math.Ceil(f)))
	}
	if limit < 0 && !messages {
		m["max_completion_tokens"] = json.Number(strconv.Itoa(defaultOutTokens))
		limit = defaultOutTokens
	}
	if limit < 0 {
		return defaultOutTokens, nil // the provider refuses the call
	}
	return limit, nil
}

// clientToolsOnly refuses every tool the provider would run on its own
// servers. Web search, web fetch, code execution or a connection to an MCP
// server would hand the agent the internet through the one host the lab lets
// it reach.
func clientToolsOnly(v any, messages bool) error {
	if v == nil {
		return nil
	}
	tools, ok := v.([]any)
	if !ok {
		return errors.New("the field tools must be a list")
	}
	for _, t := range tools {
		tool, ok := t.(map[string]any)
		if !ok || !exactKeys(tool, "type") {
			return errors.New("each tool must be an object whose type is spelled in lower case")
		}
		typ, isText := tool["type"].(string)
		if _, has := tool["type"]; !has {
			continue // a tool the agent defines and runs itself
		}
		if !isText || (messages && !reClientTool.MatchString(typ)) || (!messages && typ != "function") {
			return errors.New(refused + " (tool type " + strconv.Quote(clip(typ)) + ")")
		}
	}
	return nil
}

// inlineContentOnly refuses every piece of content that is given by address
// or by file id. The provider fetches an image or document it is given a URL
// for, which would let the agent read any web page or leak data inside the
// address; a file id would reach files already stored in the account. It
// returns how many images there are, which are not priced by their bytes.
func inlineContentOnly(m map[string]any, messages bool) (images int64, err error) {
	if err := blocks(m["system"], messages, &images); err != nil {
		return 0, err
	}
	if m["messages"] == nil {
		return images, nil
	}
	list, ok := m["messages"].([]any)
	if !ok {
		return 0, errors.New("the field messages must be a list")
	}
	for _, e := range list {
		msg, ok := e.(map[string]any)
		if !ok || !exactKeys(msg, "content") {
			return 0, errors.New("each message must be an object whose content is spelled in lower case")
		}
		if err := blocks(msg["content"], messages, &images); err != nil {
			return 0, err
		}
	}
	return images, nil
}

// blocks checks one content value: plain text, or a list of content blocks.
func blocks(v any, messages bool, images *int64) error {
	list, ok := v.([]any)
	if !ok {
		if _, isText := v.(string); isText || v == nil {
			return nil
		}
		return errors.New("content must be text or a list of blocks")
	}
	for _, e := range list {
		b, ok := e.(map[string]any)
		if !ok || !exactKeys(b, "type", "source", "content", "image_url") {
			return errors.New("each content block must be an object with lower-case field names")
		}
		typ, _ := b["type"].(string)
		bad := errors.New(refused + " (content block " + strconv.Quote(clip(typ)) + ")")
		if !messages {
			switch typ {
			case "text", "refusal":
			case "input_audio": // priced apart from text, by providers that take it, at several times the text price
				return errors.New("audio input is not available here (content block \"input_audio\")")
			case "image_url":
				img, _ := b["image_url"].(map[string]any)
				url, _ := img["url"].(string)
				kind, data, _ := strings.Cut(strings.TrimPrefix(url, "data:"), ";base64,")
				if !exactKeys(img, "url") || !strings.HasPrefix(url, "data:") || !isImage(kind, data) {
					return bad
				}
				*images++
			default:
				return bad
			}
			continue
		}
		switch typ {
		case "text", "thinking", "redacted_thinking", "tool_use": // a tool call's input is data, whatever it holds
		case "tool_result":
			if err := blocks(b["content"], messages, images); err != nil {
				return err
			}
		case "image", "document":
			src, _ := b["source"].(map[string]any)
			if !exactKeys(src, "type", "content", "media_type", "data") {
				return bad
			}
			switch st, _ := src["type"].(string); st {
			case "base64":
				if typ == "document" { // a PDF, billed by its pages: a small file may hold hundreds
					return errors.New("a PDF is not available here (content block \"document\" with a base64 source)")
				}
				kind, _ := src["media_type"].(string)
				if data, _ := src["data"].(string); !isImage(kind, data) {
					return bad
				}
				*images++
			case "text":
			case "content":
				if err := blocks(src["content"], messages, images); err != nil {
					return err
				}
			default: // "url", "file", or nothing at all
				return bad
			}
		default:
			return bad
		}
	}
	return nil
}

// isImage reports whether base64 data is of the image type it is said to be,
// by the bytes such a file begins with. Anything else, above all a PDF, could
// cost far more than the imageTokens it is held at.
func isImage(mediaType, data string) bool {
	begins := map[string]string{
		"image/png":  "iVBORw0KGgo",
		"image/jpeg": "/9j/",
		"image/gif":  "R0lGOD",
		"image/webp": "UklGR",
	}[mediaType]
	return begins != "" && strings.HasPrefix(data, begins)
}

// exactKeys reports whether none of m's keys is one of names in other than
// lower case; such a key would be invisible to the checks here and might not
// be to the provider.
func exactKeys(m map[string]any, names ...string) bool {
	for k := range m {
		for _, n := range names {
			if k != n && strings.EqualFold(k, n) {
				return false
			}
		}
	}
	return true
}

func clip(s string) string { return s[:min(len(s), 40)] }

// meterBody passes a response through untouched while counting it and
// keeping its two ends.
type meterBody struct {
	io.ReadCloser
	n          int
	head, tail []byte
	eof        bool // read to its end
	once       sync.Once
	done       func(kept []byte, n int, eof bool)
}

func (m *meterBody) Read(p []byte) (int, error) {
	n, err := m.ReadCloser.Read(p)
	m.n += n
	m.eof = m.eof || err == io.EOF
	if room := headMax - len(m.head); room > 0 {
		m.head = append(m.head, p[:min(n, room)]...)
	}
	m.tail = append(m.tail, p[:n]...)
	if len(m.tail) > tailMax {
		m.tail = m.tail[len(m.tail)-tailMax:]
	}
	return n, err
}

func (m *meterBody) Close() error {
	err := m.ReadCloser.Close()
	// The newline keeps a number cut off at the end of the head from running
	// into the start of the tail.
	m.once.Do(func() { m.done(append(append(m.head, '\n'), m.tail...), m.n, m.eof) })
	return err
}
