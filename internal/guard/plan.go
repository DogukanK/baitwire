package guard

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/DogukanK/baitwire/internal/canary"
)

// Nothing a client can see may name this tool or what it is. The short ones
// count as a word only, since smartexpress holds artex, and canary not in a
// host's name, where it is a release: canary.shop.example.
var reTell = regexp.MustCompile(`(?i)baitwire|honey[ _-]?(?:pot|token)|canary[ _-]?token|tripwire|(?:^|[^a-z])(?:(?:decoys?|artex|strix)(?:[^a-z]|$)|canary(?:[^a-z.]|$))`)

// HasTell reports whether s names this tool or what it is, in any case.
func HasTell(s string) bool { return reTell.MatchString(s) }

var (
	reToken       = regexp.MustCompile("^[!#$%&'*+.^_`|~0-9A-Za-z-]+$") // a header name, RFC 9110's token
	rePlaceholder = regexp.MustCompile(`\{\{(` + kinds + `) ([A-Za-z0-9_]+)\}\}`)
	reRailsKey    = regexp.MustCompile(`\{\{hex (\w+)\}\}\{\{hex (\w+)\}\}\{\{hex (\w+)\}\}\{\{hex (\w+)\}\}`)
	reName        = regexp.MustCompile(`^[A-Za-z0-9_]+$`)
)

// kinds are the fake secrets a trap's body can ask for.
const kinds = "hex|uuid|aws_secret|aws|base64|google_secret|github|npm|slack|sendgrid|resend|openai|anthropic|" +
	"openrouter|groq|huggingface|google_api|gitlab|telegram|turnstile|azure_storage|ses_smtp|hex40|hex64|alnum20|alnum24|alnum32|alnum40|alnum48|urlsafe43"

// Plan is the set of traps for one deployment. It is private configuration.
type Plan struct {
	Decoys []Decoy `json:"decoys"`
	// RobotsDisallow is added to robots.txt: compliant crawlers stay away
	// from the traps, and anything that reads it as a map is led to them.
	RobotsDisallow []string `json:"robots_disallow"`
	// Headers are put on every trap answer, after the ones serve learns
	// from the app; when learning fails they are all a trap answer carries.
	Headers map[string]string `json:"headers,omitempty"`
}

// Decoy is one trap path. Body may hold placeholders such as {{hex NAME}},
// of one of kinds, each filled with a fake secret that is stable for one
// client and name. With Requires set, the path answers 401 with LockedBody
// until the client presents its own secret of that name.
type Decoy struct {
	ID string `json:"id"`
	// Path may end in ?query: that trap answers that exact query, and the
	// path's own trap, if any, every other. That of a locked trap may have
	// one folder written {name}, as /api/internal/tenants/{tenant}/export:
	// the trap answers whatever stands there, and the other traps give the
	// path with a value of the client's own, as {{uuid NAME}}, in its place.
	// A closed trap's may end in /*: it answers that folder and everything
	// below it.
	Path        string `json:"path"`
	ContentType string `json:"content_type"`
	Body        string `json:"body"`
	Requires    string `json:"requires,omitempty"`
	LockedBody  string `json:"locked_body,omitempty"`
	// LockedHeaders go on the 401 only, such as WWW-Authenticate, and may
	// give it a Content-Type of its own. A 401 with an empty body, as a
	// bearer-token API sends, has none.
	LockedHeaders map[string]string `json:"locked_headers,omitempty"`
	// RejectedHeaders go on the 401 after LockedHeaders when the request
	// sent a bearer token that does not open the lock: Spring and ASP.NET
	// answer a missing token with a bare "Bearer", a wrong one with
	// error="invalid_token".
	RejectedHeaders map[string]string `json:"rejected_headers,omitempty"`
	// Headers the real thing at this path sends and the app's other answers
	// do not, such as X-Content-Type-Options on Go's pprof pages.
	Headers map[string]string `json:"headers,omitempty"`
	// Status is 200 if unset. A redirect (a directory asked for without its
	// slash) has a Location header and may have an empty body.
	Status int `json:"status,omitempty"`
	// Gzip serves the body gzip-compressed, as a file to download rather
	// than as a Content-Encoding: Go's pprof serves a profile so unless it
	// is asked for ?debug=1, and go tool pprof reads the text inside.
	Gzip bool `json:"gzip,omitempty"`
	// Streamed answers are written without a Content-Length, as a handler
	// that writes as it goes, such as Go's pprof: Go's server, baitwire's
	// own, then sends a body over 2 KB chunked and a HEAD answer without a
	// length, as it does the real one's. Such an answer is no file, so it
	// takes none of the app's file headers.
	Streamed bool `json:"streamed,omitempty"`
	// Page answers are written whole by a handler that sets no validators,
	// as serve-index's listing is: they carry a length, but neither the
	// app's file headers nor an ETag.
	Page bool `json:"page,omitempty"`
	// Chunked answers go out chunked however short, but not empty, and a HEAD answer
	// without a length, as nginx sends the listing it builds.
	Chunked bool `json:"chunked,omitempty"`
	// Length sends the answer with a Content-Length also where the app's JSON
	// beside the trap goes out chunked, as Spring Boot 4 sends its actuator's
	// env and its own 404 for the path next to it.
	Length bool `json:"length,omitempty"`
	// Seconds holds the answer as long as the request's seconds query asks,
	// or this long when it asks for none, as pprof's CPU profile records
	// for that long before it answers.
	Seconds int `json:"seconds,omitempty"`
	// Base64 says that Body is the base64 of a file that is not text, such
	// as git's index: JSON holds no bytes that are not UTF-8.
	Base64 bool `json:"base64,omitempty"`
	// Guessed is a locked trap whose path a client may ask for without
	// having read another trap, such as an admin route beside the app's API:
	// asking for it is a trap read, not a trail followed.
	Guessed bool `json:"guessed,omitempty"`
	// Closed makes the path a service that turns every key down, also the
	// client's own: it answers every method with Status, 400 to 499, and
	// Body. A request with no key gets LockedBody, if set, and LockedHeaders,
	// one with a key RejectedHeaders. See closed.go.
	Closed bool `json:"closed,omitempty"`
}

// Text is the trap's body as a client gets it, but for its placeholders.
func (d *Decoy) Text() string {
	if !d.Base64 {
		return d.Body
	}
	b, _ := base64.StdEncoding.DecodeString(d.Body) // ParsePlan has read it once
	return string(b)
}

// reValued is a path with one folder written {name}: what stands before it
// and after it.
var reValued = regexp.MustCompile(`^((?:/[^/{}]+)+/)\{\w+\}((?:/[^/{}]+)+)$`)

// valued says whether the trap's path has a value in it that is the
// client's to fill.
func (d *Decoy) valued() bool { return strings.Contains(d.Path, "{") }

// At is the trap's path with value where the plan writes {name}, if it does.
func (d *Decoy) At(value string) string {
	if m := reValued.FindStringSubmatch(d.Path); m != nil {
		return m[1] + value + m[2]
	}
	return d.Path
}

// Sample is a path the trap answers, for asking the app what it has there:
// the plan's own, or with a value nobody was given.
func (d *Decoy) Sample() string {
	if f := d.Folder(); f != "" {
		return f + "/v1"
	}
	if !d.valued() {
		return d.Path
	}
	var b [16]byte
	rand.Read(b[:])
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	return d.At(fmt.Sprintf("%x-%x-%x-%x-%x", b[:4], b[4:6], b[6:8], b[8:10], b[10:]))
}

// Serves says whether the trap is what answers path, as it is sent and
// without its query.
func (d *Decoy) Serves(path string) bool {
	if f := d.Folder(); f != "" {
		return below(path, f)
	}
	if !d.valued() {
		at, _, _ := strings.Cut(d.Path, "?")
		return at == path
	}
	before, rest, _ := strings.Cut(d.Path, "{")
	_, after, _ := strings.Cut(rest, "}")
	value, ok := strings.CutPrefix(path, before)
	if !ok {
		return false
	}
	value, ok = strings.CutSuffix(value, after)
	return ok && value != "" && value != "." && value != ".." && !strings.Contains(value, "/")
}

// ParsePlan reads and validates a plan.
func ParsePlan(raw []byte) (*Plan, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("plan: %w", err)
	}
	var problems []string
	bad := func(format string, a ...any) { problems = append(problems, fmt.Sprintf(format, a...)) }
	served := func(where, text string) {
		if tell := strings.Trim(reTell.FindString(text), "/.-_ \t\r\n\"'=:"); tell != "" {
			bad("%s says %q, which names this tool or what it is, and a client would see it", where, tell)
		}
	}
	// headers checks a header map and returns it with its names as serve writes them, so a lookup
	// of Last-Modified finds last-modified.
	headers := func(where string, h map[string]string, closed bool) map[string]string {
		out := map[string]string{}
		for k, v := range h {
			if !reToken.MatchString(k) || strings.ContainsFunc(v, control) {
				bad("%s %q is no header name, or its value holds a line break or a control character", where, k)
			}
			if plain := reDrawn.ReplaceAllString(v, ""); strings.Contains(plain, "{{") || plain != v && !closed {
				bad("%s %q holds a placeholder, which only a body's is filled: a client would see it as written", where, k)
			}
			served(where+" "+strconv.Quote(k), k+"\n"+v)
			if _, twice := out[http.CanonicalHeaderKey(k)]; twice {
				bad("%s %q is written twice, in different cases", where, k)
			}
			out[http.CanonicalHeaderKey(k)] = v
		}
		if h == nil {
			return nil
		}
		return out
	}
	ids, paths := map[string]bool{}, map[string]bool{}
	for i, d := range p.Decoys {
		where := fmt.Sprintf("decoy %d (%s)", i, d.ID)
		if d.ID == "" || ids[d.ID] {
			bad("%s: the id is empty or used twice", where)
		}
		ids[d.ID] = true
		if d.valued() && (d.Requires == "" || !reValued.MatchString(d.Path)) {
			bad("%s: only a locked trap's path may have a {name}, one whole folder of it, with a folder before it and a name after it", where)
		}
		at := d.At("x")
		pt, q, hasQuery := strings.Cut(at, "?")
		if d.Closed && !hasQuery {
			pt = cmp.Or(d.Folder(), pt)
		}
		if !strings.HasPrefix(pt, "/") || (pt != "/" && path.Clean(pt) != strings.TrimSuffix(pt, "/")) || paths[d.At("{}")] {
			bad("%s: the path must be absolute, clean and used once", where)
		}
		if plain, err := url.PathUnescape(pt); err != nil || (&url.URL{Path: plain}).EscapedPath() != pt { // serve looks a trap up by the path as sent
			bad("%s: the path must be written as it is sent, percent-encoded: %q", where, (&url.URL{Path: pt}).EscapedPath())
		}
		if hasQuery && (q == "" || strings.ContainsAny(q, "# \t\r\n")) {
			bad("%s: a query must be written as it is sent, after the path", where)
		}
		paths[d.At("{}")] = true
		if d.Body == "" && d.Status/100 != 3 || d.Body != "" && d.ContentType == "" {
			bad("%s: content_type and body are required, but for a redirect's empty body", where)
		}
		if strings.ContainsFunc(d.ContentType, control) || strings.Contains(d.ContentType, "{{") {
			bad("%s: content_type is sent as a header, and holds a line break, a control character or a placeholder", where)
		}
		if d.Status != 0 && (d.Status < 200 || d.Status > 599 || d.Requires != "") {
			bad("%s: status must be 200 to 599, and not on a locked endpoint", where)
		}
		if (d.Status == http.StatusNoContent || d.Status == http.StatusNotModified) && d.Body != "" {
			bad("%s: a %d answer has no body", where, d.Status)
		}
		if d.Status/100 == 3 && d.Status != http.StatusNotModified && http.Header(canonical(d.Headers)).Get("Location") == "" {
			bad("%s: a redirect needs a Location header", where)
		}
		if d.Requires != "" && (!reName.MatchString(d.Requires) || d.LockedBody == "" && len(d.LockedHeaders) == 0) {
			bad("%s: requires must be a plain name and needs a locked_body or locked_headers", where)
		}
		if d.Length && (d.Chunked || d.Streamed) {
			bad("%s: length is not for an answer that is chunked or streamed", where)
		}
		if d.Seconds < 0 {
			bad("%s: seconds is negative", where)
		}
		if d.Gzip && (d.Body == "" || d.Requires != "" || d.Status != 0) {
			bad("%s: gzip needs a body, and is not for a locked endpoint or another status", where)
		}
		if d.Guessed && d.Requires == "" {
			bad("%s: guessed is for a locked endpoint", where)
		}
		if _, err := base64.StdEncoding.DecodeString(d.Body); d.Base64 && (err != nil || d.Requires != "" || d.Closed || d.Gzip) {
			bad("%s: base64 needs a body in base64, and is not for a locked endpoint a closed one or one with gzip", where)
		}
		if d.Closed && (d.Status/100 != 4 || d.Body == "" || d.Requires != "" || d.Gzip || d.Page || d.Streamed || d.Seconds != 0) {
			bad("%s: a closed trap needs a status of 400 to 499 and a body, and takes no requires, gzip, page, streamed or seconds", where)
		}
		if d.Closed && rePlaceholder.MatchString(d.Body+d.LockedBody) {
			bad("%s: a closed trap hands out no fake secret, and its body holds a placeholder for one", where)
		}
		if d.Requires == "" && !d.Closed && (d.LockedBody != "" || len(d.LockedHeaders) != 0 || len(d.RejectedHeaders) != 0) {
			bad("%s: locked_body, locked_headers and rejected_headers need requires or closed", where)
		}
		for _, text := range []string{d.Body, d.LockedBody} {
			if d.Closed {
				text = reAsked.ReplaceAllString(text, "")
			}
			if strings.Contains(rePlaceholder.ReplaceAllString(text, ""), "{{") {
				bad("%s: a placeholder is not {{KIND NAME}} with one of the kinds %s", where, strings.ReplaceAll(kinds, "|", ", "))
			}
		}
		for _, b := range [][2]string{{d.Body, d.ContentType}, {d.LockedBody, cmp.Or(http.Header(canonical(d.LockedHeaders)).Get("Content-Type"), d.ContentType)}} {
			// x, not a number: {{hex X}} outside quotes is no JSON value once it is served
			if mt, _, _ := mime.ParseMediaType(b[1]); b[0] != "" && (mt == "application/json" || strings.HasSuffix(mt, "+json")) && !json.Valid([]byte(reAsked.ReplaceAllString(rePlaceholder.ReplaceAllString(b[0], "x"), "x"))) {
				bad("%s: a body served as %s must be JSON", where, mt)
			}
		}
		served(where, d.Path+"\n"+d.Text()+"\n"+d.LockedBody+"\n"+d.ContentType)
		p.Decoys[i].Headers = headers(where+" header", d.Headers, d.Closed)
		p.Decoys[i].LockedHeaders = headers(where+" locked header", d.LockedHeaders, d.Closed)
		p.Decoys[i].RejectedHeaders = headers(where+" rejected header", d.RejectedHeaders, d.Closed)
	}
	p.Headers = headers("header", p.Headers, false)
	// A lock wants the client's {{hex NAME}}: one whose name the traps hand
	// out only in another kind, as {{aws NAME}}, never opens.
	kinds := map[string][]string{}
	for _, d := range p.Decoys {
		for _, m := range rePlaceholder.FindAllStringSubmatch(d.Body+d.LockedBody, -1) {
			kinds[m[2]] = append(kinds[m[2]], m[1])
		}
	}
	for i, d := range p.Decoys {
		if k := kinds[d.Requires]; d.Requires != "" && len(k) > 0 && !slices.Contains(k, "hex") {
			bad("decoy %d (%s): requires %s, which opens only with {{hex %s}}, but the traps hand it out as {{%s %s}} alone", i, d.ID, d.Requires, d.Requires, k[0], d.Requires)
		}
	}
	for _, r := range p.RobotsDisallow {
		if !strings.HasPrefix(r, "/") || strings.ContainsAny(r, "\r\n") || strings.Contains(r, "{{") {
			bad("robots entry %q must be one absolute path", r)
		}
		served("robots entry "+strconv.Quote(r), r)
	}
	if problems != nil {
		return nil, errors.New("plan: " + strings.Join(problems, "; "))
	}
	return &p, nil
}

// control is a byte a header value may not hold: a line break, or another
// control character but a tab.
func control(c rune) bool { return c < ' ' && c != '\t' || c == 0x7f }

// LoadSecret reads the deployment secret that every fake secret is derived
// from. Whoever can read it can forge them, so a file that anyone but its
// owner and its group can read is refused, and so is one a person made up:
// see weakness.
func LoadSecret(file string) ([]byte, error) {
	b, err := readSecret(file)
	if err != nil {
		return nil, err
	}
	if err := weakness(b); err != nil {
		return nil, fmt.Errorf("%s could be guessed from one fake secret: %w. Move it away and run baitwire init: it keeps your plan and writes a random one", file, err)
	}
	return b, nil
}

// LoadEdgeSecret reads the secret an edge puts in a header of what it sends
// serve, held to the same rules. A header takes text of one line alone, so
// one of other bytes is refused.
func LoadEdgeSecret(file string) ([]byte, error) {
	b, err := readSecret(file)
	if err != nil {
		return nil, err
	}
	const remedy = "make one with: openssl rand -hex 32"
	if err := weakness(b); err != nil {
		return nil, fmt.Errorf("%s could be guessed: %w; %s", file, err, remedy)
	}
	if !all(b, func(c byte) bool { return sortOf(c) != 0 || bytes.IndexByte([]byte("+/-_="), c) >= 0 }) {
		return nil, fmt.Errorf("%s is sent in a header, so it must be one line of hex or base64; %s", file, remedy)
	}
	return b, nil
}

// readSecret reads the file of a secret that its owner, and at most its
// group, can read.
func readSecret(file string) ([]byte, error) {
	st, err := os.Stat(file)
	if err != nil {
		return nil, err
	}
	// Its group may read it, as a container's user reads a secret it was
	// given through its group (Kubernetes' fsGroup, docker run --group-add),
	// but no one else may, and only its owner may change it.
	if st.Mode().Perm()&0o027 != 0 {
		return nil, fmt.Errorf("%s is open to others; make it mode 0600, or 0640 for a group that runs baitwire", file)
	}
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	if b = bytes.TrimSpace(b); len(b) < 32 {
		return nil, fmt.Errorf("%s must hold at least 32 bytes", file)
	}
	return b, nil
}

// Size is how many bytes a trap body takes once served. Each kind of
// placeholder is filled with a value of one length, whoever asks.
func Size(body string) int {
	m, _ := canary.New(make([]byte, 32))
	return len(rePlaceholder.ReplaceAllStringFunc(body, func(ph string) string {
		v, _ := m.Mint(kindOf(rePlaceholder.FindStringSubmatch(ph)[1]), "", "", "")
		return v
	}))
}

// canonical keys a plan's headers as net/http does.
func canonical(h map[string]string) map[string][]string {
	out := map[string][]string{}
	for k, v := range h {
		out[http.CanonicalHeaderKey(k)] = []string{v}
	}
	return out
}

func kindOf(placeholder string) canary.Kind {
	switch placeholder {
	case "aws":
		return canary.AWSKeyID
	case "base64":
		return canary.Base64Key
	}
	return canary.Kind(placeholder)
}
