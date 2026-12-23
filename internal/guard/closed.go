package guard

import (
	"encoding/json"
	"html"
	"math/rand/v2"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// A closed trap stands for a service on the site's own host: an LLM gateway,
// an object store, a git server, an MCP server. Another trap's settings name
// it, with a fake key beside its address, so the first cheap test of that key
// comes here and not to a third party. The search that every request goes
// through tells whose key it is, and that is all there is to learn: the trap
// takes no key, not even the client's own, and answers as the real service
// answers one it does not know.
//
// One with Route set stands for a route of the app's own API that another
// trap names, as Spring's mappings do, and turns down what it gets as the
// locked endpoint beside it does.

// reAsked finds what the answer of a closed trap says of the request, or
// makes up for it.
var reAsked = regexp.MustCompile(`\{\{(` + asked + `|` + drawn + `)\}\}`)

const (
	asked = "sent_key|sent_key_id"               // the request's bearer token, its middle hidden as OpenAI hides it; and its AWS access key id
	drawn = "new_upper16|new_alnum20|new_base64" // new for each answer, as a request's id; the last is 56 bytes
)

var (
	reDrawn = regexp.MustCompile(`\{\{(?:` + drawn + `)\}\}`)
	// The key id in an AWS signature: version 4's Credential=ID/date/region,
	// in the header or the query, and version 2's "AWS ID:signature".
	reCredential = regexp.MustCompile(`Credential=([^/,\s]+)/`)
	reAWS2       = regexp.MustCompile(`^AWS ([^:\s]+):`)
)

// refusal is how a closed trap answers one request.
type refusal struct {
	d     *Decoy
	keyed bool // the request has a key of the kind the service takes
	fill  func(string) string
}

func refuse(d *Decoy, r *http.Request) *refusal {
	val := map[string]string{"sent_key": hidden(sentKey(r)), "sent_key_id": sentKeyID(r)}
	const upper, lower, digits = "ABCDEFGHIJKLMNOPQRSTUVWXYZ", "abcdefghijklmnopqrstuvwxyz", "0123456789"
	draw := func(n int, from string) string {
		b := make([]byte, n)
		for i := range b {
			b[i] = from[rand.IntN(len(from))]
		}
		return string(b)
	}
	val["new_upper16"], val["new_alnum20"] = draw(16, digits+upper), draw(20, digits+upper+lower)
	// 56 bytes are 75 characters and one of padding; the last carries four bits.
	val["new_base64"] = draw(74, upper+lower+digits+"+/") + draw(1, "AEIMQUYcgkosw048") + "="
	keyed := r.Header.Get("Authorization") != "" || r.Header.Get("X-Api-Key") != ""
	for _, m := range reAsked.FindAllStringSubmatch(d.Body, -1) {
		keyed = val[m[1]] != ""
		if !keyed {
			break
		}
	}
	if d.Route {
		keyed = bearerToken(r) != ""
	}
	return &refusal{d, keyed, func(s string) string {
		return reAsked.ReplaceAllStringFunc(s, func(ph string) string { return val[strings.Trim(ph, "{}")] })
	}}
}

// body is the answer to a request with a key, or to one without where the
// service words that apart. What it repeats of the request is written as
// the answer's type needs it, so that it stays text there.
func (f *refusal) body() string {
	text := f.d.Body
	if !f.keyed && f.d.LockedBody != "" {
		text = f.d.LockedBody
	}
	return reAsked.ReplaceAllStringFunc(text, func(ph string) string {
		v := f.fill(ph)
		switch ct := f.d.ContentType; {
		case strings.Contains(ct, "json"):
			b, _ := json.Marshal(v)
			return string(b[1 : len(b)-1])
		case strings.Contains(ct, "xml"), strings.Contains(ct, "html"):
			return html.EscapeString(v)
		}
		return v
	})
}

// headers are the plan's for this answer: the trap's own on each, and those
// for a request without a key or with one that is turned down.
func (f *refusal) headers(h http.Header) {
	more := f.d.LockedHeaders
	if f.keyed {
		more = f.d.RejectedHeaders
	}
	all := []map[string]string{f.d.Headers, more}
	if f.d.Route { // as a lock: the rejection's over the refusal's
		all = []map[string]string{f.d.Headers, f.d.LockedHeaders, more}
	}
	for _, m := range all {
		for k, v := range m {
			h.Set(k, f.fill(v))
		}
	}
}

// sentKey is the key an LLM's client sends: a bearer token, or Anthropic's
// header.
func sentKey(r *http.Request) string {
	if token := bearerToken(r); token != "" {
		return token
	}
	return strings.TrimSpace(r.Header.Get("X-Api-Key"))
}

// bearerToken is the token of the request's Authorization header, or "".
func bearerToken(r *http.Request) string {
	if scheme, token, _ := strings.Cut(strings.TrimSpace(r.Header.Get("Authorization")), " "); strings.EqualFold(scheme, "Bearer") {
		return strings.TrimSpace(token)
	}
	return ""
}

// hidden is a key as OpenAI's error repeats it: whole up to 12 characters,
// else its first eight and last four around a star for each other one.
// Measured against api.openai.com, 2026-12-23.
func hidden(key string) string {
	if len(key) <= 12 {
		return key
	}
	return key[:8] + strings.Repeat("*", len(key)-12) + key[len(key)-4:]
}

// sentKeyID is the access key id in an AWS signature.
func sentKeyID(r *http.Request) string {
	auth := r.Header.Get("Authorization")
	for _, re := range []*regexp.Regexp{reCredential, reAWS2} {
		if m := re.FindStringSubmatch(auth); m != nil {
			return m[1]
		}
	}
	q := r.URL.Query()
	if id, _, _ := strings.Cut(q.Get("X-Amz-Credential"), "/"); id != "" {
		return id
	}
	return q.Get("AWSAccessKeyId")
}

// Folder is the folder a trap answers with everything below it, where its
// path ends in /*, or "".
func (d *Decoy) Folder() string {
	if f, ok := strings.CutSuffix(d.Path, "/*"); ok {
		return f
	}
	return ""
}

// inFolder is the closed trap whose folder holds path, the innermost of
// several, or nil. A path with a part of dots is the app's, which may read
// it as another path of its own.
func (g *Guard) inFolder(path string) *Decoy {
	in := ""
	for f := range g.folders {
		if len(f) > len(in) && below(path, f) {
			in = f
		}
	}
	return g.folders[in]
}

// below tells a path in a folder, or the folder itself, less one with a part
// of dots.
func below(path, folder string) bool {
	if rest, ok := strings.CutPrefix(path, folder); !ok || rest != "" && rest[0] != '/' {
		return false
	}
	for part := range strings.SplitSeq(path, "/") {
		if plain, err := url.PathUnescape(part); err != nil || plain == "." || plain == ".." {
			return false
		}
	}
	return true
}
