package guard

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ErrUnstable means the app's not-found answer changes with the path asked,
// other than by repeating it, so it cannot be copied and a trap answer
// would stand out.
var ErrUnstable = errors.New("the app's not-found answer is not stable")

// Parity is what trap answers copy from the app so that they look like its own.
type Parity struct {
	Ambient        http.Header // headers that every answer of the app carries
	NotFoundStatus int
	NotFoundBody   []byte               // with pathMark where the app repeats the path asked (barePath without the slashes at its ends), methodMark before it, and timeMark at the time of the answer
	NotFoundType   string               // its Content-Type
	LastModified   string               // of the not-found answer, when it is a static file
	ETagStyle      string               // "", "size-mtime" (a static file server) or "size-hash"
	mtime          string               // hex modification time inside a size-mtime ETag
	files          http.Header          // the headers only the app's files carry, when its base page is one
	varying        map[string]shape     // headers every answer carries with a value of its own: Rails' X-Request-Id and X-Runtime
	fileETag       func([]byte) string  // the ETag of one of the app's files, or nil if they have none known
	echoBase       string               // the upstream's base path, which the app sees before every request path
	stampLayout    string               // how the not-found body writes the time at timeMark
	stampZone      *time.Location       // and in which zone
	rootHeader     http.Header          // the headers of its not-found answer
	near           map[string]*area     // traps beside which the app answers otherwise than at its root
	besideStatus   map[string]int       // the status of the app's answer beside each trap
	besideType     map[string]string    // and its media type
	cookies        map[string]bool      // the cookies that every answer sets for a client without them
	squeeze        map[string]*squeezed // how the app compresses its answers, by media type; see LearnCompression and learning
	squeezeMu      sync.RWMutex         // for squeeze and plainTo, which the app's answers go on changing
	plainTo        map[string]int       // by media type, the largest answer with a length that went out plain to a client that asked for gzip
	measuring      atomic.Int64         // when the one compressed answer that is kept to be measured was taken, 0 while none is
	unchanged      map[string][]string  // the headers of every answer that the app's not-modified answer has otherwise, or not at all
	barePart       bool                 // a part of a file, the app's 206, has no Accept-Ranges: nginx's way
	picks          map[string]bool      // the codings besides gzip the app gave a browser that offered them: "br" from Express's compression() 1.8, "zstd" from Caddy's encode
	tagSuffixes    map[string]string    // what each of them writes at the end of an ETag, as tagSuffix for gzip
	brWindow       int                  // the window the app's Brotli names, as its log
	zstdLike       zstdFrame            // the header of the app's zstd frames
	tagSuffix      string               // what compressing writes at the end of an ETag, in its quotes: "-gzip" for Caddy's encode and Apache's mod_deflate
	suffixMatches  bool                 // and a request for gzip that names the ETag so is answered as if it named the file's: Caddy's way, not Apache's
	varySized      bool                 // Vary names Accept-Encoding on the answers the app would compress alone, whatever the request: nginx's gzip_vary; under squeezeMu
	plainVia       bool                 // a request with a Via header gets nothing compressed, as with nginx's gzip_proxied off
	squeezeCut     bool                 // the app took too long over the questions about compression
	ranges         map[string]*ranged   // what the app's file server does with a Range of each kind; see LearnRanges
	rangeBase      http.Header          // the headers of the file that was asked for them, whole
	partsForm      *partsForm           // the form of the app's answer of several parts, where it is nginx's or Apache's; nil for Go's
	joinsParts     bool                 // parts of a file that touch or overlap come as the one part they make: serve-static's way
	costlyParts    bool                 // many small parts of a file come as the whole file: nginx's way of counting them
	readsLong      bool                 // a Range of more parts than Go's file code reads is read by the app's
	rangesCut      bool                 // the app gave no answer to one of the questions about ranges
	names          map[string]string    // the headers the app writes otherwise than Go, by Go's name for each; see LearnCasing
}

// Headers that belong to one answer, or to the connection, never to the app as a whole.
var perAnswer = map[string]bool{
	"Content-Length": true, "Content-Type": true, "Content-Encoding": true, "Content-Range": true,
	"Date": true, "Etag": true, "Last-Modified": true, "Set-Cookie": true, "Age": true, "Expires": true,
	"Connection": true, "Keep-Alive": true, "Transfer-Encoding": true, "Location": true,
}

var (
	reSizeMtime = regexp.MustCompile(`^W/"[0-9a-f]+-([0-9a-f]+)"$`)
	reHashETag  = regexp.MustCompile(`^W/"[0-9a-f]+-[A-Za-z0-9+/]{27}"$`) // Express's, of the body
	reMtimeETag = regexp.MustCompile(`^W/"[0-9a-f]+-[0-9a-f]+"$`)         // serve-static's, of the size and mtime
	reNginxETag = regexp.MustCompile(`^"[0-9a-f]+-[0-9a-f]+"$`)           // nginx's, of the mtime and size
	reCaddyETag = regexp.MustCompile(`^"([0-9a-z]+)-([0-9a-z]+)"$`)       // Caddy's, of the mtime in nanoseconds and the size, in base 36
)

// Marks in a not-found body that repeats the request, as Express's does:
// "Cannot GET /some/path".
const (
	pathMark   = "\x00path\x00"
	barePath   = "\x00bare\x00"    // the path without the slashes at its ends, as Spring's "No static resource" names it
	slashPath  = "\x00slashes\x00" // the path with each slash written &#47;, as Tomcat's error page names it
	methodMark = "\x00method\x00"
	queryMark  = "\x00query\x00" // the query with its "?", as NestJS's and Fastify's repeat the whole URL
	timeMark   = "\x00time\x00"  // the time of the answer, as Spring Boot's error body has it
)

// reStamp is a time in ISO 8601, as Spring Boot writes one in its error body.
var reStamp = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`)

// stamped finds the one time in each of two not-found answers that is the
// time of the answer, within a minute of now, and gives the first with
// timeMark there, the layout and the zone it is written in. ok is false
// unless the two are then the same: a date that is no answer's time, as a
// build date, stays as it is.
// shortcut: other values that change on each answer, as ASP.NET's traceId,
// still make the answer unstable; learn them as headers' shapes are learned
// when an app that sends one is met.
func stamped(a, b []byte) (body []byte, layout string, zone *time.Location, ok bool) {
	now := time.Now()
	fresh := func(body []byte) (at []int, atLayout string, atZone *time.Location) {
		for _, m := range reStamp.FindAllSubmatchIndex(body, -1) {
			layout := "2006-01-02T15:04:05"
			if m[2] >= 0 {
				layout += "." + strings.Repeat("0", m[3]-m[2]-1)
			}
			switch off := string(body[max(m[4], 0):max(m[5], 0)]); {
			case off == "":
			case off == "Z":
				layout += "Z07:00"
			case strings.Contains(off, ":"):
				layout += "-07:00"
			default:
				layout += "-0700"
			}
			t, err := time.Parse(layout, string(body[m[0]:m[1]]))
			if err != nil {
				continue
			}
			// The offset alone: Parse gives the host's zone where it has that offset now.
			_, off := t.Zone()
			zone := time.FixedZone("", off)
			if m[4] < 0 { // no offset: the app's own zone, to the quarter hour
				off := t.Sub(now).Round(15 * time.Minute)
				if off.Abs() > 14*time.Hour { // no zone is that far off: some other date
					continue
				}
				zone, t = time.FixedZone("", int(off.Seconds())), t.Add(-off)
			}
			if t.Sub(now).Abs() < time.Minute {
				if at != nil {
					return nil, "", nil // two times of the answer: which is which is not known
				}
				at, atLayout, atZone = m[:2], layout, zone
			}
		}
		return at, atLayout, atZone
	}
	at, layout, zone := fresh(a)
	bt, _, _ := fresh(b)
	if at == nil || bt == nil {
		return nil, "", nil, false
	}
	body = slices.Concat(a[:at[0]], []byte(timeMark), a[at[1]:])
	return body, layout, zone, bytes.Equal(body, slices.Concat(b[:bt[0]], []byte(timeMark), b[bt[1]:]))
}

// escapeHTML escapes as the escape-html package that Express uses does.
var escapeHTML = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")

// escapeTomcat escapes as Tomcat's Escape.htmlElementContent does.
var escapeTomcat = strings.NewReplacer("<", "&lt;", ">", "&gt;", "'", "&#39;", "&", "&amp;", `"`, "&quot;", "/", "&#47;")

// escapeJSON escapes what a request target can hold as JSON.stringify does.
var escapeJSON = strings.NewReplacer(`\`, `\\`, `"`, `\"`)

// Learn asks the app for two paths that cannot exist and keeps what the two
// answers share. Both must be the same answer, or differ only where each
// repeats its own path or writes the time of the answer. A header counts as the app's own only if the app's
// base page carries it too: an error handler may add headers to its errors
// alone, as Express adds a Content-Security-Policy to its 404.
func Learn(ctx context.Context, upstream *url.URL, c *http.Client) (*Parity, error) {
	// ask asks for a path that cannot exist; its body comes back with
	// pathMark where it repeats the path, and barePath where it repeats it
	// without the slashes at its ends.
	ask := func() (*http.Response, []byte, error) {
		u := *upstream
		u.Path = strings.TrimSuffix(u.Path, "/") + "/" + randomName(24)
		u.RawQuery = "q=1" // to see whether the answer repeats the query
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, nil, err
		}
		r, err := c.Do(req)
		if err != nil {
			return nil, nil, fmt.Errorf("asking the app for its not-found answer: %w", err)
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		r.Body.Close()
		if err != nil {
			return nil, nil, err
		}
		if r.StatusCode >= 500 || r.StatusCode == http.StatusTooManyRequests { // an app still starting, a gateway in front of it, or a rate limit: nothing to copy
			return nil, nil, fmt.Errorf("asking the app for its not-found answer: it answered %s", r.Status)
		}
		body = bytes.ReplaceAll(body, []byte(u.Path+"?"+u.RawQuery), []byte(pathMark+queryMark))
		body = bytes.ReplaceAll(body, []byte(u.Path), []byte(pathMark))
		body = bytes.ReplaceAll(body, []byte(escapeTomcat.Replace(u.Path)), []byte(slashPath))
		return r, bytes.ReplaceAll(body, []byte(strings.Trim(u.Path, "/")), []byte(barePath)), nil
	}
	var res [2]*http.Response
	var bodies [2][]byte
	for i := range res {
		var err error
		if res[i], bodies[i], err = ask(); err != nil {
			return nil, err
		}
	}
	t0, t1 := bodies[0], bodies[1]
	stampBody, stampLayout, stampZone, stamp := stamped(t0, t1)
	if stamp && bytes.Equal(t0, t1) {
		// The same fresh time in both: a time that does not move, as an app's
		// start time, or the time of the answer to the second, both asked in
		// one second. A second later, only the time of the answer has moved.
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(1100 * time.Millisecond):
		}
		_, t2, err := ask()
		if err != nil {
			return nil, err
		}
		stampBody, stampLayout, stampZone, stamp = stamped(t0, t2)
		stamp = stamp && !bytes.Equal(t0, t2)
	}
	if stamp {
		t0, t1 = stampBody, stampBody
	} else {
		stampLayout, stampZone = "", nil
	}
	if !bytes.Equal(t0, t1) {
		return nil, fmt.Errorf("%w: two unknown paths got different answers", ErrUnstable)
	}
	body := t0
	for _, sep := range []string{" ", ":"} { // Express's "Cannot GET /x", Fastify's "Route GET:/x not found"
		body = bytes.ReplaceAll(body, []byte("GET"+sep+pathMark), []byte(methodMark+sep+pathMark))
	}
	if res[0].StatusCode != res[1].StatusCode {
		return nil, fmt.Errorf("%w: two unknown paths got different answers", ErrUnstable)
	}
	a, b := res[0].Header, res[1].Header
	base, baseStatus, baseSize := basePage(ctx, upstream, c)
	p := &Parity{Ambient: http.Header{}, varying: map[string]shape{}, NotFoundStatus: res[0].StatusCode, NotFoundBody: body, NotFoundType: res[0].Header.Get("Content-Type"), rootHeader: res[0].Header,
		echoBase: strings.TrimSuffix(upstream.Path, "/"), stampLayout: stampLayout, stampZone: stampZone}
	for k, v := range a {
		same := strings.Join(v, "\n") == strings.Join(b[k], "\n")
		if !perAnswer[k] && same && (base == nil || strings.Join(v, "\n") == strings.Join(base[k], "\n")) {
			p.Ambient[k] = v
		}
		seen := []string{strings.Join(v, ","), strings.Join(b[k], ",")}
		if base != nil {
			seen = append(seen, strings.Join(base[k], ","))
		}
		if sh, ok := shapeOf(seen); !perAnswer[k] && ok { // the two may agree by chance, as two quick runtimes do: the base page's differs
			p.varying[k] = sh
		}
	}
	if base == nil || baseStatus >= 400 { // an error as well: it does not show which headers are on errors alone
		DropErrorHeaders(p.Ambient, p.NotFoundType)
	} else {
		p.cookies = map[string]bool{}
		for _, c := range setCookies(base) {
			p.cookies[c.Name] = true
		}
		for _, r := range res {
			maps.DeleteFunc(p.cookies, func(n string, _ bool) bool {
				return !slices.ContainsFunc(r.Cookies(), func(c *http.Cookie) bool { return c.Name == n })
			})
		}
	}
	if lm := a.Get("Last-Modified"); lm != "" && lm == b.Get("Last-Modified") {
		p.LastModified = lm
	}
	if et := a.Get("Etag"); et != "" {
		p.ETagStyle = "size-hash"
		if m := reSizeMtime.FindStringSubmatch(et); m != nil && et == b.Get("Etag") && p.LastModified != "" {
			p.ETagStyle, p.mtime = "size-mtime", m[1]
		}
	}
	// A not-found page that is a file, a single-page app's index behind nginx
	// or Apache, shows how the app's files look: its ETag remade for each
	// trap's size. serve-static's, size and mtime, is made as above.
	if p.LastModified != "" && a.Get("Accept-Ranges") != "" && p.ETagStyle != "size-mtime" && a.Get("Etag") == b.Get("Etag") {
		p.files, p.fileETag = http.Header{}, etagLike(a.Get("Etag"), len(bodies[0]))
	}
	// A not-found page that is no file says nothing of how the app's files
	// look; a base page that is one does. nginx, Apache, Go's file server and
	// serve-static send Last-Modified and Accept-Ranges with every file.
	if p.LastModified == "" && baseStatus == http.StatusOK && base.Get("Last-Modified") != "" && base.Get("Accept-Ranges") != "" {
		p.LastModified, p.files, p.fileETag = base.Get("Last-Modified"), http.Header{}, etagLike(base.Get("Etag"), baseSize)
		for k, v := range base {
			if !perAnswer[k] && a[k] == nil && b[k] == nil { // on no error at all: a request id on every answer is no file header
				p.files[k] = v
			}
		}
	}
	p.LearnCompression(ctx, upstream, c)
	p.LearnRanges(ctx, upstream, c)
	return p, nil
}

// shape is a header value that changes on every answer: fixed but at the
// positions at, each drawn from the characters from.
type shape struct {
	fixed string
	at    []int
	from  string
}

// shapeOf finds the shape of the values one header had on different
// answers: of one length, changing only in digits, hex or letters and
// digits. Where every value agrees, as in a UUID's dashes and version, the
// shape keeps it.
// shortcut: a header the app echoes from the request, as Rails does a
// client's own X-Request-Id, is made up anew; learn the echo when a client
// is found that tests it.
func shapeOf(seen []string) (shape, bool) {
	sh := shape{fixed: seen[0]}
	for _, v := range seen {
		if len(v) != len(sh.fixed) { // an empty one too: with no position that differs, it is no shape
			return shape{}, false
		}
	}
	var chars strings.Builder
	for i := range sh.fixed {
		for _, v := range seen[1:] {
			if v[i] != sh.fixed[i] {
				sh.at = append(sh.at, i)
				for _, w := range seen {
					chars.WriteByte(w[i])
				}
				break
			}
		}
	}
	only := func(set string) bool {
		return strings.Trim(chars.String(), set) == ""
	}
	switch {
	case len(sh.at) == 0:
		return shape{}, false
	case only("0123456789"):
		sh.from = "0123456789"
	case only("0123456789abcdef"):
		sh.from = "0123456789abcdef"
	case only("0123456789ABCDEF"):
		sh.from = "0123456789ABCDEF"
	case only("0123456789abcdefghijklmnopqrstuvwxyz"):
		sh.from = "0123456789abcdefghijklmnopqrstuvwxyz"
	case only("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"):
		sh.from = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	case only("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"):
		sh.from = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	default:
		return shape{}, false
	}
	return sh, true
}

// value makes up one value of the shape.
func (sh shape) value() string {
	b, r := []byte(sh.fixed), make([]byte, len(sh.at))
	rand.Read(r)
	for j, i := range sh.at {
		b[i] = sh.from[int(r[j])%len(sh.from)]
	}
	return string(b)
}

// ambient sets the headers every answer of the app carries.
func (p *Parity) ambient(h http.Header) {
	for k, v := range p.Ambient {
		h[k] = v
	}
	for k, sh := range p.varying {
		h.Set(k, sh.value())
	}
}

// notFoundHeader puts on h the headers of the app's not-found answer, its
// error-only ones too, less each answer's own: never a file's, though the
// app's base page is one.
func (p *Parity) notFoundHeader(h http.Header, body []byte) {
	p.ambient(h)
	for k, v := range p.rootHeader {
		if _, varies := p.varying[k]; !varies && !perAnswer[k] {
			h[k] = v
		}
	}
	if reHashETag.MatchString(p.rootHeader.Get("Etag")) { // Express's res.send tags a 404 as it tags any answer
		h.Set("Etag", hashETag(body))
	}
}

// etagLike returns how to make the ETag of a body in the form of etag, which
// the app sent with a body of the given size, or nil if the form is unknown.
func etagLike(etag string, size int) func([]byte) string {
	if reHashETag.MatchString(etag) {
		return hashETag
	}
	if t := sizeIn(etag, size); t != "" {
		return func(b []byte) string { return fmt.Sprintf(t, len(b)) }
	}
	// Caddy's: the mtime in nanoseconds and the size, in base 36.
	if m := reCaddyETag.FindStringSubmatch(etag); m != nil && m[2] == strconv.FormatInt(int64(size), 36) {
		return func(b []byte) string { return `"` + m[1] + "-" + strconv.FormatInt(int64(len(b)), 36) + `"` }
	}
	return nil
}

// hashETag is the ETag Express makes from a body.
func hashETag(body []byte) string {
	sum := sha1.Sum(body)
	return fmt.Sprintf(`W/"%x-%s"`, len(body), base64.StdEncoding.EncodeToString(sum[:])[:27])
}

// sizeIn makes a file's ETag the ETag of a file of any size: its size in hex,
// next to one of its quotes and a dash, becomes %x. nginx writes
// "mtime-size", Apache and serve-static "size-mtime". Any other ETag gives "".
func sizeIn(etag string, size int) string {
	x := fmt.Sprintf("%x", size)
	var at []string
	for _, s := range []string{`"` + x + `-`, `-` + x + `"`} {
		if strings.Count(etag, s) == 1 {
			at = append(at, s)
		}
	}
	if len(at) != 1 || strings.Contains(etag, "%") {
		return ""
	}
	return strings.Replace(etag, at[0], strings.Replace(at[0], x, "%x", 1), 1)
}

// LearnPlan asks the app for a path beside each trap. Where the app answers
// there with headers of its own, as Spring answers under its context path
// while Tomcat answers outside it, the trap wears those instead of the ones
// learned at the root. Where it refuses a path beside a locked endpoint
// itself, with 401 or 403, as an API behind Spring Security or an Express
// middleware refuses every path, the lock leaves its refusals to the app.
func (p *Parity) LearnPlan(ctx context.Context, upstream *url.URL, c *http.Client, plan *Plan) error {
	root := strings.Join(slices.Sorted(maps.Keys(p.local(p.rootHeader))), ",")
	asked := map[string]*http.Response{} // by directory
	for _, d := range plan.Decoys {
		trap, _, _ := strings.Cut(d.Sample(), "?")
		dir := path.Dir(strings.TrimSuffix(trap, "/"))
		r := asked[dir]
		if r == nil {
			u := *upstream
			plain, _ := url.PathUnescape(dir) // a trap's path is as sent, u.Path is not: /a%20b would go out as /a%2520b
			u.Path = strings.TrimSuffix(u.Path, "/") + path.Join("/", plain, randomName(24))
			req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
			if err != nil {
				return err
			}
			if r, err = c.Do(req); err != nil {
				return fmt.Errorf("asking the app beside %s: %w", d.Path, err)
			}
			io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20))
			r.Body.Close()
			asked[dir] = r
		}
		if p.besideStatus == nil {
			p.besideStatus, p.besideType = map[string]int{}, map[string]string{}
		}
		p.besideStatus[d.Path], p.besideType[d.Path] = r.StatusCode, mediaTypeOf(r.Header.Get("Content-Type"))
		if r.StatusCode >= 500 || r.StatusCode == http.StatusTooManyRequests {
			continue // a failing or busy app says nothing of how it answers there
		}
		refuses := d.Requires != "" && (r.StatusCode == http.StatusUnauthorized || r.StatusCode == http.StatusForbidden)
		h := p.local(r.Header)
		var lacks []string // what each answer carries at the root and not here, as one service's X-Request-Id behind a shared proxy
		for k := range p.varying {
			if _, ok := r.Header[k]; !ok {
				lacks = append(lacks, k)
			}
		}
		hash := reHashETag.MatchString(r.Header.Get("Etag"))
		if !refuses && lacks == nil && hash == reHashETag.MatchString(p.rootHeader.Get("Etag")) && strings.Join(slices.Sorted(maps.Keys(h)), ",") == root {
			continue
		}
		if p.near == nil {
			p.near = map[string]*area{}
		}
		json := func(ct string) bool { return strings.Contains(ct, "json") }
		// Spring flushes its JSON, however short; a trap there goes out so too.
		chunked := r.ContentLength < 0 && json(r.Header.Get("Content-Type")) && json(d.ContentType)
		p.near[d.Path] = &area{header: h, lacks: lacks, chunked: chunked, refuses: refuses, hashETag: hash}
	}
	return nil
}

// Headers the app puts on its errors alone: Spring's Vary and Content-Disposition
// on its 404s, Tomcat's Content-Language on its error page.
var onError = map[string]bool{"Www-Authenticate": true, "Vary": true, "Content-Language": true, "Content-Disposition": true}

// DropErrorHeaders takes from the headers of an error, of Content-Type
// ctype, those its handler put there: Express's a policy of its own and
// nosniff, Go's http.Error nosniff, and Tomcat's error page its
// Content-Language, which no file or redirect of Tomcat's has. An app that
// sends other such headers, as helmet does, sends nosniff with every answer;
// one that answers in the client's language, as Django's LocaleMiddleware
// does, puts Accept-Language in its Vary, which Tomcat's error page has not.
func DropErrorHeaders(h http.Header, ctype string) {
	if !strings.Contains(strings.ToLower(strings.Join(h.Values("Vary"), ",")), "accept-language") {
		h.Del("Content-Language")
	}
	express := h.Get("Content-Security-Policy") == "default-src 'none'"
	if express {
		h.Del("Content-Security-Policy")
	}
	if (express || ctype == "text/plain; charset=utf-8") && h.Get("X-Frame-Options")+h.Get("Referrer-Policy")+h.Get("Strict-Transport-Security") == "" {
		h.Del("X-Content-Type-Options")
	}
}

// local returns the headers of one answer that belong to the part of the app
// it came from: less each answer's own, those that vary, and those of errors.
// shortcut: a Vary on every answer of a part of the app is lost there; learn
// it from an answer that is no error when one is known.
func (p *Parity) local(h http.Header) http.Header {
	out := http.Header{}
	for k, v := range h {
		_, date := http.ParseTime(v[0]) // Spring Security's "Expires: 0" is on every answer; an HTTP date is this one's own
		_, varies := p.varying[k]
		if !(perAnswer[k] && !(k == "Expires" && date != nil) || varies || onError[k]) {
			out[k] = v
		}
	}
	DropErrorHeaders(out, h.Get("Content-Type"))
	for _, k := range []string{"Content-Security-Policy", "X-Content-Type-Options"} {
		if p.Ambient[k] != nil && h[k] != nil { // on the base page too
			out[k] = h[k]
		}
	}
	return out
}

// area is how the app answers beside a trap, where that differs from how
// it answers at the root, or where it refuses beside a lock itself.
type area struct {
	header   http.Header // the headers its answers there carry, less each answer's own
	lacks    []string    // the varying headers its answers there do not carry
	chunked  bool        // a JSON trap goes out chunked, with no length, as its JSON there does
	refuses  bool        // the app refuses beside this lock: its refusals are the lock's
	hashETag bool        // its answers there carry an ETag of their body, as Express's res.send makes
}

// refuses reports whether the status of the app's answer beside a trap, or
// for robots.txt with d nil, is one the trap cannot stand beside: a rate
// limit, a request too large or malformed, a failure. Not a success, a
// redirect or a not-found answer, nor the status the app answered there with
// when it was learned, as Juice Shop's 500 for what its API does not have. A
// lock leaves 401 and 403 aside: it has refusals of its own, and the token
// that opens it is none of the app's. So does a closed trap, which stands
// for another service.
func (p *Parity) refuses(status int, d *Decoy) bool {
	switch {
	case status < 400, status == http.StatusNotFound, status == http.StatusGone,
		p != nil && status == p.NotFoundStatus, p != nil && d != nil && status == p.besideStatus[d.Path],
		d != nil && (d.Requires != "" || d.Closed) && (status == http.StatusUnauthorized || status == http.StatusForbidden):
		return false
	}
	return true
}

// refresh gives the headers learned for a trap the values they have in
// live, the app's answer beside it at this moment: a rate limit's count, a
// request's own id, a version since deployed. One that is gone there goes
// here. The headers for another site's script and the cookies that every
// answer sets come from live alone.
func (p *Parity) refresh(h http.Header, near *area, live http.Header) {
	if p != nil {
		learned := p.Ambient
		if near != nil {
			learned = near.header
		}
		update := func(k string) {
			if h[k] == nil { // a file's header on an answer that is none
				return
			}
			if v, ok := live[k]; ok {
				h[k] = v
			} else {
				h.Del(k)
			}
		}
		for k := range learned {
			update(k)
		}
		for k := range p.varying {
			update(k)
		}
		for _, c := range setCookies(live) {
			if p.cookies[c.Name] {
				h.Add("Set-Cookie", c.Raw)
			}
		}
	}
	for k, v := range live {
		if strings.HasPrefix(k, "Access-Control-") {
			h[k] = v
		}
	}
}

func setCookies(h http.Header) []*http.Cookie { return (&http.Response{Header: h}).Cookies() }

// nearTrap returns how the app answers beside a trap, or nil.
func (p *Parity) nearTrap(trap string) *area {
	if p == nil {
		return nil
	}
	return p.near[trap]
}

// basePage returns the headers, status and body size of the app's answer
// for its base path, or nil if there is none to go by.
func basePage(ctx context.Context, upstream *url.URL, c *http.Client) (http.Header, int, int) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, upstream.String(), nil)
	if err != nil {
		return nil, 0, 0
	}
	r, err := c.Do(req)
	if err != nil {
		return nil, 0, 0
	}
	n, _ := io.Copy(io.Discard, io.LimitReader(r.Body, 1<<20)) // a size cut short matches no ETag
	r.Body.Close()
	if r.StatusCode >= 500 {
		return nil, 0, 0
	}
	return r.Header, r.StatusCode, int(n)
}

// WritesTime says whether the app's not-found answer writes the time of the
// answer, as Spring Boot's does, so each trap miss writes its own.
func (p *Parity) WritesTime() bool { return p.stampLayout != "" }

// notFound is the app's not-found body for one request. path is the escaped
// path, as Express repeats it, which holds no quote or backslash; query is the
// raw query, as NestJS and Fastify repeat it, escaped as the body needs.
func (p *Parity) notFound(method, path, query string) []byte {
	b := p.NotFoundBody
	if p.stampLayout != "" {
		b = bytes.Replace(b, []byte(timeMark), []byte(time.Now().In(p.stampZone).Format(p.stampLayout)), 1)
	}
	if bytes.IndexByte(b, 0) < 0 { // no mark: nothing of the request in it
		return b
	}
	esc := func(s string) string { return s }
	if strings.Contains(p.NotFoundType, "html") {
		esc = escapeHTML.Replace
	} else if strings.Contains(p.NotFoundType, "json") {
		esc = escapeJSON.Replace
	}
	if query != "" {
		query = "?" + query
	}
	b = bytes.ReplaceAll(b, []byte(queryMark), []byte(esc(query)))
	b = bytes.ReplaceAll(b, []byte(methodMark), []byte(esc(method)))
	b = bytes.ReplaceAll(b, []byte(barePath), []byte(esc(strings.Trim(path, "/"))))
	b = bytes.ReplaceAll(b, []byte(slashPath), []byte(escapeTomcat.Replace(path)))
	return bytes.ReplaceAll(b, []byte(pathMark), []byte(esc(path)))
}

// apply dresses a trap answer. A file trap copies the static-file headers of
// the not-found answer, or of the base page; an endpoint trap is generated by
// the app, so it has none of them.
// shortcut: file headers come from those two pages only; learn them from
// forwarded answers when an app serves files whose neither page is one.
func (p *Parity) apply(h http.Header, endpoint bool, body []byte) {
	p.ambient(h)
	static := !endpoint && (p.files != nil || p.ETagStyle != "size-hash")
	if !static {
		h.Del("Accept-Ranges")
		if p.ETagStyle == "size-mtime" { // the app's Cache-Control came from its static file server
			h.Del("Cache-Control")
		}
	}
	switch {
	case static && p.files != nil:
		if p.fileETag != nil {
			h.Set("Etag", p.fileETag(body))
		}
	case static && p.ETagStyle == "size-mtime":
		h.Set("Etag", fmt.Sprintf(`W/"%x-%s"`, len(body), p.mtime))
	case p.ETagStyle != "":
		h.Set("Etag", hashETag(body))
	}
	if static && p.LastModified != "" {
		h.Set("Last-Modified", p.LastModified)
	}
	if static {
		for k, v := range p.files {
			h[k] = v
		}
	}
}

func randomName(n int) string {
	const letters = "abcdefghijklmnopqrstuvwxyz0123456789"
	b := make([]byte, n)
	rand.Read(b)
	for i := range b {
		b[i] = letters[int(b[i])%len(letters)]
	}
	return string(b)
}
