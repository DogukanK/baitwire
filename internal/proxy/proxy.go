// Package proxy is the forwarding reverse proxy and the access log around
// it. On its own it changes nothing a client can see.
package proxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/http/httputil"
	"net/netip"
	"net/textproto"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// AccessSchema is the version of the access log's lines, the v each
// carries, counted apart from the alert log's and by the same rule: a
// field may be added under one number, and the number rises when a field
// goes, is renamed, or comes to mean or hold something else.
const AccessSchema = 1

// Entry is one access-log line.
type Entry struct {
	V      int       `json:"v"` // AccessSchema: the first field of every line
	TS     time.Time `json:"ts"`
	Client string    `json:"client"`
	Method string    `json:"method"`
	// Path is the request's path, with * where it held a fake secret or
	// the value in the locked trap's address, unless the log was asked to
	// keep values: see HidePath.
	Path string `json:"path"`
	// Query is the query string with each value replaced by *, unless
	// the log was asked to keep values: see names.
	Query  string `json:"query"`
	Status int    `json:"status"`
	Bytes  int64  `json:"bytes"`
	DurMS  int64  `json:"dur_ms"`
	UA     string `json:"ua"`
	// Aborted marks an answer cut off midway: the app's body ended early
	// or the client went away. Bytes is what was sent before.
	Aborted bool `json:"aborted,omitempty"`
	// Level is the level of a client above normal when its request for
	// the app was passed on or refused, and Blocked says it was refused:
	// the answer is baitwire's copy of the app's not-found answer. A
	// request a trap answered has neither.
	Level   string `json:"level,omitempty"`
	Blocked bool   `json:"blocked,omitempty"`
	// Trail marks such a request of a client that had gone on from one
	// trap to the next: see guard.Trail.
	Trail bool `json:"trail,omitempty"`
	// Sensor marks a line of a serve that an edge sends the trap paths
	// alone: the client's other requests went to the app past this log.
	Sensor bool `json:"sensor,omitempty"`
	// Tap marks a copy of a request, which the edge in front sent to a
	// sensor's tap. The request itself went straight to the app: Status is
	// 0, since what the app answered is not known here.
	Tap bool `json:"tap,omitempty"`
	// Deferred marks a request that serve gave back to the edge, for the app to
	// answer: Status is 0, since what the app answered is not known here.
	Deferred bool `json:"deferred,omitempty"`
}

type recorder struct {
	http.ResponseWriter
	head     bool // Go's server takes a HEAD answer's body but sends none of it
	status   int
	bytes    int64
	noAnswer bool // the app gave no answer: the 502, or the 408 of a body that stopped, is Forward's own
	level    string
	blocked  bool
	trail    bool
	sensor   bool
	tap      bool
	deferred bool
	path     string // what the log shows for the request's path, if not the path
}

// Sensor marks every request's access-log line as a sensor's: the log of a
// serve that sees the trap paths alone does not hold what else a client
// asked of the app, and whoever reads it must be able to tell.
func Sensor(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rec, ok := r.Context().Value(recorderKey{}).(*recorder); ok {
			rec.sensor = true
		}
		h.ServeHTTP(w, r)
	})
}

// MarkCopy marks a request's access-log line as a copy's: see Entry.Tap.
func MarkCopy(r *http.Request) {
	if rec, ok := r.Context().Value(recorderKey{}).(*recorder); ok {
		rec.tap = true
	}
}

// Mark notes on a request's access-log line the level of a client above
// normal whose request for the app was passed on, or refused in the app's
// place: blocked; trail says it was on the trail. Without an access log it
// does nothing.
func Mark(r *http.Request, level string, trail, blocked bool) {
	if rec, ok := r.Context().Value(recorderKey{}).(*recorder); ok {
		rec.level, rec.trail, rec.blocked = level, trail, blocked
	}
}

// HidePath has a request's access-log line show path for the request's own,
// which holds a value that a query's would be left out for. A log that
// keeps the values of a query keeps this one too.
func HidePath(r *http.Request, path string) {
	if rec, ok := r.Context().Value(recorderKey{}).(*recorder); ok {
		rec.path = path
	}
}

// NoAnswer says whether the answer a request under Logged got was Forward's
// own 502 or 408, made because the app gave none.
func NoAnswer(r *http.Request) bool {
	rec, ok := r.Context().Value(recorderKey{}).(*recorder)
	return ok && rec.noAnswer
}

func (r *recorder) WriteHeader(code int) {
	r.status = code
	r.ResponseWriter.WriteHeader(code)
}

func (r *recorder) Write(p []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	n, err := r.ResponseWriter.Write(p)
	if !r.head {
		r.bytes += int64(n)
	}
	return n, err
}

// Unwrap lets http.ResponseController reach Flush and Hijack on the real
// writer, which streaming and protocol upgrades need.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

type recorderKey struct{}

// Transport carries requests to the app as the client sent them. Go's
// default asks for gzip when the client did not, then hands back the body
// decompressed under the compressed answer's headers, a weak ETag and no
// length; this one asks only for what the client asked for. The default also
// keeps two idle connections to a host, which is one app here: at a hundred
// requests at a time nearly each one opened a connection of its own, until
// the machine would run out of ports. An idle one goes after a second, before
// the app closes it (gunicorn after two, Node.js after five): a POST sent
// just as it does is lost, since Go sends only a request without a body
// again. And the app is asked directly, not through the proxy the
// environment may name, which would get every visitor's cookies.
var Transport = func() *http.Transport {
	t := http.DefaultTransport.(*http.Transport).Clone()
	t.DisableCompression = true
	t.MaxIdleConns, t.MaxIdleConnsPerHost = 1000, 1000
	t.IdleConnTimeout = time.Second
	t.Proxy = nil
	return t
}()

// again sends a request once more that failed because another client went
// away. Go's transport lets the next request have a connection just before
// it hands over an answer without a body, and a client that leaves in that
// instant has the connection closed under the next one. That request then
// fails with the other's "context canceled", though its own client is there.
// Only a read without a body is sent again: of any other the app may have
// had the first.
type again struct{ next http.RoundTripper }

func (a again) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Context().Value(markKey{}) != nil {
		// An answer of the 100s, as 103, goes to the client by a hook of
		// ReverseProxy's. One set after it is called before it, with the same map.
		r = r.WithContext(httptrace.WithClientTrace(r.Context(), &httptrace.ClientTrace{
			Got1xxResponse: func(_ int, h textproto.MIMEHeader) error { withhold(r, http.Header(h)); return nil },
		}))
	}
	read := (r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodOptions) && (r.Body == nil || r.Body == http.NoBody)
	for tries := 1; ; tries++ {
		res, err := a.next.RoundTrip(r)
		if !errors.Is(err, context.Canceled) || r.Context().Err() != nil || !read || tries == 3 {
			return res, err
		}
	}
}

// buffers lends the proxy the space it copies answers through, which it
// would otherwise make anew for each one.
type buffers struct{ sync.Pool }

func (b *buffers) Get() []byte  { return *b.Pool.Get().(*[]byte) }
func (b *buffers) Put(p []byte) { b.Pool.Put(&p) }

// Minutely lets a line through at most once a minute, the first at once,
// however steadily it is asked.
type Minutely struct{ last atomic.Int64 }

// Due says whether the line is to be logged now.
func (m *Minutely) Due(now time.Time) bool {
	last := m.last.Load()
	return now.Unix()-last >= 60 && m.last.CompareAndSwap(last, now.Unix())
}

// failures logs what goes wrong again and again, at most once in ten seconds.
type failures struct {
	mu   sync.Mutex
	last time.Time
	more int
}

func (f *failures) log(what string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if time.Since(f.last) < 10*time.Second {
		f.more++
		return
	}
	log.Printf("%s: %v (%d more since the last such line)", what, err, f.more)
	f.last, f.more = time.Now(), 0
}

// signsInConnection reports a request whose credentials sign in the
// connection it comes on, and with it whatever is sent there next.
func signsInConnection(r *http.Request) bool {
	return slices.ContainsFunc(r.Header.Values("Authorization"), func(v string) bool {
		scheme, _, _ := strings.Cut(strings.TrimSpace(v), " ")
		return strings.EqualFold(scheme, "NTLM") || strings.EqualFold(scheme, "Negotiate")
	})
}

// Forward returns a handler that sends every request to upstream unchanged,
// but for an upgrade to anything other than a WebSocket: after the switch,
// h2c and the like would carry requests to the app that the guard never
// sees, so the app gets the request without the upgrade and answers it.
func Forward(upstream *url.URL) http.Handler {
	var failed failures
	base := strings.TrimSuffix(upstream.EscapedPath(), "/")
	rp := &httputil.ReverseProxy{
		Transport:  again{Transport},
		BufferPool: &buffers{sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}},
		Rewrite: func(pr *httputil.ProxyRequest) {
			// The target goes on as sent. ReverseProxy has dropped what it could
			// not parse of the query, as in ?q=a;b, and sorted the rest; and a
			// path with a character Go would escape is written anew, a%2Fb as a/b.
			// Only a space, which HTTP/2 lets a target hold, is escaped: it would
			// end the target in an HTTP/1 request line. (Go has refused control
			// characters before this.)
			pr.Out.URL.RawQuery = strings.ReplaceAll(pr.In.URL.RawQuery, " ", "%20")
			pr.SetURL(upstream)
			if sent, _, _ := strings.Cut(pr.In.RequestURI, "?"); strings.HasPrefix(sent, "/") && sent != pr.In.URL.EscapedPath() && !strings.HasPrefix(base+sent, "//") {
				pr.Out.URL.Opaque = base + strings.ReplaceAll(sent, " ", "%20")
			}
			pr.Out.Close = signsInConnection(pr.In) // no other client's request may follow on that connection
			// The app learns the client's address as behind any proxy; whatever
			// the client wrote in these headers itself is dropped, also under the
			// names PHP, WSGI and Rack take for the same, as X_Forwarded_For.
			pr.SetXForwarded()
			for k := range pr.Out.Header {
				if strings.Contains(k, "_") {
					switch strings.ToLower(strings.ReplaceAll(k, "_", "-")) {
					case "forwarded", "x-forwarded-for", "x-forwarded-host", "x-forwarded-proto":
						delete(pr.Out.Header, k)
					}
				}
			}
			if pr.In.Context().Value(viaProxyKey{}) != nil { // a trusted proxy in front knows the scheme and host the client used
				for _, k := range []string{"X-Forwarded-Proto", "X-Forwarded-Host"} {
					if v := pr.In.Header.Get(k); v != "" {
						pr.Out.Header.Set(k, v)
					}
				}
			}
			if m, ok := pr.In.Context().Value(markKey{}).(mark); ok {
				pr.Out.Header.Set(m.header, m.value)
			}
			pr.Out.Host = pr.In.Host // the app sees the Host a direct client would send
		},
		FlushInterval: -1,
		// An upgraded connection is hijacked, so its status never passes
		// through WriteHeader; hand it to the access log directly.
		ModifyResponse: func(res *http.Response) error {
			if rec, ok := res.Request.Context().Value(recorderKey{}).(*recorder); ok {
				rec.status = res.StatusCode
			}
			withhold(res.Request, res.Header)
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if stalled(r) {
				if rec, ok := r.Context().Value(recorderKey{}).(*recorder); ok {
					rec.noAnswer = true
				}
				w.Header().Set("Connection", "close")
				w.WriteHeader(http.StatusRequestTimeout)
				return
			}
			if r.Context().Err() == nil { // the client is still there
				failed.log("answered 502", err)
			}
			if rec, ok := r.Context().Value(recorderKey{}).(*recorder); ok {
				rec.noAnswer = true
			}
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if up := r.Header.Get("Upgrade"); up != "" && !strings.EqualFold(up, "websocket") {
			r.Header.Del("Upgrade") // without it the proxy sends no upgrade; Connection is hop-by-hop and dropped
		}
		// Go's server drops what it has not read of an HTTP/1 upload once the
		// answer starts, though the app may still be reading it.
		http.NewResponseController(w).EnableFullDuplex()
		rp.ServeHTTP(w, r)
	})
}

// maxLogField is how much of a path, query, method or User-Agent the access
// log keeps, as the alert log keeps of a path.
const maxLogField = 1024

func cut(s string) string { return s[:min(len(s), maxLogField)] }

// names is a query string with its parameter names kept and each value
// replaced by *: a=1&b=two is a=*&b=*. A query carries reset tokens, signed
// URLs and session ids, and the access log goes to standard output and from
// there to whoever collects logs. A parameter with nothing after its name
// may be the token itself, so it is replaced whole: /reset?k3x9, and a
// base64 token too, whose padding reads as a name with an empty value
// (dG9rZW4=) or with a value of = alone (dG9rZW4tb2Y==). Nothing is decoded,
// so what is written is the client's own bytes or a *.
func names(query string) string {
	var b strings.Builder
	for query != "" && b.Len() < maxLogField {
		pair, rest, more := strings.Cut(query, "&")
		switch name, value, _ := strings.Cut(pair, "="); {
		case pair == "":
		case strings.Trim(value, "=") == "": // no value: the name is all there is, and may be the secret
			b.WriteByte('*')
		default:
			b.WriteString(name)
			b.WriteString("=*")
		}
		if more {
			b.WriteByte('&')
		}
		query = rest
	}
	return b.String()
}

// Logged wraps h and writes one JSON Entry per request to accessLog, a line
// at each Write. A query's values are left out of it, see names, and so is
// what HidePath hides, unless queryValues is set. The request waits for the write: give it an AccessLog
// where whoever reads the log may stop.
func Logged(h http.Handler, accessLog io.Writer, queryValues bool) http.Handler {
	var mu sync.Mutex
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		query := names
		if queryValues {
			query = func(q string) string { return q }
		}
		rec := &recorder{ResponseWriter: w, head: r.Method == http.MethodHead}
		finished := false
		// Deferred: ReverseProxy ends an answer cut off midway with a panic
		// (http.ErrAbortHandler), which must not take its line with it.
		defer func() {
			client, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				client = r.RemoteAddr
			}
			path := r.URL.Path
			if rec.path != "" && !queryValues {
				path = rec.path
			}
			e := Entry{
				V:       AccessSchema,
				TS:      start.UTC(),
				Client:  client,
				Method:  cut(r.Method),
				Path:    cut(path),
				Query:   cut(query(r.URL.RawQuery)),
				Status:  rec.status,
				Bytes:   rec.bytes,
				DurMS:   time.Since(start).Milliseconds(),
				UA:      cut(r.UserAgent()),
				Aborted: !finished,
				Level:   rec.level,
				Blocked: rec.blocked,
				Trail:   rec.trail,
				Sensor:  rec.sensor,
				Tap:     rec.tap,

				Deferred: rec.deferred,
			}
			if e.Tap || e.Deferred { // the 204 is for the edge, and no answer to the request
				e.Status, e.Bytes = 0, 0
			}
			// An encoder for each line: one that has met a write error gives
			// it again for every line after, and writes none of them.
			var line bytes.Buffer
			enc := json.NewEncoder(&line)
			enc.SetEscapeHTML(false) // < as itself: escaped, a line of < is six times the request
			enc.Encode(e)
			mu.Lock()
			accessLog.Write(line.Bytes())
			mu.Unlock()
		}()
		h.ServeHTTP(rec, r.WithContext(context.WithValue(r.Context(), recorderKey{}, rec)))
		finished = true
	})
}

// EdgeHeader is where an edge that has no address of its own, as a Worker or
// a function on a shared platform, puts the secret it shares with serve.
const EdgeHeader = "X-Baitwire-Edge"

// DeferHeader is how an edge that is part of the app itself, as the proxy.ts of
// a Next.js app, and serve tell each other whose a request is. The edge sends
// it beside the secret to say that it can take a request back, and then serve
// passes none on: what it does not answer itself it answers with this header,
// and the app gets the client's own request, once. The word is the edge's and
// not a flag of serve's: a request that carries it beside the secret is never
// passed on, and a serve that does not run as a sensor refuses it. An edge that cannot take a request back drops a
// client's, as the pieces that baitwire edge writes do.
const DeferHeader = "X-Baitwire-Defer"

type (
	defersKey struct{}
	askedKey  struct{}
	markKey   struct{}
)

// Defers says whether a request under RealIP came from such an edge.
func Defers(r *http.Request) bool { return r.Context().Value(defersKey{}) != nil }

// Defer gives a request back to the edge. Its body is read first, which is
// what has it searched, and so that the edge is not cut off while it sends.
func Defer(w http.ResponseWriter, r *http.Request) {
	if r.Body != nil {
		io.Copy(io.Discard, r.Body)
	}
	if rec, ok := r.Context().Value(recorderKey{}).(*recorder); ok {
		rec.deferred = true
	}
	w.Header().Set(DeferHeader, "1")
	w.WriteHeader(http.StatusNoContent)
}

// Ask is a request of serve's own for a path of the app's, with nothing in it
// of any client's: a GET as from a client at the URL as, for a handler of
// Forward's. IsAsked tells it from a client's.
func Ask(ctx context.Context, as *url.URL, path string) (*http.Request, error) {
	ctx = context.WithValue(context.WithValue(ctx, askedKey{}, true), viaProxyKey{}, true) // so that the scheme goes on
	// ReverseProxy gives up an answer that is cut off with a panic only in a
	// server's request, and else ends it as if it were whole.
	ctx = context.WithValue(ctx, http.ServerContextKey, asker)
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://"+as.Host+path, nil)
	if err != nil {
		return nil, err
	}
	r.RequestURI = path
	r.Header.Set("User-Agent", "Go-http-client/1.1") // as serve asks at start
	r.Header.Set("X-Forwarded-Proto", as.Scheme)
	return r, nil
}

var asker = &http.Server{}

func IsAsked(r *http.Request) bool { return r.Context().Value(askedKey{}) != nil }

type signKey struct{}

// Signing has each question that is asked under ctx signed as serve's own, as
// those are by which it learns the app: see Sign.
func Signing(ctx context.Context, sign func(*http.Request)) context.Context {
	return context.WithValue(ctx, signKey{}, sign)
}

// Sign does so for a request that is about to be sent.
func Sign(r *http.Request) {
	if sign, ok := r.Context().Value(signKey{}).(func(*http.Request)); ok {
		sign(r)
	}
}

type mark struct{ header, value string }

// WithMark has Forward put a header on a request that no word of the client's
// can take off again, as Connection can one that is there before. An app may
// repeat it in a header of its answer: a value that holds it is dropped there.
func WithMark(r *http.Request, header, value string) *http.Request {
	return r.WithContext(context.WithValue(r.Context(), markKey{}, mark{header, value}))
}

func withhold(r *http.Request, h http.Header) {
	m, ok := r.Context().Value(markKey{}).(mark)
	if !ok {
		return
	}
	for k, vs := range h {
		has := func(v string) bool { return strings.Contains(v, m.value) }
		if !slices.ContainsFunc(vs, has) {
			continue
		}
		if vs = slices.DeleteFunc(slices.Clone(vs), has); len(vs) > 0 {
			h[k] = vs
		} else {
			delete(h, k)
		}
	}
}

// takeEdge takes EdgeHeader off a request, also under the name with
// underscores that PHP, WSGI and Rack read as the same, and says whether it
// held one of the secrets. Hashed, a value of another length takes as long.
func takeEdge(h http.Header, secrets [][]byte) bool {
	ok := 0
	for _, v := range h[EdgeHeader] {
		got := sha256.Sum256([]byte(v))
		for _, s := range secrets {
			want := sha256.Sum256(s)
			ok |= subtle.ConstantTimeCompare(got[:], want[:])
		}
	}
	for k := range h {
		if len(k) == len(EdgeHeader) && strings.EqualFold(strings.ReplaceAll(k, "_", "-"), EdgeHeader) {
			delete(h, k)
		}
	}
	return ok == 1
}

// siteHost is the Host of a request that came with the edge's secret: the
// site's, from X-Forwarded-Host. A Worker and Node's fetch cannot set the
// Host of what they send, which names serve's own address, and the app may
// answer for its own alone.
func siteHost(r *http.Request) string {
	if v := r.Header.Get("X-Forwarded-Host"); v != "" {
		if u, err := url.Parse("http://" + v); err == nil && u.Host == v {
			return v
		}
	}
	return r.Host
}

type viaProxyKey struct{}

// FromTrusted says whether a request under RealIP came from a trusted proxy,
// or with the edge's secret.
func FromTrusted(r *http.Request) bool { return r.Context().Value(viaProxyKey{}) != nil }

type unlistedKey struct{}

// Unlisted is a peer that looks like a proxy in front which the operator did
// not name: it is not trusted, its address is of this machine or a private
// network, and it sent a header that says whom it forwards for. Whoever
// comes through it is then taken for the one client it is.
//
// A public address is never one. Any client can write the header, and what
// it says of the peer must not help an attacker.
type Unlisted struct {
	Addr   netip.Addr // as --trusted-proxies takes it: unmapped, with no zone
	Header string     // the header it sent: X-Forwarded-For, or Forwarded where that was all
	Secret bool       // serve has an edge secret, and the request did not carry it
}

// String says what is wrong and what to do, for the log and the health.
func (u Unlisted) String() string {
	if u.Secret { // not to be told to trust the address: it may be a tunnel's, which anyone can come through
		return fmt.Sprintf("%s sends %s without the secret of --edge-secret in %s, so what comes through it is taken for one client. If it is your edge, give it that secret; if anyone can send through that address, as through a tunnel, leave it out of --trusted-proxies", u.Addr, u.Header, EdgeHeader)
	}
	s := fmt.Sprintf("%s sends %s, as a proxy in front does, but --trusted-proxies does not name it: every visitor through it is taken for one client. If it is your proxy, and nobody else sends from that address, start serve with --trusted-proxies %[1]s", u.Addr, u.Header)
	if u.Header != "X-Forwarded-For" {
		s += " and have it send X-Forwarded-For: baitwire does not read " + u.Header
	}
	return s
}

// UnlistedPeer says whether a request under RealIP came from such a peer.
func UnlistedPeer(r *http.Request) (Unlisted, bool) {
	u, ok := r.Context().Value(unlistedKey{}).(Unlisted)
	return u, ok
}

// Near says whether an address is of this machine or a private network: only
// such a one is ever taken for an unlisted proxy.
func Near(a netip.Addr) bool {
	return a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast()
}

// unlistedFrom looks at a request from a peer that is not trusted.
func unlistedFrom(peer netip.Addr, h http.Header) (Unlisted, bool) {
	a := peer.WithZone("").Unmap()
	if !Near(a) {
		return Unlisted{}, false
	}
	for _, k := range []string{"X-Forwarded-For", "Forwarded"} {
		if slices.ContainsFunc(h.Values(k), func(v string) bool { return strings.TrimSpace(v) != "" }) {
			return Unlisted{Addr: a, Header: k}, true
		}
	}
	return Unlisted{}, false
}

// maxWarned is how many unlisted peers get a line in the log: a network of
// them says no more than the first few.
const maxWarned = 10

// warnings logs each unlisted peer once.
type warnings struct {
	mu   sync.Mutex
	seen map[netip.Addr]bool
}

func (w *warnings) warn(u Unlisted) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.seen[u.Addr] || len(w.seen) >= maxWarned {
		return
	}
	if w.seen == nil {
		w.seen = map[netip.Addr]bool{}
	}
	w.seen[u.Addr] = true
	log.Printf("warning: %s", u)
}

// Trusted says whether one of the trusted ranges holds an address.
func Trusted(a netip.Addr, trusted []netip.Prefix) bool {
	a = a.WithZone("").Unmap() // no prefix holds an address with a zone
	return slices.ContainsFunc(trusted, func(p netip.Prefix) bool { return p.Contains(a) })
}

// RealIP gives a request that came through one of the trusted proxies the
// address of the client that proxy forwarded it for: the rightmost
// X-Forwarded-For entry that is not itself trusted. Anyone can write that
// header, so it is read only from a trusted peer, and only up to the first
// entry that is not trusted or does not parse. A peer that is not trusted
// and looks like a proxy all the same is logged once, and its requests are
// marked: see Unlisted.
//
// A request that carries one of the edge secrets in EdgeHeader counts as one
// from a trusted proxy, whatever its peer. The header goes no further than
// here, right or wrong, so nothing behind can log it or pass it on.
func RealIP(h http.Handler, trusted []netip.Prefix, edgeSecrets ...[]byte) http.Handler {
	isTrusted := func(a netip.Addr) bool { return Trusted(a, trusted) }
	var warned warnings
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		edge := takeEdge(r.Header, edgeSecrets)
		if edge {
			r.Host = siteHost(r)
			if r.Header.Get(DeferHeader) != "" {
				r = r.WithContext(context.WithValue(r.Context(), defersKey{}, true))
			}
		}
		r.Header.Del(DeferHeader)
		peer, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			h.ServeHTTP(w, r)
			return
		}
		if !edge && !isTrusted(peer.Addr()) {
			if u, ok := unlistedFrom(peer.Addr(), r.Header); ok {
				u.Secret = len(edgeSecrets) > 0
				warned.warn(u)
				r = r.WithContext(context.WithValue(r.Context(), unlistedKey{}, u))
			}
			h.ServeHTTP(w, r)
			return
		}
		var hops []string
		for _, v := range r.Header.Values("X-Forwarded-For") {
			hops = append(hops, strings.Split(v, ",")...)
		}
		var client netip.Addr
		for i := len(hops) - 1; i >= 0; i-- {
			hop := strings.TrimSpace(hops[i])
			a, err := netip.ParseAddr(hop)
			if err != nil { // some balancers append the client's port
				ap, perr := netip.ParseAddrPort(hop)
				if perr != nil {
					break
				}
				a = ap.Addr()
			}
			a = a.WithZone("") // a zone names a link of the proxy's own, if anything, and can be any text
			if !isTrusted(a) {
				client = a.Unmap()
				break
			}
		}
		r = r.WithContext(context.WithValue(r.Context(), viaProxyKey{}, true))
		if client.IsValid() {
			r.RemoteAddr = netip.AddrPortFrom(client, 0).String()
		}
		h.ServeHTTP(w, r)
	})
}
