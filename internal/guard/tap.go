package guard

import (
	"context"
	"io"
	"log"
	"net"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

// tap.go takes copies of the requests an edge sends straight to the app. In
// sensor mode those do not come through serve, so a fake secret used
// against the app would go unseen. A copy is searched as the request itself
// would be, and answered with nothing: the app has the request, and gives
// the answer.

// discardMax and discardFor are how much of a copy's body past what is
// searched is read, and for how long, so that an edge that is still sending
// it gets the answer and no reset. Past either the connection is closed.
const (
	discardMax = 16 << 20
	discardFor = 10 * time.Second
)

type copyKey struct{}

// isCopy tells a request the tap took from one that serve answers.
func isCopy(r *http.Request) bool { return r.Context().Value(copyKey{}) != nil }

// Tap is the handler for the copies, under proxy.RealIP. logged puts the
// access log around those that are searched. A copy from a peer that is no
// trusted proxy is refused: what it says of the client is anyone's word,
// and could get an innocent address confirmed. One of a trap's path is left
// alone, since the request itself came through serve.
func (g *Guard) Tap(logged func(http.Handler) http.Handler) http.Handler {
	routed, search := g.routed(), logged(http.HandlerFunc(g.searchCopy))
	var mu sync.Mutex
	var said time.Time
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		readable(r)
		r.Host = unshadowed(r.Host)
		switch {
		case !proxy.FromTrusted(r):
			g.n.copiesRefused.Add(1)
			mu.Lock()
			tell := time.Since(said) >= time.Minute
			if tell {
				said = time.Now()
			}
			mu.Unlock()
			if tell {
				log.Printf("tap: refused a copy from %s, which --trusted-proxies does not name. If that is your edge, name it there; if not, it should not reach this port", peerOf(r))
			}
			http.Error(w, "403 Forbidden", http.StatusForbidden)
		case routed(r.URL.EscapedPath()):
			g.n.copiesOfTraps.Add(1)
			w.WriteHeader(http.StatusNoContent)
		default:
			g.n.copies.Add(1)
			search.ServeHTTP(w, r)
		}
	})
}

// unshadowed is a host without the -shadow that Envoy puts after the name
// in a copy.
func unshadowed(host string) string {
	name, port := host, ""
	if i := strings.IndexByte(host, ':'); i >= 0 {
		name, port = host[:i], host[i:]
	}
	return strings.TrimSuffix(name, "-shadow") + port
}

// searchCopy looks for a fake secret in a copy as ServeHTTP does in a
// request. The edge has its answer as soon as what is searched has been
// read: some, as nginx, hold the client's next request until then.
func (g *Guard) searchCopy(w http.ResponseWriter, r *http.Request) {
	proxy.MarkCopy(r)
	r = r.WithContext(context.WithValue(r.Context(), copyKey{}, true))
	rc := http.NewResponseController(w)
	rc.EnableFullDuplex() // else Go's server closes the connection on a long body it was answered before the end of
	answer := sync.OnceFunc(func() {
		w.WriteHeader(http.StatusNoContent)
		rc.Flush()
	})
	defer answer()
	addr, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		addr = r.RemoteAddr
	}
	if d := g.trapAt(r); d != nil && d.valued() {
		proxy.HidePath(r, d.At("*"))
	}
	body := r.Body != nil && r.Body != http.NoBody
	if !body || g.allowed(addr) {
		answer()
	}
	if !g.allowed(addr) {
		client := keyOf(addr, g.IPv6Prefix)
		g.state.copied(client)
		seen := g.find(client, headText(r))
		g.hidePath(r, seen)
		g.reuse(client, r, seen, false)
		if body {
			s := g.watch(client, r, seen)
			s.c.search = func() {
				if s.c.over() {
					answer()
				}
				s.run()
			}
			io.CopyN(io.Discard, r.Body, scanMax)
			s.end()
		}
	}
	if body {
		answer()
		rc.SetReadDeadline(time.Now().Add(discardFor))
		io.CopyN(io.Discard, r.Body, discardMax)
		rc.SetReadDeadline(time.Time{})
	}
}

// routed tells the paths that every edge sends to serve, by the pieces
// baitwire edge writes: each trap's, whatever the query, and robots.txt
// where the plan adds to it. Of a trap with a value in its path, or a
// folder's, those are the plain ones: any other goes to the app on some
// edges, and its copy is then all there is to see of it.
func (g *Guard) routed() func(path string) bool {
	exact := map[string]bool{"/robots.txt": len(g.Plan.RobotsDisallow) > 0}
	var shapes []*regexp.Regexp
	for _, d := range g.Plan.Decoys {
		at, _, _ := strings.Cut(d.Path, "?")
		if shape, ok := Shape(at); ok {
			shapes = append(shapes, regexp.MustCompile("^"+shape+"$"))
		} else {
			exact[at] = true
		}
	}
	return func(path string) bool {
		if exact[path] {
			return true
		}
		for _, s := range shapes {
			if s.MatchString(path) {
				return true
			}
		}
		return false
	}
}

// oneFolder is the pattern for the value in a trap's path: one folder's
// name, of characters that are never sent encoded, and not starting with a
// dot. An edge must send no more than the trap to serve, which passes the
// rest on to the app past the edge's own rules: not another path below the
// same folder, and not /x/../../admin, or that with its dots or slashes
// encoded, which the app may read as a page those rules guard.
const oneFolder = "[A-Za-z0-9_~-][A-Za-z0-9_.~-]*"

// Shape is the pattern of a trap's path with a value in it, or of a
// folder's, in the syntax that nginx, Go and JavaScript share, without its
// anchors. A folder's takes any number of such names below it, and leaves
// the rest, as a name that is sent encoded, where it went before. ok is
// false for any other path.
func Shape(p string) (pattern string, ok bool) {
	if folder, ok := strings.CutSuffix(p, "/*"); ok {
		return regexp.QuoteMeta(folder) + "(?:/" + oneFolder + ")*/?", true
	}
	before, rest, ok := strings.Cut(p, "{")
	if !ok {
		return "", false
	}
	_, after, _ := strings.Cut(rest, "}")
	return regexp.QuoteMeta(before) + oneFolder + regexp.QuoteMeta(after), true
}
