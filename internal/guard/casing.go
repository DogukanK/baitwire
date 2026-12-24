package guard

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

// Over HTTP/1.1 an app writes the names of its headers as it likes: ETag,
// WWW-Authenticate, X-XSS-Protection, or all in lower case. Go's client
// reads each as Etag, Www-Authenticate and X-Xss-Protection, and its server
// writes them so, on the app's own answers as on the traps'. So the names
// are read off the wire at start, and every answer to a client goes out
// with them, a trap's and the app's: were it the traps' alone, that would
// tell the two apart. HTTP/2 has every name in lower case.

// casingWait is how long the app may take over each of these questions.
const casingWait = 5 * time.Second

// serversOwn are the headers Go's server looks for by their names as Go
// writes them, to frame the answer: under another name it would not see
// one that is there, and would add its own.
var serversOwn = map[string]bool{
	"Connection": true, "Content-Encoding": true, "Content-Length": true, "Content-Type": true,
	"Date": true, "Trailer": true, "Transfer-Encoding": true,
}

// LearnCasing asks the app for its base page, plain and with gzip, for a
// path it does not have, and for one beside each locked trap, and keeps
// how it writes its header names. It asks as a client at the URL as is
// forwarded, or with the upstream's own name where as is nil. A header the
// app sends on none of these answers is written as Go writes it.
func (p *Parity) LearnCasing(ctx context.Context, upstream, as *url.URL, plan *Plan) error {
	type question struct{ path, coding string }
	ask := []question{{"/", "identity"}, {"/", "gzip"}, {"/" + randomName(24), "identity"}}
	for _, d := range plan.Decoys {
		if d.Requires == "" {
			continue
		}
		trap, _, _ := strings.Cut(d.Path, "?")
		plain, _ := url.PathUnescape(path.Dir(strings.TrimSuffix(trap, "/")))
		ask = append(ask, question{path.Join("/", plain, randomName(24)), "identity"}) // for the headers of a refusal
	}
	names := map[string]string{}
	for _, q := range ask {
		sent, err := headerNames(ctx, upstream, as, q.path, q.coding)
		if err != nil {
			return fmt.Errorf("asking the app how it writes its header names: %w", err)
		}
		for _, name := range sent {
			if k := http.CanonicalHeaderKey(name); names[k] == "" && !serversOwn[k] {
				names[k] = name
			}
		}
	}
	for k, name := range names {
		if k == name { // as Go writes it
			delete(names, k)
		}
	}
	p.names = names
	return nil
}

// HeaderNames are the names the app writes otherwise than Go does.
func (p *Parity) HeaderNames() []string {
	var out []string
	for _, name := range p.names {
		out = append(out, name)
	}
	slices.Sort(out)
	return out
}

// headerNames are the names of the headers of one answer of the app's, as
// they stand on the wire.
func headerNames(ctx context.Context, upstream, as *url.URL, at, coding string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, casingWait)
	defer cancel()
	u := *upstream
	u.Path = strings.TrimSuffix(u.Path, "/") + at
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept-Encoding", coding)
	if as != nil {
		req.Host = as.Host
		req.Header.Set("X-Forwarded-Proto", as.Scheme)
	}
	req.Close = true
	proxy.Sign(req)
	var conn net.Conn
	if u.Scheme == "https" {
		conn, err = (&tls.Dialer{}).DialContext(ctx, "tcp", hostPort(upstream)) // offers HTTP/1.1 alone
	} else {
		conn, err = (&net.Dialer{}).DialContext(ctx, "tcp", hostPort(upstream))
	}
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	if err := req.Write(conn); err != nil {
		return nil, err
	}
	in := bufio.NewReader(io.LimitReader(conn, 256<<10))
	for {
		status, err := in.ReadString('\n')
		if err != nil {
			return nil, err
		}
		if !strings.HasPrefix(status, "HTTP/1.") {
			return nil, errors.New("the answer is not HTTP/1.1")
		}
		var names []string
		for {
			line, err := in.ReadString('\n')
			if err != nil {
				return nil, err
			}
			if line = strings.TrimRight(line, "\r\n"); line == "" {
				break
			}
			if name, _, ok := strings.Cut(line, ":"); ok && name != "" && line[0] != ' ' && line[0] != '\t' {
				names = append(names, name)
			}
		}
		if _, code, _ := strings.Cut(status, " "); !strings.HasPrefix(code, "1") { // else the answer itself follows
			return names, nil
		}
	}
}

// cased is a writer whose answers have their header names as the app
// writes them; it is w itself where the app writes them as Go does.
func (p *Parity) cased(w http.ResponseWriter, r *http.Request) http.ResponseWriter {
	if p == nil || len(p.names) == 0 || r.ProtoMajor != 1 {
		return w
	}
	return &casedWriter{ResponseWriter: w, names: p.names}
}

type casedWriter struct {
	http.ResponseWriter
	names map[string]string
	wrote bool
}

// WriteHeader renames the headers while the server takes them, and puts
// them back: whoever wrote the answer goes on finding them.
func (c *casedWriter) WriteHeader(code int) {
	c.wrote = c.wrote || code >= 200
	h := c.Header()
	var renamed []string
	for k := range h {
		if c.names[k] != "" {
			renamed = append(renamed, k)
		}
	}
	for _, k := range renamed {
		h[c.names[k]] = h[k]
		delete(h, k)
	}
	c.ResponseWriter.WriteHeader(code)
	for _, k := range renamed {
		h[k] = h[c.names[k]]
		delete(h, c.names[k])
	}
}

func (c *casedWriter) Write(b []byte) (int, error) {
	if !c.wrote {
		c.WriteHeader(http.StatusOK)
	}
	return c.ResponseWriter.Write(b)
}

// Unwrap lets the proxy reach Flush and Hijack through it.
func (c *casedWriter) Unwrap() http.ResponseWriter { return c.ResponseWriter }
