package guard

import (
	"context"
	"net"
	"net/http"
	"sync/atomic"
)

// TapListener readies srv to serve copies from l, and returns the listener
// to serve. An edge passes on headers that Go's server refuses with a 400
// before any handler runs: a control character in a value, a name that is
// no token. A client could add one to have its
// copy refused and the app still get the request. So those bytes are
// replaced before Go reads them. That is done for one request, and so each
// connection takes only one. What Go refuses all the same is counted.
func (g *Guard) TapListener(srv *http.Server, l net.Listener) net.Listener {
	srv.SetKeepAlivesEnabled(false)
	srv.ConnContext = func(ctx context.Context, c net.Conn) context.Context {
		return context.WithValue(ctx, copyConnKey{}, c)
	}
	return copyListener{l, &g.n.copiesUnread}
}

type copyConnKey struct{}

// readable notes that Go could read a copy, for its connection.
func readable(r *http.Request) {
	if c, ok := r.Context().Value(copyConnKey{}).(*copyConn); ok {
		c.taken.Store(true)
	}
}

type copyListener struct {
	net.Listener
	unread *atomic.Int64
}

func (l copyListener) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	return &copyConn{Conn: c, unread: l.unread}, nil
}

// copyConn is a connection that carries one copy.
type copyConn struct {
	net.Conn
	unread *atomic.Int64
	taken  atomic.Bool // the handler got it, or it is counted
	sent   atomic.Bool // something was read
	head   headCleaner
}

func (c *copyConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.sent.Store(true)
		c.head.clean(p[:n])
	}
	return n, err
}

func (c *copyConn) Close() error {
	if c.sent.Load() && !c.taken.Swap(true) {
		c.unread.Add(1)
	}
	return c.Conn.Close()
}

// CloseWrite lets the server end its side first, as on a bare TCP
// connection, so that an answer is not lost to a reset.
func (c *copyConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// headCleaner replaces, in the header lines of one request, the bytes Go's
// server refuses. It changes no length, no line end and not the request
// line, and nothing after the empty line that ends the headers.
type headCleaner struct {
	begun, over bool // past the request line; past the headers
	value       bool // after the colon, or on a folded line
	empty       bool // nothing on this line yet but a CR
}

func (h *headCleaner) clean(p []byte) {
	for i, b := range p {
		switch {
		case h.over:
			return
		case b == '\n':
			h.over = h.begun && h.empty
			h.begun, h.value, h.empty = true, false, true
			continue
		case b == '\r':
			continue
		case !h.begun:
		case h.value:
			if b < ' ' && b != '\t' || b == 0x7f {
				p[i] = ' '
			}
		case b == ':', h.empty && (b == ' ' || b == '\t'):
			h.value = true
		case !isName[b]:
			p[i] = '_'
		}
		h.empty = false
	}
}

// isName are the bytes Go takes in a header's name.
var isName = charset("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!#$%&'*+-.^_`|~")
