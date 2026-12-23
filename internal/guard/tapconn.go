package guard

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"net/http"
	"sync/atomic"
)

// TapListener readies srv to serve copies from l, and returns the listener
// to serve. An edge passes on what Go's server refuses with a 400
// before any handler runs: a target with a broken escape after a #,
// a control character in a header's value, a name that is no token. A client could add one to have its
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

	// Only the server's one reader touches these.
	begun bool   // the request line was read
	held  []byte // what was read with it, and is still to be given out
	err   error  // what ended that reading
}

// maxLine is how long a request line is waited for: Go's server refuses
// one of that length.
const maxLine = http.DefaultMaxHeaderBytes

// Read holds the request line until it is whole, since mending it can make
// it longer. What comes after it goes through as it comes.
func (c *copyConn) Read(p []byte) (int, error) {
	if !c.begun {
		c.begun = true
		buf := make([]byte, 4<<10)
		for end := -1; end < 0 && c.err == nil && len(c.held) < maxLine; {
			var n int
			n, c.err = c.Conn.Read(buf)
			end = bytes.IndexByte(buf[:n], '\n')
			c.held = append(c.held, buf[:n]...)
		}
		c.sent.Store(len(c.held) > 0)
		if end := bytes.IndexByte(c.held, '\n'); end >= 0 {
			c.held = append(mended(c.held[:end]), c.held[end:]...)
		}
		c.head.clean(c.held)
	}
	if len(c.held) > 0 {
		n := copy(p, c.held)
		c.held = c.held[n:]
		return n, nil
	}
	if err := c.err; err != nil {
		c.err = nil
		return 0, err
	}
	n, err := c.Conn.Read(p)
	c.head.clean(p[:n])
	return n, err
}

// mended is a request line whose target Go's server can parse: a #, a
// space, a control character and a percent sign that begins no escape are
// written as escapes. The method and the protocol stay as they are.
func mended(line []byte) []byte {
	from, to := bytes.IndexByte(line, ' ')+1, bytes.LastIndexByte(line, ' ')
	if from == 0 || to < from {
		return line
	}
	out := append(make([]byte, 0, len(line)+16), line[:from]...)
	for i := from; i < to; i++ {
		b := line[i]
		escape := b == '%' && i+2 < to && isHex(line[i+1]) && isHex(line[i+2])
		if b == '#' || b <= ' ' || b == 0x7f || b == '%' && !escape {
			out = fmt.Appendf(out, "%%%02X", b)
		} else {
			out = append(out, b)
		}
	}
	return append(out, line[to:]...)
}

func isHex(b byte) bool {
	return '0' <= b && b <= '9' || 'a' <= b && b <= 'f' || 'A' <= b && b <= 'F'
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
