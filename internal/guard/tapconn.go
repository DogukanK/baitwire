package guard

import (
	"bytes"
	"context"
	"fmt"
	"math"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
)

// TapListener readies srv to serve copies from l, and returns the listener
// to serve. An edge passes on requests that Go's server refuses before any
// handler runs: a target with a broken escape after a #, a quote in the
// Host or none at all, a control character in a header's value. A client
// could send one to have its copy refused and the app still get the
// request. So the head of a copy is mended before Go reads it. That is done
// for one request, and so each connection takes only one. What Go refuses
// all the same is counted.
func (g *Guard) TapListener(srv *http.Server, l net.Listener) net.Listener {
	srv.SetKeepAlivesEnabled(false)
	srv.MaxHeaderValueCount = math.MaxInt // else 500, and nginx passes on thousands: the head's length is the limit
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

	// Only the server's one reader touches these.
	begun bool   // the head was read
	held  []byte // what was read with it, and is still to be given out
	err   error  // what ended that reading
}

// maxHead is how long a head is waited for: Go's server refuses one of that
// length.
const maxHead = http.DefaultMaxHeaderBytes

// Read holds the head until it is whole, since mending it can make it
// longer. The body goes through as it comes.
func (c *copyConn) Read(p []byte) (int, error) {
	if !c.begun {
		c.begun = true
		buf := make([]byte, 4<<10)
		end := 0
		for end == 0 && c.err == nil && len(c.held) < maxHead {
			var n int
			n, c.err = c.Conn.Read(buf)
			from := max(0, len(c.held)-3) // the empty line may have begun in the piece before
			c.held = append(c.held, buf[:n]...)
			if at := reHeadEnd.FindIndex(c.held[from:]); at != nil {
				end = from + at[1]
			}
		}
		c.sent.Store(len(c.held) > 0)
		if end > 0 {
			c.held = append(mendedHead(c.held[:end]), c.held[end:]...)
		}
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
	return c.Conn.Read(p)
}

var reHeadEnd = regexp.MustCompile(`\n\r?\n`)

// mendedHead is the head of a request, up to its empty line, as Go's server
// takes it. What it would refuse is changed, and nothing that could hold a
// fake secret is left out:
//   - the target, see mended;
//   - a byte that no name of a header may have becomes _, and a line with no
//     colon the value of a header _;
//   - a control character in a value becomes a space;
//   - a byte that no Host may have is written as an escape, shop"x as
//     shop%22x. Where there is no Host an empty one is added, and one after
//     the first is named X-Host;
//   - an Expect of anything but 100-continue is named X-Expect.
func mendedHead(head []byte) []byte {
	lines := bytes.Split(bytes.TrimRight(head, "\r\n"), []byte("\n"))
	var out bytes.Buffer
	out.Write(mended(bytes.TrimSuffix(lines[0], []byte("\r"))))
	out.WriteString("\r\n")
	hosts := 0
	for i := 1; i < len(lines); i++ {
		name, value, ok := bytes.Cut(bytes.TrimSuffix(lines[i], []byte("\r")), []byte(":"))
		if !ok {
			name, value = []byte("_"), name
		}
		for i+1 < len(lines) && len(lines[i+1]) > 0 && (lines[i+1][0] == ' ' || lines[i+1][0] == '\t') { // folded, as Go joins it
			i++
			value = append(append(slices.Clip(bytes.TrimSpace(value)), ' '), bytes.TrimSpace(lines[i])...)
		}
		name = bytes.Clone(name)
		for j, b := range name {
			if !isName[b] {
				name[j] = '_'
			}
		}
		if len(name) == 0 {
			name = []byte("_")
		}
		switch strings.ToLower(string(name)) {
		case "host":
			if hosts++; hosts > 1 {
				name = []byte("X-Host")
				break
			}
			host := []byte(" ")
			for _, b := range bytes.Trim(value, " \t") {
				if isHost[b] {
					host = append(host, b)
				} else {
					host = fmt.Appendf(host, "%%%02X", b)
				}
			}
			value = host
		case "expect":
			if !slices.ContainsFunc(strings.FieldsFunc(string(value), func(r rune) bool { return strings.ContainsRune(" \t,", r) }),
				func(token string) bool { return strings.EqualFold(token, "100-continue") }) {
				name = []byte("X-Expect")
			}
		}
		out.Write(name)
		out.WriteByte(':')
		for _, b := range value {
			if b < ' ' && b != '\t' || b == 0x7f {
				b = ' '
			}
			out.WriteByte(b)
		}
		out.WriteString("\r\n")
	}
	if hosts == 0 {
		out.WriteString("Host:\r\n")
	}
	out.WriteString("\r\n")
	return out.Bytes()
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

const alphanumeric = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"

// What Go takes in a header's name, and in a Host: httpguts.IsTokenRune and
// ValidHostHeader.
var (
	isName = charset(alphanumeric + "!#$%&'*+-.^_`|~")
	isHost = charset(alphanumeric + "!$%&'()*+,-.:;=[]_~")
)
