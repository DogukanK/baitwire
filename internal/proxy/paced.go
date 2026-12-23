package proxy

import (
	"bufio"
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"sync"
	"time"
)

// Paced gives up a client that stops: one that sends nothing more of its
// body for the time body, before the answer has started, and one that takes
// nothing more of its answer for the time send. Either would hold one of
// the app's connections for as long as it likes. Zero is no limit.
//
// The time counts from the last piece, not from the start, as
// http.Server's ReadTimeout and WriteTimeout count it: those cut an upload
// or a download that is slow but goes on, and every stream. An answer the
// app has nothing to add to, as a stream of events between two of them,
// is not waited on. Once an answer has started, neither is the body: the
// two sides talk, and either may be silent.
func Paced(h http.Handler, body, send time.Duration) http.Handler {
	if body <= 0 && send <= 0 {
		return h
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := &paced{ResponseWriter: w, rc: http.NewResponseController(w), body: body, send: send}
		if send > 0 && r.ProtoMajor == 1 {
			p.rc.SetWriteDeadline(time.Time{}) // the one left by the answer before it on this connection
		}
		if body > 0 && r.Body != nil && r.Body != http.NoBody {
			p.in = &pacedBody{ReadCloser: r.Body, p: p}
			r = r.WithContext(context.WithValue(r.Context(), pacedKey{}, p.in))
			r.Body = p.in
		}
		defer p.end()
		h.ServeHTTP(p, r)
	})
}

type pacedKey struct{}

// stalled says whether the client of a request under Paced stopped sending
// its body: what fails then is the client's doing, and not the app's.
func stalled(r *http.Request) bool {
	b, ok := r.Context().Value(pacedKey{}).(*pacedBody)
	if !ok {
		return false
	}
	b.p.mu.Lock()
	defer b.p.mu.Unlock()
	return b.stalled
}

// pieceMax is how much of an answer has to be taken in one time send: a
// trap is written in one piece, however large.
const pieceMax = 32 << 10

type paced struct {
	http.ResponseWriter
	rc         *http.ResponseController
	body, send time.Duration
	in         *pacedBody // nil without a body, or without a limit on it

	mu      sync.Mutex // the transport may read the body while the handler answers, and after it
	until   time.Time  // the read deadline a handler set itself: it holds whatever the pace
	started bool       // the answer has
	over    bool       // the handler has returned, or the connection is not the server's any more
}

// WriteHeader ends the wait for the body: see Paced.
func (p *paced) WriteHeader(code int) {
	if code >= 200 { // not an informational 103
		p.start()
	}
	p.ResponseWriter.WriteHeader(code)
}

// start notes that the answer has started, and takes back the deadline of
// a read of the body that waits.
func (p *paced) start() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.started {
		return
	}
	p.started = true
	if p.in != nil && p.in.reading && !p.in.closing && !p.over {
		p.rc.SetReadDeadline(p.until)
	}
}

func (p *paced) Write(b []byte) (n int, err error) {
	p.start()
	if p.send <= 0 {
		return p.ResponseWriter.Write(b)
	}
	for {
		piece := b[n:min(n+pieceMax, len(b))]
		p.rc.SetWriteDeadline(time.Now().Add(p.send))
		m, err := p.ResponseWriter.Write(piece)
		p.rc.SetWriteDeadline(time.Time{}) // the app may have nothing to add for as long as it likes
		if n += m; err != nil || n >= len(b) {
			return n, err
		}
	}
}

// FlushError is where a small piece meets the client: Write only buffers it.
func (p *paced) FlushError() error {
	if p.send <= 0 {
		return p.rc.Flush()
	}
	p.rc.SetWriteDeadline(time.Now().Add(p.send))
	defer p.rc.SetWriteDeadline(time.Time{})
	return p.rc.Flush()
}

// SetReadDeadline is a handler's own limit on the body, which each read
// keeps to beside the pace.
func (p *paced) SetReadDeadline(t time.Time) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.until = t
	return p.rc.SetReadDeadline(t)
}

// Hijack hands the connection over: its deadlines are the taker's.
func (p *paced) Hijack() (net.Conn, *bufio.ReadWriter, error) {
	conn, rw, err := p.rc.Hijack()
	if err == nil {
		p.mu.Lock()
		p.over = true
		p.mu.Unlock()
	}
	return conn, rw, err
}

// Unwrap lets a ResponseController reach what is not here.
func (p *paced) Unwrap() http.ResponseWriter { return p.ResponseWriter }

// end leaves the server the same limits for what it does once the handler
// has returned: it sends the last of the answer, and reads what is left of
// a short body. It sets the read deadline anew for the next request.
func (p *paced) end() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.over {
		return
	}
	p.over = true
	if p.send > 0 {
		p.rc.SetWriteDeadline(time.Now().Add(p.send))
	}
	if p.in != nil && !p.in.ended {
		p.rc.SetReadDeadline(p.next())
	}
}

// next is until when the client has to send the next piece of its body.
// Hold mu to call it.
func (p *paced) next() time.Time {
	t := time.Now().Add(p.body)
	if !p.until.IsZero() && p.until.Before(t) {
		return p.until
	}
	return t
}

type pacedBody struct {
	io.ReadCloser
	p       *paced
	reading bool // a read waits; under p.mu, as are the next
	closing bool // Close was called, and its deadline holds for what still reads
	ended   bool // read to its end
	stalled bool // given up
}

func (b *pacedBody) Read(buf []byte) (int, error) {
	p := b.p
	p.mu.Lock()
	b.reading = true
	if !p.started && !p.over && !b.closing {
		p.rc.SetReadDeadline(p.next())
	}
	p.mu.Unlock()
	n, err := b.ReadCloser.Read(buf)
	p.mu.Lock()
	defer p.mu.Unlock()
	b.reading = false
	b.ended = b.ended || err == io.EOF
	if !p.started && !p.over && !b.closing {
		if errors.Is(err, os.ErrDeadlineExceeded) {
			b.stalled = true
			return n, err // the deadline stays, for whoever would read on
		}
		// Once the body has ended, the server reads on to see the client
		// go away: a deadline left there would end a request the app takes
		// its time over.
		p.rc.SetReadDeadline(p.until)
	}
	return n, err
}

// Close reads what is left of a short body, which is no conversation, and
// waits for a read under way, as when the app answered without reading a
// body that has not all come. So the client has the time body for all of
// it, and one that sends a byte now and then gets no more.
func (b *pacedBody) Close() error {
	p := b.p
	p.mu.Lock()
	first := !b.closing
	b.closing = true
	if first && !b.ended && !p.over {
		p.rc.SetReadDeadline(p.next())
	}
	p.mu.Unlock()
	err := b.ReadCloser.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	if first && err == nil && !p.over { // else the deadline stays: nothing more is read here
		p.rc.SetReadDeadline(p.until)
	}
	return err
}
