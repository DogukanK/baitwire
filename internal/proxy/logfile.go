package proxy

import (
	"errors"
	"io"
	"sync"
	"sync/atomic"
	"time"
)

// logfile.go writes the logs' lines: whole ones, whatever became of the
// write before, with a count of what was lost.

// whole is a log that is written a line at a time.
type whole struct {
	mu   sync.Mutex
	w    io.Writer
	torn bool // the last write stopped in the middle of a line
}

// Whole returns a writer that takes one line, with its end, at each Write.
// Where a write stops in the middle of a line, as on a disk that is full,
// the next starts on a line of its own: joined to the piece, neither would
// be read again. Two logs in one file, or both on standard output, must
// share one Whole, or a piece of the one is joined to a line of the other.
func Whole(w io.Writer) io.Writer {
	if _, ok := w.(*whole); ok {
		return w
	}
	return &whole{w: w}
}

func (l *whole) Write(line []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	out, extra := line, 0
	if l.torn { // in one write, so that nothing comes between the two
		out, extra = append([]byte{'\n'}, line...), 1
	}
	n, err := l.w.Write(out)
	if err == nil && n < len(out) {
		err = io.ErrShortWrite
	}
	if n > 0 { // else the log is as it was
		l.torn = n < len(out) && out[n-1] != '\n'
	}
	return max(n-extra, 0), err
}

// LogHealth is how the writing of a log goes.
type LogHealth struct {
	Failing     bool      `json:"failing"` // the last write failed
	WriteErrors int64     `json:"write_errors"`
	Dropped     int64     `json:"dropped"` // lines that found the queue full, or were still in it when serve stopped
	LastError   string    `json:"last_error,omitempty"`
	LastLoss    time.Time `json:"last_loss,omitzero"`        // when a line was last lost, either way
	Stalled     int64     `json:"stalled_seconds,omitempty"` // how long the write under way has waited, from stallAfter on
}

// stallAfter is how long a write may take before the log is told as stalled:
// a disk takes a line in far less, and so does whoever reads a pipe.
const stallAfter = 5 * time.Second

// Counted writes lines to a log and keeps count of what went wrong. One
// Write at a time.
type Counted struct {
	w        io.Writer
	errs     atomic.Int64
	dropped  atomic.Int64
	failing  atomic.Bool
	lastErr  atomic.Pointer[string]
	lastLoss atomic.Int64 // Unix nanoseconds
	began    atomic.Int64 // when the write under way began, in Unix nanoseconds; 0 for none
}

// NewCounted writes to w, by way of Whole.
func NewCounted(w io.Writer) *Counted { return &Counted{w: Whole(w)} }

func (c *Counted) Write(line []byte) (int, error) {
	c.began.Store(time.Now().UnixNano())
	n, err := c.w.Write(line)
	c.began.Store(0)
	if err != nil {
		why := err.Error()
		c.lastErr.Store(&why)
		c.errs.Add(1)
		c.lastLoss.Store(time.Now().UnixNano())
	}
	c.failing.Store(err != nil)
	return n, err
}

func (c *Counted) drop(n int) {
	c.dropped.Add(int64(n))
	c.lastLoss.Store(time.Now().UnixNano())
}

// Health is how the writing went so far. It waits for no write.
func (c *Counted) Health() LogHealth {
	h := LogHealth{Failing: c.failing.Load(), WriteErrors: c.errs.Load(), Dropped: c.dropped.Load()}
	if e := c.lastErr.Load(); e != nil {
		h.LastError = *e
	}
	if at := c.lastLoss.Load(); at != 0 {
		h.LastLoss = time.Unix(0, at).UTC()
	}
	if at := c.began.Load(); at != 0 {
		if d := time.Since(time.Unix(0, at)); d >= stallAfter {
			h.Stalled = int64(d / time.Second)
		}
	}
	return h
}

// maxQueued is how many bytes of access-log lines wait to be written: some
// ten thousand usual lines. It is counted in bytes, since a client makes
// its lines as long as it likes, up to a few KiB.
const maxQueued = 4 << 20

// AccessLog is an access log that never holds up a request: Write puts the
// line in a queue, and one goroutine writes them in their order. A log that
// takes no line, as a pipe whose reader has stopped, fills the queue; from
// then on lines are dropped, and counted.
type AccessLog struct {
	out  *Counted
	most int // bytes that may wait

	mu     sync.Mutex
	queue  [][]byte
	held   int // bytes in queue, and of the line being written
	closed bool

	wake chan struct{} // there is something to do
	done chan struct{} // closed when the queue is written, after Close

	failed, full failures
	saying       atomic.Bool
}

// NewAccessLog writes to w until Close.
func NewAccessLog(w io.Writer) *AccessLog { return newAccessLog(w, maxQueued) }

func newAccessLog(w io.Writer, most int) *AccessLog {
	a := &AccessLog{out: NewCounted(w), most: most, wake: make(chan struct{}, 1), done: make(chan struct{})}
	go a.run()
	return a
}

// Write queues one line, or drops it. It gives no error: whoever writes an
// access line has nothing left to do about one.
func (a *AccessLog) Write(line []byte) (int, error) {
	a.mu.Lock()
	if a.closed || a.held+len(line) > a.most {
		closed := a.closed
		a.mu.Unlock()
		a.out.drop(1)
		// Not from this goroutine, which a client waits for: the process log
		// may go down the same pipe.
		if !closed && a.saying.CompareAndSwap(false, true) {
			go func() {
				defer a.saying.Store(false)
				a.full.log("access log: a line was dropped", errors.New("the log does not take them as fast as they come"))
			}()
		}
		return len(line), nil
	}
	a.queue = append(a.queue, append([]byte(nil), line...))
	a.held += len(line)
	a.mu.Unlock()
	a.poke()
	return len(line), nil
}

func (a *AccessLog) poke() {
	select {
	case a.wake <- struct{}{}:
	default:
	}
}

func (a *AccessLog) run() {
	for {
		a.mu.Lock()
		if len(a.queue) == 0 {
			closed := a.closed
			a.mu.Unlock()
			if closed {
				close(a.done)
				return
			}
			<-a.wake
			continue
		}
		line := a.queue[0]
		a.queue[0] = nil
		a.queue = a.queue[1:]
		a.mu.Unlock()
		if _, err := a.out.Write(line); err != nil {
			a.failed.log("access log", err)
		}
		a.mu.Lock()
		a.held -= len(line)
		a.mu.Unlock()
	}
}

// Close writes what is queued, for at most the time given, and says how many
// lines were left: a reader that has stopped must not keep serve from
// ending. A line written after it is dropped.
func (a *AccessLog) Close(within time.Duration) (left int) {
	a.mu.Lock()
	a.closed = true
	a.mu.Unlock()
	a.poke()
	select {
	case <-a.done:
		return 0
	case <-time.After(within):
	}
	a.mu.Lock()
	left = len(a.queue)
	if a.held > 0 { // and the line that is being written
		for _, l := range a.queue {
			a.held -= len(l)
		}
		if a.held > 0 {
			left++
		}
	}
	a.queue, a.held = nil, 0
	a.mu.Unlock()
	if left > 0 {
		a.out.drop(left)
	}
	return left
}

// Health is how the writing went so far. It waits for no write.
func (a *AccessLog) Health() LogHealth { return a.out.Health() }
