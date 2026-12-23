package proxy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	stdlog "log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

var errFull = errors.New("no space left on device")

// disk takes room bytes and then fails, as a full one does: with the start
// of a line written, where that much still fits.
type disk struct {
	syncBuf
	room int
}

func (d *disk) Write(p []byte) (int, error) {
	n := min(len(p), d.room)
	d.room -= n
	d.syncBuf.Write(p[:n])
	if n < len(p) {
		return n, errFull
	}
	return n, nil
}

// pipe takes no line until it is opened.
type pipe struct {
	syncBuf
	open chan struct{}
}

func (p *pipe) Write(b []byte) (int, error) {
	<-p.open
	return p.syncBuf.Write(b)
}

func hush(t *testing.T) *syncBuf {
	said := &syncBuf{}
	stdlog.SetOutput(said)
	t.Cleanup(func() { stdlog.SetOutput(os.Stderr) })
	return said
}

func get(h http.Handler, path string) {
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("GET", path, nil))
}

var answers = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, "ok") })

// A disk that is full for a moment costs the lines of that moment, not every
// line until a restart; and the piece of a line it took is not joined to the
// next one.
func TestAFailedWriteDoesNotEndTheAccessLog(t *testing.T) {
	said := hush(t)
	d := &disk{room: 1 << 20}
	a := NewAccessLog(d)
	h := Logged(answers, a, false)
	settled := func(n int64) {
		t.Helper()
		for end := time.Now().Add(5 * time.Second); a.out.errs.Load() != n || !a.idle(); time.Sleep(time.Millisecond) {
			if time.Now().After(end) {
				t.Fatalf("%d write errors, want %d", a.out.errs.Load(), n)
			}
		}
	}
	get(h, "/before")
	settled(0)
	d.room = 20
	get(h, "/torn")
	get(h, "/lost")
	settled(2)
	if got := a.Health(); !got.Failing || got.WriteErrors != 2 || got.LastError != errFull.Error() || got.LastLoss.IsZero() {
		t.Errorf("while the disk is full: %+v", got)
	}
	d.room = 1 << 20
	get(h, "/after")
	get(h, "/last")
	if left := a.Close(5 * time.Second); left != 0 {
		t.Errorf("%d lines left", left)
	}
	if got := a.Health(); got.Failing || got.WriteErrors != 2 || got.Dropped != 0 {
		t.Errorf("once there is room: %+v", got)
	}
	lines := strings.Split(strings.TrimSuffix(d.String(), "\n"), "\n")
	if len(lines) != 4 || len(lines[1]) != 20 {
		t.Fatalf("lines %q", lines)
	}
	if es := entries(t, lines[0]+"\n"+lines[2]+"\n"+lines[3]); es[0].Path != "/before" || es[1].Path != "/after" || es[2].Path != "/last" {
		t.Errorf("entries %+v", es)
	}
	if n := strings.Count(said.String(), "access log: "+errFull.Error()); n != 1 {
		t.Errorf("the process log says it %d times, want once in ten seconds:\n%s", n, said.String())
	}
}

func (a *AccessLog) idle() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.held == 0
}

// The same where Logged writes to a plain writer, as the rehearsal's.
func TestLoggedWritesOnAfterAnError(t *testing.T) {
	d := &disk{}
	h := Logged(answers, d, false)
	get(h, "/lost")
	d.room = 1 << 20
	get(h, "/after")
	if es := entries(t, d.String()); len(es) != 1 || es[0].Path != "/after" {
		t.Fatalf("entries %+v", es)
	}
}

// A reader of standard output that stops holds up no request: lines wait,
// up to a bound, and then are dropped and counted. What waited is written
// when it reads on.
func TestAStalledReaderHoldsUpNoRequest(t *testing.T) {
	said := hush(t)
	p := &pipe{open: make(chan struct{})}
	a := newAccessLog(p, 2000)
	srv := httptest.NewServer(Logged(answers, a, false))
	defer srv.Close()
	c := &http.Client{Timeout: 10 * time.Second} // one connection: its second request waits for the first's handler
	for i := range 50 {
		resp, err := c.Get(fmt.Sprintf("%s/%d", srv.URL, i))
		if err != nil {
			t.Fatalf("request %d: %v", i, err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
	}
	srv.Close() // the last handler has ended
	h := a.Health()
	if h.Dropped < 30 || h.Dropped >= 50 || h.WriteErrors != 0 || h.LastLoss.IsZero() {
		t.Fatalf("with the reader stopped: %+v", h)
	}
	a.out.began.Store(time.Now().Add(-time.Minute).UnixNano()) // the write under way is a minute old
	if h := a.Health(); h.Stalled != 60 {
		t.Errorf("a write that has waited a minute: %+v", h)
	}
	close(p.open)
	if left := a.Close(5 * time.Second); left != 0 {
		t.Errorf("%d lines left", left)
	}
	es := entries(t, p.String())
	if len(es)+int(h.Dropped) != 50 {
		t.Errorf("%d lines written and %d dropped, of 50", len(es), h.Dropped)
	}
	for i, e := range es {
		if e.Path != fmt.Sprintf("/%d", i) {
			t.Errorf("line %d is of %s", i, e.Path)
		}
	}
	for end := time.Now().Add(5 * time.Second); !strings.Contains(said.String(), "access log: a line was dropped"); time.Sleep(time.Millisecond) {
		if time.Now().After(end) {
			t.Fatal("the process log does not say that lines were dropped")
		}
	}
}

// A reader that has stopped does not keep serve from ending, and what was
// not written is counted.
func TestClosingAStalledAccessLogEnds(t *testing.T) {
	hush(t)
	p := &pipe{open: make(chan struct{})}
	defer close(p.open)
	a := NewAccessLog(p)
	for range 3 {
		a.Write([]byte("{}\n"))
	}
	if left := a.Close(20 * time.Millisecond); left != 3 || a.Health().Dropped != 3 {
		t.Errorf("%d left, %+v", left, a.Health())
	}
	a.Write([]byte("{}\n")) // a handler that was cut, and ends after
	if n := a.Health().Dropped; n != 4 {
		t.Errorf("%d dropped", n)
	}
}

func TestWholeKeepsLinesApart(t *testing.T) {
	d := &disk{room: 3}
	w := Whole(d)
	if Whole(w) != w {
		t.Error("a second Whole around the first would not know of a piece the first wrote")
	}
	if n, err := w.Write([]byte("12345\n")); n != 3 || err != errFull {
		t.Errorf("%d, %v", n, err)
	}
	if n, err := w.Write([]byte("lost\n")); n != 0 || err != errFull {
		t.Errorf("%d, %v", n, err)
	}
	d.room = 1 // the line end alone fits: the next line needs none
	if n, err := w.Write([]byte("lost\n")); n != 0 || err != errFull {
		t.Errorf("%d, %v", n, err)
	}
	d.room = 100
	for _, l := range []string{"one\n", "two\n"} {
		if n, err := w.Write([]byte(l)); n != 4 || err != nil {
			t.Errorf("%d, %v", n, err)
		}
	}
	if got := d.String(); got != "123\none\ntwo\n" {
		t.Errorf("%q", got)
	}
	if _, err := Whole(short{}).Write([]byte("line\n")); err != io.ErrShortWrite {
		t.Errorf("a short write with no error: %v", err)
	}
}

type short struct{ bytes.Buffer }

func (short) Write(p []byte) (int, error) { return len(p) - 1, nil }
