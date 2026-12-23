package proxy

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

// pacedFront is app behind Forward and Paced, as serve puts it.
func pacedFront(t *testing.T, app http.HandlerFunc, body, send time.Duration) (addr string) {
	t.Helper()
	up := httptest.NewServer(app)
	t.Cleanup(up.Close)
	u, _ := url.Parse(up.URL)
	front := httptest.NewServer(Paced(Logged(Forward(u), io.Discard, false), body, send))
	t.Cleanup(front.Close)
	return front.Listener.Addr().String()
}

func dial(t *testing.T, addr, head string) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprint(c, head)
	return c, bufio.NewReader(c)
}

// An upload that is slow but goes on takes several times the limit and
// arrives whole, and the connection is good for another request.
func TestASlowSteadyUploadIsNotCut(t *testing.T) {
	const limit, pieces = 500 * time.Millisecond, 20
	addr := pacedFront(t, func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		time.Sleep(2 * limit) // and the app may take its time over it
		fmt.Fprintf(w, "%d %v %v", len(b), err, r.Context().Err())
	}, limit, limit)
	c, in := dial(t, addr, fmt.Sprintf("POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: %d\r\n\r\n", pieces))
	for range pieces {
		time.Sleep(limit / 5)
		fmt.Fprint(c, "x")
	}
	for i, want := range []string{"20 <nil> <nil>", "0 <nil> <nil>"} {
		res, err := http.ReadResponse(in, nil)
		if err != nil {
			t.Fatalf("answer %d: %v", i, err)
		}
		if b, _ := io.ReadAll(res.Body); string(b) != want {
			t.Fatalf("answer %d: %q, want %q", i, b, want)
		}
		if i == 0 {
			time.Sleep(2 * limit)
			fmt.Fprint(c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n")
		}
	}
}

// A client that stops in the middle of its body gives the app's connection
// back, and is told so.
func TestAStalledUploadIsGivenUp(t *testing.T) {
	freed := make(chan error, 1)
	addr := pacedFront(t, func(w http.ResponseWriter, r *http.Request) {
		_, err := io.ReadAll(r.Body)
		freed <- err
	}, 200*time.Millisecond, 0)
	_, in := dial(t, addr, "POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 10\r\n\r\nabc")
	res, err := http.ReadResponse(in, nil)
	if err != nil || res.StatusCode != http.StatusRequestTimeout || !res.Close {
		t.Fatalf("got %+v, %v", res, err)
	}
	select {
	case err := <-freed:
		if err == nil {
			t.Error("the app read the body as whole")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the app still waits for the body")
	}
}

// An app that answers at once, without reading a body that has only come in
// part, ends the exchange: a read of the body that still waits is woken, or
// the client would hold the connection for as long as it liked. One that
// sends a byte now and then holds it no longer.
func TestAnAppThatLeavesTheBodyIsNotHeldUp(t *testing.T) {
	const limit = 500 * time.Millisecond
	for name, drip := range map[string]bool{"a silent client": false, "a dripping one": true} {
		t.Run(name, func(t *testing.T) {
			up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.NewResponseController(w).EnableFullDuplex() // else Go's server reads the body before it answers
				w.Header().Set("Content-Length", "9")
				io.WriteString(w, "no thanks")
			}))
			defer up.Close()
			u, _ := url.Parse(up.URL)
			returned := make(chan time.Duration, 1)
			forward := Logged(Forward(u), io.Discard, false)
			front := httptest.NewServer(Paced(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				start := time.Now()
				defer func() { returned <- time.Since(start) }()
				forward.ServeHTTP(w, r)
			}), limit, limit))
			c, in := dial(t, front.Listener.Addr().String(), "POST /up HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\nabc")
			defer front.Close()
			defer c.Close() // first: else a connection that is held keeps the server's Close
			res, err := http.ReadResponse(in, nil)
			if err != nil || res.StatusCode != http.StatusOK {
				t.Fatalf("got %+v, %v", res, err)
			}
			for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(limit / 5) {
				if drip {
					fmt.Fprint(c, "x")
				}
				select {
				case took := <-returned:
					if took > 5*limit { // twice, on a machine that has other work
						t.Errorf("the handler took %s", took)
					}
					// And the server lets go of the connection.
					c.SetReadDeadline(time.Now().Add(10 * time.Second))
					if _, err := io.Copy(io.Discard, in); errors.Is(err, os.ErrDeadlineExceeded) {
						t.Error("the connection stays open")
					}
					return
				default:
				}
			}
			t.Fatal("the handler never returned")
		})
	}
}

// Once the app answers, the two sides talk: a client that is silent for
// longer than the limit is not cut, nor is an app that is.
func TestAConversationMayPause(t *testing.T) {
	const limit = 200 * time.Millisecond
	addr := pacedFront(t, func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		rc.EnableFullDuplex()
		io.WriteString(w, "hello ")
		rc.Flush()
		b, err := io.ReadAll(r.Body)
		time.Sleep(3 * limit)
		fmt.Fprintf(w, "%s %v", b, err)
	}, limit, limit)
	c, in := dial(t, addr, "POST /talk HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\na")
	res, err := http.ReadResponse(in, nil)
	if err != nil {
		t.Fatal(err)
	}
	time.Sleep(3 * limit)
	fmt.Fprint(c, "bc")
	if b, err := io.ReadAll(res.Body); string(b) != "hello abc <nil>" || err != nil {
		t.Fatalf("got %q, %v", b, err)
	}
}

// A client that takes nothing more of a large answer does not hold the
// app's connection.
func TestAReaderThatStopsIsGivenUp(t *testing.T) {
	freed := make(chan struct{})
	addr := pacedFront(t, func(w http.ResponseWriter, r *http.Request) {
		defer close(freed)
		piece := []byte(strings.Repeat("x", 64<<10))
		for range 4096 { // 256 MiB: more than the sockets between hold
			if _, err := w.Write(piece); err != nil {
				return
			}
		}
		t.Error("the whole answer was taken")
	}, 0, 200*time.Millisecond)
	dial(t, addr, "GET /big HTTP/1.1\r\nHost: x\r\n\r\n")
	select {
	case <-freed:
	case <-time.After(15 * time.Second):
		t.Fatal("the app still writes")
	}
}

// A limit a handler sets on the whole body holds, however steadily the
// client sends: the traps rely on it.
func TestAHandlersOwnDeadlineHolds(t *testing.T) {
	got := make(chan error, 1)
	front := httptest.NewServer(Paced(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.NewResponseController(w).SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		_, err := io.ReadAll(r.Body)
		got <- err
	}), time.Minute, time.Minute))
	defer front.Close()
	c, _ := dial(t, front.Listener.Addr().String(), "POST / HTTP/1.1\r\nHost: x\r\nContent-Length: 1000\r\n\r\n")
	for start := time.Now(); time.Since(start) < 10*time.Second; time.Sleep(50 * time.Millisecond) {
		fmt.Fprint(c, "x")
		select {
		case err := <-got:
			if err == nil {
				t.Error("no error")
			}
			return
		default:
		}
	}
	t.Fatal("the body was read on past the handler's deadline")
}

// Over HTTP/2 a deadline that is left behind resets the stream, whether or
// not anybody waits: neither a slow upload nor a silent app may meet one.
func TestAnHTTP2StreamMayBeSlowAndSilent(t *testing.T) {
	const limit = 500 * time.Millisecond
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		time.Sleep(2 * limit)
		io.WriteString(w, "a")
		http.NewResponseController(w).Flush()
		time.Sleep(2 * limit)
		fmt.Fprintf(w, "%d %v", len(b), err)
	}))
	defer up.Close()
	u, _ := url.Parse(up.URL)
	front := httptest.NewUnstartedServer(Paced(Logged(Forward(u), io.Discard, false), limit, limit))
	front.EnableHTTP2 = true
	front.StartTLS()
	defer front.Close()
	body, in := io.Pipe()
	go func() {
		for range 10 {
			time.Sleep(limit / 5)
			io.WriteString(in, "x")
		}
		in.Close()
	}()
	res, err := front.Client().Post(front.URL, "text/plain", body)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if b, err := io.ReadAll(res.Body); res.ProtoMajor != 2 || string(b) != "a10 <nil>" || err != nil {
		t.Fatalf("%s: %q, %v", res.Proto, b, err)
	}
}
