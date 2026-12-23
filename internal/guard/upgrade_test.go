package guard

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// A WebSocket, or any protocol upgrade, still reaches the app with the guard
// in front, as serve chains them: the guard hands the app the connection's
// own writer, so the proxy can take the connection over. How long the
// connection lasted says nothing of how fast the app answers, so it is not
// one of the times a trap's delay is drawn from.
func TestAnUpgradePassesThroughTheGuard(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
			http.Error(w, "no upgrade", http.StatusBadRequest)
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		brw.Flush()
		line, _ := brw.ReadString('\n')
		brw.WriteString("echo:" + line)
		brw.Flush()
	}))
	defer app.Close()
	u, _ := url.Parse(app.URL)
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	g, access := New(proxy.Forward(u), Config{Plan: p, Minter: m, Alerts: io.Discard}), &syncBuf{}
	front := httptest.NewServer(proxy.Logged(g, access, false))
	defer front.Close()

	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("got %v, %v; want 101", res, err)
	}
	io.WriteString(conn, "ping\n")
	if got, err := br.ReadString('\n'); err != nil || got != "echo:ping\n" {
		t.Fatalf("got %q, %v; want the app's echo over the upgraded connection", got, err)
	}
	conn.Close()
	// The access line is written once the guard is done with the request.
	logged := func() bool { access.mu.Lock(); defer access.mu.Unlock(); return access.b.Len() > 0 }
	for end := time.Now().Add(3 * time.Second); !logged() && time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
	}
	g.latMu.Lock()
	defer g.latMu.Unlock()
	if !logged() || g.latN != 0 {
		t.Fatalf("logged %v, %d answer times kept", logged(), g.latN)
	}
}

// A WebSocket opened before its client was confirmed would carry the client
// to the app for as long as it stayed open, block or no block, and its
// messages are not searched: the block ends it.
func TestABlockEndsTheClientsWebSockets(t *testing.T) {
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Upgrade") == "" {
			return
		}
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		brw.Flush()
		for {
			line, err := brw.ReadString('\n')
			if err != nil {
				return
			}
			brw.WriteString("echo:" + line)
			brw.Flush()
		}
	}))
	defer app.Close()
	u, _ := url.Parse(app.URL)
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	front := httptest.NewServer(New(proxy.Forward(u), Config{Plan: p, Minter: m, Alerts: io.Discard, Block: true}))
	defer front.Close()

	open := func() (net.Conn, *bufio.Reader) {
		conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
		if err != nil {
			t.Fatal(err)
		}
		conn.SetDeadline(time.Now().Add(5 * time.Second))
		io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
		br := bufio.NewReader(conn)
		if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
			t.Fatalf("got %v, %v; want 101", res, err)
		}
		return conn, br
	}
	echo := func(conn net.Conn, br *bufio.Reader) error {
		io.WriteString(conn, "ping\n")
		_, err := br.ReadString('\n')
		return err
	}
	mine, mineR := open()
	defer mine.Close()
	if err := echo(mine, mineR); err != nil {
		t.Fatal(err)
	}
	tok, _ := m.Mint(canary.Hex, "127.0.0.1", "", "ADMIN_API_TOKEN")
	req, _ := http.NewRequest("GET", front.URL+"/api/x", nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	if res, err := http.DefaultClient.Do(req); err == nil {
		res.Body.Close()
	}
	if err := echo(mine, mineR); err == nil {
		t.Fatal("the confirmed client's WebSocket still reaches the app")
	}
}

// When the app half-closes a WebSocket, as Node's ws does after the closing
// handshake, the client still gets to answer: the guard's hold on the
// connection keeps its CloseWrite.
func TestAWebSocketCanBeHalfClosed(t *testing.T) {
	got := make(chan string, 1)
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, brw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			got <- err.Error()
			return
		}
		defer conn.Close()
		brw.WriteString("HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\nbye\n")
		brw.Flush()
		conn.(*net.TCPConn).CloseWrite()
		line, err := brw.ReadString('\n')
		got <- line + fmt.Sprint(err)
	}))
	defer app.Close()
	u, _ := url.Parse(app.URL)
	p, _ := ParsePlan([]byte(testPlan))
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	front := httptest.NewServer(New(proxy.Forward(u), Config{Plan: p, Minter: m, Alerts: io.Discard}))
	defer front.Close()
	conn, err := net.Dial("tcp", strings.TrimPrefix(front.URL, "http://"))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "GET /ws HTTP/1.1\r\nHost: example.test\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n")
	br := bufio.NewReader(conn)
	if res, err := http.ReadResponse(br, nil); err != nil || res.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("got %v, %v; want 101", res, err)
	}
	if rest, _ := io.ReadAll(br); string(rest) != "bye\n" {
		t.Fatalf("read %q before the app's end", rest)
	}
	io.WriteString(conn, "ack\n")
	select {
	case s := <-got:
		if s != "ack\n<nil>" {
			t.Fatalf("the app read %q", s)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the app never heard back")
	}
}

// An upgrade whose client was blocked while it was on its way is refused
// before the connection is taken, and answered as a blocked client is: the
// proxy's 502 for the failed upgrade that follows goes nowhere.
func TestABlockedClientsUpgradeIsRefusedBeforeTheHijack(t *testing.T) {
	g, _, _, m := setupWith(t, blocking)
	tok, _ := m.Mint(canary.Hex, "10.0.0.1", "", "ADMIN_API_TOKEN")
	do(g, "10.0.0.1", "GET", "/api/x", "", "Authorization", "Bearer "+tok)
	w := httptest.NewRecorder()
	tun := &tunnel{ResponseWriter: w, g: g, par: g.parity.Load(), client: "10.0.0.1", r: httptest.NewRequest("GET", "/ws", nil)}
	if _, _, err := tun.Hijack(); err != errBlocked {
		t.Fatalf("got %v, want errBlocked", err)
	}
	tun.WriteHeader(http.StatusBadGateway) // as the proxy's error handler does next
	tun.Write([]byte("bad gateway"))
	want := do(g, "10.0.0.1", "GET", "/ws", "") // what the blocked client gets for the path otherwise
	if w.Code != want.Code || w.Body.String() != want.Body.String() {
		t.Fatalf("got %d %q, want %d %q", w.Code, w.Body, want.Code, want.Body)
	}
}
