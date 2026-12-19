package guard

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// failingApp is a small site that fails in the way named by how, once it
// was learned: "" for not at all.
type failingApp struct{ how *atomic.Value }

func (a failingApp) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	drop := func(sent string) {
		conn, buf, err := w.(http.Hijacker).Hijack()
		if err != nil {
			panic(err)
		}
		buf.WriteString(sent)
		buf.Flush()
		conn.Close()
	}
	switch a.how.Load() {
	case "closes unanswered":
		drop("")
		return
	case "breaks off":
		drop("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 5000\r\n\r\n<html>")
		return
	case "breaks off late": // after more than is kept of an answer
		drop("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 900000\r\n\r\n" + strings.Repeat("x", 300000))
		return
	case "503":
		w.Header().Set("Retry-After", "30")
		http.Error(w, "down for a moment", http.StatusServiceUnavailable)
		return
	case "slow":
		time.Sleep(300 * time.Millisecond)
	}
	w.Header().Set("Server", "shop")
	switch r.URL.Path {
	case "/", "/about":
		w.Header().Set("Content-Type", "text/html")
		io.WriteString(w, "<html><head><title>Shop</title></head><body>"+strings.Repeat("<p>item</p>", 40)+"</body></html>\n")
	case "/robots.txt":
		w.Header().Set("Content-Type", "text/plain")
		io.WriteString(w, "User-agent: *\nDisallow: /cart/\n")
	default:
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, "<html><body><h1>404 Not Found</h1></body></html>\n")
	}
}

// While the app fails, a trap fails as the app's own path beside it does:
// the same status, the same headers, no body of fake secrets, and no
// sooner. The read is still an alert.
func TestATrapFailsAsTheAppDoes(t *testing.T) {
	how := new(atomic.Value)
	how.Store("")
	up := httptest.NewServer(failingApp{how})
	t.Cleanup(up.Close)
	plan, err := ParsePlan([]byte(`{"robots_disallow": ["/backup/"], "decoys": [
	  {"id": "env", "path": "/.env", "content_type": "text/plain", "body": "API_KEY={{hex API_KEY}}\n"},
	  {"id": "conf", "path": "/api/config.json", "content_type": "application/json", "body": "{\"key\":\"{{hex CONF}}\"}"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	asks := &http.Client{Transport: &http.Transport{DisableCompression: true}}
	par, err := Learn(context.Background(), mustURL(t, up.URL), asks)
	if err != nil {
		t.Fatal(err)
	}
	alerts := &syncBuf{}
	front := httptest.NewServer(New(proxy.Forward(mustURL(t, up.URL)), Config{Plan: plan, Minter: m, Alerts: alerts, Parity: par}))
	t.Cleanup(front.Close)
	// got is what a client sees of a path: the status, the headers but the
	// date, and the body; or the error where no answer came whole.
	got := func(path string) (string, time.Duration) {
		start := time.Now()
		res, err := (&http.Client{Transport: &http.Transport{DisableCompression: true, DisableKeepAlives: true}}).Get(front.URL + path)
		if err != nil {
			return "no answer", time.Since(start)
		}
		defer res.Body.Close()
		body, err := io.ReadAll(res.Body)
		res.Header.Del("Date")
		var b strings.Builder
		res.Header.Write(&b)
		if err != nil {
			return res.Status + "\n" + b.String() + "\ncut after " + string(body), time.Since(start)
		}
		return res.Status + "\n" + b.String() + "\n" + string(body), time.Since(start)
	}
	if a, _ := got("/.env"); !strings.HasPrefix(a, "200 OK") || !strings.Contains(a, "API_KEY=") {
		t.Fatalf("the trap while the app answers: %q", a)
	}
	for _, c := range []struct{ how, want string }{
		{"closes unanswered", "502 Bad Gateway\nContent-Length: 0\r\n\n"},
		{"breaks off", "502 Bad Gateway\nContent-Length: 0\r\n\n"},
		{"breaks off late", "502 Bad Gateway\nContent-Length: 0\r\n\n"},
		{"503", ""},
		{"slow", ""},
	} {
		how.Store(c.how)
		own, took := got("/nothing-here")
		for _, path := range []string{"/.env", "/api/config.json", "/robots.txt"} {
			trap, trapTook := got(path)
			switch {
			case strings.Contains(trap, "API_KEY=") && c.how != "slow", strings.Contains(trap, "/backup/") && c.how != "slow":
				t.Errorf("the app %s, and %s answered as if it did not: %q", c.how, path, trap)
			case c.want != "" && trap != c.want:
				t.Errorf("the app %s: %s answered %q, want %q", c.how, path, trap, c.want)
			case c.how == "503" && trap != own:
				t.Errorf("the app answers 503: %s answered %q, a path of the app's %q", path, trap, own)
			case c.how == "slow" && trapTook < 250*time.Millisecond:
				t.Errorf("the app is slow: %s answered in %v, a path of the app's in %v", path, trapTook, took)
			}
		}
		// What the app's own path gets where it closes unanswered is the
		// proxy's 502: the trap's is that one.
		if c.how == "closes unanswered" && own != c.want {
			t.Errorf("a path of the app's while it %s: %q", c.how, own)
		}
	}
	hits := 0
	for _, e := range alerts.events(t) {
		if e.Signal == "trap_hit" {
			hits++
		}
	}
	if hits != 11 { // two traps in each of five rounds, and the first read
		t.Errorf("%d trap reads logged", hits)
	}
}
