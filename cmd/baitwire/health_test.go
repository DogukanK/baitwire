package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// adminSaying is an admin listener whose health is h.
func adminSaying(t *testing.T, h guard.Health) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/health" || r.Host != r.Context().Value(http.LocalAddrContextKey).(net.Addr).String() {
			http.NotFound(w, r)
			return
		}
		if !h.OK() {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		json.NewEncoder(w).Encode(h)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestHealthEndsWithWhatAMonitorCanRead(t *testing.T) {
	at := time.Date(2026, 12, 18, 10, 2, 0, 0, time.UTC)
	well := guard.Health{Status: "ok", Uptime: 3725, Proxy: guard.ProxyHealth{Requests: 1204},
		App: &guard.AppHealth{Reachable: true}, Webhook: &guard.HookHealth{LastDelivery: at, Delivered: 3}}
	unwell := guard.Health{Status: "degraded", Uptime: 60, Proxy: guard.ProxyHealth{Requests: 1},
		Problems: []string{"the app takes no connection at app:3000: connection refused", "the last message to the webhook was not delivered: it answered 404 Not Found"},
		App:      &guard.AppHealth{}, Webhook: &guard.HookHealth{LastDelivery: at, LastFailure: at.Add(time.Minute), Failing: true, LastError: "it answered 404 Not Found"}}

	var out strings.Builder
	if err := run([]string{"health", "--admin", adminSaying(t, well)}, &out); err != nil {
		t.Fatalf("a well serve: %v", err)
	}
	if want := "ok: up 1h2m5s, 1204 requests, the app takes connections, the webhook last took a message at 2026-12-18 10:02 UTC\n"; out.String() != want {
		t.Errorf("said %q, want %q", out.String(), want)
	}

	out.Reset()
	err := run([]string{"health", "--admin", adminSaying(t, unwell)}, &out)
	if !errors.Is(err, errUnwell) || status(err, &strings.Builder{}) != 1 {
		t.Fatalf("an unwell serve: %v", err)
	}
	want := "degraded: up 1m0s, 1 request\n  the app takes no connection at app:3000: connection refused\n  the last message to the webhook was not delivered: it answered 404 Not Found\n"
	if out.String() != want {
		t.Errorf("said %q, want %q", out.String(), want)
	}

	// For a check that restarts what fails it: serve answered, so it is alive.
	out.Reset()
	if err := run([]string{"health", "--alive", "--admin", adminSaying(t, unwell)}, &out); err != nil || out.String() != want {
		t.Errorf("--alive: %v, %q", err, out.String())
	}
}

func TestHealthSaysWhenNothingOrSomethingElseAnswers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	gone := l.Addr().String()
	l.Close()
	var msg strings.Builder
	for _, alive := range []string{"", "--alive"} {
		args := []string{"health", "--admin", gone}
		if alive != "" {
			args = append(args, alive)
		}
		err = run(args, &strings.Builder{})
		if err == nil || !strings.Contains(err.Error(), "no answer from serve's admin listener at "+gone) || strings.Contains(err.Error(), "http://") || status(err, &msg) != 2 {
			t.Fatalf("nothing listening, %q: %v", alive, err)
		}
	}

	other := httptest.NewServer(http.NotFoundHandler())
	defer other.Close()
	err = run([]string{"health", "--admin", strings.TrimPrefix(other.URL, "http://")}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "is not serve's admin listener") || !strings.Contains(err.Error(), "404 Not Found") {
		t.Fatalf("another server: %v", err)
	}

	stuck := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-r.Context().Done() }))
	defer stuck.Close()
	start := time.Now()
	err = run([]string{"health", "--timeout", "200ms", "--admin", strings.TrimPrefix(stuck.URL, "http://")}, &strings.Builder{})
	if err == nil || !strings.Contains(err.Error(), "no answer") || time.Since(start) > 3*time.Second {
		t.Fatalf("a serve that hangs: %v after %s", err, time.Since(start))
	}
	if err := run([]string{"health", "--timeout", "0"}, &strings.Builder{}); err == nil {
		t.Fatal("--timeout 0 was taken")
	}
}

// serve and health end to end: health reads serve's own admin listener, and
// says so when the app behind serve is gone.
func TestHealthReadsARunningServe(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	free := func() string {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer l.Close()
		return l.Addr().String()
	}
	addr, admin := free(), free()
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"serve", "--listen", addr, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan),
			"--secret-file", write(t, "secret", testSecret), "--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"),
			"--admin", admin}, io.Discard)
	}()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	for i := 0; ; i++ { // serve learns the app before it listens
		if resp, err := c.Get("http://" + addr + "/"); err == nil {
			resp.Body.Close()
			break
		} else if i == 600 { // thirty seconds: learning the app takes a while on a busy machine
			t.Fatalf("serve never listened: %v", err)
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}

	var out strings.Builder
	if err := run([]string{"health", "--admin", admin}, &out); err != nil || !strings.HasPrefix(out.String(), "ok: up ") || !strings.HasSuffix(out.String(), ", 1 request, the app takes connections\n") {
		t.Fatalf("with the app up: %v, %q", err, out.String())
	}
	res, err := c.Get("http://" + admin + "/metrics")
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	if !strings.Contains(string(raw), "baitwire_requests_total{handled=\"app\"} 1\n") || !strings.Contains(string(raw), "baitwire_build_info{version=\""+version()+"\"} 1\n") {
		t.Errorf("the metrics read:\n%s", raw)
	}

	up.Close()
	time.Sleep(1100 * time.Millisecond) // the app is asked once a second
	out.Reset()
	err = run([]string{"health", "--admin", admin}, &out)
	if !errors.Is(err, errUnwell) || !strings.HasPrefix(out.String(), "degraded: up ") || !strings.Contains(out.String(), "\n  the app takes no connection at "+strings.TrimPrefix(up.URL, "http://")+": ") {
		t.Fatalf("with the app gone: %v, %q", err, out.String())
	}

	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Signal(os.Interrupt); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}
	if err := <-done; err != nil {
		t.Fatalf("serve: %v", err)
	}
}
