package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

// The first line after a start is not joined to what a killed serve left.
func TestATornAccessLogIsEndedAtStart(t *testing.T) {
	for had, want := range map[string]string{"": "", "{}\n": "{}\n", "{}\n{\"v\":1,": "{}\n{\"v\":1,\n"} {
		file := write(t, "access.jsonl", had)
		out, err := openAccessLog(file)
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(out, "{\"next\":1}\n")
		if raw, _ := os.ReadFile(file); string(raw) != want+"{\"next\":1}\n" {
			t.Errorf("after %q the log is %q", had, raw)
		}
	}
}

// Told to stop, serve ends with both logs written, here to one file, and
// with a confirmation sent that waited for a slow webhook.
func TestServeStopsWithItsLogsWrittenAndItsConfirmationSent(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	got := make(chan string, 8)
	hook := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		time.Sleep(500 * time.Millisecond)
		got <- string(body)
	}))
	defer hook.Close()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	l.Close()
	file := filepath.Join(t.TempDir(), "both.jsonl")
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"serve", "--listen", addr, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan),
			"--secret-file", write(t, "secret", strings.Repeat("k", 40)), "--alert-log", file, "--access-log", file, "--webhook", hook.URL}, io.Discard)
	}()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	ask := func(path, key string) (string, error) {
		req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
		if key != "" {
			req.Header.Set("Authorization", "Bearer "+key)
		}
		resp, err := c.Do(req)
		if err != nil {
			return "", err
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		return string(b), err
	}
	for i := 0; ; i++ { // serve learns the app before it listens
		if _, err := ask("/", ""); err == nil {
			break
		} else if i == 400 {
			t.Fatalf("serve never listened: %v", err)
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		case <-time.After(50 * time.Millisecond):
		}
	}
	body, err := ask("/.env", "")
	key := regexp.MustCompile(`KEY=([0-9a-f]+)`).FindStringSubmatch(body)
	if err != nil || key == nil {
		t.Fatalf("the trap: %q, %v", body, err)
	}
	if _, err := ask("/last", key[1]); err != nil {
		t.Fatal(err)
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
	sent := ""
	for len(got) > 0 {
		sent += <-got
	}
	if !strings.Contains(sent, `"level":"confirmed"`) {
		t.Errorf("the webhook got %s", sent)
	}
	raw, _ := os.ReadFile(file)
	if s := string(raw); !strings.Contains(s, `"path":"/last","query"`) || strings.Count(s, "\n") != strings.Count(s, `{"v":1,`) || strings.Contains(s, "not_delivered") {
		t.Errorf("the log:\n%s", s)
	}
}
