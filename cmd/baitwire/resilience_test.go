package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// soon makes serve wait for the app for no longer than a test may.
func soon(t *testing.T) {
	wait, again := learnWait, learnAgain
	learnWait, learnAgain = 300*time.Millisecond, 50*time.Millisecond
	t.Cleanup(func() { learnWait, learnAgain = wait, again })
}

func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().String()
}

// waitFor asks url until what comes back holds want.
func waitFor(t *testing.T, done <-chan error, url, want string) {
	t.Helper()
	c := &http.Client{Transport: &http.Transport{DisableKeepAlives: true}}
	last := ""
	for range 400 {
		if res, err := c.Get(url); err == nil {
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			if last = string(b); strings.Contains(last, want) {
				return
			}
		}
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		case <-time.After(25 * time.Millisecond):
		}
	}
	t.Fatalf("%s never said %q, last %q", url, want, last)
}

func interrupt(t *testing.T, done <-chan error) {
	t.Helper()
	p, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Signal(os.Interrupt); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("serve: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("serve does not stop")
	}
}

func serveFor(t *testing.T, upstream string) (addr, admin string, done chan error) {
	t.Helper()
	addr, admin, done = freeAddr(t), freeAddr(t), make(chan error, 1)
	args := []string{"serve", "--listen", addr, "--upstream", upstream, "--plan", write(t, "plan.json", testPlan),
		"--secret-file", write(t, "secret", testSecret), "--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"),
		"--access-log", filepath.Join(t.TempDir(), "access.jsonl"), "--admin", admin}
	go func() { done <- run(args, io.Discard) }()
	return addr, admin, done
}

// An app that comes up after serve has stopped waiting for it is learned all
// the same, and the health goes from a problem to ok.
func TestServeLearnsAnAppThatComesUpLate(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	soon(t)
	at := freeAddr(t)
	addr, admin, done := serveFor(t, "http://"+at)
	waitFor(t, done, "http://"+admin+"/health", "has not learned yet how the app answers")
	waitFor(t, done, "http://"+admin+"/metrics", "\nbaitwire_app_learned 0\n")

	l, err := net.Listen("tcp", at)
	if err != nil {
		t.Skipf("the app's port was taken: %v", err)
	}
	app := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Late", "yes")
		http.NotFound(w, r)
	})}
	go app.Serve(l)
	defer app.Close()
	waitFor(t, done, "http://"+admin+"/metrics", "\nbaitwire_app_learned 1\n")
	time.Sleep(1100 * time.Millisecond) // whether the app takes a connection is asked once a second
	waitFor(t, done, "http://"+admin+"/health", `"status":"ok"`)
	res, err := http.Get("http://" + addr + "/.env")
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != http.StatusOK || res.Header.Get("X-Late") != "yes" {
		t.Errorf("the trap answers %s %v", res.Status, res.Header)
	}
	interrupt(t, done)
}

// Told to stop while the app hangs over a question, serve does not wait for
// it, and asks nothing more.
func TestServeStopsWhileItIsLearning(t *testing.T) {
	log.SetOutput(io.Discard)
	defer log.SetOutput(os.Stderr)
	soon(t)
	var asked atomic.Int32
	ended := make(chan struct{})
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		select {
		case <-r.Context().Done():
		case <-ended:
		}
	}))
	defer app.Close()
	defer close(ended)
	_, admin, done := serveFor(t, app.URL)
	waitFor(t, done, "http://"+admin+"/health", "has not learned yet")
	for n := asked.Load(); asked.Load() == n; { // the next question is on its way
		time.Sleep(10 * time.Millisecond)
	}
	start := time.Now()
	interrupt(t, done)
	if took := time.Since(start); took > 5*time.Second {
		t.Errorf("it took %s", took)
	}
	n := asked.Load()
	time.Sleep(300 * time.Millisecond)
	if asked.Load() != n {
		t.Error("the app is still asked")
	}
}

func TestServeRefusesABudgetOrATimeoutThatIsNone(t *testing.T) {
	for _, args := range [][]string{
		{"--search-budget", "0", "--plan", "x"}, {"--search-budget", "101", "--plan", "x"},
		{"--body-timeout", "-1s"}, {"--send-timeout", "-1s"}, {"--header-timeout", "-1s"}, {"--idle-timeout", "-1s"},
		{"--search-budget", "50"}, // without --plan
	} {
		if err := run(append([]string{"serve", "--upstream", "http://127.0.0.1:1"}, args...), io.Discard); err == nil || !strings.Contains(err.Error(), args[0]) {
			t.Errorf("%v: %v", args, err)
		}
	}
}
