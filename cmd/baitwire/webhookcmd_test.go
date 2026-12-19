package main

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// fakeAdmin answers the webhook's routes as serve's admin listener does.
type fakeAdmin struct {
	state  guard.HookHealth
	test   guard.TestResult
	resent guard.Resent
	asked  []string
}

func (f *fakeAdmin) start(t *testing.T) string {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.asked = append(f.asked, r.Method+" "+r.URL.Path)
		switch r.Method + " " + r.URL.Path {
		case "GET /webhook":
			json.NewEncoder(w).Encode(f.state)
		case "POST /webhook/test":
			if !f.test.Delivered {
				w.WriteHeader(http.StatusBadGateway)
			}
			json.NewEncoder(w).Encode(f.test)
		case "POST /webhook/resend":
			json.NewEncoder(w).Encode(f.resent)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://")
}

func TestWebhookSaysHowTheDeliveriesWent(t *testing.T) {
	at := time.Date(2026, 12, 18, 10, 2, 7, 0, time.UTC)
	f := &fakeAdmin{state: guard.HookHealth{LastDelivery: at, Delivered: 3}}
	var out strings.Builder
	if err := run([]string{"webhook", "--admin", f.start(t)}, &out); err != nil {
		t.Fatal(err)
	}
	if want := "delivered 3, failed 0, dropped 0\nlast delivery 2026-12-18 10:02:07 UTC\n"; out.String() != want {
		t.Errorf("said %q, want %q", out.String(), want)
	}

	f = &fakeAdmin{state: guard.HookHealth{LastDelivery: at, LastFailure: at.Add(time.Minute), Failing: true, LastError: "it answered 404 Not Found", Delivered: 3, Failed: 2, Held: 2}}
	out.Reset()
	err := run([]string{"webhook", "--admin", f.start(t)}, &out)
	if !errors.Is(err, errNotTaken) || status(err, io.Discard) != 1 {
		t.Fatalf("a webhook that fails: %v", err)
	}
	want := "delivered 3, failed 2, dropped 0\nlast delivery 2026-12-18 10:02:07 UTC\nlast failure  2026-12-18 10:03:07 UTC: it answered 404 Not Found\n" +
		"2 alerts not delivered and still held: baitwire webhook --resend sends them again\n"
	if out.String() != want {
		t.Errorf("said %q, want %q", out.String(), want)
	}
}

func TestWebhookTestsAndSendsAgain(t *testing.T) {
	f := &fakeAdmin{test: guard.TestResult{Delivered: true}, resent: guard.Resent{Queued: 2}}
	var out strings.Builder
	if err := run([]string{"webhook", "--test", "--resend", "--admin", f.start(t)}, &out); err != nil {
		t.Fatal(err)
	}
	if want := "the webhook took a test message: look for it where you read\nqueued 2 alerts again; baitwire webhook says how it went\n"; out.String() != want {
		t.Errorf("said %q, want %q", out.String(), want)
	}
	if strings.Join(f.asked, ", ") != "POST /webhook/test, POST /webhook/resend" {
		t.Errorf("asked %v", f.asked)
	}

	// A test that does not arrive sends nothing again: it would be lost again.
	f = &fakeAdmin{test: guard.TestResult{Error: "it answered 404 Not Found"}, resent: guard.Resent{Queued: 2}}
	out.Reset()
	err := run([]string{"webhook", "--test", "--resend", "--admin", f.start(t)}, &out)
	if !errors.Is(err, errNotTaken) || out.String() != "the webhook did not take a test message: it answered 404 Not Found\n" {
		t.Fatalf("%v, %q", err, out.String())
	}
	if strings.Join(f.asked, ", ") != "POST /webhook/test" {
		t.Errorf("asked %v", f.asked)
	}

	for _, c := range []struct {
		r    guard.Resent
		want string
	}{
		{guard.Resent{}, "serve holds no alert that was not delivered\n"},
		{guard.Resent{Queued: 1}, "queued 1 alert again; baitwire webhook says how it went\n"},
		{guard.Resent{Queued: 256, Held: 3}, "queued 256 alerts again, and 3 more wait for room: run it again in a while\n"},
	} {
		f = &fakeAdmin{resent: c.r}
		out.Reset()
		if err := run([]string{"webhook", "--resend", "--admin", f.start(t)}, &out); err != nil || out.String() != c.want {
			t.Errorf("%+v: %v, %q", c.r, err, out.String())
		}
	}
}

func TestWebhookSaysWhenServeHasNone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "serve runs without --webhook", http.StatusNotFound)
	}))
	defer srv.Close()
	for _, flag := range []string{"", "--test", "--resend"} {
		args := []string{"webhook", "--admin", strings.TrimPrefix(srv.URL, "http://")}
		if flag != "" {
			args = append(args, flag)
		}
		err := run(args, io.Discard)
		if err == nil || !strings.Contains(err.Error(), "answered 404: serve runs without --webhook") || status(err, io.Discard) != 2 {
			t.Errorf("%q: %v", flag, err)
		}
	}
	if err := run([]string{"webhook", "--admin", "127.0.0.1:1"}, io.Discard); err == nil || !strings.Contains(err.Error(), "no answer from serve's admin listener at 127.0.0.1:1") {
		t.Errorf("nothing listening: %v", err)
	}
}
