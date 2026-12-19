package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// errNotTaken means the webhook did not take its last message, or the test
// one; what it answered is already printed.
var errNotTaken = errors.New("the webhook did not take the message")

// webhookCmd asks a running serve about its webhook, through the admin
// listener: how the deliveries went, a test message now, and the alerts
// that were not delivered once more.
func webhookCmd(args []string, stdout io.Writer) error {
	fs := flags("webhook")
	admin := fs.String("admin", "127.0.0.1:9091", "serve's admin listener, as its --admin names it: an address, or unix:PATH")
	test := fs.Bool("test", false, "send a test message now, and say whether the webhook took it")
	resend := fs.Bool("resend", false, "queue again the alerts that were not delivered and that serve still holds; with --test, only if the test message arrived")
	timeout := fs.Duration("timeout", 30*time.Second, "how long serve has to answer; a test message waits for the webhook, which has 5s, and a mail server 25s")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	a := adminAt(*admin, *timeout)
	if *test {
		var r guard.TestResult
		if _, err := a.ask(http.MethodPost, "/webhook/test", &r); err != nil {
			return err
		}
		if !r.Delivered {
			fmt.Fprintf(stdout, "the webhook did not take a test message: %s\n", legible(r.Error))
			return errNotTaken
		}
		fmt.Fprintln(stdout, "the webhook took a test message: look for it where you read")
	}
	if *resend {
		var r guard.Resent
		if _, err := a.ask(http.MethodPost, "/webhook/resend", &r); err != nil {
			return err
		}
		switch {
		case r.Queued == 0 && r.Held == 0:
			fmt.Fprintln(stdout, "serve holds no alert that was not delivered")
		case r.Held == 0:
			fmt.Fprintf(stdout, "queued %s again; baitwire webhook says how it went\n", count(r.Queued, "alert"))
		default:
			fmt.Fprintf(stdout, "queued %s again, and %d more wait for room: run it again in a while\n", count(r.Queued, "alert"), r.Held)
		}
	}
	if *test || *resend {
		return nil
	}
	var k guard.HookHealth
	if _, err := a.ask(http.MethodGet, "/webhook", &k); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "delivered %d, failed %d, dropped %d\n", k.Delivered, k.Failed, k.Dropped)
	if !k.LastDelivery.IsZero() {
		fmt.Fprintf(stdout, "last delivery %s\n", k.LastDelivery.Format("2006-01-02 15:04:05 UTC"))
	}
	if !k.LastFailure.IsZero() {
		fmt.Fprintf(stdout, "last failure  %s: %s\n", k.LastFailure.Format("2006-01-02 15:04:05 UTC"), legible(k.LastError))
	}
	if k.Held > 0 {
		fmt.Fprintf(stdout, "%s not delivered and still held: baitwire webhook --resend sends them again\n", count(k.Held, "alert"))
	}
	if k.Failing {
		return errNotTaken
	}
	return nil
}

// adminClient asks serve's admin listener.
type adminClient struct {
	addr   string // as --admin names it
	host   string // what the request names: the address, or localhost for a socket
	socket bool
	c      *http.Client
}

// adminAt is a client for the admin listener at addr: a loopback address,
// or unix:PATH for serve's socket file.
func adminAt(addr string, timeout time.Duration) adminClient {
	a := adminClient{addr: addr, host: addr, c: &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
	if path, ok := socketPath(addr); ok {
		a.host, a.socket = "localhost", true
		a.c.Transport = &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return new(net.Dialer).DialContext(ctx, "unix", path)
		}}
	}
	return a
}

// do sends one request. An error names the listener and why it did not
// answer.
func (a adminClient) do(method, path string) (*http.Response, error) {
	req, err := http.NewRequest(method, "http://"+a.host+path, nil)
	if err != nil {
		return nil, fmt.Errorf("--admin is an address such as 127.0.0.1:9091, or unix:PATH, got %q", a.addr)
	}
	res, err := a.c.Do(req)
	if err != nil {
		// Without the address, which the line names already.
		why := err.Error()
		if u, ok := errors.AsType[*url.Error](err); ok {
			why = u.Err.Error()
			if u.Timeout() {
				why = "it took longer than " + a.c.Timeout.String()
			} else if op, ok := errors.AsType[*net.OpError](err); ok && op.Err != nil {
				why = op.Err.Error()
				if a.socket && errors.Is(err, syscall.EACCES) {
					why += ": the socket is for serve's user and its group"
				}
			}
		}
		return nil, fmt.Errorf("no answer from serve's admin listener at %s: %s", a.addr, why)
	}
	return res, nil
}

// ask sends one request and reads the JSON of its answer into v. An answer
// that is no JSON is an error that quotes it: the listener's own refusals
// are a line of text.
func (a adminClient) ask(method, path string, v any) (status int, err error) {
	res, err := a.do(method, path)
	if err != nil {
		return 0, err
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if json.Unmarshal(body, v) != nil {
		said := string(body[:min(len(body), 200)])
		return res.StatusCode, fmt.Errorf("serve's admin listener at %s answered %d: %s", a.addr, res.StatusCode, legible(strings.TrimSpace(said)))
	}
	return res.StatusCode, nil
}
