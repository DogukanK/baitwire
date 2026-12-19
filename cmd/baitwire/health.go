package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// errUnwell means serve answered and named a problem; it is already printed.
var errUnwell = errors.New("serve reports a problem")

// healthCmd asks a running serve how it is, through its admin listener, and
// ends with a status a container's health check or a monitor can read: the
// image holds nothing but baitwire, so baitwire is also the one to ask.
func healthCmd(args []string, stdout io.Writer) error {
	fs := flags("health")
	admin := fs.String("admin", "127.0.0.1:9091", "serve's admin listener, as its --admin names it: an address, or unix:PATH")
	alive := fs.Bool("alive", false, "end with 0 whenever serve answers, also when it names a problem: for a check that restarts what fails it, since a restart mends neither the app nor the webhook")
	timeout := fs.Duration("timeout", 3*time.Second, "how long serve has to answer")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *timeout <= 0 {
		return errors.New("--timeout must be positive")
	}
	a := adminAt(*admin, *timeout)
	var h guard.Health
	code, err := a.ask(http.MethodGet, "/health", &h)
	if code == 0 && err != nil {
		return err
	}
	if err != nil || h.Status == "" || (code != http.StatusOK && code != http.StatusServiceUnavailable) {
		return fmt.Errorf("what answers at %s is not serve's admin listener, or one from before it had /health (it said %d %s)", *admin, code, http.StatusText(code))
	}
	fmt.Fprintln(stdout, healthLine(h))
	for _, p := range h.Problems {
		fmt.Fprintln(stdout, "  "+legible(p))
	}
	if !h.OK() && !*alive {
		return errUnwell
	}
	return nil
}

// healthLine is the health in one line: what is in order, and how long for.
func healthLine(h guard.Health) string {
	parts := []string{fmt.Sprintf("up %s", time.Duration(h.Uptime)*time.Second), count(int(h.Proxy.Requests), "request")}
	if h.App != nil && h.App.Reachable {
		parts = append(parts, "the app takes connections")
	}
	if k := h.Webhook; k != nil {
		switch {
		case k.Failing: // told below, as a problem
		case k.LastDelivery.IsZero():
			parts = append(parts, "nothing sent to the webhook yet")
		default:
			parts = append(parts, "the webhook last took a message at "+k.LastDelivery.Format("2006-01-02 15:04 UTC"))
		}
	}
	return h.Status + ": " + strings.Join(parts, ", ")
}
