package guard

import (
	"fmt"
	"net/http"
	"slices"
)

// Took is what the app made of a request that is no read, told by its
// answer alone. baitwire sees the status, not what the app did: a 2xx to a
// POST says the app accepted it, not that anything changed, and what did
// change is in the app's own audit log.
type Took int

const (
	// TookNothing is a read, a refusal (4xx, 5xx) or no answer at all.
	TookNothing Took = iota
	// TookWrite is a write the app accepted: a 2xx, a 202 among them.
	TookWrite
	// TookRedirect is a write the app answered with a redirect. A saved
	// form answers so, and so does a login page that turned the request
	// away, so it is counted apart from the writes the app accepted.
	TookRedirect
)

// reads are the methods that ask for nothing to change. Any other counts
// as a write, also one the app made up: what the app accepted is what
// matters, not what the method is called.
var reads = []string{"GET", "HEAD", "OPTIONS", "TRACE"}

// Wrote classes the app's answer to a request: the one rule for what serve
// counts on the line that confirms a client and for what report lists.
func Wrote(method string, status int) Took {
	switch {
	case slices.Contains(reads, method):
		return TookNothing
	case status >= 200 && status < 300:
		return TookWrite
	case status >= 300 && status < 400 && status != http.StatusNotModified: // a 304 sends the client nowhere
		return TookRedirect
	}
	return TookNothing
}

// Reach says how far a client got between its first alert and the line that
// confirmed it, from that line's counts: what a message and watch both say.
// It is empty on any other line.
func (e Event) Reach() string {
	if e.Since.IsZero() {
		return ""
	}
	if e.Copied > 0 { // with a tap: more than that, and still not the app's answers
		s := fmt.Sprintf("baitwire saw copies of %d of its requests for the app", e.Copied)
		if e.Copied == 1 {
			s = "baitwire saw a copy of 1 of its requests for the app"
		}
		return s + ", and not what the app answered: that is in the log of the edge in front"
	}
	if e.Sensor { // its counts are of the few requests that came through it
		return "baitwire saw only its requests for the trap paths, as a sensor does: what it asked of the app is in the log of the edge in front"
	}
	writes := func(n int) string {
		if n == 1 {
			return "1 of them a write request"
		}
		return fmt.Sprintf("%d of them write requests", n)
	}
	s := fmt.Sprintf("the app answered %d of its requests", e.Served)
	// Told apart: a redirect is what a saved form gets, and what a login
	// page gives a request it turned away.
	switch {
	case e.Writes > 0 && e.Redirected > 0:
		s += fmt.Sprintf(", %s it accepted and %d more it answered with a redirect", writes(e.Writes), e.Redirected)
	case e.Writes > 0:
		s += fmt.Sprintf(", %s it accepted", writes(e.Writes))
	case e.Redirected > 0:
		s += fmt.Sprintf(", %s it answered with a redirect", writes(e.Redirected))
	}
	return s
}
