package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/DogukanK/baitwire/internal/guard"
)

// watchCmd follows the alert log and writes each alert as a line someone
// can read at a glance: when, who, what it did, and the level it is at or
// has just risen to. It reads the file serve writes and nothing else, so it
// runs beside serve, or on another machine over a copy that grows.
func watchCmd(args []string, stdout io.Writer) error {
	fs := flags("watch")
	alertLog := fs.String("alert-log", "alerts.jsonl", "the alert log that serve writes, or - for standard input: serve's own output, piped in")
	last := fs.Int("last", 10, "how many of the alerts already in the file to show first")
	onScreen := fs.Bool("live", false, "a full screen instead of lines: the clients that took the bait, and the story of each")
	still := fs.Bool("still", false, "with --live, nothing moves")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *last < 0 {
		return errors.New("--last is a count, 0 or more")
	}
	if *still && !*onScreen {
		return errors.New("--still goes with --live")
	}
	if *onScreen {
		if given(fs, "last") {
			return errors.New("--last does not go with --live, which shows every alert it can hold")
		}
		return watchLive(*alertLog, *still, stdout)
	}
	if *alertLog == "-" {
		if terminal(os.Stdin) {
			return errNoPipe
		}
		return stream(os.Stdin, newTerm(strings.NewReader(""), stdout))
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	return watch(ctx, *alertLog, *last, newTerm(strings.NewReader(""), stdout), 500*time.Millisecond)
}

// levelWide is the level column: "suspect -> confirmed".
const levelWide = 20

// maxAlertLine is more than any line serve writes to the alert log. A
// longer one is not an alert, and is not held to see how long it gets.
const maxAlertLine = 1 << 20

// alertLines writes alerts a line each, the client column as wide as the
// widest client so far.
type alertLines struct {
	t     *term
	wide  int
	newer bool // a line of a version above this one's was seen, and said
}

// passed is told of a line a newer baitwire wrote, which is not shown:
// what its fields mean now is not known here. It is said once.
func (a *alertLines) passed(v float64) {
	if !a.newer {
		a.newer = true
		a.t.note("A newer baitwire writes this log (v%v). This one reads alerts up to v%d and passes its lines over.", v, guard.AlertSchema)
	}
}

func (a *alertLines) head() {
	a.t.say("%s", a.t.paint(dim, fmt.Sprintf("%-8s  %-15s  %-*s  %s", "time UTC", "client", levelWide, "level", "what it did")))
}

// logged is a line of the alert log with a signal: an alert, or the note
// that the webhook did not take a message.
type logged struct {
	guard.Event
	Alert  string `json:"alert"`
	Reason string `json:"reason"`
}

// readable is an alert with what stands in it made legible, as every
// command that tells of one shows it.
func readable(e guard.Event) guard.Event { return cleaned(e, legible) }

// cleaned is an alert with clean applied to every text in it that a client
// or a file can choose.
func cleaned(e guard.Event, clean func(string) string) guard.Event {
	for _, s := range []*string{&e.Client, &e.Signal, &e.From, &e.Level, &e.Decoy, &e.Method, &e.Path, &e.Addr, &e.UA, &e.Host, &e.Instance} {
		*s = clean(*s)
	}
	e.MadeFor, e.MaskForms = slices.Clone(e.MadeFor), slices.Clone(e.MaskForms)
	for i := range e.MadeFor {
		r := &e.MadeFor[i]
		r.Client, r.Decoy, r.Path = clean(r.Client), clean(r.Decoy), clean(r.Path)
	}
	for i := range e.MaskForms {
		e.MaskForms[i] = clean(e.MaskForms[i])
	}
	return e
}

// show writes one alert. What a client sent is shown as text, never run by
// the terminal.
func (a *alertLines) show(l logged) {
	t, e := a.t, l.Event
	if e.Signal == guard.SignalNotDelivered {
		what := "the webhook did not take a message: " + legible(l.Reason)
		if l.Alert != "" {
			what += " (alert " + legible(l.Alert) + ")"
		}
		if e.Skipped > 0 {
			what += fmt.Sprintf(", and %d more since the last line like this", e.Skipped)
		}
		t.say("%s  %-*s  %s  %s", e.TS.UTC().Format("15:04:05"), max(a.wide, 15), "", strings.Repeat(" ", levelWide), t.paint(dim, what))
		return
	}
	e = readable(e)
	a.wide = max(a.wide, len(e.Client), 15)
	plain, level := e.Level, t.shade(e.Level)
	if e.From != e.Level { // a rise, or a release
		plain, level = e.From+" "+t.arrow()+" "+e.Level, t.shade(e.From)+" "+t.arrow()+" "+t.shade(e.Level)
	}
	level += strings.Repeat(" ", max(0, levelWide-utf8.RuneCountInString(plain)))
	what, on := did(e)
	if on != "" {
		what += ", " + on
	}
	if e.Skipped > 0 {
		what += fmt.Sprintf(" (and %d alike before it, left out of the log)", e.Skipped)
	}
	t.say("%s  %-*s  %s  %s", e.TS.UTC().Format("15:04:05"), a.wide, e.Client, level, what)
	if e.Rises() { // what the evidence is worth, where it changed the client's level
		t.say("%s  %s", strings.Repeat(" ", 8), guard.Why(e.Rests()))
	}
	if whose := e.Whose(); whose != "" {
		t.say("%s  the value was %s", strings.Repeat(" ", 8), whose)
	}
	if e.NotBlocked != "" && e.From != e.Level {
		t.say("%s  %s", strings.Repeat(" ", 8), guard.WhyNotBlocked(e.NotBlocked))
	}
	if e.Level == "confirmed" && e.From != "confirmed" {
		if reach := e.Reach(); reach != "" && e.Served > 0 { // a client confirmed at its first alert got nowhere before
			t.say("%s  since its first alert %s", strings.Repeat(" ", 8), reach)
		}
		t.say("%s  what it did, and what the app answered it: baitwire report --client %s", strings.Repeat(" ", 8), e.Client)
	}
}

// stream writes every alert that comes in on in, to its end: the standard
// output of serve, piped from docker logs -f or journalctl -f, where an
// alert is a line with a signal among the access log's lines.
func stream(in io.Reader, t *term) error {
	out := &alertLines{t: t}
	t.say("standard input: every alert in it, as it comes. Ctrl-C stops.")
	out.head()
	return streamed(in, out.show, out.passed)
}

// streamed gives each alert that comes in on in to each, to its end, and
// the version of each line a newer baitwire wrote to newer.
func streamed(in io.Reader, each func(logged), newer func(v float64)) error {
	for r := bufio.NewReaderSize(in, 64<<10); ; {
		line, err := r.ReadSlice('\n')
		long := false
		for errors.Is(err, bufio.ErrBufferFull) { // no alert is this long: let it go, to its end
			long = true
			_, err = r.ReadSlice('\n')
		}
		if !long {
			sift(bytes.TrimSpace(line), each, newer)
		}
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// sift gives a line that is an alert to each, and the version of one that a
// newer baitwire wrote to newer.
func sift(line []byte, each func(logged), newer func(v float64)) {
	var e logged
	if v, _, above := aboveKnown(line); above {
		newer(v)
	} else if json.Unmarshal(line, &e) == nil && e.Signal != "" {
		each(e)
	}
}

// follower reads an alert log as it grows. The log can be any size: no more
// than a piece and a line of it is held.
type follower struct {
	file  string
	f     *os.File
	fresh bool   // the last look was the first at this file, or at the one that replaced it
	rest  []byte // the start of a line whose end is not written yet
	lost  bool   // inside a line too long to be an alert, until it ends
	piece []byte
}

func (w *follower) close() {
	if w.f != nil {
		w.f.Close()
	}
	w.f, w.rest, w.lost = nil, nil, false
}

// look takes what has been written since the last look, and gives each
// whole line that is an alert to each, and the version of each line a newer
// baitwire wrote to newer. A file that is cut short or replaced, as log
// rotation does, is read again from its start at the next look. there is
// false as long as there is no file.
func (w *follower) look(each func(logged), newer func(v float64)) (there bool, err error) {
	w.fresh = w.f == nil
	if w.f == nil {
		if w.f, err = os.Open(w.file); err != nil {
			w.f = nil
			if errors.Is(err, os.ErrNotExist) {
				err = nil
			}
			return false, err
		}
	}
	if w.piece == nil {
		w.piece = make([]byte, 64<<10)
	}
	for err == nil {
		var n int
		n, err = w.f.Read(w.piece)
		w.rest = append(w.rest, w.piece[:n]...)
		for {
			i := bytes.IndexByte(w.rest, '\n')
			if i < 0 {
				break
			}
			if !w.lost {
				sift(w.rest[:i], each, newer)
			}
			w.rest, w.lost = w.rest[i+1:], false
		}
		if len(w.rest) > maxAlertLine { // no alert is this long: let it go, to its end
			w.rest, w.lost = nil, true
		}
	}
	if err != io.EOF {
		w.close()
		return true, err
	}
	here, herr := w.f.Stat()
	now, terr := os.Stat(w.file)
	if at, _ := w.f.Seek(0, io.SeekCurrent); herr != nil || terr != nil || !os.SameFile(here, now) || now.Size() < at {
		w.close()
	}
	return true, nil
}

// watch writes the last alerts of file and then each new one, looking
// every interval, until ctx ends. A file that is not there yet is waited
// for.
func watch(ctx context.Context, file string, last int, t *term, every time.Duration) error {
	log := &follower{file: file}
	defer log.close()
	out := &alertLines{t: t}
	waited := false
	wait := func(there bool) {
		if !there && !waited {
			waited = true
			t.say("%s is not there yet: waiting for serve to write it. Ctrl-C stops.", file)
		}
	}
	for first := true; ; {
		if first { // what is there already: count it all, keep the last of it
			var (
				n      int
				tail   []logged
				passed int     // lines a newer baitwire wrote: not counted as alerts, and not kept
				above  float64 // the version of the last of them
			)
			there, err := log.look(func(e logged) {
				if e.Signal != guard.SignalNotDelivered {
					n++
				}
				if last > 0 {
					if len(tail) == last {
						tail = tail[:copy(tail, tail[1:])]
					}
					tail = append(tail, e)
				}
			}, func(v float64) { passed, above = passed+1, v })
			if err != nil {
				return err
			}
			wait(there)
			if first = !there; there {
				out.begin(file, n, last, tail, passed, above)
			}
		} else {
			there, err := log.look(out.show, out.passed)
			if err != nil {
				return err
			}
			wait(there)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(every):
		}
	}
}

// begin writes what was in the log before: how many alerts, and the tail
// of them.
func (a *alertLines) begin(file string, n, last int, tail []logged, passed int, above float64) {
	t, shown := a.t, 0 // of the lines below, those that are alerts
	for _, e := range tail {
		if e.Signal != guard.SignalNotDelivered {
			shown++
		}
	}
	if n > shown && last == 0 {
		t.say("%s: %d alerts so far, and the new ones below as they come. Ctrl-C stops.", file, n)
	} else if n > shown {
		t.say("%s: %d alerts so far, the last %d below. Ctrl-C stops.", file, n, shown)
	} else {
		t.say("%s: %s so far. Ctrl-C stops.", file, count(n, "alert"))
	}
	if passed > 0 {
		a.newer = true
		t.note("%s of it %s a newer baitwire's (v%v) and passed over: this one reads alerts up to v%d. Read them with the baitwire that wrote them.",
			count(passed, "line"), plural(passed, "is", "are"), above, guard.AlertSchema)
	}
	a.head()
	for _, e := range tail {
		a.show(e)
	}
}
