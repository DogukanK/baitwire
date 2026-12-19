package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// term is what init says and asks through. Whether to decorate is decided
// once, in newTerm: colour, the banner and the spinner go only to a terminal
// that takes them. Every fact is in the words; the decoration repeats a
// fact and never carries one, so a pipe, a log and a reader who sees no
// colour get the same account.
type term struct {
	w     io.Writer
	in    *bufio.Scanner
	fancy bool // w is a terminal: colour, the banner, a spinner, a pause between steps
	live  bool // the answers come from a keyboard, not a pipe
	eof   bool // the answers have run out: every question takes its default
}

func newTerm(in io.Reader, w io.Writer) *term {
	return &term{w: w, in: bufio.NewScanner(in), fancy: decorated(w), live: terminal(in)}
}

// terminal tells a terminal from a pipe, a file, a test's buffer and
// /dev/null, which is a character device as a terminal is.
func terminal(v any) bool {
	f, ok := v.(*os.File)
	if !ok {
		return false
	}
	fi, err := f.Stat()
	if err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		return false
	}
	null, err := os.Stat(os.DevNull)
	return err != nil || !os.SameFile(fi, null)
}

// decorated is the one place that decides between the dressed output and
// the plain one.
func decorated(w io.Writer) bool { return !plainAsked() && terminal(w) }

// plainAsked tells whether the environment asks for plain output: NO_COLOR,
// a CI run and a dumb or unnamed terminal each do.
func plainAsked() bool {
	t := os.Getenv("TERM")
	return os.Getenv("NO_COLOR") != "" || os.Getenv("CI") != "" || t == "" || t == "dumb"
}

const (
	bold   = "1"
	dim    = "2"
	red    = "31"
	green  = "32"
	yellow = "33"
	cyan   = "36"
)

// paint colours s on a terminal and returns it as it is elsewhere.
func (t *term) paint(code, s string) string {
	if !t.fancy {
		return s
	}
	return "\033[" + code + "m" + s + "\033[0m"
}

// legible is a string from a log, safe to show: a path, a method or a
// User-Agent is whatever the client sent, an escape sequence that redraws
// the operator's terminal or a line break that forges a line of the report
// among it. Every rune that does not print is written as its code.
func legible(s string) string {
	clean := true
	for _, r := range s {
		if r == utf8.RuneError || !unicode.IsPrint(r) {
			clean = false
			break
		}
	}
	if clean {
		return s
	}
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !unicode.IsPrint(r):
			fmt.Fprintf(&b, `\u%04x`, r)
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

// shade colours a level on a terminal. The word is the level either way.
func (t *term) shade(level string) string {
	return t.paint(map[string]string{"normal": green, "suspect": yellow, "confirmed": red}[level], level)
}

// arrow and dots are the two marks that have a plain spelling.
func (t *term) arrow() string {
	if t.fancy {
		return "→"
	}
	return "->"
}

func (t *term) dots() string {
	if t.fancy {
		return "…"
	}
	return "..."
}

func (t *term) say(format string, a ...any) { fmt.Fprintf(t.w, format+"\n", a...) }

// why is the sentence under a step's title: what happens next and why.
func (t *term) why(lines ...string) {
	for _, l := range lines {
		t.say("  %s", t.paint(dim, l))
	}
	t.say("")
}

// note and warn are an aside and something to act on. The word says which.
func (t *term) note(format string, a ...any) {
	t.say("  %s %s", t.paint(cyan, "note:"), fmt.Sprintf(format, a...))
}

func (t *term) warn(format string, a ...any) {
	t.say("  %s %s", t.paint(yellow, "!"), fmt.Sprintf(format, a...))
}

// done reports something finished. The tick is a terminal's; the sentence
// says it everywhere.
func (t *term) done(format string, a ...any) {
	mark := ""
	if t.fancy {
		mark = t.paint(green, "✓") + " "
	}
	t.say("  %s%s", mark, fmt.Sprintf(format, a...))
}

func (t *term) step(n int, title string) {
	t.say("")
	t.say("%s", t.paint(bold, fmt.Sprintf("[%d/%d] %s", n, steps, title)))
}

// banner is drawn once, on a terminal only: a wire with the bait on it.
func (t *term) banner() {
	if !t.fancy {
		t.say("baitwire init: put a trap proxy in front of your app.")
		t.say("Each question has a default in [brackets]; Enter takes it.")
		return
	}
	wire, tag := t.paint(dim, "━━━━━━━┯━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"), yellow
	t.say("")
	t.say("  %s", wire)
	v, _, _ := strings.Cut(version(), " ")
	if len(v) > 12 { // a build from a work tree names its commit and date: too long for a title
		v = ""
	}
	t.say("  %s      %s  %s", t.paint(dim, "       │"), t.paint(bold, "baitwire"), t.paint(dim, v))
	t.say("  %s    Fake secrets on a wire in front of your app.", t.paint(tag, "    ┌──┴───┐"))
	t.say("  %s    Whoever uses one is not a user.", t.paint(tag, "    │ .env │"))
	t.say("  %s", t.paint(tag, "    └──────┘"))
	t.say("")
	t.say("  %s", t.paint(dim, "Six short steps. Each question has a default in [brackets]; Enter takes it."))
}

// stopped is what line panics with when a keyboard's input ends: guide
// turns it into init's error.
type stopped struct{}

// line reads one answer. ok is false once the answers have run out, which
// an empty line is not. Answers from a pipe are written back, so the
// transcript reads as a terminal's does.
func (t *term) line(prompt string) (answer string, ok bool) {
	fmt.Fprintf(t.w, "%s %s ", t.paint(cyan, "?"), prompt)
	if t.eof || !t.in.Scan() {
		t.eof = true
		fmt.Fprintln(t.w)
		if t.live {
			panic(stopped{})
		}
		return "", false
	}
	answer = strings.TrimSpace(t.in.Text())
	if !t.live {
		fmt.Fprintln(t.w, answer)
	}
	return answer, true
}

// ask returns the answer, or def for an empty one and when none is left.
func (t *term) ask(prompt, def string) string {
	if def != "" {
		prompt += " [" + def + "]"
	}
	if a, _ := t.line(prompt + ":"); a != "" {
		return a
	}
	return def
}

// confirm asks a yes-or-no question. Anything but a yes or a no asks again.
func (t *term) confirm(prompt string, def bool) bool {
	hint := " [y/N]"
	if def {
		hint = " [Y/n]"
	}
	for {
		a, ok := t.line(prompt + hint + ":")
		switch strings.ToLower(a) {
		case "y", "yes":
			return true
		case "n", "no":
			return false
		case "":
			return def
		}
		if !ok {
			return def
		}
		t.warn("Please answer y or n.")
	}
}

// pick asks for one of a few words and takes the start of one for it.
func (t *term) pick(prompt, def string, words ...string) string {
	for {
		a := strings.ToLower(t.ask(prompt+" ("+strings.Join(words, "/")+")", def))
		for _, w := range words {
			if a != "" && strings.HasPrefix(w, a) {
				return w
			}
		}
		if t.eof {
			return def
		}
		t.warn("Please answer one of: %s.", strings.Join(words, ", "))
	}
}

// wait runs f and, on a terminal, shows that something is happening while
// it does. Elsewhere it says so once.
func (t *term) wait(what string, f func() error) error {
	if !t.fancy {
		t.say("  %s %s", what, t.dots())
		return f()
	}
	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		tick := time.NewTicker(80 * time.Millisecond)
		defer tick.Stop()
		for i := 0; ; i++ {
			fmt.Fprintf(t.w, "\r  %s %s %s", t.paint(cyan, string([]rune("⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏")[i%10])), what, t.dots())
			select {
			case <-stop:
				fmt.Fprint(t.w, "\r\033[K")
				return
			case <-tick.C:
			}
		}
	}()
	err := f()
	close(stop)
	<-stopped
	return err
}

// pause lets a line land before the next one, on a terminal only.
func (t *term) pause() {
	if t.fancy {
		time.Sleep(450 * time.Millisecond)
	}
}

// table writes rows of two columns, the first padded to its widest cell.
func (t *term) table(indent string, rows [][2]string) {
	wide := 0
	for _, r := range rows {
		wide = max(wide, len(r[0]))
	}
	for _, r := range rows {
		t.say("%s%s%s  %s", indent, t.paint(cyan, r[0]), strings.Repeat(" ", wide-len(r[0])), r[1])
	}
}
