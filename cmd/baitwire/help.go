package main

import (
	"flag"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// commands is every command in the order help tells them: what you run
// once, what stays running, and what you turn to when an alert comes.
var commands = []struct {
	name, group, does, example string
}{
	{"demo", "See it work", "baitwire on a sample app that is built in: an attack, the alerts and the report",
		"baitwire demo"},
	{"init", "Set up", "guided setup: asks what it needs, checks the traps and can show one fire",
		"baitwire init"},
	{"scan", "Set up", "propose a trap plan from your app's source",
		"baitwire scan --dir ~/src/myapp --public-url https://shop.example"},
	{"check", "Set up", "make sure no trap sits on a page your running app serves",
		"baitwire check --plan baitwire-plan.json --upstream http://127.0.0.1:3000"},
	{"rehearse", "Set up", "watch a trap fire on a throwaway copy, before anything is deployed",
		"baitwire rehearse --upstream http://127.0.0.1:3000"},
	{"serve", "Run", "the proxy in front of your app",
		"baitwire serve --listen 127.0.0.1:8080 --upstream http://127.0.0.1:3000 \\\n" +
			"    --plan baitwire-plan.json --secret-file baitwire-secret --alert-log alerts.jsonl"},
	{"health", "Run", "ask a running serve how it is: the proxy, the app behind it and the webhook",
		"baitwire health --admin 127.0.0.1:9091"},
	{"webhook", "Run", "ask a running serve about its webhook: send a test message, or the alerts it did not take again",
		"baitwire webhook --test"},
	{"allow", "Run", "let a client of your own through for good, with a note: a monitor, a scanner",
		"baitwire allow --add 203.0.113.7 --note \"the uptime check\""},
	{"clients", "Run", "list the clients above normal, why each is, and release one",
		"baitwire clients --release 203.0.113.24"},
	{"edge", "Run", "write the piece of nginx, Caddy, a Cloudflare Worker or a Next.js app that sends only the trap paths to serve",
		"baitwire edge --for nginx"},
	{"watch", "When an alert comes", "show alerts as they come",
		"baitwire watch --alert-log alerts.jsonl"},
	{"report", "When an alert comes", "tell what each alerted client did and what your app answered it",
		"baitwire report --client 203.0.113.24"},
}

const docsURL = "https://github.com/DogukanK/baitwire#documentation"

// docsPage is where a page of the docs is read: someone who installed the
// binary has no docs folder beside it.
func docsPage(name string) string {
	return "https://github.com/DogukanK/baitwire/blob/main/docs/" + name + ".md"
}

// overview is what baitwire says when asked for help or given nothing: the
// commands by what they are for, not their flags.
func overview() string {
	var b strings.Builder
	b.WriteString("baitwire leaves fake secrets where attack agents look, in front of your web app,\nand alerts when one comes back.\n")
	group := ""
	for _, c := range commands {
		if c.group != group {
			group = c.group
			fmt.Fprintf(&b, "\n%s\n", group)
		}
		fmt.Fprintf(&b, "  %-9s %s\n", c.name, c.does)
	}
	b.WriteString("\nOther\n")
	fmt.Fprintf(&b, "  %-9s %s\n", "version", "the version of this build")
	fmt.Fprintf(&b, "  %-9s %s\n", "help", "this text; baitwire help COMMAND lists a command's flags")
	b.WriteString("\nNew here? Run baitwire demo to see it work, then baitwire init in an empty folder.\nDocs: " + docsURL)
	return b.String()
}

// wantsHelp is a command asked for its flags: no mistake, and run answers
// it on stdout.
type wantsHelp struct{ fs *flag.FlagSet }

func (wantsHelp) Error() string { return flag.ErrHelp.Error() }
func (wantsHelp) Unwrap() error { return flag.ErrHelp }

// misused is a command line that cannot be run. status prints it and ends
// with 2.
type misused struct{ msg string }

func (m misused) Error() string { return m.msg }

// unknown says which command was meant, if one is a slip of the keys away.
func unknown(word string) error {
	names := []string{"version", "help"}
	for _, c := range commands {
		names = append(names, c.name)
	}
	msg := fmt.Sprintf("there is no command %q", legible(word))
	if n := nearest(word, names); n != "" {
		msg += fmt.Sprintf(". Did you mean %s?", n)
	}
	return misused{msg + "\nRun baitwire help for the commands."}
}

// synopsis is a command's part of the usage text.
func synopsis(cmd string) string {
	i := strings.Index(usage, "  baitwire "+cmd)
	if i < 0 {
		return ""
	}
	s := usage[i:]
	if j := strings.Index(s[1:], "\n  baitwire "); j >= 0 {
		s = s[:j+1]
	}
	return s
}

// commandHelp tells what a command is for, how it is called and what each
// flag does, with the flags in the order the usage line gives them and
// spelled as the docs spell them.
func commandHelp(w io.Writer, fs *flag.FlagSet) {
	name := fs.Name()
	line := synopsis(name)
	for _, c := range commands {
		if c.name == name {
			fmt.Fprintf(w, "baitwire %s: %s\n\n", name, c.does)
		}
	}
	fmt.Fprintf(w, "Usage:\n%s\n", line)
	var all []*flag.Flag
	fs.VisitAll(func(f *flag.Flag) { all = append(all, f) })
	at := func(f *flag.Flag) int {
		if i := strings.Index(line, "--"+f.Name); i >= 0 {
			return i
		}
		return len(line)
	}
	for i := 1; i < len(all); i++ { // few flags: an insertion sort keeps equal ones in name order
		for j := i; j > 0 && at(all[j]) < at(all[j-1]); j-- {
			all[j], all[j-1] = all[j-1], all[j]
		}
	}
	if name == "init" {
		fmt.Fprintf(w, "\nIt asks, one question at a time, and Enter takes the default in brackets.\nIn six steps it reads your app's source, writes the trap plan and the secret,\nchecks every trap against the running app, asks how serve should run, can show\na trap fire on a throwaway copy, and leaves baitwire-serve.sh. Run it in an\nempty folder, with your app running. It needs no flag: each one answers a\nquestion, which is then not asked. With no keyboard (a pipe, CI) every question\nthat is left takes its default.\n")
	}
	fmt.Fprintf(w, "\nFlags:\n")
	for _, f := range all {
		head := "  --" + f.Name
		if m := regexp.MustCompile(`--` + regexp.QuoteMeta(f.Name) + ` ([^\s\[\]]+)`).FindStringSubmatch(line); m != nil {
			head += " " + m[1]
		}
		text := f.Usage
		switch f.DefValue {
		case "", "0", "false", "0s":
		default:
			text += fmt.Sprintf(" (default %s)", f.DefValue)
		}
		fmt.Fprintln(w, head)
		for _, l := range wrap(text, 70) {
			fmt.Fprintf(w, "        %s\n", l)
		}
	}
	for _, c := range commands {
		if c.name == name {
			fmt.Fprintf(w, "\nExample:\n  %s\n", c.example)
		}
	}
	fmt.Fprintf(w, "\nDocs: %s\n", docsURL)
}

// wrap breaks text at spaces into lines of at most width characters; a
// word longer than that keeps a line to itself.
func wrap(text string, width int) []string {
	var lines []string
	line := ""
	for _, word := range strings.Fields(text) {
		if line != "" && len(line)+1+len(word) > width {
			lines = append(lines, line)
			line = ""
		}
		if line != "" {
			line += " "
		}
		line += word
	}
	if line != "" {
		lines = append(lines, line)
	}
	return lines
}

// flagError puts what the flag package said in the words of the docs: two
// dashes, the command it was for, a flag that is a slip away, and where the
// flags are listed. It says it once and prints no list over it.
func flagError(fs *flag.FlagSet, err error) error {
	msg := err.Error()
	if name, ok := strings.CutPrefix(msg, "flag provided but not defined: -"); ok {
		name = strings.TrimLeft(name, "-")
		msg = fmt.Sprintf("%s has no flag --%s", fs.Name(), legible(name))
		var names []string
		fs.VisitAll(func(f *flag.Flag) { names = append(names, f.Name) })
		if n := nearest(name, names); n != "" {
			msg += fmt.Sprintf(". Did you mean --%s?", n)
		}
	} else {
		msg = strings.Replace(msg, "flag needs an argument: -", "flag needs a value: --", 1)
		msg = strings.Replace(msg, " for flag -", " for flag --", 1)
		if i := strings.Index(msg, " for -"); i >= 0 && strings.HasPrefix(msg, "invalid boolean value ") {
			msg = msg[:i] + " for flag --" + msg[i+len(" for -"):]
		}
		msg = fs.Name() + ": " + msg
	}
	return misused{fmt.Sprintf("%s\nRun baitwire help %s for its flags.", msg, fs.Name())}
}

// nearest is the one name within a slip of the keys of word: at most two
// edits for a word of five letters or more, one for a shorter word. With
// two equally near it names neither.
func nearest(word string, names []string) string {
	best, at, tied := "", 3, false
	for _, n := range names {
		d := edits(word, n)
		switch {
		case d < at:
			best, at, tied = n, d, false
		case d == at:
			tied = true
		}
	}
	if tied || at > 2 || (at == 2 && len(word) < 5) || at >= len(word) {
		return ""
	}
	return best
}

// edits counts the letters to add, drop, change or swap with a neighbour
// to turn a into b.
func edits(a, b string) int {
	if len(a) > 64 || len(b) > 64 { // nothing this long is a slip
		return 64
	}
	prev2, prev, cur := []int(nil), make([]int, len(b)+1), make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && a[i-1] == b[j-2] && a[i-2] == b[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
		}
		if prev2 == nil {
			prev2 = make([]int, len(b)+1)
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(b)]
}

// helpFor answers baitwire help COMMAND: the same as COMMAND --help.
func helpFor(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		fmt.Fprintln(stdout, overview())
		return nil
	}
	for _, c := range commands {
		if c.name == args[0] {
			return dispatch([]string{c.name, "--help"}, stdout)
		}
	}
	if args[0] == "version" || args[0] == "help" {
		fmt.Fprintln(stdout, overview())
		return nil
	}
	return unknown(args[0])
}
