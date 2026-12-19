package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// allowFile is where allow and report look for the allow file when they
// are not told: in the current folder, as they look for the plan.
const allowFile = "baitwire-allow.txt"

// maxNote is how long a note in the allow file may be, in bytes.
const maxNote = 200

// allowCmd adds a client to the allow file, with a note, and has a running
// serve read the file again. Without --add it has serve read the file and
// lists what is then in force.
func allowCmd(args []string, stdout io.Writer) error {
	fs := flags("allow")
	file := fs.String("file", allowFile, "the allow file, as serve's --allow-file names it; - writes the new line to standard output instead, for a file kept elsewhere")
	add := fs.String("add", "", "the client to let through: an address or a CIDR range, as report names it")
	note := fs.String("note", "", "what that client is, for whoever reads the file next, as \"the uptime check\" (with --add)")
	admin := fs.String("admin", "127.0.0.1:9091", "serve's admin listener, as its --admin names it: an address, or unix:PATH, to have serve read the file again; empty to leave serve alone")
	if err := parse(fs, args); err != nil {
		return err
	}
	if *add == "" && *note != "" {
		return errors.New("--note says what a client is, so it needs --add ADDRESS")
	}
	var added netip.Prefix
	if *add != "" {
		p, err := guard.ParseClient(*add)
		if err != nil {
			return fmt.Errorf("--add: %w", err)
		}
		// A range is written as it is: 203.0.113.7/8 is sixteen million
		// addresses, and whoever typed it may have meant one.
		if given, err := netip.ParsePrefix(*add); err == nil && given.Addr().Unmap() != given.Masked().Addr().Unmap() {
			return fmt.Errorf("--add: %s is the range %s, %s: name the range so, or the address alone", *add, p, addresses(p))
		}
		if p.Bits() == 0 {
			return fmt.Errorf("--add: %s is every client; to serve without traps, run serve without --plan", p)
		}
		added = p
		line, err := allowLine(p, *note, time.Now())
		if err != nil {
			return err
		}
		if *file == "-" {
			fmt.Fprint(stdout, line)
			return nil
		}
		if err := addAllowed(*file, p, line, stdout); err != nil {
			return err
		}
	}
	if *file == "-" {
		return errors.New("--file - writes the line --add makes, so it needs --add")
	}
	if *admin == "" {
		if *add != "" {
			fmt.Fprintln(stdout, "serve reads the file when it starts, and when it is sent SIGHUP.")
			return nil
		}
		entries, err := guard.ReadAllowFile(*file)
		if err != nil {
			return err
		}
		listAllowed(stdout, *file, entries)
		return nil
	}
	a := adminAt(*admin, 10*time.Second)
	var s guard.AllowState
	status, err := a.ask(http.MethodPost, "/allow/reload", &s)
	switch {
	case status == http.StatusNotFound:
		return fmt.Errorf("the serve at %s runs without --allow-file, so it lets nobody through for this file: start it with --allow-file %s", *admin, *file)
	case err != nil && *add != "":
		return fmt.Errorf("%w\nThe file is written: serve reads it when it starts, and when it is sent SIGHUP", err)
	case err != nil:
		return err
	case s.Error != "":
		return fmt.Errorf("serve did not take the file, and its list is as before: %s", legible(s.Error))
	}
	// serve may read another file than the one just written: both can be
	// called baitwire-allow.txt, each in its own folder.
	if added.IsValid() && !slices.ContainsFunc(s.Entries, func(e guard.Allowed) bool {
		p, err := guard.ParseClient(e.Client) // as serve names it: the answer has no more
		return err == nil && p.Bits() <= added.Bits() && p.Contains(added.Addr())
	}) {
		return fmt.Errorf("the serve at %s reads the allow file %s, and %s is not in it: it is not let through. Name serve's file with --file", *admin, legible(s.File), *add)
	}
	listAllowed(stdout, s.File, s.Entries)
	if len(s.Flag) > 0 {
		fmt.Fprintf(stdout, "and from serve's --allow: %s\n", legible(strings.Join(s.Flag, ", ")))
	}
	if len(s.Released) > 0 {
		fmt.Fprintf(stdout, "released, since the list now covers %s: %s\n", them(len(s.Released)), legible(strings.Join(s.Released, ", ")))
	}
	return nil
}

func them(n int) string {
	if n == 1 {
		return "it"
	}
	return "them"
}

// addresses says how many addresses a range holds, roughly.
func addresses(p netip.Prefix) string {
	switch free := p.Addr().BitLen() - p.Bits(); {
	case free == 0:
		return "one address"
	case free < 63:
		return fmt.Sprintf("%d addresses", uint64(1)<<free)
	default:
		return fmt.Sprintf("2^%d addresses", free)
	}
}

// allowLine is the line of the allow file for a client: its name, the note
// and the day it was added, as the operator's calendar has it. A note is asked for, since the file outlasts
// whoever knew whose address this was.
func allowLine(p netip.Prefix, note string, now time.Time) (string, error) {
	note = strings.Join(strings.Fields(note), " ")
	switch {
	case note == "":
		return "", errors.New(`--add needs --note: say what the client is, as --note "the uptime check", for whoever reads the file next`)
	case len(note) > maxNote:
		return "", fmt.Errorf("--note is at most %d bytes, got %d", maxNote, len(note))
	case note != legible(note):
		return "", errors.New("--note has a character that does not print")
	}
	name := p.String()
	if p.IsSingleIP() {
		name = p.Addr().String()
	}
	return fmt.Sprintf("%s\t%s, added %s\n", name, note, now.Format("2006-01-02")), nil
}

// addAllowed appends a line to the allow file, which it makes if there is
// none. A file it cannot read whole is left as it is: serve would not take
// it either, and a line added to it would wait behind the mistake. A client
// the file already covers is not written twice.
func addAllowed(file string, p netip.Prefix, line string, stdout io.Writer) error {
	entries, err := guard.ReadAllowFile(file)
	if err != nil {
		return fmt.Errorf("%w\nNothing was added: correct that first", err)
	}
	for _, e := range entries {
		if e.Prefix.Bits() <= p.Bits() && e.Prefix.Contains(p.Addr()) {
			fmt.Fprintf(stdout, "%s already has it: %s\n", file, legible(strings.TrimSpace(e.Client+"  "+e.Note)))
			return nil
		}
	}
	f, err := os.OpenFile(file, os.O_RDWR|os.O_CREATE|os.O_APPEND, 0o644) // no secret: serve may run as another user
	if err != nil {
		return err
	}
	defer f.Close()
	if info, err := f.Stat(); err != nil {
		return err
	} else if size := info.Size(); size > 0 {
		var last [1]byte
		if _, err := f.ReadAt(last[:], size-1); err != nil {
			return err
		}
		if last[0] != '\n' { // an editor left the last line open
			line = "\n" + line
		}
	}
	if _, err := f.WriteString(line); err != nil {
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "added to %s: %s", file, strings.TrimPrefix(line, "\n"))
	return nil
}

func listAllowed(w io.Writer, file string, entries []guard.Allowed) {
	if len(entries) == 0 {
		fmt.Fprintf(w, "%s lets nobody through: it is empty, or not there\n", legible(file))
		return
	}
	fmt.Fprintf(w, "%s lets these through, with no traps and no alerts:\n", legible(file))
	width := 0
	for _, e := range entries {
		width = max(width, len(e.Client))
	}
	for _, e := range entries {
		fmt.Fprintf(w, "  %-*s  %s\n", width, e.Client, legible(e.Note))
	}
}
