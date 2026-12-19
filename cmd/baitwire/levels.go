package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// recall gives g the levels its alert log holds: those of the lines
// written since the given time, which is as far back as a level can date
// from. The log may be any size, so it is read from where those lines
// begin. It says how many lines named a client g does not know as one,
// and how many a newer baitwire wrote, which it does not read.
func recall(g *guard.Guard, file string, since time.Time) (unknown, newer int, err error) {
	f, err := os.Open(file)
	if err != nil {
		return 0, 0, err
	}
	defer f.Close()
	// A device that never ends would be read for ever, before serve listens.
	if info, err := f.Stat(); err != nil {
		return 0, 0, err
	} else if !info.Mode().IsRegular() {
		return 0, 0, fmt.Errorf("%s is not a file", file)
	}
	from, err := tailFrom(f, since.Add(-time.Minute)) // two lines written at once may be a moment out of order
	if err != nil {
		return 0, 0, err
	}
	if _, err := f.Seek(from, io.SeekStart); err != nil {
		return 0, 0, err
	}
	err = linesOf(f, func(line []byte) {
		// Only an alert holds a level: a request a newer baitwire wrote, in
		// a log that holds both, is no loss here.
		switch _, alert, above := aboveKnown(line); {
		case above && alert:
			newer++
		case !above && !g.Recall(line):
			unknown++
		}
	}, func() {})
	return unknown, newer, err
}

// tailStep is how far apart tailFrom looks into a log, tailLook how much
// it reads there to find a line, which is more than serve writes in one,
// and tailSure how many looks in a row must find an older line.
const (
	tailStep = 1 << 20
	tailLook = 256 << 10
	tailSure = 3
)

// tailFrom is where in an alert log to start reading for the lines
// written since a time: the start of a line that was written before it, or
// of the log. It steps back from the end and reads one line at each step,
// so a log of any size costs the same. One older line is not taken for the
// end of the wanted ones, since a clock that was behind for a while leaves
// a stretch of them among newer lines: three steps in a row must each find
// one. Where it finds no line it can read, it steps on; starting too early
// costs time and nothing else.
func tailFrom(f *os.File, since time.Time) (int64, error) {
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	buf := make([]byte, tailLook)
	var from int64 // the first older line of the row
	older := 0
	for at := info.Size() - tailStep; at > 0; at -= tailStep {
		n, err := f.ReadAt(buf, at)
		if err != nil && err != io.EOF {
			return 0, err
		}
		start := bytes.IndexByte(buf[:n], '\n') + 1 // at is in the middle of a line: the next one is whole
		if start == 0 {
			continue
		}
		end := bytes.IndexByte(buf[start:n], '\n')
		if end < 0 {
			continue
		}
		var line struct {
			TS time.Time `json:"ts"`
		}
		if json.Unmarshal(buf[start:start+end], &line) != nil || line.TS.IsZero() {
			continue
		}
		if !line.TS.Before(since) {
			older = 0
			continue
		}
		if older++; older == 1 {
			from = at + int64(start)
		}
		if older == tailSure {
			return from, nil
		}
	}
	return 0, nil
}

// endLastLine ends the last line of a log that a process killed in the
// middle of a write left without its end: the next line written would be
// joined to it, and neither read again.
func endLastLine(file string, log io.Writer) error {
	info, err := os.Stat(file)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return err // a pipe or a device has no last line to end, and is not opened to look
	}
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	var last [1]byte
	if _, err := f.ReadAt(last[:], info.Size()-1); err != nil {
		return err
	}
	if last[0] != '\n' {
		_, err = log.Write([]byte("\n"))
	}
	return err
}
