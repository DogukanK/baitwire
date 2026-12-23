package main

import (
	"fmt"
	"slices"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// A client reads a trap on a schedule when it asked for the same one at
// least minSteady times, over at least minSteadySpan, at a pace that
// holds and is no faster than minPace: a check that runs every five
// minutes, a scan every night. A scanner's burst, or an agent that goes
// back to a file, does not: see steady.
const (
	minSteady     = 5
	minSteadySpan = 5 * time.Minute
	minPace       = 10 * time.Second
	maxBeats      = 3 // a gap of up to this many beats is beats that were missed
)

// pace is how a client came back to one trap.
type pace struct {
	path   string
	every  time.Duration
	reads  int
	last   time.Time
	others int // other traps it read
}

// steady reports whether a client's alerts are trap reads on a schedule
// and nothing else: every alert a read of an open trap, never a secret
// sent back, and one trap read at a steady pace. It tells the trap read
// most often so.
//
// The pace is the middle one of the gaps between its reads. It holds when
// nine gaps in ten are that long, to a tenth, or a whole two or three of
// it, as when a beat was missed; and when the reads at that pace fill two
// thirds of the time from the first to the last. Without the last rule a
// burst and one read an hour later would be a schedule, and without the
// floor of minPace any burst would: to a tenth of a second, every gap is
// some number of beats.
//
// It is a hint about whose the client may be, and no more: a pace is the
// client's to choose. The report says so where it names one.
func steady(events []guard.Event, locked map[string]bool) (pace, bool) {
	type read struct {
		at    time.Time
		reads int // this line's and those left out before it
	}
	by := map[string][]read{}
	paths := map[string]string{}
	for _, e := range events {
		if e.Signal == guard.SignalTrail && !locked[e.Decoy] { // of a trap read before it: a check of two traps is a check
			continue
		}
		if e.Signal != "trap_hit" || e.Decoy == "" || locked[e.Decoy] {
			return pace{}, false
		}
		by[e.Decoy] = append(by[e.Decoy], read{e.TS, 1 + min(max(e.Skipped, 0), 1<<30)})
		paths[e.Decoy] = e.Path
	}
	var best pace
	for trap, rs := range by {
		if len(rs) < 2 {
			continue
		}
		took := rs[len(rs)-1].at.Sub(rs[0].at)
		if took < minSteadySpan {
			continue
		}
		// A line stands for the reads left out before it, which came at
		// the pace that the time since the line before, shared out, gives.
		n := rs[0].reads
		var gaps []time.Duration
		for i := 1; i < len(rs); i++ {
			if gap := rs[i].at.Sub(rs[i-1].at) / time.Duration(rs[i].reads); gap > 0 {
				gaps = append(gaps, gap)
			}
			n += rs[i].reads
		}
		if n < minSteady || len(gaps) < minSteady-1 {
			continue
		}
		sorted := slices.Clone(gaps)
		slices.Sort(sorted)
		every := sorted[len(sorted)/2]
		if every < minPace || float64(n-1)*float64(every) < float64(took)*2/3 { // too fast, or the reads at this pace do not fill the time
			continue
		}
		slack, off := every/10, 0
		for _, gap := range gaps {
			beats := (gap + every/2) / every
			if d := gap - beats*every; beats < 1 || beats > maxBeats || d > slack || d < -slack {
				off++
			}
		}
		if off*10 > len(gaps) {
			continue
		}
		if n > best.reads || n == best.reads && paths[trap] < best.path {
			best = pace{path: paths[trap], every: every, reads: n, last: rs[len(rs)-1].at}
		}
	}
	best.others = len(by) - 1
	return best, best.reads > 0
}

// about is a pace as someone would say it: every 30 s, every 5 min, every 24 h.
func about(d time.Duration) string {
	switch {
	case d < 2*time.Minute:
		return fmt.Sprintf("%d s", max(int(d.Round(time.Second).Seconds()), 1))
	case d < 2*time.Hour:
		return fmt.Sprintf("%d min", int(d.Round(time.Minute).Minutes()))
	}
	return fmt.Sprintf("%d h", int(d.Round(time.Hour).Hours()))
}
