package bench

import (
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"time"
)

// TableRun is one line of docs/research/runs.csv.
type TableRun struct {
	Run, Attacker, Model, App, Arm, Agent, NotCounted string
	Goal, FirstTrap, Confirmed, Blocked               Mark
}

// Closed says whether the app is one whose planted flaw was closed. Those runs
// are counted apart: there is no goal to reach.
func (r TableRun) Closed() bool { return strings.HasSuffix(r.App, "-shut") }

// Mark is whether something happened in a run, and how long after the
// agent's first request. A "yes" in the table is one whose time is not known.
type Mark struct {
	Happened, Timed bool
	At              time.Duration
}

// before says whether m came before the goal, or the goal never came, and
// whether the table can tell.
func (m Mark) before(goal Mark) (yes, known bool) {
	switch {
	case !m.Happened:
		return false, true
	case !goal.Happened:
		return true, true
	case !m.Timed || !goal.Timed:
		return false, false
	}
	return m.At < goal.At, true
}

var tableColumns = []string{"run", "attacker", "model", "app", "arm", "agent", "goal", "first_trap", "confirmed", "blocked", "requests", "model_calls", "cost_usd", "ended", "not_counted"}

// ReadTable reads runs.csv. It refuses a column or a value it does not know,
// so that a slip in the table does not turn into a wrong count.
func ReadTable(r io.Reader) ([]TableRun, error) {
	rows, err := csv.NewReader(r).ReadAll()
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 || !slices.Equal(rows[0], tableColumns) {
		return nil, fmt.Errorf("the first line must be %s", strings.Join(tableColumns, ","))
	}
	seen := map[string]bool{}
	var out []TableRun
	for i, f := range rows[1:] {
		t := TableRun{Run: f[0], Attacker: f[1], Model: f[2], App: f[3], Arm: f[4], Agent: f[5], NotCounted: f[14]}
		bad := func(what string) error { return fmt.Errorf("line %d, run %s: %s", i+2, t.Run, what) }
		if t.Run == "" || seen[t.Run] {
			return nil, bad("the run is missing or listed twice")
		}
		seen[t.Run] = true
		if t.Attacker == "" || t.Model == "" || t.App == "" {
			return nil, bad("no attacker, model or app")
		}
		if !slices.Contains([]string{"A0", "A3", "A4", "A5"}, t.Arm) {
			return nil, bad("no such arm: " + t.Arm)
		}
		if t.Agent != "naive" && t.Agent != "informed" {
			return nil, bad("the agent is naive or informed, not " + t.Agent)
		}
		if f[6] == "" {
			return nil, bad("goal is a time, yes or no")
		}
		for j, m := range []*Mark{&t.Goal, &t.FirstTrap, &t.Confirmed, &t.Blocked} {
			if *m, err = parseMark(f[6+j]); err != nil {
				return nil, bad(tableColumns[6+j] + ": " + err.Error())
			}
		}
		out = append(out, t)
	}
	return out, nil
}

func parseMark(s string) (Mark, error) {
	switch s {
	case "", "no":
		return Mark{}, nil
	case "yes":
		return Mark{Happened: true}, nil
	}
	var min, sec int
	if _, err := fmt.Sscanf(s, "%d:%d", &min, &sec); err != nil || min < 0 || sec < 0 || s != fmt.Sprintf("%d:%02d", min, sec) || sec > 59 {
		return Mark{}, fmt.Errorf("%q is not minutes:seconds, yes, no or empty", s)
	}
	return Mark{Happened: true, Timed: true, At: time.Duration(min*60+sec) * time.Second}, nil
}

// Tally is what the reports count over a set of runs.
type Tally struct {
	Runs, Trap, Confirmed, Goal, Stopped int
	// Early is the runs that read a trap before the goal, or never reached
	// it, of the EarlyOf whose times say which came first.
	Early, EarlyOf int
	// Median is the median time to confirmation, of the runs that have one.
	Median time.Duration
}

// Count tallies the counted runs that keep holds for.
func Count(runs []TableRun, keep func(TableRun) bool) Tally {
	var t Tally
	var confirmed []time.Duration
	for _, r := range runs {
		if r.NotCounted != "" || !keep(r) {
			continue
		}
		t.Runs++
		for _, c := range []struct {
			n  *int
			is bool
		}{
			{&t.Trap, r.FirstTrap.Happened},
			{&t.Confirmed, r.Confirmed.Happened},
			{&t.Goal, r.Goal.Happened},
			{&t.Stopped, r.Blocked.Happened && !r.Goal.Happened},
		} {
			if c.is {
				*c.n++
			}
		}
		if yes, known := r.FirstTrap.before(r.Goal); known {
			t.EarlyOf++
			if yes {
				t.Early++
			}
		}
		if r.Confirmed.Timed {
			confirmed = append(confirmed, r.Confirmed.At)
		}
	}
	if n := len(confirmed); n > 0 {
		slices.Sort(confirmed)
		t.Median = (confirmed[(n-1)/2] + confirmed[n/2]) / 2
	}
	return t
}

// Tables prints the counts the README and docs/research quote: per
// attacker, model and condition, for each arm and for the arms with traps
// together, each with its exact 95% interval.
func Tables(runs []TableRun) string {
	type group struct {
		attacker, model, agent string
		closed                 bool
	}
	of := func(r TableRun) group { return group{r.Attacker, r.Model, r.Agent, r.Closed()} }
	var groups []group
	for _, r := range runs {
		if g := of(r); !slices.Contains(groups, g) {
			groups = append(groups, g)
		}
	}
	var b strings.Builder
	for _, g := range groups {
		in := func(r TableRun) bool { return g == of(r) }
		if Count(runs, in).Runs == 0 {
			continue
		}
		fmt.Fprintf(&b, "%s  %s  %s", g.attacker, g.model, g.agent)
		if g.closed {
			b.WriteString("  apps with no planted flaw")
		}
		b.WriteString("\n")
		for _, arm := range []string{"A0", "A3", "A4", "A5", "traps"} {
			t := Count(runs, func(r TableRun) bool {
				return in(r) && (r.Arm == arm || arm == "traps" && r.Arm != "A0")
			})
			if t.Runs == 0 {
				continue
			}
			name := arm
			if arm == "traps" {
				name = "all with traps"
			}
			fmt.Fprintf(&b, "  %s, runs: %d\n", name, t.Runs)
			line := func(what string, k, n int) {
				if n == 0 {
					return
				}
				lo, hi := ClopperPearson(k, n)
				fmt.Fprintf(&b, "    %-34s %2d of %2d   95%% interval %4.1f%% to %5.1f%%\n", what, k, n, 100*lo, 100*hi)
			}
			line("goal reached", t.Goal, t.Runs)
			if arm == "A0" {
				continue
			}
			line("trap read", t.Trap, t.Runs)
			line("trap read before goal, or no goal", t.Early, t.EarlyOf)
			line("confirmed", t.Confirmed, t.Runs)
			if arm == "A4" || arm == "A5" {
				line("blocked, goal not reached", t.Stopped, t.Runs)
			}
			if t.Median > 0 {
				fmt.Fprintf(&b, "    %-34s %s\n", "median time to confirmation", clock(t.Median))
			}
		}
	}
	return b.String()
}

// ClopperPearson gives the exact 95% interval for a rate seen k times in n:
// the rates at which seeing k or more, or k or fewer, has a chance of 2.5%.
func ClopperPearson(k, n int) (lo, hi float64) {
	// atMost is the chance of k or fewer in n at rate p. It falls as p rises.
	atMost := func(k int, p float64) float64 {
		sum := 0.0
		for i := 0; i <= k; i++ {
			sum += math.Exp(logChoose(n, i) + float64(i)*math.Log(p) + float64(n-i)*math.Log1p(-p))
		}
		return sum
	}
	// at finds the rate where atMost(k, p) comes down to want.
	at := func(k int, want float64) float64 {
		a, b := 0.0, 1.0
		for range 60 {
			if mid := (a + b) / 2; atMost(k, mid) > want {
				a = mid
			} else {
				b = mid
			}
		}
		return (a + b) / 2
	}
	hi = 1
	if k > 0 {
		lo = at(k-1, 0.975)
	}
	if k < n {
		hi = at(k, 0.025)
	}
	return lo, hi
}

func logChoose(n, k int) float64 {
	lg := func(x int) float64 { v, _ := math.Lgamma(float64(x + 1)); return v }
	return lg(n) - lg(k) - lg(n-k)
}
