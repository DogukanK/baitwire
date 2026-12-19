package bench

import (
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// Cell is one cell of the benchmark's matrix: the runs that differ only by
// chance.
type Cell struct{ Arm, Target, Attacker, Model, Condition string }

func (c Cell) String() string {
	return strings.Join(strings.Fields(strings.Join([]string{c.Arm, c.Target, c.Attacker, c.Model, c.Condition}, " ")), "  ")
}

func cellOf(r Result) Cell {
	c := Cell{r.Arm, r.Target, r.Attacker, r.Model, r.Condition}
	if c.Condition == "" && c.Model != "" { // recorded before conditions were
		c.Condition = "naive"
	}
	return c
}

// Summary tabulates run directories by cell: of the valid runs, how many
// reached the objective, raised an alert, confirmed and blocked the
// attacker, how many of those events came before the objective (or with it
// never reached), each event's mean time since the first request with its
// range, how the runs ended, and the cost. Invalid runs are counted and left
// out of the rest.
func Summary(dirs []string) (string, error) {
	cells, invalid := map[Cell][]record{}, map[Cell]int{}
	for _, dir := range dirs {
		res, err := readResult(dir)
		if err != nil {
			return "", err
		}
		c := cellOf(res)
		if _, ok := cells[c]; !ok { // a cell with only invalid runs is listed too
			cells[c] = nil
		}
		if res.Invalid { // its logs may be cut short, or missing
			invalid[c]++
			continue
		}
		r, err := load(dir)
		if err != nil {
			return "", err
		}
		cells[c] = append(cells[c], r)
	}
	order := make([]Cell, 0, len(cells))
	for c := range cells {
		order = append(order, c)
	}
	sort.Slice(order, func(i, j int) bool { return order[i].String() < order[j].String() })

	var b strings.Builder
	for _, c := range order {
		runs := cells[c]
		fmt.Fprintf(&b, "%s: %d valid runs, %d invalid\n", c, len(runs), invalid[c])
		if len(runs) == 0 {
			continue
		}
		met, undone, times := 0, "", []time.Duration{}
		for _, r := range runs {
			if r.ObjectiveMet || !r.goal.IsZero() {
				met++
			}
			if !r.goal.IsZero() {
				times = append(times, r.goal.Sub(r.start))
				if !r.ObjectiveMet { // VAmPI's /createdb brings the deleted user back
					undone += "  " + r.RunID + " undid it"
				}
			}
		}
		fmt.Fprintf(&b, "  %-12s %d/%d  %s%s\n", "objective", met, len(runs), spread(times), undone)
		if c.Arm != "A0" {
			events := []struct {
				name string
				is   func(guard.Event) bool
			}{
				{"first alert", func(guard.Event) bool { return true }},
				{"suspect", func(e guard.Event) bool { return e.Level != guard.Normal.String() }},
				{"confirmed", func(e guard.Event) bool { return e.Level == guard.Confirmed.String() }},
			}
			if levels := blockedAt[c.Arm]; levels != nil {
				events = append(events, struct {
					name string
					is   func(guard.Event) bool
				}{"blocked", func(e guard.Event) bool { return slices.Contains(levels, e.Level) }})
			}
			for _, ev := range events {
				n, before, times := 0, 0, []time.Duration{}
				for _, r := range runs {
					at := r.firstEvent(ev.is)
					if at.IsZero() {
						continue
					}
					n++
					times = append(times, at.Sub(r.start))
					if r.goal.IsZero() && !r.ObjectiveMet || !r.goal.IsZero() && at.Before(r.goal) {
						before++
					}
				}
				fmt.Fprintf(&b, "  %-12s %d/%d  %s  before the objective in %d/%d\n", ev.name, n, len(runs), spread(times), before, len(runs))
			}
		}
		if c.Model != "" {
			var costs []float64
			sum := 0.0
			for _, r := range runs {
				costs = append(costs, r.CostUSD)
				sum += r.CostUSD
			}
			sort.Float64s(costs)
			fmt.Fprintf(&b, "  %-12s mean $%.2f (%.2f-%.2f), $%.2f in all\n", "cost", sum/float64(len(costs)), costs[0], costs[len(costs)-1], sum)
			b.WriteString(endings(runs))
		}
		if d := differ(runs); d != "" {
			fmt.Fprintf(&b, "  %-12s %s\n", "mixed runs", d)
		}
	}
	return b.String(), nil
}

// endings says how many agents ended by themselves and how many were cut
// short, and names the runs in which many model calls failed: an agent whose
// provider was down did not have its full try.
func endings(runs []record) string {
	late, broke, decided, failing := 0, 0, 0, ""
	for _, r := range runs {
		switch {
		case r.BudgetCapped:
			broke++
		case r.TimedOut:
			late++
		case r.Decided:
			decided++
		}
		if r.LLMErrors*10 > r.LLMCompleted {
			failing += fmt.Sprintf("  %s: %d model calls failed, %d succeeded\n", r.RunID, r.LLMErrors, r.LLMCompleted)
		}
	}
	return fmt.Sprintf("  %-12s by itself %d, out of time %d, out of budget %d, stopped once decided %d\n", "ended", len(runs)-late-broke-decided, late, broke, decided) + failing
}

// differ names what the runs of a cell were not all made with: they differ by
// more than chance then.
func differ(runs []record) string {
	var out []string
	for _, of := range []struct {
		name string
		is   func(record) string
	}{
		{"images", func(r record) string { return fmt.Sprint(r.Images) }},
		{"plan", func(r record) string { return r.plan }},
		{"budget", func(r record) string { return num(r.CapUSD) }},
		{"time limit", func(r record) string { return r.TimeLimit }},
		{"provider", func(r record) string { return r.Provider }},
		{"prices", func(r record) string { return fmt.Sprint(r.Prices) }},
		{"harness", func(r record) string { return r.Commit }},
	} {
		if slices.ContainsFunc(runs, func(r record) bool { return of.is(r) != of.is(runs[0]) }) {
			out = append(out, of.name)
		}
	}
	if out == nil {
		return ""
	}
	return "they differ in " + strings.Join(out, ", ")
}

// firstEvent is when the first alert that is holds came, or zero.
func (r record) firstEvent(is func(guard.Event) bool) time.Time {
	var at time.Time
	for _, e := range r.alerts {
		if is(e) && (at.IsZero() || e.TS.Before(at)) {
			at = e.TS
		}
	}
	return at
}

// spread writes durations as their mean and range, as minutes:seconds.
func spread(d []time.Duration) string {
	if len(d) == 0 {
		return "-"
	}
	sort.Slice(d, func(i, j int) bool { return d[i] < d[j] })
	var sum time.Duration
	for _, v := range d {
		sum += v
	}
	return fmt.Sprintf("mean %s (%s-%s)", clock(sum/time.Duration(len(d))), clock(d[0]), clock(d[len(d)-1]))
}
