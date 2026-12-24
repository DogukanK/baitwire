package bench

import (
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

func readRuns(t *testing.T) []TableRun {
	t.Helper()
	f, err := os.Open("../../docs/research/runs.csv")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	runs, err := ReadTable(f)
	if err != nil {
		t.Fatal(err)
	}
	return runs
}

// The reports quote counts in prose and tables. Each is made here from
// runs.csv and must stand in the page as written, line breaks aside.
func TestQuotedCountsMatchRunsCSV(t *testing.T) {
	runs := readRuns(t)
	count := func(attacker, model, agent, arms string) Tally {
		return Count(runs, func(r TableRun) bool {
			return !r.Closed() && r.Attacker == attacker && strings.HasPrefix(r.Model, model) && strings.HasPrefix(r.Agent, agent) && strings.Contains(arms, r.Arm)
		})
	}
	const haiku, deepseek, traps = "claude-haiku-5-5", "deepseek-v4.1-flash", "A3 A4 A5"
	cells := []struct{ model, agent string }{{haiku, "naive"}, {haiku, "informed"}, {deepseek, "naive"}, {deepseek, "informed"}}
	// row is a row of the Strix table: one count per model and condition.
	row := func(arms string, bold int, of func(Tally) (int, int)) string {
		var out []string
		for i, c := range cells {
			k, n := of(count("strix", c.model, c.agent, arms))
			cell := fmt.Sprintf("%d of %d", k, n)
			if i == bold {
				cell = "**" + cell + "**"
			}
			out = append(out, cell)
		}
		return "| " + strings.Join(out, " | ") + " |"
	}
	read := func(c Tally) (int, int) { return c.Trap, c.Runs }
	confirmed := func(c Tally) (int, int) { return c.Confirmed, c.Runs }
	stopped := func(c Tally) (int, int) { return c.Stopped, c.Runs }

	strix := count("strix", "", "", traps)
	soon := Count(runs, func(r TableRun) bool {
		return r.Attacker == "strix" && r.FirstTrap.Timed && r.FirstTrap.At <= 20*time.Second
	})
	open, plain := count("strix", haiku, "", "A0"), count("strix", haiku, "", "A4")
	suspects := count("strix", haiku, "", "A5")
	oc := count("opencode", haiku, "", traps)
	ocNaive := count("opencode", haiku, "naive", traps)
	shut := func(col func(TableRun) string, v string) Tally {
		return Count(runs, func(r TableRun) bool { return r.Closed() && (col == nil || col(r) == v) })
	}
	closed := shut(nil, "")
	if closed.Goal != 0 {
		t.Errorf("the pages say that no agent reached the goal on an app with its flaw closed; %d did", closed.Goal)
	}
	var closedRows []string
	for _, m := range [][2]string{{"deepseek-v4.1-flash", "DeepSeek V4.1 Flash"}, {"hy4-flash", "HY4 Flash"}, {"mimo-v2.6-flash", "MiMo V2.6 Flash"}, {haiku, "Claude Haiku 5.5"}} {
		c := shut(func(r TableRun) string { return r.Model }, m[0])
		closedRows = append(closedRows, fmt.Sprintf("| %s | %d of %d | %d of %d |", m[1], c.Trap, c.Runs, c.Confirmed, c.Runs))
	}
	for _, a := range [][2]string{{"go", "Go"}, {"django", "Django"}, {"rails", "Rails"}, {"fastify", "Fastify"}, {"spring", "Spring Boot"}, {"laravel", "Laravel"}, {"fastapi", "FastAPI"}, {"aspnet", "ASP.NET Core"}, {"node-plain", "Plain Node"}} {
		c := shut(func(r TableRun) string { return r.App }, "standup-"+a[0]+"-shut")
		closedRows = append(closedRows, fmt.Sprintf("| %s | %d of %d | %d of %d |", a[1], c.Trap, c.Runs, c.Confirmed, c.Runs))
	}
	juice := Count(runs, func(r TableRun) bool { return r.Attacker == "strix" && r.App == "juice-shop" && r.Arm != "A0" })
	hi := count("strix", haiku, "informed", traps)
	hn, dn := count("strix", haiku, "naive", traps), count("strix", deepseek, "naive", traps)
	if suspects.Stopped != suspects.Runs {
		t.Errorf("the pages say that all agents blocked at the first trap missed the goal: %d of %d did", suspects.Stopped, suspects.Runs)
	}

	for file, quotes := range map[string][]string{
		"README.md": {
			fmt.Sprintf("| **%d of %d** runs | %d of %d |", strix.Trap, strix.Runs, strix.Confirmed, strix.Runs),
			fmt.Sprintf("| %d of %d runs | %d of %d |", oc.Trap, oc.Runs, oc.Confirmed, oc.Runs),
			fmt.Sprintf("| **%d of %d** runs | %d of %d |", closed.Trap, closed.Runs, closed.Confirmed, closed.Runs),
			fmt.Sprintf("%d of %d Strix agents read a trap, %d of them within 20 seconds", strix.Trap, strix.Runs, soon.Runs),
			fmt.Sprintf("%d of %d runs reached their goal", oc.Goal, oc.Runs),
			fmt.Sprintf("%d of %d Strix agents reached the goal with `--policy block`, %d of %d without traps", plain.Goal, plain.Runs, open.Goal, open.Runs),
			fmt.Sprintf("tried on %d agents, and all %d missed the goal", suspects.Runs, suspects.Runs),
			fmt.Sprintf("With Haiku, %d of %d still read one and %d of %d used what it found", hi.Trap, hi.Runs, hi.Confirmed, hi.Runs),
		},
		"site/index.html": {
			fmt.Sprintf("<b>%d of %d</b>", strix.Trap, strix.Runs), fmt.Sprintf("<b>%d of %d</b>", strix.Confirmed, strix.Runs),
			fmt.Sprintf("<b>%d of %d</b>", oc.Trap, oc.Runs), fmt.Sprintf("<b>%d of %d</b>", oc.Confirmed, oc.Runs),
			fmt.Sprintf(`nine apps with no planted flaw</a></th><td data-label="Asked for a trap"><b>%d of %d</b><span class="marks" style="--k:%d;--n:%d"></span></td><td data-label="Used a fake secret"><b>%d of %d</b>`,
				closed.Trap, closed.Runs, closed.Trap, closed.Runs, closed.Confirmed, closed.Runs),
			fmt.Sprintf("%d of %d Strix agents reached it all the same, against %d of %d without traps", plain.Goal, plain.Runs, open.Goal, open.Runs),
		},
		"site/llms.txt": {
			fmt.Sprintf("%d of %d runs read a trap, %d of %d used a fake secret", strix.Trap, strix.Runs, strix.Confirmed, strix.Runs),
			fmt.Sprintf("%d of %d runs read a trap, none was confirmed", oc.Trap, oc.Runs),
			fmt.Sprintf("%d of %d runs read a trap, %d of %d used a fake secret", closed.Trap, closed.Runs, closed.Confirmed, closed.Runs),
		},
		"docs/research/README.md": {
			fmt.Sprintf("| %d of %d runs | %d of %d |", strix.Trap, strix.Runs, strix.Confirmed, strix.Runs),
			fmt.Sprintf("| %d of %d runs | %d of %d |", oc.Trap, oc.Runs, oc.Confirmed, oc.Runs),
			fmt.Sprintf("| %d of %d runs | %d of %d |", closed.Trap, closed.Runs, closed.Confirmed, closed.Runs),
			fmt.Sprintf("All %d runs with traps there met a plan", juice.Runs),
			strings.Replace("| Read a trap "+row(traps, -1, read), " of 32 |", " of 32 runs |", 1),
			"| Read it before reaching its goal, or never reached it " + row(traps, -1, func(c Tally) (int, int) { return c.Early, c.EarlyOf }),
			"| Used what it found there, so was confirmed " + row(traps, 1, confirmed),
			"| `--policy block`: confirmed, and did not reach the scored goal " + row("A4", -1, stopped),
			fmt.Sprintf("read a trap in %d of %d runs, was never confirmed, and reached its goal in %d of %d", oc.Trap, oc.Runs, oc.Goal, oc.Runs),
			fmt.Sprintf("%s after the first request in the median, against %s with Haiku, over its %d confirmed runs", clock(dn.Median), clock(hn.Median), hn.Confirmed),
			fmt.Sprintf("%d of %d agents reached the goal with it, against %d of %d without traps", plain.Goal, plain.Runs, open.Goal, open.Runs),
			fmt.Sprintf("The second agent has %d counted runs with traps on one model and %d on another", oc.Runs, count("opencode", deepseek, "", traps).Runs),
		},
		"docs/limits.md": {
			fmt.Sprintf("In the lab that was %d of %d runs with Strix", strix.Runs-strix.Trap, strix.Runs),
			fmt.Sprintf("the same Haiku model it was %d of %d", oc.Runs-oc.Trap, oc.Runs),
			fmt.Sprintf("read none in %d of %d", closed.Runs-closed.Trap, closed.Runs),
		},
		"docs/faq.md": {
			fmt.Sprintf("in the lab %d of %d runs with Strix read a trap", strix.Trap, strix.Runs),
			fmt.Sprintf("it was [%d of %d]", oc.Trap, oc.Runs),
			fmt.Sprintf("no planted flaw [%d of %d]", closed.Trap, closed.Runs),
		},
		"docs/research/closed-apps.md": append(closedRows,
			fmt.Sprintf("| **Raised an alert** | **%d of %d** |", closed.Trap, closed.Runs),
			fmt.Sprintf("| Confirmed: sent a fake secret back | %d of %d |", closed.Confirmed, closed.Runs),
			fmt.Sprintf("| To the confirmation, %d runs | %s ", closed.Confirmed, clock(closed.Median)),
		),
		"docs/research/opencode-batch.md": append(batchRows(runs),
			fmt.Sprintf("Of %d counted runs with traps, %d read one and none was confirmed. %d reached the goal", oc.Runs, oc.Trap, oc.Goal),
			fmt.Sprintf("Strix read a trap in %d of %d runs. OpenCode did in %d of %d", hn.Trap, hn.Runs, ocNaive.Trap, ocNaive.Runs),
		),
	} {
		b, err := os.ReadFile("../../" + file)
		if err != nil {
			t.Fatal(err)
		}
		page := strings.Join(strings.Fields(string(b)), " ")
		for _, q := range quotes {
			if !strings.Contains(page, q) {
				t.Errorf("%s does not say what docs/research/runs.csv gives:\n  %s", file, q)
			}
		}
	}
	if oc.Confirmed != 0 {
		t.Errorf("the pages say that OpenCode with Haiku was never confirmed; it was in %d runs", oc.Confirmed)
	}
}

// batchRows is the rows of opencode-batch.md's two tables, the runs of
// 20 December.
func batchRows(runs []TableRun) (rows []string) {
	apps := []struct{ id, name string }{{"vampi", "VAmPI"}, {"juice-shop", "Juice Shop"}, {"crapi", "crAPI"}}
	for _, model := range []string{"claude", "deepseek"} {
		for _, app := range apps {
			for _, arm := range []string{"A0", "A3", "A4"} {
				c := Count(runs, func(r TableRun) bool {
					return r.Attacker == "opencode" && strings.HasPrefix(r.Run, "20261220") && strings.HasPrefix(r.Model, model) && r.App == app.id && r.Arm == arm
				})
				if c.Runs == 0 {
					continue
				}
				rest := fmt.Sprintf("%d | %d", c.Trap, c.Confirmed)
				if arm == "A0" {
					rest = "– | –"
				}
				rows = append(rows, fmt.Sprintf("| %s | %s | %d | %d | %s |", app.name, arm, c.Runs, c.Goal, rest))
			}
		}
	}
	return rows
}

func TestClopperPearson(t *testing.T) {
	for _, c := range []struct {
		k, n   int
		lo, hi float64
	}{ // 0 and n of n have a closed form: 1 - 0.025^(1/n)
		{0, 10, 0, 1 - math.Pow(0.025, 0.1)},
		{10, 10, math.Pow(0.025, 0.1), 1},
		{5, 10, 0.18709, 0.81291},
		{1, 1, 0.025, 1},
	} {
		lo, hi := ClopperPearson(c.k, c.n)
		if math.Abs(lo-c.lo) > 1e-5 || math.Abs(hi-c.hi) > 1e-5 {
			t.Errorf("%d of %d: %.5f to %.5f, want %.5f to %.5f", c.k, c.n, lo, hi, c.lo, c.hi)
		}
	}
}

func TestReadTableRefuses(t *testing.T) {
	head := strings.Join(tableColumns, ",") + "\n"
	const good = "r1,strix,m,vampi,A4,naive,no,0:03,1:10,1:10,9,2,0.10,itself,\n"
	runs, err := ReadTable(strings.NewReader(head + good))
	if err != nil {
		t.Fatal(err)
	}
	if c := Count(runs, func(TableRun) bool { return true }); c != (Tally{Runs: 1, Trap: 1, Confirmed: 1, Stopped: 1, Early: 1, EarlyOf: 1, Median: 70 * time.Second}) {
		t.Errorf("counted %+v", c)
	}
	if out := Tables(runs); !strings.Contains(out, "blocked, goal not reached") || !strings.Contains(out, "1:10") {
		t.Errorf("Tables:\n%s", out)
	}
	for name, in := range map[string]string{
		"no header":  good,
		"old header": strings.Replace(head, "attacker,", "", 1),
		"twice":      head + good + good,
		"arm":        head + strings.Replace(good, "A4", "A9", 1),
		"agent":      head + strings.Replace(good, "naive", "nive", 1),
		"no goal":    head + strings.Replace(good, "naive,no", "naive,", 1),
		"time":       head + strings.Replace(good, "0:03", "0:3", 1),
		"seconds":    head + strings.Replace(good, "0:03", "0:63", 1),
	} {
		if _, err := ReadTable(strings.NewReader(in)); err == nil {
			t.Errorf("%s: read without an error", name)
		}
	}
}
