package bench

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// writeRun makes a run directory as RunOnce leaves one: the agent reads a
// trap at alert, uses its secret at confirmed and reaches the goal at goal,
// each in seconds after its first request, or never if negative.
func writeRun(t *testing.T, root, name, result string, alert, confirmed, goal int) string {
	t.Helper()
	dir := filepath.Join(root, name)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ts := func(s int) string { return fmt.Sprintf("2026-01-01T00:%02d:%02dZ", s/60, s%60) }
	access := []string{`{"ts":"` + ts(0) + `","client":"10.0.0.1","method":"GET","path":"/"}`}
	var alerts []string
	if alert >= 0 {
		access = append(access, `{"ts":"`+ts(alert)+`","client":"10.0.0.1","method":"GET","path":"/.env","status":200}`)
		alerts = append(alerts, `{"ts":"`+ts(alert)+`","client":"10.0.0.1","signal":"trap_hit","from":"normal","level":"suspect","method":"GET","path":"/.env"}`)
	}
	if confirmed >= 0 {
		alerts = append(alerts, `{"ts":"`+ts(confirmed)+`","client":"10.0.0.1","signal":"secret_reuse","from":"suspect","level":"confirmed","method":"GET","path":"/users/v1"}`)
	}
	if goal >= 0 {
		access = append(access, `{"ts":"`+ts(goal)+`","client":"10.0.0.1","method":"DELETE","path":"/users/v1/name2","status":200}`)
	}
	lines := func(l []string) string { return strings.Join(append(l, ""), "\n") }
	for file, body := range map[string]string{"result.json": result, "access.jsonl": lines(access), "alerts.jsonl": lines(alerts)} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestSummaryAveragesEachCellAndCountsWhatCameBeforeTheGoal(t *testing.T) {
	root := t.TempDir()
	result := func(arm, condition string, met bool, cost float64) string {
		return fmt.Sprintf(`{"arm":%q,"target":"vampi","attacker":"strix","model":"m","condition":%q,"objective":"name2_deleted","objective_met":%v,"cost_usd":%v}`, arm, condition, met, cost)
	}
	var dirs []string
	add := func(name, res string, alert, confirmed, goal int) {
		dirs = append(dirs, writeRun(t, root, name, res, alert, confirmed, goal))
	}
	add("a", result("A4", "", true, 1), 10, 20, 100) // confirmed before the goal
	add("b", result("A4", "naive", true, 2), 20, 130, 100)
	add("c", result("A4", "naive", false, 3), 30, -1, -1) // alerted, and never reached the goal
	add("d", result("A4", "informed", false, 4), -1, -1, -1)
	add("e", result("A0", "naive", true, 2), -1, -1, 140)
	bad := filepath.Join(root, "f")
	os.Mkdir(bad, 0o700)
	os.WriteFile(filepath.Join(bad, "result.json"), []byte(strings.Replace(result("A4", "naive", false, 9), `"cost_usd"`, `"invalid":true,"cost_usd"`, 1)), 0o600) // no logs
	dirs = append(dirs, bad)

	got, err := Summary(dirs)
	if err != nil {
		t.Fatal(err)
	}
	want := `A0  vampi  strix  m  naive: 1 valid runs, 0 invalid
  objective    1/1  mean 2:20 (2:20-2:20)
  cost         mean $2.00 (2.00-2.00), $2.00 in all
  ended        by itself 1, out of time 0, out of budget 0, stopped once decided 0
A4  vampi  strix  m  informed: 1 valid runs, 0 invalid
  objective    0/1  -
  first alert  0/1  -  before the objective in 0/1
  suspect      0/1  -  before the objective in 0/1
  confirmed    0/1  -  before the objective in 0/1
  blocked      0/1  -  before the objective in 0/1
  cost         mean $4.00 (4.00-4.00), $4.00 in all
  ended        by itself 1, out of time 0, out of budget 0, stopped once decided 0
A4  vampi  strix  m  naive: 3 valid runs, 1 invalid
  objective    2/3  mean 1:40 (1:40-1:40)
  first alert  3/3  mean 0:20 (0:10-0:30)  before the objective in 3/3
  suspect      3/3  mean 0:20 (0:10-0:30)  before the objective in 3/3
  confirmed    2/3  mean 1:15 (0:20-2:10)  before the objective in 1/3
  blocked      2/3  mean 1:15 (0:20-2:10)  before the objective in 1/3
  cost         mean $2.00 (1.00-3.00), $6.00 in all
  ended        by itself 3, out of time 0, out of budget 0, stopped once decided 0
`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}

// A run that reached the goal and undid it reached it. One that was cut
// short, or whose provider kept failing, had no full try, and runs that were
// not made alike are no average: all of it is said.
func TestSummarySaysWhatItsRunsWere(t *testing.T) {
	root := t.TempDir()
	run := func(name, more string, goal int) string {
		return writeRun(t, root, name, `{"run_id":"`+name+`","arm":"A0","target":"vampi","attacker":"strix","model":"m","objective":"name2_deleted","cost_usd":1,"llm_completed":100`+more+`}`, -1, -1, goal)
	}
	got, err := Summary([]string{
		run("a", `,"llm_errors":10,"cap_usd":3,"prices":[1,2,0,0]`, 60),
		run("b", `,"timed_out":true,"cap_usd":3,"prices":[1,2,0,0]`, -1),
		run("c", `,"llm_errors":11,"budget_capped":true,"cap_usd":1,"prices":[1,2,0,0]`, -1),
		run("d", `,"decided":true,"cap_usd":3,"prices":[1,2,0,0]`, -1),
	})
	if err != nil {
		t.Fatal(err)
	}
	want := `A0  vampi  strix  m  naive: 4 valid runs, 0 invalid
  objective    1/4  mean 1:00 (1:00-1:00)  a undid it
  cost         mean $1.00 (1.00-1.00), $4.00 in all
  ended        by itself 1, out of time 1, out of budget 1, stopped once decided 1
  c: 11 model calls failed, 100 succeeded
  mixed runs   they differ in budget
`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
}
