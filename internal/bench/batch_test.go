package bench

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeBatch runs nothing: each run costs a dollar, and is invalid when bad
// says so of its number, from 1.
func fakeBatch(t *testing.T, bad func(n int) bool) (b Batch, ran *[]string) {
	t.Helper()
	ran = &[]string{}
	b = Batch{
		Dir: t.TempDir(), Runs: 2, CapUSD: 3, MaxUSD: 100, Out: io.Discard,
		Cells: []Cell{
			{Arm: "A0", Target: "vampi", Attacker: "strix", Model: "m", Condition: "naive"},
			{Arm: "A4", Target: "vampi", Attacker: "strix", Model: "m", Condition: "informed"},
		},
	}
	b.Run = func(_ context.Context, c Cell) (Result, error) {
		*ran = append(*ran, c.Arm)
		n := len(*ran)
		res := Result{Arm: c.Arm, Target: c.Target, Attacker: c.Attacker, Model: c.Model, Condition: c.Condition, CostUSD: 1, Invalid: bad(n), InvalidReason: "no model"}
		dir := filepath.Join(b.Dir, fmt.Sprint(n))
		os.Mkdir(dir, 0o700)
		body, _ := json.Marshal(res)
		return res, os.WriteFile(filepath.Join(dir, "result.json"), body, 0o600)
	}
	return b, ran
}

func TestABatchTakesTheCellsInTurnAndMakesUpForAnInvalidRun(t *testing.T) {
	b, ran := fakeBatch(t, func(n int) bool { return n == 1 })
	if err := b.Do(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(*ran, " "); got != "A0 A4 A0 A4 A0" {
		t.Fatalf("ran %s", got)
	}
	if err := b.Do(context.Background()); err != nil || len(*ran) != 5 { // the records are there: nothing to do
		t.Fatalf("a finished batch ran again: %v, %v", *ran, err)
	}
	plan, err := b.Plan()
	if err != nil || !strings.Contains(plan, "A0  vampi  strix  m  naive: 2 of 2 valid runs, 3 attempts\n") || !strings.Contains(plan, "0 runs to go, at most about $0.00 at $3.00 a run; at most $5.00 spent") {
		t.Fatalf("plan: %v\n%s", err, plan)
	}
}

func TestABatchStartsNoRunThatCouldPassItsBudget(t *testing.T) {
	b, ran := fakeBatch(t, func(int) bool { return false })
	b.MaxUSD = 4.5 // after two runs at $1, a third could reach $5
	err := b.Do(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--max-usd") || len(*ran) != 2 {
		t.Fatalf("ran %v, %v", *ran, err)
	}
}

func TestABatchStopsWhenRunAfterRunIsInvalid(t *testing.T) {
	b, ran := fakeBatch(t, func(int) bool { return true })
	err := b.Do(context.Background())
	if err == nil || !strings.Contains(err.Error(), "no model") || len(*ran) != maxInvalidInARow {
		t.Fatalf("ran %v, %v", *ran, err)
	}
}

// One cell's invalid runs are made up for only so often.
func TestABatchLeavesACellShortAfterItsSpareRuns(t *testing.T) {
	a4 := 0
	b, ran := fakeBatch(t, func(n int) bool { return n%2 == 0 && n <= 6 }) // A4's first three
	b.Runs = 4
	if err := b.Do(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, arm := range *ran {
		if arm == "A4" {
			a4++
		}
	}
	if a4 != b.Runs+spareRuns || len(*ran)-a4 != b.Runs { // three of A4's six are valid, one short
		t.Fatalf("ran %v", *ran)
	}
}

// A run stopped by hand costs the cell none of its spare runs.
func TestABatchDoesNotCountAnInterruptedRun(t *testing.T) {
	b, ran := fakeBatch(t, func(int) bool { return false })
	b.Cells = b.Cells[:1]
	for i := range spareRuns + 1 {
		writeRun(t, b.Dir, fmt.Sprintf("old%d", i), `{"arm":"A0","target":"vampi","attacker":"strix","model":"m","condition":"naive","cost_usd":1,"invalid":true,"invalid_reason":"interrupted: context canceled"}`, -1, -1, -1)
	}
	if err := b.Do(context.Background()); err != nil || len(*ran) != b.Runs {
		t.Fatalf("ran %v, %v", *ran, err)
	}
}

// What a killed run spent is unknown, and so is what a run spent whose
// gateway log was lost: both count as the most a run may cost.
func TestABatchCountsAnUnknownCostAsTheCap(t *testing.T) {
	b, ran := fakeBatch(t, func(int) bool { return false })
	os.Mkdir(filepath.Join(b.Dir, "killed"), 0o700) // no result.json
	writeRun(t, b.Dir, "lost", `{"arm":"A3","target":"vampi","attacker":"strix","model":"m","condition":"naive","cost_usd":0,"invalid":true,"invalid_reason":"collecting the gateway log: gone"}`, -1, -1, -1)
	b.MaxUSD = 9.5 // $6 for those two, then one run of at most $3; its $1 leaves no room for another
	err := b.Do(context.Background())
	if err == nil || !strings.Contains(err.Error(), "--max-usd") || len(*ran) != 1 {
		t.Fatalf("ran %v, %v", *ran, err)
	}
}

// A batch resumed under a lower cap still counts a killed run as what that
// run was allowed.
func TestABatchCountsAKilledRunAtItsOwnCap(t *testing.T) {
	b, ran := fakeBatch(t, func(int) bool { return false })
	writeRun(t, b.Dir, "killed", `{"arm":"A0","target":"vampi","attacker":"strix","model":"m","condition":"naive","cap_usd":10,"cost_usd":0,"invalid":true,"invalid_reason":"interrupted: the run was killed, or is still going"}`, -1, -1, -1)
	b.CapUSD, b.MaxUSD = 1, 10.5
	if err := b.Do(context.Background()); err == nil || !strings.Contains(err.Error(), "--max-usd") || len(*ran) != 0 {
		t.Fatalf("ran %v, %v", *ran, err)
	}
}

func TestABatchRefusesABudgetNothingComparesWith(t *testing.T) {
	for _, usd := range []float64{0, -1, math.NaN(), math.Inf(1)} {
		for _, set := range []func(*Batch){func(b *Batch) { b.MaxUSD = usd }, func(b *Batch) { b.CapUSD = usd }} {
			b, ran := fakeBatch(t, func(int) bool { return false })
			set(&b)
			if err := b.Do(context.Background()); err == nil || len(*ran) != 0 {
				t.Errorf("%v: ran %v, %v", usd, *ran, err)
			}
		}
	}
}
