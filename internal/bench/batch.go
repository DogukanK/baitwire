package bench

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"strings"
)

// spareRuns is how many invalid runs of a cell a batch makes up for. Beyond
// that the cell stays short, and the summary shows it.
const spareRuns = 2

// maxInvalidInARow ends a batch: that many runs failing one after another is
// the lab or the model API, not chance, and each may cost money.
const maxInvalidInARow = 3

// Batch fills the cells of a matrix from the records already in Dir, so one
// that was stopped goes on where it left off.
type Batch struct {
	Dir    string
	Cells  []Cell
	Runs   int     // valid runs wanted of each cell
	CapUSD float64 // what one run may spend
	MaxUSD float64 // what all runs in Dir may have spent together, see Do
	Out    io.Writer
	Run    func(context.Context, Cell) (Result, error)
}

// Positive says whether a budget, cap or price is one that a spend can be
// compared with: NaN and Inf are not.
func Positive(usd float64) bool { return usd > 0 && !math.IsInf(usd, 1) }

type tally struct{ valid, attempts int }

// state reads the records: each cell's runs, and what they cost at most. A
// run that was killed, or whose gateway log could not be read, is recorded
// as free; what it spent is unknown, so it counts as the whole cap it ran
// under. A directory without a result counts as a run under this batch's.
func (b Batch) state() (map[Cell]tally, float64, error) {
	counts, spent := map[Cell]tally{}, 0.0
	dirs, err := os.ReadDir(b.Dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, 0, err
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		r, err := readResult(filepath.Join(b.Dir, d.Name()))
		if errors.Is(err, fs.ErrNotExist) {
			spent += b.CapUSD
			continue
		}
		if err != nil {
			return nil, 0, err
		}
		if r.Model != "" && r.CostUSD == 0 {
			r.CostUSD = r.CapUSD
			if r.CostUSD == 0 { // a record from before the cap was kept
				r.CostUSD = b.CapUSD
			}
		}
		spent += r.CostUSD
		if r.Invalid && strings.HasPrefix(r.InvalidReason, interrupted) {
			continue // stopped by hand: no reason to leave the cell short
		}
		t := counts[cellOf(r)]
		t.attempts++
		if !r.Invalid {
			t.valid++
		}
		counts[cellOf(r)] = t
	}
	return counts, spent, nil
}

// missing is how many runs a cell still gets if every one of them is valid.
func (b Batch) missing(t tally) int {
	return max(0, min(b.Runs-t.valid, b.Runs+spareRuns-t.attempts))
}

// Plan says what the batch would do: each cell's valid runs so far, and the
// most that the missing ones can cost.
func (b Batch) Plan() (string, error) {
	counts, spent, err := b.state()
	if err != nil {
		return "", err
	}
	out, left := "", 0
	for _, c := range b.Cells {
		t := counts[c]
		left += b.missing(t)
		out += fmt.Sprintf("%s: %d of %d valid runs, %d attempts\n", c, t.valid, b.Runs, t.attempts)
	}
	return out + fmt.Sprintf("%d runs to go, at most about $%.2f at $%.2f a run; at most $%.2f spent so far\n", left, float64(left)*b.CapUSD, b.CapUSD, spent), nil
}

// Do runs the cells in turn, one run of each per round, so that a batch that
// ends early has about as many runs of every cell. It starts no run whose
// cap could take the spend past MaxUSD; the last run may pass its cap, and
// so MaxUSD, by the one model call the gateway lets go while there is
// budget left.
func (b Batch) Do(ctx context.Context) error {
	if !Positive(b.MaxUSD) || !Positive(b.CapUSD) { // no spend compares with NaN
		return errors.New("a batch needs a positive, finite budget and cap")
	}
	invalid := 0
	for {
		ran := false
		for _, c := range b.Cells {
			counts, spent, err := b.state()
			if err != nil {
				return err
			}
			if b.missing(counts[c]) == 0 {
				continue
			}
			if spent+b.CapUSD > b.MaxUSD {
				return fmt.Errorf("stopped before %s: up to $%.2f spent, and a run may cost $%.2f, which would pass --max-usd %.2f", c, spent, b.CapUSD, b.MaxUSD)
			}
			fmt.Fprintf(b.Out, "%s: run %d, at most $%.2f spent so far\n", c, counts[c].attempts+1, spent)
			res, err := b.Run(ctx, c)
			if err != nil {
				return err
			}
			if ctx.Err() != nil {
				return ctx.Err()
			}
			ran = true
			if !res.Invalid {
				invalid = 0
			} else if invalid++; invalid == maxInvalidInARow {
				return fmt.Errorf("stopped: %d invalid runs in a row, the last because: %s", invalid, res.InvalidReason)
			}
		}
		if !ran {
			return nil
		}
	}
}

// RunDirs lists the run records under dir.
func RunDirs(dir string) []string {
	files, _ := filepath.Glob(filepath.Join(dir, "*", "result.json"))
	for i, f := range files {
		files[i] = filepath.Dir(f)
	}
	return files
}
