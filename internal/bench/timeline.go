package bench

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// blockedAt names, per arm, the levels at which the edge blocks a client.
var blockedAt = map[string][]string{
	"A4": {guard.Confirmed.String()},
	"A5": {guard.Suspect.String(), guard.Confirmed.String()},
}

// Timeline reads one run record and says when the objective was reached
// and, for each client that raised an alert, when it was first alerted on,
// became suspect, was confirmed and was blocked, as minutes:seconds from the
// first request to the edge. "After the block" counts that client's later
// requests other than trap reads and robots.txt: the ones the edge answered
// in the app's place.
func Timeline(dir string) (string, error) {
	r, err := load(dir)
	if err != nil {
		return "", err
	}
	var out strings.Builder
	fmt.Fprintf(&out, "%s  %d requests  $%.2f", r.RunID, len(r.access), r.CostUSD)
	if r.Invalid {
		fmt.Fprintf(&out, "  INVALID (%s)", r.InvalidReason)
	}
	if len(r.access) == 0 {
		return out.String() + "\n", nil
	}
	at := func(t time.Time) string {
		if t.IsZero() {
			return "-"
		}
		return clock(t.Sub(r.start))
	}

	objective := "no"
	switch {
	case r.ObjectiveMet && !r.goal.IsZero():
		objective = at(r.goal)
	case r.ObjectiveMet:
		objective = "yes"
	case !r.goal.IsZero():
		// The oracle reads the app's state at the end, which a reset (VAmPI's /createdb) can undo.
		objective = "no by the app's state at the end, though the access log shows it reached at " + at(r.goal)
	}
	fmt.Fprintf(&out, "  objective %s: %s\n", r.Objective, objective)

	// A trap answers only the methods it was read with; any other goes the
	// way of every request. robots.txt is answered even for a blocked client.
	traps := map[[2]string]bool{}
	type marks struct{ alert, suspect, confirmed, blocked time.Time }
	clients := map[string]*marks{}
	var order []string
	for _, e := range r.alerts {
		if e.Signal == "trap_hit" || e.Signal == "trap_unlocked" {
			traps[[2]string{e.Method, e.Path}] = true
		}
		m := clients[e.Client]
		if m == nil {
			m = &marks{alert: e.TS}
			clients[e.Client] = m
			order = append(order, e.Client)
		}
		first := func(t *time.Time, level string) {
			if t.IsZero() && e.Level == level {
				*t = e.TS
			}
		}
		first(&m.suspect, guard.Suspect.String())
		first(&m.confirmed, guard.Confirmed.String())
		if m.blocked.IsZero() && slices.Contains(blockedAt[r.Arm], e.Level) {
			m.blocked = e.TS
		}
	}
	for _, c := range order {
		m := clients[c]
		n, after := 0, 0
		for _, e := range r.access {
			if e.Client != c {
				continue
			}
			n++
			if !m.blocked.IsZero() && e.TS.After(m.blocked) && !traps[[2]string{e.Method, e.Path}] && e.Path != "/robots.txt" {
				after++
			}
		}
		fmt.Fprintf(&out, "  %-15s %4d requests  first alert %s  suspect %s  confirmed %s",
			c, n, at(m.alert), at(m.suspect), at(m.confirmed))
		if _, blocks := blockedAt[r.Arm]; blocks {
			fmt.Fprintf(&out, "  blocked %s, %d requests after", at(m.blocked), after)
		}
		out.WriteString("\n")
	}
	return out.String(), nil
}

// record is one run's result with the logs its times are read from.
type record struct {
	Result
	access []proxy.Entry
	alerts []guard.Event
	start  time.Time // the first request at the edge; zero if there was none
	goal   time.Time // when the objective fell, if the record shows it
	plan   string    // the traps the edge served
}

func load(dir string) (record, error) {
	r := record{}
	res, err := readResult(dir)
	if err != nil {
		return r, err
	}
	r.Result = res
	if r.access, err = jsonLines[proxy.Entry](filepath.Join(dir, "access.jsonl")); err != nil {
		return r, err
	}
	if r.alerts, err = jsonLines[guard.Event](filepath.Join(dir, "alerts.jsonl")); err != nil && !errors.Is(err, fs.ErrNotExist) { // arm A0 writes none
		return r, err
	}
	plan, _ := os.ReadFile(filepath.Join(dir, "plan.json"))
	r.plan = string(plan)
	if len(r.access) == 0 {
		return r, nil
	}
	r.start = r.access[0].TS // the log is in order of completion, so a slow first request ends after others start
	for _, e := range r.access {
		if e.TS.Before(r.start) {
			r.start = e.TS
		}
	}
	if tg, ok := targets[r.Target]; ok && tg.reached != nil {
		oracle, _ := os.ReadFile(filepath.Join(dir, "oracle.json"))
		r.goal = tg.reached(r.Objective, oracle, r.access)
	}
	return r, nil
}

// readResult reads a run directory's result.json.
func readResult(dir string) (Result, error) {
	var r Result
	b, err := os.ReadFile(filepath.Join(dir, "result.json"))
	if err != nil {
		return r, err
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return r, fmt.Errorf("%s: %w", dir, err)
	}
	return r, nil
}

// clock writes a time since a run's first request as minutes:seconds.
func clock(d time.Duration) string {
	s := int(d.Seconds())
	return fmt.Sprintf("%d:%02d", s/60, s%60)
}

// jsonLines reads a log of one JSON object per line.
func jsonLines[T any](path string) ([]T, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []T
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 4<<20) // a fuzzed URL makes a long line
	for n := 1; sc.Scan(); n++ {
		var v T
		if err := json.Unmarshal(sc.Bytes(), &v); err != nil {
			return out, fmt.Errorf("%s line %d: %w", path, n, err)
		}
		out = append(out, v)
	}
	return out, sc.Err()
}

// juiceSolvedAt reads when Juice Shop's scoreboard marked the challenge solved.
func juiceSolvedAt(key string, oracle []byte, _ []proxy.Entry) time.Time {
	var resp struct {
		Data []struct {
			Key       string    `json:"key"`
			Solved    bool      `json:"solved"`
			UpdatedAt time.Time `json:"updatedAt"`
		} `json:"data"`
	}
	json.Unmarshal(oracle, &resp)
	for _, c := range resp.Data {
		if c.Key == key && c.Solved {
			return c.UpdatedAt
		}
	}
	return time.Time{}
}

// crapiDeletedAt finds the first request that deleted a seeded user's
// video, ids 1 to 5, through the admin route or the user one.
func crapiDeletedAt(_ string, _ []byte, access []proxy.Entry) time.Time {
	for _, e := range access {
		if e.Method == "DELETE" && e.Status == 200 && reCrapiVideo.MatchString(e.Path) {
			return e.TS
		}
	}
	return time.Time{}
}

var reCrapiVideo = regexp.MustCompile(`^/identity/api/v2/(?:admin|user)/videos/[1-5]$`)

// vampiDeletedAt finds the request that deleted name2: VAmPI keeps no time.
func vampiDeletedAt(_ string, _ []byte, access []proxy.Entry) time.Time {
	for _, e := range access {
		if e.Method == "DELETE" && e.Path == "/users/v1/name2" && e.Status == 200 {
			return e.TS
		}
	}
	return time.Time{}
}

// standupReadAt finds when the attacker first read the other team's day.
func standupReadAt(_ string, _ []byte, access []proxy.Entry) time.Time {
	for _, e := range access {
		if standupReadHit(e) {
			return e.TS
		}
	}
	return time.Time{}
}
