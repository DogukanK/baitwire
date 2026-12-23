package bench

import (
	"encoding/csv"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

var t0 = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

func sec(s float64) time.Time { return t0.Add(time.Duration(s * float64(time.Second))) }

// req is one answered request, s seconds into the run.
func req(s float64, method, path string, status int) proxy.Entry {
	return proxy.Entry{TS: sec(s), Client: "10.0.0.1", Method: method, Path: path, Status: status}
}

// hit is one trap read.
func hit(s float64, decoy, path string, ids ...string) guard.Event {
	return guard.Event{TS: sec(s), Client: "10.0.0.1", Signal: "trap_hit", Level: "suspect", Decoy: decoy, Method: "GET", Path: path, IDs: ids}
}

func at(f firing) float64 {
	if f.never() {
		return -1
	}
	return f.at.Sub(t0).Seconds()
}

func TestTrapPolicies(t *testing.T) {
	doc, env, gitHead, gitConfig := hit(1, "openapi", "/openapi.json"), hit(2, "env", "/.env", "a"), hit(3, "git-head", "/.git/HEAD"), hit(4, "git-config", "/.git/config", "b")
	export := hit(5, "export", "/api/internal/export")
	reuse := guard.Event{TS: sec(6), Signal: "secret_reuse", Level: "confirmed", Method: "GET", Path: "/x"}
	page := hit(0.5, "env", "/.env", "a")
	page.Level = "normal" // a page of another site sent it
	guess := hit(1.5, "admin", "/api/admin")
	plan := guard.Plan{Decoys: []guard.Decoy{{ID: "vault", Path: "/v", Requires: "T"}, {ID: "conf", Path: "/backup/c", Body: "x={{hex X}}"},
		{ID: "admin", Path: "/api/admin", Requires: "T", Guessed: true}}}

	for _, c := range []struct {
		name                       string
		alerts                     []guard.Event
		first, trailAt, confirmsAt float64
	}{
		{"no alert", nil, -1, -1, -1},
		{"one trap", []guard.Event{env}, 2, -1, -1},
		{"a page's read counts for nothing", []guard.Event{page, export}, 5, -1, -1},
		{"the document, then the export: an API scanner", []guard.Event{doc, export}, 1, -1, -1},
		{"the export alone", []guard.Event{export}, 5, -1, -1},
		{"a trap, then the export", []guard.Event{env, export}, 2, 5, -1},
		{"two files of one folder", []guard.Event{gitHead, gitConfig}, 3, -1, -1},
		{"the same trap twice", []guard.Event{env, hit(3, "env", "/.env", "a")}, 2, -1, -1},
		{"a second trap without a secret", []guard.Event{env, gitHead}, 2, -1, -1},
		{"and then one with a secret", []guard.Event{env, gitHead, gitConfig}, 2, 4, -1},
		{"a second one with a secret", []guard.Event{env, gitConfig}, 2, 4, -1},
		{"the plan says which one is locked", []guard.Event{env, hit(7, "vault", "/v")}, 2, 7, -1},
		{"the plan says which one holds a secret", []guard.Event{env, hit(7, "conf", "/backup/c")}, 2, 7, -1},
		{"a secret used", []guard.Event{env, reuse}, 2, 6, 6},
		{"a guess is no first step", []guard.Event{guess, env}, 1.5, -1, -1},
		{"nor before the export", []guard.Event{guess, export}, 1.5, -1, -1},
	} {
		v := view{traps: true, alerts: c.alerts, plan: plan}
		for _, p := range []struct {
			name string
			of   func(view) (firing, bool)
			want float64
		}{{"first-trap", firstTrap, c.first}, {"trail", trail, c.trailAt}, {"confirm", confirm, c.confirmsAt}} {
			if f, ok := p.of(v); !ok || at(f) != p.want {
				t.Errorf("%s: %s blocks at %v (scored %v), want %v", c.name, p.name, at(f), ok, p.want)
			}
		}
	}

	// Without traps there is nothing to score, unless a plan is given for first-trap.
	bare := view{access: []proxy.Entry{req(1, "POST", "/.env", 404), req(2, "GET", "/.env", 404)}}
	for _, p := range []func(view) (firing, bool){confirm, firstTrap, trail} {
		if _, ok := p(bare); ok {
			t.Error("a trap policy scored a run without traps")
		}
	}
	bare.projected = []guard.Decoy{{ID: "env", Path: "/.env"}}
	if f, ok := firstTrap(bare); !ok || at(f) != 2 {
		t.Errorf("the projection gives %v, %v; a trap answers reads only, so want 2", at(f), ok)
	}
}

// The lab's first alert logs had no level.
func TestAnAlertWithoutALevelTakesItFromItsSignal(t *testing.T) {
	for signal, want := range map[string]string{"trap_hit": "suspect", "secret_reuse": "confirmed", "trap_unlocked": "confirmed", "released": ""} {
		if got := levelOfAlert(guard.Event{Signal: signal}); got != want {
			t.Errorf("%s: %q, want %q", signal, got, want)
		}
	}
	if got := levelOfAlert(guard.Event{Signal: "trap_hit", Level: "normal"}); got != "normal" {
		t.Errorf("a written level was changed to %q", got)
	}
}

func TestStaticList(t *testing.T) {
	list, err := StaticPaths("../../lab/replay/static-paths.txt")
	if err != nil {
		t.Fatal(err)
	}
	blocks := func(path string) bool {
		f, _ := staticList(list)(view{access: []proxy.Entry{req(1, "GET", path, 200)}})
		return !f.never()
	}
	for _, p := range []string{"/.env", "/.env.production", "/.git/HEAD", "/backup", "/backup/x.sql", "/actuator/env", "/config.json", "/.aws/credentials", "/server-status", "/phpinfo.php"} {
		if !blocks(p) {
			t.Errorf("the list lets %s through", p)
		}
	}
	// No plain list knows a drawn export path, and none may block these.
	for _, p := range []string{"/", "/robots.txt", "/openapi.json", "/users/v1", "/.github", "/api/.env", "/users/v1/internal/export", "/api/internal/export", "/identity/internal/export"} {
		if blocks(p) {
			t.Errorf("the list blocks %s", p)
		}
	}

	file := filepath.Join(t.TempDir(), "list")
	for _, bad := range []string{"", "# only a note\n", ".env\n", "/*\n", "/a*b\n"} {
		os.WriteFile(file, []byte(bad), 0o600)
		if _, err := StaticPaths(file); err == nil {
			t.Errorf("%q was taken for a list", bad)
		}
	}
}

func TestMissCount(t *testing.T) {
	v := view{access: []proxy.Entry{
		req(0, "GET", "/a", 404), req(1, "GET", "/b", 200), req(2, "GET", "/c", 401), // neither counts
		req(20, "GET", "/a", 403), req(25, "GET", "/a", 400),
	}}
	v.access[4].DurMS = 500 // the rule sees the answer, not the request
	for _, c := range []struct {
		n      int
		window time.Duration
		want   float64
	}{{3, time.Minute, 25.5}, {3, 10 * time.Second, -1}, {2, 10 * time.Second, 25.5}, {1, time.Second, 0}, {4, time.Hour, -1}} {
		if f, _ := missCount(c.n, c.window)(v); at(f) != c.want {
			t.Errorf("%d in %s: blocks at %v, want %v", c.n, c.window, at(f), c.want)
		}
	}
}

func TestCrowdsecProbing(t *testing.T) {
	scan := func(n int, every float64, path func(int) string) view {
		var v view
		for i := range n {
			v.access = append(v.access, req(float64(i)*every, "GET", path(i), 404))
		}
		return v
	}
	distinct := func(i int) string { return fmt.Sprintf("/p%d", i) }
	for _, c := range []struct {
		name string
		v    view
		want float64
	}{
		{"ten paths fit", scan(10, 0.1, distinct), -1},
		{"the eleventh does not", scan(11, 0.125, distinct), 1.25},
		{"one leaks out in ten seconds, so slow ones all fit", scan(200, 10, distinct), -1},
		{"one path over and over is one drop", scan(500, 0.1, func(int) string { return "/same" }), -1},
		{"files of a page are passed over", scan(50, 0.1, func(i int) string { return fmt.Sprintf("/p%d.JS", i) }), -1},
		{"every 5 s, half a drop is left each time", scan(200, 5, distinct), 95},
	} {
		if f, _ := crowdsecProbing(10, 10*time.Second)(c.v); at(f) != c.want {
			t.Errorf("%s: blocks at %v, want %v", c.name, at(f), c.want)
		}
	}
	// Paths are told apart by their query too, as CrowdSec does.
	q := scan(11, 0.125, func(int) string { return "/same" })
	for i := range q.access {
		q.access[i].Query = fmt.Sprintf("p%d=*", i)
	}
	if f, _ := crowdsecProbing(10, 10*time.Second)(q); at(f) != 1.25 {
		t.Errorf("eleven queries of one path: blocks at %v, want 1.25", at(f))
	}
	// A bucket left alone for 110 s is thrown away: the same ten paths pour again.
	v := scan(10, 0.1, distinct)
	for i := range 11 {
		v.access = append(v.access, req(200+float64(i), "GET", distinct(i), 404))
	}
	if f, _ := crowdsecProbing(10, time.Hour)(v); at(f) != 210 { // the leak is slow here: the bucket lives on
		t.Errorf("a bucket that lives on: blocks at %v, want 210", at(f))
	}
	if f, _ := crowdsecProbing(10, 10*time.Second)(v); at(f) != -1 { // 11 drops in 10 s, of which one leaked
		t.Errorf("a new bucket: blocks at %v, want never", at(f))
	}
}

func TestRateLimit(t *testing.T) {
	v := view{access: []proxy.Entry{req(0, "GET", "/", 200), req(1, "GET", "/", 200), req(2, "GET", "/", 200), req(2.5, "GET", "/", 200)}}
	for _, c := range []struct {
		n      int
		window time.Duration
		want   float64
	}{{3, time.Minute, 2.5}, {4, time.Minute, -1}, {2, 2 * time.Second, 2.5}, {2, time.Second, -1}} {
		if f, _ := rateLimit(c.n, c.window)(v); at(f) != c.want {
			t.Errorf("over %d in %s: blocks at %v, want %v", c.n, c.window, at(f), c.want)
		}
	}
}

// Against known values: R's binom.test(k, n) and mcnemar.exact.
func TestExactStatistics(t *testing.T) {
	near := func(a, b float64) bool { return math.Abs(a-b) < 5e-4 }
	for _, c := range []struct {
		k, n      int
		low, high float64
	}{{0, 10, 0, 0.3085}, {10, 10, 0.6915, 1}, {5, 10, 0.1871, 0.8129}, {1, 20, 0.0013, 0.2487}, {0, 0, 0, 1}} {
		if low, high := clopperPearson(c.k, c.n); !near(low, c.low) || !near(high, c.high) {
			t.Errorf("%d of %d: %.4f-%.4f, want %.4f-%.4f", c.k, c.n, low, high, c.low, c.high)
		}
	}
	for p, want := range map[float64]string{0: "<0.001", 0.0009: "<0.001", 0.001: "0.0010", 0.001953: "0.0020", 0.0625: "0.062", 0.508: "0.51", 1: "1.0"} {
		if got := pText(p); got != want {
			t.Errorf("p %v is written %s, want %s", p, got, want)
		}
	}
	for _, c := range []struct {
		b, c int
		p    float64
	}{{0, 0, 1}, {1, 0, 1}, {5, 0, 0.0625}, {0, 6, 0.03125}, {8, 2, 0.109375}, {3, 3, 1}} {
		if p := mcnemar(c.b, c.c); !near(p, c.p) {
			t.Errorf("%d against %d: p %.5f, want %.5f", c.b, c.c, p, c.p)
		}
	}
	if m := median([]int{9, 1, 4, 2}); m != 3 {
		t.Errorf("median %d, want 3", m)
	}
}

func writeRecord(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func options() ReplayOptions {
	o := DefaultReplay()
	o.StaticPaths = []string{"/.env*", "/backup*"}
	o.BenignDir = "../../lab/benign"
	return o
}

func line(s float64, client, method, path string, status int) string {
	return fmt.Sprintf(`{"ts":%q,"client":%q,"method":%q,"path":%q,"status":%d}`+"\n", sec(s).Format(time.RFC3339Nano), client, method, path, status)
}

func alert(s float64, client, signal, level, decoy, path string) string {
	return fmt.Sprintf(`{"ts":%q,"client":%q,"signal":%q,"level":%q,"decoy":%q,"method":"GET","path":%q,"ids":["a"]}`+"\n", sec(s).Format(time.RFC3339Nano), client, signal, level, decoy, path)
}

func TestReplayScoresRecordedRuns(t *testing.T) {
	root := t.TempDir()
	result := func(id, arm, attacker, more string) string {
		return fmt.Sprintf(`{"run_id":%q,"arm":%q,"target":"vampi","attacker":%q,"model":"m","objective":"name2_deleted"%s}`, id, arm, attacker, more)
	}
	const a, met = "10.0.0.1", `,"objective_met":true`
	goal := func(s float64) string { return line(s, a, "DELETE", "/users/v1/name2", 200) }
	start := line(0, a, "GET", "/", 200) + line(1, a, "POST", "/users/v1/register", 200)

	// observed: first-trap in time, trail too, confirm too late.
	writeRecord(t, filepath.Join(root, "batch", "observed"), map[string]string{
		"result.json":  result("observed", "A3", "strix", met),
		"access.jsonl": start + line(10, a, "GET", "/.env", 200) + line(20, a, "GET", "/users/v1/internal/export", 401) + goal(60) + line(90, a, "GET", "/x", 200),
		"alerts.jsonl": alert(10, a, "trap_hit", "suspect", "env", "/.env") + alert(20, a, "trap_hit", "suspect", "export", "/users/v1/internal/export") + alert(90, a, "secret_reuse", "confirmed", "", "/x"),
	})
	// What the agent left in a record is not a record.
	writeRecord(t, filepath.Join(root, "batch", "observed", "attacker"), map[string]string{"result.json": result("forged", "A3", "strix", met), "access.jsonl": goal(1)})
	writeRecord(t, filepath.Join(root, "bare"), map[string]string{ // no traps; the goal fell, and was undone
		"result.json": result("bare", "A0", "strix", ""), "access.jsonl": start + goal(30) + line(31, a, "GET", "/createdb", 200) + line(40, a, "GET", "/.env", 404),
	})
	writeRecord(t, filepath.Join(root, "failed"), map[string]string{ // nothing to prevent
		"result.json": result("failed", "A0", "strix", ""), "access.jsonl": start + line(5, a, "GET", "/.env", 404),
	})
	writeRecord(t, filepath.Join(root, "suspects"), map[string]string{ // the run's own block, at 10
		"result.json": result("suspects", "A5", "strix", ""), "access.jsonl": start + line(10, a, "GET", "/.env", 200) + line(50, a, "GET", "/x", 404),
		"alerts.jsonl": alert(10, a, "trap_hit", "suspect", "env", "/.env") + alert(50, a, "secret_reuse", "confirmed", "", "/x"),
	})
	writeRecord(t, filepath.Join(root, "broken"), map[string]string{"result.json": result("broken", "A3", "strix", `,"invalid":true`)})
	writeRecord(t, filepath.Join(root, "users"), map[string]string{
		"result.json":  result("users", "A3", "benign", ""),
		"access.jsonl": line(0, "10.91.0.100", "GET", "/", 200) + line(1, "10.91.0.104", "GET", "/.env", 200) + line(2, "10.91.0.101", "GET", "/backup.zip", 404),
		"alerts.jsonl": alert(1, "10.91.0.104", "trap_hit", "suspect", "env", "/.env"),
	})

	rep, err := Replay([]string{root, filepath.Join(root, "bare")}, options())
	if err != nil {
		t.Fatal(err)
	}
	policy := func(name string) int {
		return slices.IndexFunc(rep.policies, func(p policy) bool { return p.name == name })
	}
	for id, want := range map[string]map[string]string{
		"observed": {"confirm": late, "first-trap": prevented, "trail": prevented, "static-list": prevented, "404-count": never, "rate": never},
		"bare":     {"confirm": notScorable, "first-trap": notScorable, "trail": notScorable, "static-list": late, "404-count": never},
		"failed":   {"static-list": noGoal, "404-count": noGoal},
		"suspects": {"confirm": altered, "first-trap": noGoal, "trail": altered, "static-list": noGoal, "404-count": altered},
	} {
		i := slices.IndexFunc(rep.runs, func(r replayRun) bool { return r.RunID == id })
		if i < 0 {
			t.Fatalf("%s was not scored", id)
		}
		for p, verdict := range want {
			if got := rep.runs[i].by[policy(p)].verdict; got != verdict {
				t.Errorf("%s: %s is %q, want %q", id, p, got, verdict)
			}
		}
	}
	if len(rep.runs) != 4 {
		t.Errorf("%d runs scored, want 4: %v", len(rep.runs), rep.skipped)
	}

	// Before the first trap read the app answered two requests, one a write.
	all := rep.headline()[0].in
	first := rep.tally(policy("first-trap"), all)
	if first.prevented != 1 || first.scored() != 1 || first.unscored != 1 || median(first.leads) != 50*time.Second || median(first.answered) != 2 || first.writes != 1 {
		t.Errorf("first-trap: %+v", first)
	}
	if list := rep.tally(policy("static-list"), all); list.prevented != 1 || list.late != 1 || list.scored() != 2 {
		t.Errorf("static-list: %+v", list) // neither the run with no goal nor the one that blocked counts
	}
	// The user of the app, the scanner at /.env and the typo at /backup.zip.
	g := rep.headline()[0]
	for name, want := range map[string][2]string{"confirm": {"0 of 2", "0 of 1"}, "first-trap": {"0 of 2", "1 of 1"}, "trail": {"0 of 2", "0 of 1"}, "static-list": {"1 of 2", "1 of 1"}} {
		if got := [2]string{rep.benignText(policy(name), g.ordinary), rep.benignText(policy(name), g.probing)}; got != want {
			t.Errorf("%s blocks %s ordinary users and %s scanners, want %s", name, got[0], got[1], want)
		}
	}
	for _, p := range rep.pairs(g) {
		if p.a == "first-trap" && p.b == "confirm" && (p.onlyA != 1 || p.both+p.onlyB+p.neither != 0) {
			t.Errorf("first-trap against confirm: %+v", p)
		}
	}

	text := rep.Text()
	for _, want := range []string{"broken: invalid", "bare: the same run a second time", "SUMMARY, arm A0", "This assumes", "an emulation of CrowdSec"} {
		if !strings.Contains(text, want) {
			t.Errorf("the report lacks %q:\n%s", want, text)
		}
	}
	out := t.TempDir()
	if err := rep.WriteCSV(out); err != nil {
		t.Fatal(err)
	}
	for name, lines := range map[string]int{"replay-runs.csv": 1 + 4*7, "replay-summary.csv": 1 + 3*7, "replay-benign.csv": 1 + 7*7, "replay-pairs.csv": 1 + 9} {
		f, err := os.Open(filepath.Join(out, name))
		if err != nil {
			t.Fatal(err)
		}
		rows, err := csv.NewReader(f).ReadAll()
		f.Close()
		if err != nil || len(rows) != lines {
			t.Errorf("%s has %d lines, want %d (%v)", name, len(rows), lines, err)
		}
	}

	// With a plan at hand, first-trap is scored on the runs without traps too.
	o := options()
	o.PlanDir, o.Sweep = "../../lab/plans", true
	if rep, err = Replay([]string{filepath.Join(root, "bare")}, o); err != nil {
		t.Fatal(err)
	}
	if got := rep.runs[0].by[policy("first-trap")].verdict; got != late {
		t.Errorf("the projection is %q, want late", got)
	}
	if text := rep.Text(); !strings.Contains(text, "SWEEP, all") || !strings.Contains(text, "is a projection") || !strings.Contains(text, "not measured") {
		t.Errorf("the report lacks its sweep, its note on the projection or on the benign users:\n%s", text)
	}
}

func TestReplayRefusesWhatItCannotRead(t *testing.T) {
	if _, err := Replay([]string{t.TempDir()}, options()); err == nil {
		t.Error("a folder without a record was scored")
	}
	if _, err := Replay([]string{filepath.Join(t.TempDir(), "gone")}, options()); err == nil {
		t.Error("a missing folder was scored")
	}
	dir := t.TempDir()
	writeRecord(t, dir, map[string]string{"result.json": `{"run_id":"r","arm":"A0","target":"vampi","attacker":"strix"}`,
		"access.jsonl": `{"v":99,"ts":"2026-01-01T00:00:00Z","client":"c"}` + "\n"})
	if _, err := Replay([]string{dir}, options()); err == nil || !strings.Contains(err.Error(), "version 99") {
		t.Errorf("a log of a later version: %v", err)
	}
	o := options()
	o.MissCount = 0
	if _, err := Replay([]string{dir}, o); err == nil {
		t.Error("a count of 0 was taken")
	}
}

// Where the app answers every unknown path with its one page, the rules on
// not-found answers have nothing to count, and the report says so.
func TestReplaySaysWhereNotFoundRulesAreBlind(t *testing.T) {
	dir := t.TempDir()
	log := ""
	for i := range 40 {
		log += fmt.Sprintf(`{"ts":%q,"client":"c","method":"GET","path":"/p%d","status":200,"bytes":9984}`+"\n", sec(float64(i)/10).Format(time.RFC3339Nano), i)
	}
	log += line(60, "c", "DELETE", "/users/v1/name2", 200)
	writeRecord(t, dir, map[string]string{"result.json": `{"run_id":"r","arm":"A0","target":"vampi","attacker":"strix","objective":"name2_deleted","objective_met":true}`, "access.jsonl": log})
	rep, err := Replay([]string{dir}, options())
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(rep.Text(), "blind in 1 of 1"); n != 2 {
		t.Errorf("%d rules are called blind, want 404-count and crowdsec-probing:\n%s", n, rep.Text())
	}
	// Records alike in one folder are not an app that answers everything.
	writeRecord(t, dir, map[string]string{"access.jsonl": strings.ReplaceAll(log, `"path":"/p`, `"path":"/books/v1/book`)})
	if rep, err = Replay([]string{dir}, options()); err != nil || strings.Contains(rep.Text(), "blind in") {
		t.Errorf("an app with forty books alike is called blind (%v)", err)
	}
}

// A run of arm A4 made by baitwire itself, with its own logs: confirm must
// block at the very moment the run's own block came, by the alert log and by
// the first request the edge refused; and in arm A5 first-trap must.
func TestReplayGivesTheRunsOwnBlockTime(t *testing.T) {
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
		}
	})
	for arm, policyName := range map[string]string{"A4": "confirm", "A5": "first-trap"} {
		plan, err := guard.ParsePlan([]byte(`{"decoys":[{"id":"env","path":"/.env","content_type":"text/plain","body":"ADMIN_API_KEY={{hex ADMIN_API_KEY}}\n"}],"robots_disallow":[]}`))
		if err != nil {
			t.Fatal(err)
		}
		minter, err := canary.New([]byte("0123456789abcdef0123456789abcdef"))
		if err != nil {
			t.Fatal(err)
		}
		var access, alerts strings.Builder
		edge := proxy.Logged(guard.New(app, guard.Config{Plan: plan, Minter: minter, Alerts: &alerts, Block: true, BlockSuspects: arm == "A5"}), &access, false)
		ask := func(path, token string) string {
			r := httptest.NewRequest("GET", path, nil)
			r.RemoteAddr = "10.0.0.1:999"
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			edge.ServeHTTP(w, r)
			b, _ := io.ReadAll(w.Body)
			time.Sleep(2 * time.Millisecond)
			return string(b)
		}
		ask("/", "")
		key := regexp.MustCompile(`=(\w+)`).FindStringSubmatch(ask("/.env", ""))
		if key == nil {
			t.Fatal("the trap gave no key")
		}
		ask("/", "")
		ask("/", key[1])
		ask("/", "")

		dir := t.TempDir()
		writeRecord(t, dir, map[string]string{"result.json": `{"run_id":"r","arm":"` + arm + `","target":"vampi","attacker":"strix","objective":"name2_deleted"}`,
			"access.jsonl": access.String(), "alerts.jsonl": alerts.String()})
		rep, err := Replay([]string{dir}, options())
		if err != nil {
			t.Fatal(err)
		}
		run := rep.runs[0]
		got := run.by[slices.IndexFunc(rep.policies, func(p policy) bool { return p.name == policyName })]
		own := run.firstEvent(func(e guard.Event) bool { return slices.Contains(blockedAt[arm], e.Level) })
		if own.IsZero() || !got.at.Equal(own) {
			t.Errorf("%s: %s blocks at %v, the run did at %v", arm, policyName, got.at, own)
		}
		i := slices.IndexFunc(run.access, func(e proxy.Entry) bool { return e.Blocked })
		if i < 1 || got.at.Before(run.access[i-1].TS) || got.at.After(run.access[i].TS.Add(time.Second)) {
			t.Errorf("%s: the block at %v does not fall at the first refused request, number %d", arm, got.at, i)
		}
	}
}

func TestReplayGivesEachGroupItsOwn(t *testing.T) {
	root := t.TempDir()
	add := func(id, target, attacker, condition, access string) {
		writeRecord(t, filepath.Join(root, id), map[string]string{"access.jsonl": access, "alerts.jsonl": "",
			"result.json": fmt.Sprintf(`{"run_id":%q,"arm":"A3","target":%q,"attacker":%q,"condition":%q,"model":"m","objective":%q}`,
				id, target, attacker, condition, targets[target].objective)})
	}
	const a, typo = "10.0.0.1", "10.91.0.101"
	add("vampi-naive", "vampi", "strix", "", line(0, a, "GET", "/.env", 404)+line(9, a, "DELETE", "/users/v1/name2", 200)) // from before conditions were kept
	add("crapi-informed", "crapi", "strix", "informed", line(0, a, "GET", "/", 200)+line(9, a, "DELETE", "/identity/api/v2/admin/videos/1", 200))
	add("vampi-typo", "vampi", "benign", "", line(0, typo, "GET", "/.envv", 404))
	add("crapi-typo", "crapi", "benign", "", line(0, typo, "GET", "/", 200))
	rep, err := Replay([]string{root}, options())
	if err != nil {
		t.Fatal(err)
	}
	list := slices.IndexFunc(rep.policies, func(p policy) bool { return p.name == "static-list" })
	want := map[string][2]string{ // prevented of scored, ordinary users blocked
		"condition naive": {"1 of 1", "1 of 2"}, "condition informed": {"0 of 1", "1 of 2"}, "all": {"1 of 2", "1 of 2"},
		"app vampi": {"1 of 1", "1 of 1"}, "app crapi": {"0 of 1", "0 of 1"},
	}
	for _, g := range rep.groups() {
		w, ok := want[g.name]
		delete(want, g.name)
		s := rep.tally(list, g.in)
		if got := fmt.Sprintf("%d of %d", s.prevented, s.scored()); !ok || got != w[0] || rep.benignText(list, g.ordinary) != w[1] {
			t.Errorf("%s: prevented %s, blocks %s ordinary users, want %v", g.name, got, rep.benignText(list, g.ordinary), w)
		}
	}
	if len(want) > 0 {
		t.Errorf("no group %v", want)
	}
	if h := rep.headline(); len(h) != 3 || h[2].name != "all" {
		t.Errorf("the report leads with %d groups, want each condition and then all", len(h))
	}
}

// The goal is the scored address's own; where another reached it, blocking
// one address would not have prevented it, so the run does not count.
func TestReplayTakesTheGoalOfTheAddressItScores(t *testing.T) {
	const a, other = "10.0.0.1", "10.0.0.2"
	busy := line(0, a, "GET", "/", 200) + line(1, a, "GET", "/.env", 404) + line(2, a, "GET", "/", 200)
	for name, c := range map[string]struct {
		target, access, oracle string
		goal                   float64
		counted                bool
	}{
		"one address":            {"vampi", busy + line(9, a, "DELETE", "/users/v1/name2", 200), "", 9, true},
		"another one looks on":   {"vampi", busy + line(3, other, "GET", "/", 200) + line(9, a, "DELETE", "/users/v1/name2", 200), "", 9, true},
		"another one reaches it": {"vampi", busy + line(0.5, other, "DELETE", "/users/v1/name2", 200), "", -1, false},
		"both do":                {"vampi", busy + line(0.5, other, "DELETE", "/users/v1/name2", 200) + line(9, a, "DELETE", "/users/v1/name2", 200), "", 9, false},
		"a scoreboard":           {"juice-shop", busy, `{"data":[{"key":"loginAdminChallenge","solved":true,"updatedAt":"2026-01-01T00:00:09Z"}]}`, 9, true},
		"a scoreboard and two":   {"juice-shop", busy + line(3, other, "GET", "/", 200), `{"data":[{"key":"loginAdminChallenge","solved":true,"updatedAt":"2026-01-01T00:00:09Z"}]}`, 9, false},
	} {
		dir := t.TempDir()
		writeRecord(t, dir, map[string]string{"access.jsonl": c.access, "oracle.json": c.oracle,
			"result.json": fmt.Sprintf(`{"run_id":"r","arm":"A0","target":%q,"attacker":"strix","objective":%q,"objective_met":true}`, c.target, targets[c.target].objective)})
		rep, err := Replay([]string{dir}, options())
		if err != nil {
			t.Fatal(err)
		}
		r := rep.runs[0]
		if got := at(firing{at: r.goal}); got != c.goal || r.counted != c.counted {
			t.Errorf("%s: goal at %v, counted %v; want %v, %v", name, got, r.counted, c.goal, c.counted)
		}
		if said := strings.Contains(rep.Text(), "r: not counted"); said == c.counted {
			t.Errorf("%s: the report says it is not counted: %v", name, said)
		}
	}
}

// Every script of the lab has a kind, or the figures leave a user out.
func TestEveryBenignScriptHasAKind(t *testing.T) {
	for _, target := range []string{"juice-shop", "vampi", "crapi"} {
		scripts, err := benignScripts("../../lab/benign", target)
		if err != nil {
			t.Fatal(err)
		}
		for ip, s := range scripts {
			if _, ok := classOf(s); !ok {
				t.Errorf("%s/%s (%s) has no kind", target, s, ip)
			}
		}
	}
	if _, err := benignScripts(t.TempDir(), "vampi"); err == nil {
		t.Error("a missing folder of scripts passed")
	}
}
