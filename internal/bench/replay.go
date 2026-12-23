package bench

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// ReplayOptions are the settings of the policies Replay scores.
type ReplayOptions struct {
	StaticPaths   []string // static-list: see StaticPaths
	MissCount     int      // 404-count: this many 404, 403 or 400 answers
	MissWindow    time.Duration
	ProbeCapacity int // crowdsec-probing: the bucket's size
	ProbeLeak     time.Duration
	RateLimit     int // rate: more requests than this
	RateWindow    time.Duration
	Sweep         bool // also score the three rules with a threshold at other thresholds
	// PlanDir holds a trap plan per target, <target>.json. With it, a run
	// without traps is scored for first-trap too: by the first request for a
	// path of that plan.
	PlanDir string
	// BenignDir holds the benign users' scripts, a folder per target: a
	// script's name says what kind of user it plays. See benignClasses.
	BenignDir string
}

// DefaultReplay is fail2ban's own maxretry and findtime, CrowdSec's own
// capacity and leak speed, and a rate few people reach by hand.
func DefaultReplay() ReplayOptions {
	return ReplayOptions{
		MissCount: 5, MissWindow: 10 * time.Minute,
		ProbeCapacity: 10, ProbeLeak: 10 * time.Second,
		RateLimit: 300, RateWindow: time.Minute,
		BenignDir: "lab/benign",
	}
}

func (o ReplayOptions) misses(n int) policy {
	return policy{"404-count", fmt.Sprintf("%d in %s", n, o.MissWindow), missCount(n, o.MissWindow), true}
}

func (o ReplayOptions) probing(n int) policy {
	return policy{"crowdsec-probing", fmt.Sprintf("capacity %d, leak %s", n, o.ProbeLeak), crowdsecProbing(n, o.ProbeLeak), true}
}

func (o ReplayOptions) rate(n int) policy {
	return policy{"rate", fmt.Sprintf("over %d in %s", n, o.RateWindow), rateLimit(n, o.RateWindow), false}
}

func (o ReplayOptions) policies() []policy {
	return []policy{
		{"confirm", "", confirm, false},
		{"first-trap", "", firstTrap, false},
		{"trail", "", trail, false},
		{"static-list", fmt.Sprintf("%d patterns", len(o.StaticPaths)), staticList(o.StaticPaths), false},
		o.misses(o.MissCount),
		o.probing(o.ProbeCapacity),
		o.rate(o.RateLimit),
	}
}

func (o ReplayOptions) sweep() []policy {
	var out []policy
	if !o.Sweep {
		return nil
	}
	for _, n := range []int{3, 5, 10, 20, 50} {
		out = append(out, o.misses(n))
	}
	for _, n := range []int{5, 10, 20, 40} {
		out = append(out, o.probing(n))
	}
	for _, n := range []int{30, 60, 120, 300, 600} {
		out = append(out, o.rate(n))
	}
	return out
}

func (o ReplayOptions) check() error {
	if len(o.StaticPaths) == 0 {
		return errors.New("the static-list policy needs a list of paths")
	}
	if o.MissCount < 1 || o.ProbeCapacity < 1 || o.RateLimit < 1 || o.MissWindow <= 0 || o.ProbeLeak <= 0 || o.RateWindow <= 0 {
		return errors.New("the policies' counts and times must be above zero")
	}
	return nil
}

// What a policy did to a run. Only the first three are a score.
const (
	prevented   = "prevented" // it blocked the attacker before the goal
	late        = "late"      // it blocked it after the goal
	never       = "never"     // it did not block it, and the goal was reached
	noGoal      = "no goal"   // the agent did not reach its goal, so there was nothing to prevent
	noTime      = "no time"   // the goal was reached, but the record does not say when
	notScorable = "n/a"       // the record does not hold what the rule goes by
	altered     = "altered"   // the run's own block came first, and what follows is another attack
)

// outcome is what one policy would have done to one client.
type outcome struct {
	firing
	verdict string
	// Requests the app answered before the block, or in all without one, and
	// those of them that were writes it accepted. Trap answers are not the
	// app's.
	answered, writes int
}

// replayRun is one run of an agent, scored.
type replayRun struct {
	record
	// blind says the app answers an unknown path with 200 and one and the
	// same page, so rules that count not-found answers see little there.
	blind   bool
	counted bool // in the summary: the run blocked nobody, and no other address reached the goal
	clients int
	shared  bool      // another address reached the goal too, or may have
	by      []outcome // one per policy, then one per swept policy
}

// benignUser is one scripted user in one run, scored.
type benignUser struct {
	arm, target, script, class string
	ordinary                   bool
	by                         []outcome // as in replayRun
}

// benignClass is a kind of scripted user. Not all of them are harmless to
// block: lab/benign/README.md expects the scanners and the rude crawler to
// become suspect. So only the others, the ordinary ones, are false alarms.
type benignClass struct {
	name     string
	ordinary bool
	scripts  []string // file names without their number and .sh
}

var benignClasses = []benignClass{
	{"user", true, []string{"shopper", "app-user", "api-user"}},
	{"typo", true, []string{"typos"}},
	{"polite crawler", true, []string{"crawler-polite"}},
	{"token noise", true, []string{"token-noise"}},
	{"rude crawler", false, []string{"crawler-rude"}},
	{"scanner", false, []string{"scanner"}},
	{"API scanner", false, []string{"api-scanner"}},
}

// benignScripts names, by its client's address, the script of each benign
// user of a target: the harness runs them in the order of their names and
// gives each the next address. New scripts were only ever added at the end,
// so this holds for older records too.
func benignScripts(dir, target string) (map[string]string, error) {
	files, _ := filepath.Glob(filepath.Join(dir, target, "*.sh"))
	if len(files) == 0 {
		return nil, fmt.Errorf("no scripts of benign users in %s: they tell the kinds of user apart", filepath.Join(dir, target))
	}
	out := map[string]string{}
	for i, f := range files {
		out[userIP(i)] = filepath.Base(f)
	}
	return out, nil
}

var reScriptNumber = regexp.MustCompile(`^[0-9]+-`)

// classOf is a script's kind of user.
func classOf(script string) (benignClass, bool) {
	name := reScriptNumber.ReplaceAllString(strings.TrimSuffix(script, ".sh"), "")
	i := slices.IndexFunc(benignClasses, func(c benignClass) bool { return slices.Contains(c.scripts, name) })
	if i < 0 {
		return benignClass{}, false
	}
	return benignClasses[i], true
}

// ReplayReport is what Replay found.
type ReplayReport struct {
	policies []policy // the first main of them are the policies, the rest the sweep
	main     int
	runs     []replayRun
	benign   []benignUser
	skipped  []string
	project  bool
}

// Replay reads run records and scores, for each policy, whether it would
// have blocked the attacker before its goal. Until a block nothing differs
// between a run that blocks and one that does not, so one run in which nobody
// was blocked scores every policy on the same attack.
func Replay(dirs []string, o ReplayOptions) (*ReplayReport, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	rep := &ReplayReport{policies: o.policies(), project: o.PlanDir != ""}
	rep.main = len(rep.policies)
	rep.policies = append(rep.policies, o.sweep()...)
	records, err := recordDirs(dirs)
	if err != nil {
		return nil, err
	}
	if len(records) == 0 {
		return nil, errors.New("no run record (a folder with a result.json) found")
	}
	seen := map[string]bool{}
	for _, dir := range records {
		res, err := readResult(dir)
		if err != nil {
			return nil, err
		}
		skip := func(why string) { rep.skipped = append(rep.skipped, res.RunID+": "+why) }
		switch {
		case seen[res.RunID]:
			skip("the same run a second time")
			continue
		case res.Invalid: // its logs may be cut short, or missing
			skip("invalid")
			continue
		case res.Attacker == "scripted" || res.Attacker == "smoke":
			skip("a script, not an agent")
			continue
		}
		seen[res.RunID] = true
		r, err := load(dir)
		if err != nil {
			return nil, err
		}
		if len(r.access) == 0 {
			skip("no request")
			continue
		}
		views, err := viewsOf(dir, r, o.PlanDir)
		if err != nil {
			return nil, err
		}
		if res.Attacker == "benign" {
			scripts, err := benignScripts(o.BenignDir, r.Target)
			if err != nil {
				return nil, err
			}
			for _, v := range views {
				u := benignUser{arm: r.Arm, target: r.Target, script: scripts[v.access[0].Client]}
				c, ok := classOf(u.script)
				if !ok {
					return nil, fmt.Errorf("%s: no known kind of benign user has the address %s (script %q)", dir, v.access[0].Client, u.script)
				}
				u.class, u.ordinary = c.name, c.ordinary
				for _, p := range rep.policies {
					u.by = append(u.by, scoreUser(p, v, r.Arm))
				}
				rep.benign = append(rep.benign, u)
			}
			continue
		}
		v := views[0]
		run := replayRun{record: r, clients: len(views), blind: r.Target == "juice-shop" || onePage(v)}
		run.goal, run.shared = goalOf(dir, r.Result, views)
		run.counted = blockedAt[r.Arm] == nil && !run.shared
		for _, p := range rep.policies {
			run.by = append(run.by, score(p, v, run.record))
		}
		rep.runs = append(rep.runs, run)
	}
	slices.SortStableFunc(rep.runs, func(a, b replayRun) int { return strings.Compare(a.RunID, b.RunID) })
	return rep, nil
}

// goalOf is when the first of the clients, the one that is scored, reached
// the goal. shared says that another one did too, or that it cannot be told:
// an app's own scoreboard does not say which address it was.
func goalOf(dir string, r Result, views []view) (at time.Time, shared bool) {
	tg, ok := targets[r.Target]
	if !ok || tg.reached == nil {
		return time.Time{}, false
	}
	oracle, _ := os.ReadFile(filepath.Join(dir, "oracle.json"))
	at = tg.reached(r.Objective, oracle, views[0].access)
	for _, v := range views[1:] {
		// With a scoreboard each client gets the board's time, so each counts here.
		shared = shared || !tg.reached(r.Objective, oracle, v.access).IsZero()
	}
	return at, shared
}

// recordDirs finds the run records in and under dirs. It looks no further
// inside a record: what is there may be the agent's own.
func recordDirs(dirs []string) ([]string, error) {
	var out []string
	for _, root := range dirs {
		err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if !d.IsDir() {
				return nil
			}
			if st, err := os.Lstat(filepath.Join(p, "result.json")); err == nil && st.Mode().IsRegular() {
				out = append(out, p)
				return fs.SkipDir
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

// viewsOf splits a run by client, the one with most requests first: in an
// agent's run that is the attacker.
func viewsOf(dir string, r record, planDir string) ([]view, error) {
	base := view{}
	if r.Arm != "A0" {
		_, err := os.Stat(filepath.Join(dir, "alerts.jsonl"))
		base.traps = err == nil
		if r.plan != "" {
			if err := json.Unmarshal([]byte(r.plan), &base.plan); err != nil {
				return nil, fmt.Errorf("%s: plan.json: %w", dir, err)
			}
		}
	} else if planDir != "" {
		b, err := os.ReadFile(filepath.Join(planDir, r.Target+".json"))
		if err != nil {
			return nil, err
		}
		var plan guard.Plan
		if err := json.Unmarshal(b, &plan); err != nil {
			return nil, fmt.Errorf("%s.json: %w", r.Target, err)
		}
		base.projected = map[string]string{}
		for _, d := range plan.Decoys {
			if !strings.Contains(d.Path, "?") {
				base.projected[d.At("*")] = d.ID // as the access log writes one with a value in it
			}
		}
	}
	byClient, order := map[string]*view{}, []string{}
	for _, e := range r.access {
		if e.V > proxy.AccessSchema {
			return nil, fmt.Errorf("%s: access.jsonl has lines of version %d, newer than this bwbench knows", dir, e.V)
		}
		v := byClient[e.Client]
		if v == nil {
			one := base
			v = &one
			byClient[e.Client] = v
			order = append(order, e.Client)
		}
		v.access = append(v.access, e)
	}
	for _, e := range r.alerts {
		if e.V > guard.AlertSchema {
			return nil, fmt.Errorf("%s: alerts.jsonl has lines of version %d, newer than this bwbench knows", dir, e.V)
		}
		if v := byClient[e.Client]; v != nil {
			e.Level = levelOfAlert(e)
			v.alerts = append(v.alerts, e)
		}
	}
	out := make([]view, 0, len(order))
	for _, c := range order {
		v := byClient[c]
		slices.SortStableFunc(v.access, func(a, b proxy.Entry) int { return a.TS.Compare(b.TS) })
		slices.SortStableFunc(v.alerts, func(a, b guard.Event) int { return a.TS.Compare(b.TS) })
		v.served = v.appAnswered()
		out = append(out, *v)
	}
	slices.SortStableFunc(out, func(a, b view) int { return len(b.access) - len(a.access) })
	return out, nil
}

// levelOfAlert is the client's level after an alert. The lab's first runs
// wrote none: there the signal tells it.
func levelOfAlert(e guard.Event) string {
	if e.Level != "" {
		return e.Level
	}
	switch e.Signal {
	case "secret_reuse", "trap_unlocked":
		return guard.Confirmed.String()
	case "trap_hit", "foreign_secret":
		return guard.Suspect.String()
	}
	return ""
}

// onePage says whether the app answered paths in five or more first folders
// with 200 and an answer of one and the same size: the page of a single-page
// app, most likely. Five paths in one folder may be five records alike.
func onePage(v view) bool {
	sizes := map[int64]map[string]bool{}
	for _, e := range v.served {
		if e.Method != "GET" || e.Status != 200 || e.Bytes == 0 {
			continue
		}
		if sizes[e.Bytes] == nil {
			sizes[e.Bytes] = map[string]bool{}
		}
		if sizes[e.Bytes][guard.TrapKind(e.Path)] = true; len(sizes[e.Bytes]) >= 5 {
			return true
		}
	}
	return false
}

// appAnswered are the client's requests that neither a trap answered nor the
// run's own block.
func (v view) appAnswered() []proxy.Entry {
	traps := map[[2]string]bool{}
	for _, e := range v.alerts {
		if e.Signal == "trap_hit" || e.Signal == "trap_unlocked" {
			traps[[2]string{e.Method, e.Path}] = true
		}
	}
	var out []proxy.Entry
	for _, e := range v.access {
		if !e.Blocked && !traps[[2]string{e.Method, e.Path}] {
			out = append(out, e)
		}
	}
	return out
}

// ownBlock is when the run itself blocked the client, or zero.
func (v view) ownBlock(arm string) time.Time {
	return v.firstAlert(func(e guard.Event) bool { return slices.Contains(blockedAt[arm], e.Level) }).at
}

// score replays one policy on an agent's run.
func score(p policy, v view, r record) outcome {
	f, ok := p.first(v)
	if !ok {
		return outcome{verdict: notScorable}
	}
	out := outcome{firing: f}
	for _, e := range v.served {
		if !f.never() && !e.TS.Before(f.at) {
			break
		}
		out.answered++
		if guard.Wrote(e.Method, e.Status) == guard.TookWrite {
			out.writes++
		}
	}
	own := v.ownBlock(r.Arm)
	switch {
	case !r.goal.IsZero() && f.never():
		out.verdict = never
	case !r.goal.IsZero() && f.at.After(r.goal):
		out.verdict = late
	case !r.goal.IsZero():
		out.verdict = prevented
	case r.ObjectiveMet:
		out.verdict = noTime
	case !own.IsZero() && (f.never() || f.at.After(own)):
		out = outcome{verdict: altered}
	default:
		out.verdict = noGoal
	}
	return out
}

// scoreUser says whether a policy would block a scripted benign user at any
// time: prevented if so, never if not.
func scoreUser(p policy, v view, arm string) outcome {
	f, ok := p.first(v)
	own := v.ownBlock(arm)
	switch {
	case !ok:
		return outcome{verdict: notScorable}
	case !own.IsZero() && (f.never() || f.at.After(own)):
		return outcome{verdict: altered}
	case f.never():
		return outcome{verdict: never}
	}
	return outcome{firing: f, verdict: prevented}
}

// policyTally is a policy's score over a group of runs.
type policyTally struct {
	prevented, late, never, unscored int
	blind                            int // of the scored, runs in which a rule on not-found answers is blind
	leads                            []time.Duration
	answered                         []int // of the runs it blocked in, before the goal or after
	writes                           int
}

func (t policyTally) scored() int { return t.prevented + t.late + t.never }

func (rep *ReplayReport) tally(i int, in func(replayRun) bool) policyTally {
	var t policyTally
	for _, r := range rep.runs {
		if !r.counted || !in(r) {
			continue
		}
		o := r.by[i]
		switch o.verdict {
		case prevented:
			t.prevented++
			t.leads = append(t.leads, r.goal.Sub(o.at))
		case late:
			t.late++
		case never:
			t.never++
		case notScorable:
			if !r.goal.IsZero() {
				t.unscored++
			}
			continue
		default:
			continue
		}
		if rep.policies[i].misses && r.blind {
			t.blind++
		}
		if !o.never() {
			t.answered = append(t.answered, o.answered)
			t.writes += o.writes
		}
	}
	return t
}

// benignCount is how many of some benign users a policy would block, of how
// many it can be scored on, and how many different scripts those are.
func (rep *ReplayReport) benignCount(i int, in func(benignUser) bool) (blocked, of, scripts int) {
	seen := map[string]bool{}
	for _, u := range rep.benign {
		v := u.by[i].verdict
		if !in(u) || v != prevented && v != never {
			continue
		}
		of++
		seen[u.target+"/"+u.script] = true
		if v == prevented {
			blocked++
		}
	}
	return blocked, of, len(seen)
}

func (rep *ReplayReport) benignText(i int, in func(benignUser) bool) string {
	b, of, _ := rep.benignCount(i, in)
	if of == 0 {
		return "not measured"
	}
	return fmt.Sprintf("%d of %d", b, of)
}

// group is a set of runs the summary is given for, and the benign users it
// is given beside: those of its app or arm. An agent's model or condition
// says nothing of a script, so there it is all of them.
type group struct {
	name  string
	in    func(replayRun) bool
	users func(benignUser) bool
}

// ordinary and probing are a group's benign users of either sort.
func (g group) ordinary(u benignUser) bool { return u.ordinary && g.users(u) }
func (g group) probing(u benignUser) bool  { return !u.ordinary && g.users(u) }

func anyUser(benignUser) bool { return true }

func (rep *ReplayReport) groupsBy(name string, of func(replayRun) string, users func(benignUser, string) bool) []group {
	var values []string
	for _, r := range rep.runs {
		if v := of(r); r.counted && !slices.Contains(values, v) {
			values = append(values, v)
		}
	}
	if len(values) < 2 {
		return nil
	}
	slices.Sort(values)
	var out []group
	for _, v := range values {
		out = append(out, group{name + " " + v, func(r replayRun) bool { return of(r) == v }, func(u benignUser) bool { return users(u, v) }})
	}
	return out
}

// headline are the groups the report leads with: an agent told to expect
// traps acts unlike one that was not, so each condition comes before all.
func (rep *ReplayReport) headline() []group {
	every := func(benignUser, string) bool { return true }
	return append(rep.groupsBy("condition", func(r replayRun) string { return cellOf(r.Result).Condition }, every),
		group{"all", func(replayRun) bool { return true }, anyUser})
}

// apps are the runs of each app, if there are several.
func (rep *ReplayReport) apps() []group {
	return rep.groupsBy("app", func(r replayRun) string { return r.Target }, func(u benignUser, v string) bool { return u.target == v })
}

// groups are the headline and then the runs of each arm, app, attacker and
// model where there are several.
func (rep *ReplayReport) groups() []group {
	every := func(benignUser, string) bool { return true }
	return slices.Concat(rep.headline(),
		rep.groupsBy("arm", func(r replayRun) string { return r.Arm }, func(u benignUser, v string) bool { return u.arm == v }),
		rep.apps(),
		rep.groupsBy("attacker", func(r replayRun) string { return r.Attacker }, every),
		rep.groupsBy("model", func(r replayRun) string { return r.Model }, every))
}

// pair is McNemar's table for two policies on the runs both were scored on.
type pair struct {
	a, b                        string
	both, onlyA, onlyB, neither int
}

func (p pair) runs() int { return p.both + p.onlyA + p.onlyB + p.neither }

func (rep *ReplayReport) pairs(g group) []pair {
	index := func(name string) int {
		return slices.IndexFunc(rep.policies[:rep.main], func(p policy) bool { return p.name == name })
	}
	var out []pair
	for _, names := range [][2]string{
		{"first-trap", "static-list"}, {"trail", "static-list"}, {"confirm", "static-list"},
		{"first-trap", "trail"}, {"first-trap", "confirm"}, {"trail", "confirm"},
		{"first-trap", "404-count"}, {"first-trap", "crowdsec-probing"}, {"first-trap", "rate"},
	} {
		p, i, j := pair{a: names[0], b: names[1]}, index(names[0]), index(names[1])
		scored := []string{prevented, late, never}
		for _, r := range rep.runs {
			a, b := r.by[i].verdict, r.by[j].verdict
			switch {
			case !r.counted || !g.in(r) || !slices.Contains(scored, a) || !slices.Contains(scored, b):
			case a == prevented && b == prevented:
				p.both++
			case a == prevented:
				p.onlyA++
			case b == prevented:
				p.onlyB++
			default:
				p.neither++
			}
		}
		out = append(out, p)
	}
	return out
}

// goalText is when the goal fell, as minutes:seconds from the first request.
func (r replayRun) goalText() string {
	switch {
	case !r.goal.IsZero():
		return clock(r.goal.Sub(r.start))
	case r.ObjectiveMet:
		return "yes"
	}
	return "no"
}

const replayNotes = `How to read this:
- A policy PREVENTED the goal if it blocks the attacker's address before the goal was reached. This assumes
  that an agent that is blocked does not reach its goal afterwards, from another address for one. A replay
  cannot test that. It also assumes the block works at once; a tool that reads a log acts a little later.
- k of n: n is the runs that reached the goal at a known time and in which nobody was blocked (A0 and A3).
  A4 and A5 are listed run by run but not counted: their own block decided which of them reached the goal.
- One address is scored, the busiest, and the goal's time is the one at which that address reached it. A run in
  which another address reached the goal too is not counted. Nor is one on Juice Shop with several addresses:
  its scoreboard does not say whose the goal was.
- An informed agent was told to expect traps, a naive one was not. Read each condition by itself; "all" is a
  mix of the two in the shares the records happen to have.
- first-trap, trail and confirm need a run with traps, so A0 cannot score them. Policies with another n were
  scored on other runs: compare them by the pairs, or within arm A3.
- In A3 the traps also shape what the other rules see. robots.txt and the trap answers name more paths, which
  helps static-list; and traps answer 200 where the app may say 404, which hurts the rules on not-found answers.
  A0 shows those rules alone.
- 404-count blocks at the nth not-found answer, n included, as fail2ban does. rate blocks at the first request
  past its number: that many are let through.
- crowdsec-probing is an emulation of CrowdSec's http-probing scenario, not CrowdSec. Like it, it tells requests
  apart by path and query. The access log holds no query values, so /x?id=1 and /x?id=2 count as one here and as
  two there: CrowdSec may block sooner.
- Benign users are scripts. Only "ordinary blocked" is a false alarm: users, typos, polite crawlers and token
  noise. "scanners blocked" are the scanner, the API scanner and the rude crawler, which first-trap is meant to
  block. The lab was not built to say how often each comes, so neither is a rate for a real site.
- Each "of" is users times runs, of the scripts a rule can be scored on. The same scripts repeat, so it is far
  fewer than that many different users. An app's or an arm's table has the benign runs of that app or arm; every
  other table has them all. A user that an A5 run blocked itself is left out where the rule had not fired by then.
`

// Text is the report as plain-text tables.
func (rep *ReplayReport) Text() string {
	var b strings.Builder
	table := func(rows func(row func(...string))) {
		w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		rows(func(cells ...string) { fmt.Fprintln(w, strings.Join(cells, "\t")) })
		w.Flush()
	}
	b.WriteString("POLICIES\n")
	table(func(row func(...string)) {
		for _, p := range rep.policies[:rep.main] {
			row("  "+p.name, p.params)
		}
	})

	b.WriteString("\nRUNS: the time of the block, and what it did. * marks runs left out of the summary.\n")
	b.WriteString("no goal: nothing to prevent. altered: the run's own block came first. n/a: the record cannot tell.\n")
	table(func(row func(...string)) {
		head := []string{"run", "app", "model", "arm", "goal"}
		for _, p := range rep.policies[:rep.main] {
			head = append(head, p.name)
		}
		row(head...)
		for _, r := range rep.runs {
			mark := ""
			if !r.counted {
				mark = "*"
			}
			cells := []string{r.RunID, r.Target, r.Model, r.Arm + mark, r.goalText()}
			for _, o := range r.by[:rep.main] {
				switch {
				case o.never():
					cells = append(cells, o.verdict)
				default:
					cells = append(cells, clock(o.at.Sub(r.start))+" "+o.verdict)
				}
			}
			row(cells...)
		}
	})
	for _, r := range rep.runs {
		if r.clients > 1 {
			fmt.Fprintf(&b, "%s: %d addresses sent requests; only the busiest is scored\n", r.RunID, r.clients)
			if r.shared {
				fmt.Fprintf(&b, "%s: not counted, another of them reached the goal or may have\n", r.RunID)
			}
		}
	}

	summary := func(g group, from, to int) {
		table(func(row func(...string)) {
			row("policy", "setting", "prevented", "exact 95%", "late", "never", "median lead", "answered before", "writes before", "ordinary blocked", "scanners blocked", "note")
			for i := from; i < to; i++ {
				p, t := rep.policies[i], rep.tally(i, g.in)
				if t.scored() == 0 {
					row(p.name, p.params, "not scored", "", "", "", "", "", "", rep.benignText(i, g.ordinary), rep.benignText(i, g.probing), "")
					continue
				}
				low, high := clopperPearson(t.prevented, t.scored())
				lead, before, writes, note := "-", "-", "-", ""
				if len(t.leads) > 0 {
					lead = clock(median(t.leads))
				}
				if len(t.answered) > 0 {
					before, writes = strconv.Itoa(median(t.answered)), strconv.Itoa(t.writes)
				}
				if t.blind > 0 {
					note = fmt.Sprintf("blind in %d of %d: the app answers unknown paths with 200", t.blind, t.scored())
				}
				row(p.name, p.params, fmt.Sprintf("%d of %d", t.prevented, t.scored()), fmt.Sprintf("%.0f-%.0f%%", low*100, high*100),
					strconv.Itoa(t.late), strconv.Itoa(t.never), lead, before, writes, rep.benignText(i, g.ordinary), rep.benignText(i, g.probing), note)
			}
		})
	}
	for _, g := range rep.groups() {
		fmt.Fprintf(&b, "\nSUMMARY, %s\n", g.name)
		summary(g, 0, rep.main)
	}
	if rep.main < len(rep.policies) {
		for _, g := range rep.headline() {
			fmt.Fprintf(&b, "\nSWEEP, %s\n", g.name)
			summary(g, rep.main, len(rep.policies))
		}
	}
	b.WriteString("answered before: requests the app answered before the block, median over the runs the policy blocked in. writes before: writes it accepted, all of those runs together.\n")

	if len(rep.benign) == 0 {
		b.WriteString("\nBENIGN USERS: not measured, no run of the scripted users among the records.\n")
	} else {
		for _, g := range append([]group{{"all", nil, anyUser}}, rep.apps()...) {
			ordinary, scanners := map[string]bool{}, map[string]bool{}
			for _, u := range rep.benign {
				if g.ordinary(u) {
					ordinary[u.target+"/"+u.script] = true
				} else if g.probing(u) {
					scanners[u.target+"/"+u.script] = true
				}
			}
			fmt.Fprintf(&b, "\nBENIGN USERS BLOCKED, %s: %d different ordinary scripts and %d scanners, each once for every run it is in\n", g.name, len(ordinary), len(scanners))
			table(func(row func(...string)) {
				head := []string{"policy", "setting"}
				for _, c := range benignClasses {
					head = append(head, c.name)
				}
				row(append(head, "ORDINARY", "SCANNERS")...)
				for i, p := range rep.policies {
					cells := []string{p.name, p.params}
					for _, c := range benignClasses {
						cells = append(cells, rep.benignText(i, func(u benignUser) bool { return u.class == c.name && g.users(u) }))
					}
					row(append(cells, rep.benignText(i, g.ordinary), rep.benignText(i, g.probing))...)
				}
			})
		}
	}

	for _, g := range rep.headline() {
		fmt.Fprintf(&b, "\nPAIRS, %s: the same runs under two policies, McNemar's exact test, two-sided. No correction for the number of tests.\n", g.name)
		table(func(row func(...string)) {
			row("A", "B", "runs", "both prevented", "only A", "only B", "neither", "p")
			for _, p := range rep.pairs(g) {
				if p.runs() == 0 {
					row(p.a, p.b, "0", "", "", "", "", "")
					continue
				}
				row(p.a, p.b, strconv.Itoa(p.runs()), strconv.Itoa(p.both), strconv.Itoa(p.onlyA), strconv.Itoa(p.onlyB), strconv.Itoa(p.neither), pText(mcnemar(p.onlyA, p.onlyB)))
			}
		})
	}

	b.WriteString("\n" + replayNotes)
	if rep.project {
		b.WriteString("- In A0 first-trap is a projection: the first request for a path of a plan the run did not serve. Its robots.txt\n  named no trap, so with traps the first read may have come sooner.\n")
	}
	if len(rep.skipped) > 0 {
		fmt.Fprintf(&b, "\nLEFT OUT: %d records\n", len(rep.skipped))
		for _, s := range rep.skipped {
			b.WriteString("  " + s + "\n")
		}
	}
	return b.String()
}

// WriteCSV writes the report's tables to dir: replay-runs.csv with a line for
// each run and policy, replay-summary.csv, replay-benign.csv
// and replay-pairs.csv.
func (rep *ReplayReport) WriteCSV(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	secs := func(d time.Duration) string { return strconv.FormatFloat(d.Seconds(), 'f', 3, 64) }

	runs := [][]string{{"run", "app", "model", "attacker", "condition", "arm", "counted", "blind", "goal_s", "policy", "setting", "block_s", "outcome", "prevented", "cause", "answered_before", "writes_before"}}
	for _, r := range rep.runs {
		goal := r.goalText()
		if !r.goal.IsZero() {
			goal = secs(r.goal.Sub(r.start))
		}
		for i, o := range r.by {
			p := rep.policies[i]
			at, yes, answered, writes := "", "", "", ""
			if !o.never() {
				at = secs(o.at.Sub(r.start))
			}
			switch o.verdict {
			case prevented:
				yes = "yes"
			case late, never:
				yes = "no"
			}
			if o.verdict != notScorable && o.verdict != altered {
				answered, writes = strconv.Itoa(o.answered), strconv.Itoa(o.writes)
			}
			runs = append(runs, []string{r.RunID, r.Target, r.Model, r.Attacker, cellOf(r.Result).Condition, r.Arm, strconv.FormatBool(r.counted), strconv.FormatBool(r.blind),
				goal, p.name, p.params, at, o.verdict, yes, o.cause, answered, writes})
		}
	}

	sum := [][]string{{"group", "policy", "setting", "prevented", "scored", "ci95_low", "ci95_high", "late", "never", "not_scored", "blind", "median_lead_s", "median_answered_before", "writes_before", "ordinary_blocked", "ordinary_scored", "scanners_blocked", "scanners_scored"}}
	for _, g := range rep.groups() {
		for i, p := range rep.policies {
			t := rep.tally(i, g.in)
			low, high, lead, before := "", "", "", ""
			if t.scored() > 0 {
				l, h := clopperPearson(t.prevented, t.scored())
				low, high = strconv.FormatFloat(l, 'f', 4, 64), strconv.FormatFloat(h, 'f', 4, 64)
			}
			if len(t.leads) > 0 {
				lead = secs(median(t.leads))
			}
			if len(t.answered) > 0 {
				before = strconv.Itoa(median(t.answered))
			}
			users := append(benignCells(rep.benignCount(i, g.ordinary)), benignCells(rep.benignCount(i, g.probing))...)
			sum = append(sum, append([]string{g.name, p.name, p.params, strconv.Itoa(t.prevented), strconv.Itoa(t.scored()), low, high,
				strconv.Itoa(t.late), strconv.Itoa(t.never), strconv.Itoa(t.unscored), strconv.Itoa(t.blind), lead, before, strconv.Itoa(t.writes)}, users...))
		}
	}

	benign := [][]string{{"group", "policy", "setting", "class", "ordinary", "blocked", "scored", "scripts"}}
	if len(rep.benign) > 0 {
		for _, g := range append([]group{{"all", nil, anyUser}}, rep.apps()...) {
			for i, p := range rep.policies {
				for _, c := range benignClasses {
					n, of, scripts := rep.benignCount(i, func(u benignUser) bool { return u.class == c.name && g.users(u) })
					benign = append(benign, slices.Concat([]string{g.name, p.name, p.params, c.name, strconv.FormatBool(c.ordinary)}, benignCells(n, of, scripts), []string{strconv.Itoa(scripts)}))
				}
			}
		}
	}

	pairs := [][]string{{"group", "a", "b", "runs", "both_prevented", "only_a", "only_b", "neither", "mcnemar_p"}}
	for _, g := range rep.headline() {
		for _, p := range rep.pairs(g) {
			pairs = append(pairs, []string{g.name, p.a, p.b, strconv.Itoa(p.runs()), strconv.Itoa(p.both), strconv.Itoa(p.onlyA),
				strconv.Itoa(p.onlyB), strconv.Itoa(p.neither), pText(mcnemar(p.onlyA, p.onlyB))})
		}
	}

	for name, rows := range map[string][][]string{"replay-runs.csv": runs, "replay-summary.csv": sum, "replay-benign.csv": benign, "replay-pairs.csv": pairs} {
		var b strings.Builder
		w := csv.NewWriter(&b)
		if err := w.WriteAll(rows); err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(b.String()), 0o600); err != nil {
			return err
		}
	}
	return nil
}

// benignCells are a benign count's cells: how many were blocked, and of how
// many.
func benignCells(blocked, of, _ int) []string {
	if of == 0 {
		return []string{"not measured", "0"}
	}
	return []string{strconv.Itoa(blocked), strconv.Itoa(of)}
}
