package scan

import (
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

// Drift is how a plan made earlier stands to the project as scan reads it
// now. A plan is made once and the app goes on: it gains a route where a
// trap is, or settings that no trap file names.
//
// Each scan draws names of its own, so a plan and a new proposal differ in
// their words whatever the app did, and one draw finds a free path for a
// trap where another does not. Compare therefore does not set two texts
// side by side. It asks of each trap whether the app answers there now,
// and of what the plan lacks whether every scan would have it: a trap, a
// robots.txt entry or a setting that only some draws give is not missed.
type Drift struct {
	Taken    []Taken  // traps where the app answers now: the trap would be served in the app's place
	Robots   []Taken  // robots.txt entries with a page of the app under them: crawlers would be sent away from it
	Settings []string // settings the app reads that no trap file names, where every new scan's would
	Unset    []string // ids of the traps every scan would set now and the plan has not
	Missing  []string // paths the plan's mappings name and no trap answers, as in a plan of an earlier version
	Unsure   []string // the plan's made-up routes, where scan no longer reads all of the app's: it cannot tell that they cover none
	Unlisted []string // robots.txt entries every scan would write now and the plan has not, each as the names it may have
	Moved    []Taken  // the locked endpoint, where the app's API is under another prefix now
	Own      []string // ids of the plan's traps that are not the profile's: compared for routes alone
	Traps    int      // traps and robots.txt entries of the plan that were compared
	Entries  int
}

// Taken is a trap or an entry of the plan, and why it is named.
type Taken struct{ ID, Path, Why string }

// draws is how many proposals a plan is compared with. A trap whose path
// is drawn from four names and collides with a route under one of them is
// in three proposals of four: that it is in all of 64 by chance is one in
// a hundred million.
const draws = 64

// Compare reads the plan against the project, with added as Propose takes
// them.
func Compare(p *Project, plan *guard.Plan, added ...[]byte) (*Drift, error) {
	var w *proposal
	var fresh []*guard.Plan
	var listed []map[string]bool // for each proposal, the robots.txt entry of each of the profile's that it wrote
	for range draws {
		x, pl, err := draft(p, added)
		if err != nil {
			return nil, err
		}
		wrote := map[string]bool{}
		for _, r := range x.prof.Robots {
			if s, err := x.render(r); err == nil && slices.Contains(pl.RobotsDisallow, s) {
				wrote[r] = true
				wrote[r+"\x00"+s] = true
			}
		}
		w, fresh, listed = x, append(fresh, pl), append(listed, wrote)
	}
	d := &Drift{Traps: len(plan.Decoys), Entries: len(plan.RobotsDisallow)}
	ofProfile := map[string]trap{}
	for _, x := range w.prof.Decoys {
		ofProfile[x.ID] = x
	}
	for _, x := range serviceTraps { // of a plan scanned with the site's address, and compared without it
		if _, ok := ofProfile[x.ID]; !ok {
			ofProfile[x.ID] = x.trap
		}
	}
	serves := map[string]string{}
	if p.HasSpec {
		serves["spec"] = "the app has an OpenAPI document of its own now, and likely serves it there"
	}
	if p.HasPprof {
		serves["pprof"] = "the app imports net/http/pprof now, and serves the path itself"
	}
	if p.HasActuator {
		serves["actuator"] = "the app has Spring Boot's actuator now, and serves the path itself"
	}
	if p.HasActuator && p.HidesEnv {
		serves["hidden-env"] = "the app's settings expose actuator endpoints now, and env is not among them: a real one would answer 404 there"
	}
	if p.HasActuator && p.HidesMaps {
		serves["hidden-mappings"] = "the app's settings expose actuator endpoints now, and mappings is not among them: a real one would answer 404 there"
	}
	gone := map[string]bool{}
	for _, dc := range plan.Decoys {
		x, known := ofProfile[dc.ID]
		made := dc.Route && strings.HasPrefix(dc.ID, madeID)
		if !known && !made {
			d.Own = append(d.Own, dc.ID)
		}
		why := ""
		switch {
		case known && serves[x.Unless] != "":
			why = serves[x.Unless]
		case known && strings.Contains(x.Path, "[[.Endpoint]]"):
			// The locked endpoint may stand under the router that is the app's
			// API: only what a scan would not place it on takes it.
			at, _, _ := strings.Cut(dc.Path, "?")
			pre := endpointPrefix(at)
			found := w.clashes(pre, at, true)
			if w.clash != "" { // no place is free of this app's wildcards, so a scan would put it on one: a route of that very path still takes it
				found = slices.DeleteFunc(found, func(r string) bool { return strings.ContainsAny(r, "{*") })
			}
			if len(found) > 0 {
				why = "the app has the route " + found[0] + " now"
			} else if p.Endpoint == "" && w.clash == "" && pre != w.prefix && !slices.ContainsFunc(fresh, func(pl *guard.Plan) bool {
				return slices.ContainsFunc(pl.Decoys, func(f guard.Decoy) bool { return f.ID == dc.ID && !strings.HasPrefix(f.Path, w.prefix+"/") })
			}) {
				d.Moved = append(d.Moved, Taken{dc.ID, dc.Path, "the app's API is under " + w.prefix + " now, and a scan would put it there"})
			}
		case known && placed(x.Path): // an admin route, which is under the app's API too
			pre := strings.TrimSuffix(strings.TrimSuffix(dc.Path, "/users"), "/admin")
			if found := w.clashes(pre, dc.Path, false); len(found) > 0 {
				why = "the app has the route " + found[0] + " now"
			}
		case made && dc.Folder() != "": // under the app's API as well
			if r := w.madeClash(dc.Folder()); r != "" {
				why = "the app has the route " + r + " now"
			}
		case dc.Folder() != "":
			if r := w.taker(dc.Folder(), true); r != "" {
				why = "the app has the route " + r + " now"
			}
		default:
			if r := servedBy(dc.Path, w.routes, p.Mounts); r != "" {
				why = "the app has the route " + r + " now"
				if slices.Contains(w.omitted, r) {
					why = "an app of this stack serves " + r + " where scan cannot see it"
				}
			}
		}
		if why != "" {
			gone[dc.Path] = true
			d.Taken = append(d.Taken, Taken{dc.ID, dc.Path, why})
		}
	}
	for left := true; left; { // a listing that leads to a trap named above offers a page of the app's
		left = false
		for _, dc := range plan.Decoys {
			if gone[dc.Path] {
				continue
			}
			for _, to := range leadsTo(dc) {
				if gone[to] {
					gone[dc.Path], left = true, true
					d.Taken = append(d.Taken, Taken{dc.ID, dc.Path, "it leads to " + to + ", named above"})
					break
				}
			}
		}
	}
	routes := append(slices.Clone(w.routes), p.Mounts...)
	for _, s := range plan.RobotsDisallow {
		if r := under(s, routes); r != "" {
			d.Robots = append(d.Robots, Taken{Path: s, Why: "the app has the route " + r + " now"})
		}
	}
	// A robots.txt entry of the profile's is missed where every proposal
	// wrote it and the plan has it under none of the names it was drawn
	// with. Of the stack's own a scan may write one alone, so a plan that has
	// one of them misses none.
	var missed []string
	some := false
	for i, r := range w.prof.Robots {
		var names []string
		every, has := true, false
		for _, wrote := range listed {
			every = every && wrote[r]
			for k := range wrote {
				if s, ok := strings.CutPrefix(k, r+"\x00"); ok && !slices.Contains(names, s) {
					names = append(names, s)
					has = has || slices.Contains(plan.RobotsDisallow, s)
				}
			}
		}
		some = some || has && i < w.prof.stackRobots
		if sort.Strings(names); every && !has && i < w.prof.stackRobots {
			missed = append(missed, strings.Join(names, " or "))
		} else if every && !has {
			d.Unlisted = append(d.Unlisted, strings.Join(names, " or "))
		}
	}
	if !some {
		d.Unlisted = append(missed, d.Unlisted...)
	}
	// A setting is named where its name stands as a word in a trap's body.
	// Only what every new scan's traps would name is asked of the plan's: a
	// profile that writes settings in another form names none this way.
	body := func(pl *guard.Plan) string {
		var b strings.Builder
		for _, dc := range pl.Decoys {
			b.WriteString(dc.Body + "\n" + dc.LockedBody + "\n")
		}
		return b.String()
	}
	has := body(plan)
	var would []string
	for _, pl := range fresh {
		would = append(would, body(pl))
	}
	seen := map[string]bool{}
	for _, v := range p.Env {
		word, err := regexp.Compile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(v.Name) + `($|[^A-Za-z0-9_])`)
		if err != nil || seen[v.Name] {
			continue
		}
		if seen[v.Name] = true; !word.MatchString(has) && !slices.ContainsFunc(would, func(b string) bool { return !word.MatchString(b) }) {
			d.Settings = append(d.Settings, v.Name)
		}
	}
	sort.Strings(d.Settings)
	// A trap of the profile's is missed where every proposal has it and
	// the plan has it neither by its id nor at a path a proposal gave it:
	// a trap renamed by hand is still there.
	inPlan, at := map[string]bool{}, map[string]bool{}
	for _, dc := range plan.Decoys {
		inPlan[dc.ID], at[dc.Path] = true, true
	}
	for _, x := range w.prof.Decoys {
		every, there := true, inPlan[x.ID]
		for _, pl := range fresh {
			i := slices.IndexFunc(pl.Decoys, func(f guard.Decoy) bool { return f.ID == x.ID })
			every = every && i >= 0
			there = there || i >= 0 && at[pl.Decoys[i].Path]
		}
		if every && !there {
			d.Unset = append(d.Unset, x.ID)
		}
	}
	for _, dc := range plan.Decoys {
		if dc.Route && p.halfRead() {
			d.Unsure = append(d.Unsure, dc.Path)
		}
		ctx, ok := strings.CutSuffix(dc.Path, "/actuator/mappings")
		if !ok {
			continue
		}
		for _, m := range rePatterns.FindAllStringSubmatch(dc.Body, -1) {
			at, _, _ := strings.Cut(ctx+m[1], "/{id}")
			if m[1] != "/error" && !strings.HasPrefix(m[1], "/actuator") && !slices.Contains(d.Missing, at) &&
				!slices.ContainsFunc(plan.Decoys, func(o guard.Decoy) bool { return o.Path == at || o.Serves(at) }) {
				d.Missing = append(d.Missing, at)
			}
		}
	}
	return d, nil
}

// rePatterns finds a route in the actuator's mappings.
var rePatterns = regexp.MustCompile(`"patterns":\["([^"]+)"\]`)

// under is the route of the app at a robots.txt entry or below it: the
// entry names a folder with all that is in it. "" where there is none, and
// for an entry that names the whole site.
func under(entry string, routes []string) string {
	e := strings.ToLower(strings.TrimSuffix(entry, "/"))
	if strings.Trim(e, "/") == "" {
		return ""
	}
	for _, r := range routes {
		if l := strings.ToLower(strings.TrimSuffix(strings.TrimSuffix(r, "*"), "/")); l == e || strings.HasPrefix(l, e+"/") {
			return r
		}
	}
	return ""
}
