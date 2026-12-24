package scan

import (
	"bytes"
	"crypto/rand"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

//go:embed profiles/*.json
var profiles embed.FS

// A profile holds one stack's trap files. Its strings are templates with
// [[ ]] delimiters, so the plan's own {{hex NAME}} placeholders pass through.
type profile struct {
	EnvDefaults map[string]string `json:"env_defaults"` // production values that win over an example's and over a fake hex secret; templates too
	ExtraEnv    []string          `json:"extra_env"`    // settings the traps name whatever the app reads: the locks' own, and those the framework reads by itself
	UsualEnv    []string          `json:"usual_env"`    // settings many an app of the stack reads: named only for one whose settings scan found none of
	Robots      []string          `json:"robots_disallow"`
	Omit        []string          `json:"omit"` // paths the app serves where scan cannot see, as check finds them: no trap goes there
	Decoys      []trap            `json:"decoys"`
	stackRobots int               // how many of Robots, the first, are the stack's own
	asked       map[string]bool   // names in the operator's own ExtraEnv
	given       map[string]string // the operator's own EnvDefaults: these stand as they are
}

type trap struct {
	guard.Decoy
	Unless string `json:"unless"` // spec, pprof or actuator: the app likely serves this path itself when it has one; hidden-env, hidden-mappings: its own /actuator lists no env, or no mappings; no-appsettings: an ASP.NET app that reads none
	added  bool   // the operator's, from --add: it replaces the stack's at the path both render to
}

// proposal is a Propose under way.
type proposal struct {
	p                     *Project
	prof                  profile // the stack's, with the operator's own traps in it
	d                     data    // what the profile's templates are filled from
	defaults              map[string]string
	chosen                map[string]bool   // the settings of defaults whose value is the operator's
	examples              map[string]string // each setting's example, "" where it has none
	viaAPI                bool              // the app sends mail through a provider's API, not a mail server
	layout                map[string]place  // where the app's example env file has each setting
	loop                  string            // the loopback address the settings reach the app's services at, "" for each by its container's name
	clash                 string            // what of the app may answer at the locked endpoint all the same
	prefix                string            // where the app's API is, as the locked endpoint is put under it
	mount                 string            // and as the admin routes are: /identity/api/v2 for /identity/api/v2/user/login
	routes                []string          // the app's, also as written under each mount, and what the profile omits
	mounts                []string          // the app's, also as written under each other mount
	loose                 map[string]bool   // those of routes and mounts that a part starting with a parameter makes: /{base}/* on its own, or under a mount
	omitted               []string          // as routes: the path of an omit with a query, and a folder with everything in it
	openAI                bool              // the app talks to an LLM in OpenAI's form
	claude                bool              // and in Anthropic's
	bodies                map[string]string // the traps' bodies after a first pass, for size
	unaddressed, unfilled []string          // settings left out: the app's own address, and required ones with no value
	own                   *ownSettings      // the app's own config file, nil where it has none
	gone                  map[string]bool   // traps left out where the app answers, and those that lead to them
}

// Propose writes a plan for the project, in a stable order, and checks it
// the way serve will.
//
// Each of added is a profile of the operator's own, in the same format: its
// traps join the stack's, replacing one at the same path or with the same
// id, and its settings, defaults and robots entries join the stack's too.
func Propose(p *Project, added ...[]byte) ([]byte, error) {
	w, plan, err := draft(p, added)
	if err != nil {
		return nil, err
	}
	p.Clash, p.Unaddressed, p.Unfilled = w.clash, w.unaddressed, w.unfilled
	p.Beside(plan)
	if err := w.thin(plan); err != nil {
		return nil, err
	}
	out, err := json.MarshalIndent(plan, "", "  ")
	if err != nil {
		return nil, err
	}
	if _, err := guard.ParsePlan(out); err != nil {
		return nil, fmt.Errorf("the proposed plan is not valid: %w", err)
	}
	return append(out, '\n'), nil
}

// draft makes the plan, and keeps what it was made from.
func draft(p *Project, added [][]byte) (*proposal, *guard.Plan, error) {
	prof, err := loadProfile(p.Stack, added)
	if err != nil {
		return nil, nil, err
	}
	w := &proposal{p: p, prof: prof, d: newData(p), defaults: map[string]string{}, examples: map[string]string{}, gone: map[string]bool{}}
	w.keepOffNames()
	w.placeProfiles()
	if p.Stack == "dotnet-aspnet" {
		if w.d.BackupFile = "appsettings.Production.json"; p.noSettings {
			w.d.BackupFile = "production.env"
		}
	}
	if err := w.placeEndpoint(); err != nil {
		return nil, nil, err
	}
	if err := w.placeServices(); err != nil {
		return nil, nil, err
	}
	if err := w.fillEnv(); err != nil {
		return nil, nil, err
	}
	plan, err := w.traps()
	if err != nil {
		return nil, nil, err
	}
	if err := w.robots(plan); err != nil {
		return nil, nil, err
	}
	return w, plan, nil
}

// loadProfile reads a stack's profile and puts the operator's own into it.
func loadProfile(stack string, added [][]byte) (prof profile, err error) {
	raw, err := profiles.ReadFile("profiles/" + stack + ".json")
	if err != nil {
		return prof, fmt.Errorf("no profile %q", stack)
	}
	decode := func(raw []byte, v *profile) error {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		return dec.Decode(v)
	}
	if err := decode(raw, &prof); err != nil {
		return prof, fmt.Errorf("profile %s: %w", stack, err)
	}
	prof.EnvDefaults = maps.Clone(prof.EnvDefaults)
	prof.stackRobots, prof.asked, prof.given = len(prof.Robots), map[string]bool{}, map[string]string{}
	for i, raw := range added {
		var own profile
		if err := decode(raw, &own); err != nil {
			return prof, fmt.Errorf("added traps %d: %w", i+1, err)
		}
		for _, x := range own.Decoys {
			prof.Decoys = slices.DeleteFunc(prof.Decoys, func(y trap) bool { return y.Path == x.Path || y.ID == x.ID })
		}
		for _, x := range own.Decoys {
			x.added = true
			prof.Decoys = append(prof.Decoys, x)
		}
		prof.ExtraEnv = append(prof.ExtraEnv, own.ExtraEnv...)
		for _, n := range own.ExtraEnv {
			prof.asked[n] = true
		}
		prof.UsualEnv = append(prof.UsualEnv, own.UsualEnv...)
		prof.Robots = append(prof.Robots, own.Robots...)
		for _, o := range own.Omit {
			if !strings.HasPrefix(o, "/") {
				return prof, fmt.Errorf("added traps %d: omit %q is not an absolute path", i+1, o)
			}
		}
		prof.Omit = append(prof.Omit, own.Omit...)
		if prof.EnvDefaults == nil {
			prof.EnvDefaults = map[string]string{}
		}
		maps.Copy(prof.EnvDefaults, own.EnvDefaults)
		maps.Copy(prof.given, own.EnvDefaults)
	}
	return prof, nil
}

// placeEndpoint names the locked endpoint: a path beside the app's own API
// that no route of the app answers.
func (w *proposal) placeEndpoint() error {
	// A catch-all such as Django's admin site or a proxy is another app's, not this one's API.
	// Spring's context path is in every URL of the app, so it is no secret; the API's own prefix is read below it.
	ctx := w.p.ContextPath
	if guard.HasTell(ctx) {
		ctx = ""
	}
	routes := slices.DeleteFunc(slices.Clone(w.p.Routes), func(r string) bool { return strings.Count(r, "/") == 2 && strings.HasSuffix(r, "/*") })
	for i, r := range routes {
		if ctx != "" && strings.HasPrefix(r, ctx+"/") {
			routes[i] = strings.TrimPrefix(r, ctx)
		}
	}
	if w.p.Stack == "node-nextjs" { // a page, such as /docs/start, is none of its API
		routes = slices.DeleteFunc(routes, func(r string) bool { return !strings.HasPrefix(r, "/api/") })
	}
	prefix := apiPrefix(routes)
	if len(w.p.Mounts) > 0 { // routes written on a mounted router do not carry its prefix
		var m []string
		for _, x := range w.p.Mounts {
			m = append(m, strings.TrimSuffix(x, "/")+"/*")
		}
		prefix = apiPrefix(m)
	}
	if prefix = ctx + prefix; prefix == "" {
		prefix = "/api"
	}
	// A route written on a mounted router may be relative to any mount, and
	// so may a router mounted on a router: router.use('/internal', x) under app.use('/api', router).
	w.routes, w.mounts = slices.Clone(w.p.Routes), slices.Clone(w.p.Mounts)
	// Many a route is the same under two mounts, and a large app has tens
	// of thousands of these pairs: each is kept once.
	w.loose = map[string]bool{}
	joiner := func(to *[]string) func(m, r string) {
		seen := map[string]bool{}
		for _, x := range *to {
			seen[x], w.loose[x] = true, param(x)
		}
		return func(m, r string) {
			x, firm := path.Join(m, r), !param(m) && !param(r)
			if !seen[x] {
				seen[x], w.loose[x] = true, !firm
				*to = append(*to, x)
			} else if firm {
				w.loose[x] = false
			}
		}
	}
	addRoute, addMount := joiner(&w.routes), joiner(&w.mounts)
	for _, m := range w.p.Mounts {
		if m == "/" {
			continue
		}
		for _, r := range w.p.Routes {
			if r != "/*" {
				addRoute(m, r)
			}
		}
		for _, n := range w.p.Mounts {
			if n != "/" && m != n {
				addMount(m, n)
			}
		}
	}
	for _, o := range w.prof.Omit {
		o, _, _ = strings.Cut(o, "?")
		if w.omitted = append(w.omitted, o); strings.HasSuffix(o, "/") {
			w.omitted = append(w.omitted, o+"*")
		}
	}
	w.routes = append(w.routes, w.omitted...)
	w.prefix = prefix
	if at := w.p.Endpoint; at != "" {
		if err := ValidEndpoint(at); err != nil {
			return err
		}
		w.d.Endpoint, w.d.InPath = at, false // the path the operator chose, as it stands
		w.clash = strings.Join(w.clashes(endpointPrefix(at), at, true), " and ")
	} else {
		w.pickEndpoint(prefix)
	}
	w.placeAdmin(ctx, routes)
	w.d.EndpointDir = path.Dir(w.d.Endpoint)
	w.d.ExportURL = w.d.Endpoint + "?" + w.d.Tenant + "={{hex " + w.d.Export + "}}"
	if w.d.InPath {
		// robots.txt names the folder of all that is there, as for the other form.
		w.d.EndpointDir = path.Dir(path.Dir(w.d.EndpointDir))
		w.d.ExportURL = strings.Replace(w.d.Endpoint, "{"+w.d.Tenant+"}", "{{uuid "+w.d.Export+"}}", 1)
	}
	return nil
}

// pickEndpoint takes the first place where nothing of the app may answer.
// Where there is none, a route that starts with a parameter, such as
// /{owner}/{name}, is left out of account: it answers every path of its
// length, as a catch-all does. And where each place is still taken, as
// under a mount such as /api/{tenant}, it takes the one the app is least
// likely to use, and keeps what may answer there for the operator to read.
func (w *proposal) pickEndpoint(prefix string) {
	var places [][2]string // each with the prefix it is under
	// Under the API's prefix, or at the root where a catch-all there, such as app.all('/api/*'), may be a proxy.
	for _, pre := range []string{prefix, ""} {
		// The folder names picks from first, then others an app's own back office uses less often.
		for _, c := range []string{"/" + w.d.Internal + "/export", "/" + w.d.Internal + "/accounts/export", "/internal/export", "/internal/accounts/export", "/_internal/export",
			"/ops/export", "/backoffice/export", "/admin/export", "/private/export", "/staff/export", "/svc/export"} {
			if w.d.InPath {
				c = strings.TrimSuffix(strings.TrimSuffix(c, "/export"), "/accounts") + "/" + w.d.Tenant + "s/{" + w.d.Tenant + "}/export"
			}
			if x := [2]string{pre, pre + c}; !slices.Contains(places, x) {
				places = append(places, x)
			}
		}
	}
	for _, firm := range []bool{false, true} {
		for _, x := range places {
			if len(w.clashes(x[0], x[1], firm)) == 0 {
				w.d.Endpoint = x[1]
				return
			}
		}
		if w.d.InPath { // no folder would be the trap's alone: the value goes in the query
			w.d.InPath = false
			w.pickEndpoint(prefix)
			return
		}
	}
	least := 0
	for _, x := range places {
		found, weight := w.clashes(x[0], x[1], true), 0
		for _, r := range found {
			if weight++; !strings.ContainsAny(r, "{*") {
				weight += len(w.routes) + len(w.mounts) // the very path: any other place is better
			}
		}
		if w.d.Endpoint == "" || weight < least {
			w.d.Endpoint, least = x[1], weight
			w.clash = strings.Join(found[:min(len(found), 3)], " and ")
		}
	}
}

// reEndpoint is a path the locked endpoint may be put at by hand: it needs
// a folder of its own, which robots.txt names, and no character that is
// sent another way than it is written.
var reEndpoint = regexp.MustCompile(`^(?:/[A-Za-z0-9_~-][A-Za-z0-9._~-]*){2,}$`)

// ValidEndpoint says what is wrong with a path given for the locked
// endpoint.
func ValidEndpoint(at string) error {
	switch {
	case !reEndpoint.MatchString(at):
		return fmt.Errorf("the locked endpoint needs a path with a folder, of letters, digits, and . _ ~ or -, such as /api/ops/export: got %q", at)
	case guard.HasTell(at):
		return fmt.Errorf("the locked endpoint %s has a word that gives the trap away", at)
	}
	return nil
}

// endpointPrefix is the prefix a locked endpoint was put under: its path
// less the folder and the name a scan gives it, and the folder with the
// client's own value where the path has one.
func endpointPrefix(at string) string {
	at = strings.TrimSuffix(at, "/export")
	if i := strings.Index(at, "/{"); i >= 0 {
		at = path.Dir(at[:i])
	}
	pre := path.Dir(strings.TrimSuffix(at, "/accounts"))
	if pre == "/" || pre == "." {
		return ""
	}
	return pre
}

// param tells a route or a mount that starts with a parameter or a
// wildcard. It answers every path of its length, as a catch-all does.
func param(r string) bool { return strings.HasPrefix(r, "/{") || strings.HasPrefix(r, "/*") }

// clashes is what of the app answers at, where the locked endpoint would
// stand under the prefix pre: a route, or a router mounted below the
// prefix, as the path of everything in it. None where the path is free.
// With firm, what a parameter at a route's own start matches is left out.
//
// Where at has a value in it, the folder the value stands in must be the
// trap's alone: an Ingress routes it whole. There a route or a router at
// that folder or below it is one too.
func (w *proposal) clashes(pre, at string, firm bool) []string {
	var found []string
	folder, _, valued := strings.Cut(at, "/{")
	for _, r := range w.routes {
		// A catch-all answers every unknown path: a trap shadows only that, as every trap does.
		if r != "/*" && (matches(at, r) || valued && within(r, folder)) && !(firm && w.loose[r]) {
			found = append(found, r)
		}
	}
	for _, m := range w.mounts { // nor is it inside one of the app's own routers, whose routes scan may not have read
		if firm && w.loose[m] {
			continue
		}
		if valued && within(m, folder) {
			found = append(found, "/"+strings.Trim(m, "/")+"/*")
			continue
		}
		if m = strings.Trim(m, "/"); m != "" && !strings.HasPrefix(m, "{") && strings.Count("/"+m, "/") > strings.Count(pre, "/") && matches(at, "/"+m+"/*") {
			found = append(found, "/"+m+"/*")
		}
	}
	return found
}

// within tells whether a route's pattern, or a mount, may answer at folder
// or below it.
func within(pattern, folder string) bool {
	pattern, folder = strings.Trim(pattern, "/"), strings.Trim(folder, "/")
	for more := true; more; {
		var seg, q string
		seg, folder, more = strings.Cut(folder, "/")
		var left bool
		q, pattern, left = strings.Cut(pattern, "/")
		if q == "*" {
			return true
		}
		if !strings.EqualFold(q, seg) && !strings.HasPrefix(q, "{") || more && !left {
			return false
		}
	}
	return true
}

// traps fills in the profile's traps, less those at a path the app answers
// and those that lead to one.
func (w *proposal) traps() (*guard.Plan, error) {
	plan := &guard.Plan{}
	var err error
	serves := map[string]bool{"": false, "spec": w.p.HasSpec, "pprof": w.p.HasPprof, "actuator": w.p.HasActuator, "hidden-env": w.p.HasActuator && w.p.HidesEnv, "hidden-mappings": w.p.HasActuator && w.p.HidesMaps, "no-appsettings": w.p.noSettings}
	for pass := range 2 { // the second knows every body, so a listing can give a file's size
		plan.Decoys = nil
		added := map[string]bool{}
		for _, x := range w.prof.Decoys {
			skip, ok := serves[x.Unless]
			if !ok {
				return nil, fmt.Errorf("profile %s, trap %s: unless %q is not spec, pprof, actuator, hidden-env, hidden-mappings or no-appsettings", w.p.Stack, x.ID, x.Unless)
			}
			if skip {
				continue
			}
			dc := x.Decoy
			// A listing of a file left out goes with it, and so does a trap under
			// a context path whose word, such as canary, would give the trap away.
			lost := guard.HasTell(w.p.ContextPath) && reUnderContext.MatchString(x.Path+x.Body+x.LockedBody)
			for _, f := range []*string{&dc.Path, &dc.Body, &dc.LockedBody, &dc.ContentType, &dc.Requires} {
				if *f, err = w.render(*f); errors.Is(err, errGone) {
					lost = true
				} else if err != nil {
					return nil, fmt.Errorf("profile %s, trap %s: %w", w.p.Stack, dc.ID, err)
				}
			}
			dc.Headers = maps.Clone(dc.Headers) // rendered apart from the profile's, which every pass reads
			for k, v := range dc.Headers {
				if dc.Headers[k], err = w.render(v); err != nil {
					return nil, fmt.Errorf("profile %s, trap %s, header %s: %w", w.p.Stack, dc.ID, k, err)
				}
			}
			if dc.Path == "" { // an admin route that found no free place
				continue
			}
			// The locked endpoint and the admin routes were put where no route is.
			if lost || !placed(x.Path) && served(dc.Path, w.routes, w.p.Mounts) {
				w.gone[dc.Path] = true
				continue
			}
			if !x.added && (dc.ID == "actuator-index" || dc.ID == "actuator-env") {
				// Spring Boot 4 sends these two with a length where they fit in Tomcat's 8 KB, 3 none of its actuator's.
				dc.Length = w.d.Boot == 4 && guard.Size(dc.Body) <= 8192
				dc.Chunked = !dc.Length
			}
			plan.Decoys = append(plan.Decoys, dc)
			if x.added {
				added[dc.Path] = true
			}
		}
		// An added trap replaces the stack's at the path both render to:
		// /actuator/env written out replaces [[.Actuator]]/env.
		plan.Decoys = slices.DeleteFunc(plan.Decoys, func(d guard.Decoy) bool {
			i := slices.IndexFunc(w.prof.Decoys, func(x trap) bool { return x.ID == d.ID })
			return added[d.Path] && !w.prof.Decoys[i].added
		})
		if pass == 0 {
			w.bodies = map[string]string{}
			for _, dc := range plan.Decoys {
				w.bodies[dc.Path] = dc.Text()
			}
		}
	}
	for left := true; left; { // a listing or a redirect that leads to a trap left out is left out too
		left = false
		plan.Decoys = slices.DeleteFunc(plan.Decoys, func(d guard.Decoy) bool {
			for _, to := range leadsTo(d) {
				if w.gone[to] {
					w.gone[d.Path], left = true, true
					return true
				}
			}
			return false
		})
	}
	return plan, nil
}

func (w *proposal) robots(plan *guard.Plan) error {
	for _, r := range w.prof.Robots {
		s, err := w.render(r)
		if err != nil {
			return err
		}
		// Not a folder the app has a page in, a router's or a catch-all's: robots.txt would send crawlers away from it.
		// A parameter may match the folder too, but seldom names it.
		if under(s, append(slices.Clone(w.routes), w.p.Mounts...)) == "" && !served(s, w.omitted, nil) {
			plan.RobotsDisallow = append(plan.RobotsDisallow, s)
		}
	}
	sort.Strings(plan.RobotsDisallow)
	plan.RobotsDisallow = slices.Compact(plan.RobotsDisallow)
	return nil
}

// thin leaves one of the stack's robots.txt entries out of some plans, so
// that no two lines side by side mark every deployment. The operator's own
// entries stay.
func (w *proposal) thin(plan *guard.Plan) error {
	var own []string // the stack's, as this plan has them
	for i, r := range w.prof.Robots {
		s, err := w.render(r)
		if err != nil {
			return err
		}
		if i >= w.prof.stackRobots {
			own = slices.DeleteFunc(own, func(o string) bool { return o == s })
		} else if slices.Contains(plan.RobotsDisallow, s) {
			own = append(own, s)
		}
	}
	if keep := w.d.Crumbs - 2; keep >= 0 && len(own) == 2 {
		plan.RobotsDisallow = slices.DeleteFunc(plan.RobotsDisallow, func(s string) bool { return s == own[1-keep] })
	}
	return nil
}

// apiPrefix is the most common start of the app's routes that looks like a
// public API's: a first segment, with a version segment after it if there
// is one. "" where none does.
func apiPrefix(routes []string) string {
	count := map[string]int{}
	for _, r := range routes {
		seg := strings.Split(strings.Trim(r, "/"), "/")
		if len(seg) < 2 || strings.ContainsAny(seg[0], "{*") || seg[1] == "{action}" { // an MVC controller's pages are not its API
			continue
		}
		p := "/" + seg[0]
		if reVersion.MatchString(seg[1]) {
			p += "/" + seg[1]
		}
		// Only a prefix that reads as a public API's, as /api or /v1: the
		// endpoint's folder is published in robots.txt and the traps, and a
		// router at /admin-9f3 or /_ops may be one the app keeps unlisted.
		if reRoutePath.MatchString(p) {
			count[p]++
		}
	}
	best := ""
	for p, n := range count {
		if n > count[best] || (n == count[best] && p < best) {
			best = p
		}
	}
	return best
}

// matches tells whether a route's pattern answers the path p, or one of
// the paths p stands for where a folder of it is written {name}. A large app
// has tens of thousands of patterns, so it splits neither into a slice.
func matches(p, pattern string) bool {
	p, pattern = strings.Trim(p, "/"), strings.Trim(pattern, "/")
	for left := true; ; {
		q, rest, more := strings.Cut(pattern, "/")
		if q == "*" {
			return true
		}
		if !left {
			return false
		}
		var seg string
		seg, p, left = strings.Cut(p, "/")
		if !strings.EqualFold(q, seg) && !strings.HasPrefix(q, "{") && !strings.HasPrefix(seg, "{") { // ASP.NET and Express match in any case
			return false
		}
		if !more {
			return !left
		}
		pattern = rest
	}
}

var (
	errGone        = errors.New("the trap it names is left out")
	reUnderContext = regexp.MustCompile(`\[\[\s*\.(Actuator|APIDocs|Context)\b`) // the paths Spring serves under its context path
	reHref         = regexp.MustCompile(`href=["']([^"'#?]*)`)
)

// leadsTo is where a trap's links and its redirect lead, as absolute paths.
func leadsTo(d guard.Decoy) []string {
	var to []string
	for _, m := range reHref.FindAllStringSubmatch(d.Body, -1) {
		to = append(to, m[1])
	}
	if l := d.Headers["Location"]; l != "" {
		to = append(to, l)
	}
	for i, t := range to {
		if dir := strings.HasSuffix(t, "/"); t != "" && !strings.HasPrefix(t, "/") && !strings.Contains(t, "://") {
			if t = path.Join(path.Dir(d.Path+"x"), t); dir && t != "/" {
				t += "/"
			}
			to[i] = t
		}
	}
	return to
}

// served tells whether the app answers a trap's path itself: a route names
// it, or a router is mounted above it. A route that starts with a parameter
// answers every path, as a catch-all does, and shadows nothing.
func served(trap string, routes, mounts []string) bool {
	return servedBy(trap, routes, mounts) != ""
}

// servedBy is the route that answers a trap's path, or the mount above it
// as the path of everything under it; "" when the app answers neither.
func servedBy(trap string, routes, mounts []string) string {
	trap, _, _ = strings.Cut(trap, "?") // a trap for one query stands in front of the path's route too
	for _, r := range routes {
		if first, _, _ := strings.Cut(strings.TrimPrefix(r, "/"), "/"); first != "" && first != "*" && !strings.HasPrefix(first, "{") && matches(trap, r) {
			return r
		}
	}
	for _, m := range mounts {
		if l := strings.ToLower(strings.TrimSuffix(m, "/")); l != "" && (strings.ToLower(trap) == l || strings.HasPrefix(strings.ToLower(trap), l+"/")) {
			return strings.TrimSuffix(m, "/") + "/*"
		}
	}
	return ""
}

// Write saves the plan and a new deployment secret. It replaces neither. A
// secret that is there is kept, and kept says so: a new one would stop every
// fake secret already handed out from being recognised.
func Write(planFile, secretFile string, plan []byte) (kept bool, err error) {
	if _, err := os.Stat(planFile); err == nil {
		return false, fmt.Errorf("%s exists and scan does not replace it: move it away, or name another with --plan-out", planFile)
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	if _, err := guard.LoadSecret(secretFile); err == nil {
		kept = true
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, fmt.Errorf("%s exists, scan does not replace it and serve would not take it: %w", secretFile, err)
	}
	key := make([]byte, 32)
	rand.Read(key)
	var made []string
	defer func() {
		if err != nil { // half a pair is worse than none: a secret with no plan invites a second scan
			for _, f := range made {
				os.Remove(f)
			}
		}
	}()
	for _, w := range []struct {
		name string
		body []byte
	}{{secretFile, []byte(hex.EncodeToString(key) + "\n")}, {planFile, plan}} {
		if kept && w.name == secretFile {
			continue
		}
		f, err := os.OpenFile(w.name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return kept, err
		}
		made = append(made, w.name)
		_, err = f.Write(w.body)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return kept, err
		}
	}
	return kept, nil
}
