package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

// compared is the drift of a plan scanned from one tree against another.
func compared(t *testing.T, plan *guard.Plan, dir string, added ...[]byte) *Drift {
	t.Helper()
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	d, err := Compare(p, plan, added...)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A plan stands to the source it was scanned from as current, whatever
// names each scan drew: every sample app, several draws each.
func TestComparingAPlanWithItsOwnSourceFindsNothing(t *testing.T) {
	apps, err := filepath.Glob("testdata/*-app")
	if err != nil || len(apps) < 10 {
		t.Fatal(apps, err)
	}
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	for _, app := range apps {
		// Each app on its own: they only read drawNames, which is put back
		// once all of them are done.
		t.Run(filepath.Base(app), func(t *testing.T) {
			t.Parallel()
			for range 3 {
				plan, _ := propose(t, filepath.Base(app))
				d := compared(t, plan, app)
				if len(d.Taken)+len(d.Robots)+len(d.Settings)+len(d.Unset)+len(d.Unlisted)+len(d.Moved)+len(d.Own) > 0 || d.Traps != len(plan.Decoys) || d.Entries != len(plan.RobotsDisallow) {
					t.Fatalf("%s: %+v", app, d)
				}
			}
		})
	}
}

// moved is a copy of the node sample app with more written to its server,
// its example settings, and files of its own.
func moved(t *testing.T, server, env string, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.CopyFS(dir, os.DirFS("testdata/node-app")); err != nil {
		t.Fatal(err)
	}
	add := func(name, text string) {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o644)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		f.WriteString(text)
	}
	add("src/server.js", server)
	add(".env.example", env)
	for name, text := range files {
		add(name, text)
	}
	return dir
}

func TestCompareNamesWhereTheAppMoved(t *testing.T) {
	drew := drawNames
	drawNames = func(org, repo string) names {
		n := bothEntries(org, repo)
		n.Backup, n.Internal, n.File, n.InPath = "backup", "internal", 0, false
		return n
	}
	defer func() { drawNames = drew }()
	plan, _ := propose(t, "node-app")
	paths := func(x []Taken) string {
		var s []string
		for _, t := range x {
			s = append(s, t.Path)
		}
		return strings.Join(s, " ")
	}

	// A route where a trap is, in any case, as Express matches: the trap,
	// the listing that leads to it, and the redirect that leads there.
	d := compared(t, plan, moved(t, "app.get('/Backup/config.json', download)\n", "", nil))
	if paths(d.Taken) != "/backup/config.json /backup/ /backup" || !strings.Contains(d.Taken[0].Why, "the route /Backup/config.json") || !strings.Contains(d.Taken[1].Why, "leads to /backup/config.json") || paths(d.Robots) != "/backup/" {
		t.Errorf("a route at a trap's file, which is a page in the folder robots.txt names: %+v", d)
	}
	// A page of the app's at the folder robots.txt names.
	d = compared(t, plan, moved(t, "app.get('/backup', page)\n", "", nil))
	if paths(d.Robots) != "/backup/" || !slices.ContainsFunc(d.Taken, func(x Taken) bool { return x.Path == "/backup" }) {
		t.Errorf("a page at a folder robots.txt names: %+v", d)
	}
	// A route at the locked endpoint takes it; the router that is the
	// app's API, mounted above it, does not.
	d = compared(t, plan, moved(t, "app.get('/api/v1/internal/export', all)\n", "", nil))
	if paths(d.Taken) != "/api/v1/internal/export" || d.Taken[0].ID != "export" {
		t.Errorf("a route at the locked endpoint: %+v", d)
	}
	if d = compared(t, plan, moved(t, "app.use('/api/v1', router)\n", "", nil)); len(d.Taken) != 0 {
		t.Errorf("the API's own router above the locked endpoint: %+v", d)
	}
	// An OpenAPI document of the app's own.
	d = compared(t, plan, moved(t, "", "", map[string]string{"openapi.json": `{"openapi":"3.0.0","paths":{}}`}))
	if paths(d.Taken) != "/openapi.json /swagger.json" || !strings.Contains(d.Taken[0].Why, "OpenAPI document of its own") {
		t.Errorf("an OpenAPI file: %+v", d)
	}
	// A setting the app gained: behind, and nothing in the way. One that a
	// trap names already, inside another word or not, is not named twice.
	d = compared(t, plan, moved(t, "", "STRIPE_SECRET=\nSENTRY_DSN=\n", nil))
	if len(d.Taken)+len(d.Robots)+len(d.Unset) != 0 || strings.Join(d.Settings, " ") != "SENTRY_DSN STRIPE_SECRET" {
		t.Errorf("new settings: %+v", d)
	}
	// A route elsewhere changes nothing.
	if d = compared(t, plan, moved(t, "app.get('/api/v1/invoices/:id', show)\napp.get('/:slug', page)\napp.get('*', spa)\n", "", nil)); len(d.Taken)+len(d.Robots)+len(d.Settings)+len(d.Unset) != 0 {
		t.Errorf("routes elsewhere, a page for every name and a catch-all: %+v", d)
	}
}

func TestCompareNamesWhatThePlanLacksAndWhatIsNotTheProfiles(t *testing.T) {
	plan, _ := propose(t, "node-app")
	plan.Decoys = slices.DeleteFunc(plan.Decoys, func(d guard.Decoy) bool { return d.ID == "git-head" })
	plan.Decoys = append(plan.Decoys, guard.Decoy{ID: "mine", Path: "/ops/status.json", Body: "{}"}, guard.Decoy{ID: "health", Path: "/health?full=1", Body: "ok"})
	d := compared(t, plan, "testdata/node-app")
	if strings.Join(d.Unset, " ") != "git-head" || strings.Join(d.Own, " ") != "mine health" ||
		len(d.Taken) != 1 || d.Taken[0].ID != "health" || !strings.Contains(d.Taken[0].Why, "the route /health") {
		t.Errorf("%+v", d)
	}
	// Named with the file it came from, a trap of the operator's own is the
	// profile's.
	own := []byte(`{"decoys":[{"id":"mine","path":"/ops/status.json","content_type":"application/json","body":"{}"}]}`)
	if d = compared(t, plan, "testdata/node-app", own); strings.Join(d.Own, " ") != "health" {
		t.Errorf("with the operator's file: %+v", d)
	}
}

// What a scan draws decides which of the profile's traps find a free
// path: with a page at /backup, a scan that drew that name sets no trap
// and no robots.txt entry there, and one that drew another does. Such a
// plan is current, every time it is asked, and not behind whenever the
// comparison happens to draw another name.
func TestComparingIsTheSameEveryTime(t *testing.T) {
	dir := moved(t, "app.get('/backup', page)\n", "", nil)
	plan := must(t, inspectDir(t, dir)) // with the folder named backup, as the tests' names have it
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	if slices.Contains(plan.RobotsDisallow, "/backup/") || slices.ContainsFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Path == "/backup" }) {
		t.Fatalf("the plan has a trap or an entry at the app's page: %v", plan.RobotsDisallow)
	}
	t.Run("again", func(t *testing.T) { // it ends once all twelve have
		for i := range 12 {
			t.Run(strconv.Itoa(i), func(t *testing.T) {
				t.Parallel()
				if d := compared(t, plan, dir); len(d.Taken)+len(d.Robots)+len(d.Settings)+len(d.Unset)+len(d.Unlisted)+len(d.Moved) != 0 {
					t.Fatalf("the plan of this very source: %+v", d)
				}
			})
		}
	})
	// What is missed is what every scan would have, named without a path
	// one draw gave it.
	plan.Decoys = slices.DeleteFunc(plan.Decoys, func(d guard.Decoy) bool { return d.ID == "env" })
	for range 4 {
		if d := compared(t, plan, dir); strings.Join(d.Unset, " ") != "env" {
			t.Fatalf("a plan without its .env: %+v", d)
		}
	}
}

func inspectDir(t *testing.T, dir string) *Project {
	t.Helper()
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// What the plan no longer has, though every scan would: its robots.txt
// entries, and the locked endpoint under the prefix the app's API has now.
// A trap renamed by hand is still there.
func TestCompareNamesWhatEveryScanWouldHave(t *testing.T) {
	plan, _ := propose(t, "node-app")
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	entries := plan.RobotsDisallow
	plan.RobotsDisallow = nil
	d := compared(t, plan, "testdata/node-app")
	if len(d.Unlisted) != len(entries) || len(d.Taken)+len(d.Robots)+len(d.Unset) != 0 || !strings.Contains(d.Unlisted[0], "/backup/ or /backups/ or /bak/") {
		t.Errorf("a plan without its robots.txt entries, which were %v: %+v", entries, d)
	}
	plan.RobotsDisallow = entries[:1]
	if d = compared(t, plan, "testdata/node-app"); len(d.Unlisted) != 0 { // a scan may write one alone
		t.Errorf("a plan with one of its entries, %v: %+v", entries[:1], d)
	}
	plan.RobotsDisallow = entries

	var v2 strings.Builder
	for _, name := range []string{"orders", "customers", "invoices", "refunds", "payouts", "ledgers", "audits", "exports", "webhooks"} {
		v2.WriteString("app.get('/api/v2/" + name + "', list)\n")
	}
	d = compared(t, plan, moved(t, v2.String(), "", nil))
	if len(d.Moved) != 1 || d.Moved[0].ID != "export" || !strings.HasPrefix(d.Moved[0].Path, "/api/v1/") || !strings.Contains(d.Moved[0].Why, "under /api/v2 now") || len(d.Taken) != 0 {
		t.Errorf("the API under another prefix: %+v", d)
	}

	for i := range plan.Decoys {
		if plan.Decoys[i].ID == "env" {
			plan.Decoys[i].ID = "dotenv"
		}
	}
	if d = compared(t, plan, "testdata/node-app"); len(d.Unset) != 0 || strings.Join(d.Own, " ") != "dotenv" {
		t.Errorf("a trap renamed by hand: %+v", d)
	}
}

// The locked endpoint is taken by what a scan would not put it on: a
// route there, one written on a router and mounted above, a router mounted
// at it or between it and the API's prefix. And a robots.txt entry names a
// folder with all in it: a page of the app's below it is sent away too.
func TestCompareKnowsRoutersAndFoldersAsScanDoes(t *testing.T) {
	plan, _ := propose(t, "node-app")
	for name, server := range map[string]string{
		"a router mounted at it":                 "app.use('/api/v1/internal/export', router)\n",
		"a router mounted between":               "app.use('/api/v1/internal', router)\n",
		"a route on a router mounted at the API": "app.use('/api/v1', router)\nrouter.get('/internal/export', all)\n",
	} {
		d := compared(t, plan, moved(t, server, "", nil))
		if !slices.ContainsFunc(d.Taken, func(x Taken) bool {
			return x.ID == "export" && strings.HasPrefix(x.Why, "the app has the route /api/v1/internal")
		}) {
			t.Errorf("%s: %+v", name, d)
		}
	}
	for name, server := range map[string]string{
		"a page below the folder":   "app.get('/backup/list', page)\n",
		"a router mounted below it": "app.use('/Backup/v1', router)\n",
		"a router mounted at it":    "app.use('/backup', router)\n",
	} {
		d := compared(t, plan, moved(t, server, "", nil))
		if len(d.Robots) != 1 || d.Robots[0].Path != "/backup/" || !strings.Contains(strings.ToLower(d.Robots[0].Why), "the app has the route /backup") {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// A scan of such an app writes no entry for that folder, and its traps
	// in it stay.
	fresh := must(t, inspectDir(t, moved(t, "app.get('/backup/list', page)\n", "", nil)))
	if slices.Contains(fresh.RobotsDisallow, "/backup/") || !slices.ContainsFunc(fresh.Decoys, func(d guard.Decoy) bool { return strings.HasPrefix(d.Path, "/backup/") }) {
		t.Errorf("a scan of an app with a page in the folder: entries %v", fresh.RobotsDisallow)
	}
	// An entry for the whole site is the operator's own business.
	plan.RobotsDisallow = append(plan.RobotsDisallow, "/")
	if d := compared(t, plan, "testdata/node-app"); len(d.Robots) != 0 {
		t.Errorf("an entry for the whole site: %+v", d)
	}
}

// What an app serves itself though no route of its source says so: Go's
// pprof once imported, Spring Boot's actuator, an actuator that does not
// expose env, and a path the operator's own file says the app serves.
func TestCompareNamesWhatTheAppServesWithoutARoute(t *testing.T) {
	why := func(d *Drift, path string) string {
		for _, x := range d.Taken {
			if x.Path == path {
				return x.Why
			}
		}
		return ""
	}
	gop := inspect(t, "go-app")
	plan := must(t, gop)
	gop.HasPprof = true
	d, err := Compare(gop, plan)
	if err != nil || !strings.Contains(why(d, "/debug/pprof/"), "imports net/http/pprof now") {
		t.Errorf("an app that imports pprof: %v, %+v", err, d)
	}

	spring := inspect(t, "spring-app")
	spring.HasActuator = false
	plan = must(t, spring)
	spring.HasActuator = true
	d, err = Compare(spring, plan)
	if err != nil || len(d.Taken) == 0 || !strings.Contains(d.Taken[0].Why, "Spring Boot's actuator now") {
		t.Errorf("an app that gained the actuator: %v, %+v", err, d)
	}
	plan = must(t, spring)
	spring.HidesEnv = true
	d, err = Compare(spring, plan)
	if err != nil || len(d.Taken) == 0 || !strings.Contains(d.Taken[0].Why, "env is not among them") {
		t.Errorf("an actuator that no longer exposes env: %v, %+v", err, d)
	}

	plan, _ = propose(t, "node-app")
	plan.Decoys = append(plan.Decoys, guard.Decoy{ID: "mine", Path: "/status/full.json", Body: "{}"})
	own := []byte(`{"omit":["/status/"],"decoys":[{"id":"mine","path":"/ops/full.json","content_type":"application/json","body":"{}"}]}`)
	if d = compared(t, plan, "testdata/node-app", own); !strings.Contains(why(d, "/status/full.json"), "serves /status/* where scan cannot see it") {
		t.Errorf("a path the operator's file says the app serves: %+v", d)
	}
}

// Where a catch-all holds the API's prefix, a scan puts the locked endpoint
// at the root: such a plan has not moved, though its endpoint is not
// under the prefix.
func TestAnEndpointAtTheRootHasNotMoved(t *testing.T) {
	dir := moved(t, "app.all('/api/v1/*', proxy)\n", "", nil)
	plan := must(t, inspectDir(t, dir))
	i := slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.ID == "export" })
	if i < 0 || strings.HasPrefix(plan.Decoys[i].Path, "/api/") {
		t.Fatalf("the endpoint of an app with a catch-all over its API: %+v", plan.Decoys)
	}
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	if d := compared(t, plan, dir); len(d.Moved)+len(d.Taken)+len(d.Unset)+len(d.Unlisted) != 0 {
		t.Errorf("%+v", d)
	}
}
