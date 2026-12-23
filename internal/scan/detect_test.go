package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

// tree writes files, each by its path, in a new folder.
func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// Each stack is looked for in its own build file, and only where that file
// lists what the app needs to run.
func TestAStackShowsInItsOwnBuildFile(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"a mypy override beside Django": {map[string]string{
			"pyproject.toml": "[project]\ndependencies = [\n  \"django~=5.2\",\n]\n\n[[tool.mypy.overrides]]\nmodule = \"celery.*\"\n\n[tool.isort]\nknown = [\n  \"flask\",\n]\n",
			"tools/x.go":     "package tools\n"}, []string{"python-django"}},
		"a pin in overrides":           {map[string]string{"package.json": `{"dependencies":{"left-pad":"1"},"overrides":{"express":"4.21"},"resolutions":{"fastify":"5"}}`}, nil},
		"a setup.py alone":             {map[string]string{"setup.py": "from setuptools import setup\nsetup(\n    name='shop',\n    keywords=['django', 'shop'],\n    install_requires=['Flask>=3.0', 'gunicorn'],\n    extras_require={'django': ['Django>=4']},\n)\n"}, []string{"python-flask"}},
		"a setup.py over lines":        {map[string]string{"setup.py": "setup(\n    install_requires=[\n        \"django>=4\",\n    ],\n)\n"}, []string{"python-django"}},
		"a setup.cfg alone":            {map[string]string{"setup.cfg": "[options]\ninstall_requires =\n    fastapi>=0.1\n    uvicorn\n\n[options.extras_require]\nold =\n    flask\n"}, []string{"python-fastapi"}},
		"a Poetry table":               {map[string]string{"pyproject.toml": "[tool.poetry.dependencies]\npython = \"^3.12\"\nflask = \"^3\"\n"}, []string{"python-flask"}},
		"a composer package suggested": {map[string]string{"composer.json": `{"require":{"php":"^8"},"suggest":{"laravel/framework":"x"}}`}, nil},
	} {
		if got, _, _ := Detect(tree(t, c.files)); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// An app of a framework with no profile is told first what it is and what
// to run, and the long list of what scan knows comes after the way on.
func TestTheWayOnComesFirst(t *testing.T) {
	for dep, want := range map[string]string{
		`{"dependencies":{"next":"16"}}`:               "",
		`{"devDependencies":{"nuxt":"4"}}`:             "This looks like Nuxt, which has no profile of its own yet. Run again with --stack generic.\n",
		`{"dependencies":{"@remix-run/react":"2"}}`:    "This looks like Remix, which has no profile of its own yet. Run again with --stack generic.\n",
		`{"dependencies":{"next-themes":"1"}}`:         "no profile fits this project. Run again with --stack generic, which fits any app.\n",
		`{"dependencies":{"next":"16","express":"5"}}`: "",
	} {
		_, err := Inspect(tree(t, map[string]string{"package.json": dep}), "")
		if want == "" && err != nil || want != "" && (err == nil || !strings.HasPrefix(err.Error(), want)) {
			t.Errorf("%s: got %v, want %q first", dep, err, want)
		}
	}
}

// The apps of a monorepo are found four levels down, or as deep as its
// workspaces go, less those the workspaces leave out; those with a profile
// come first.
func TestAppsDeepInAMonorepo(t *testing.T) {
	const express, nuxt = `{"dependencies":{"express":"5"}}`, `{"dependencies":{"nuxt":"4"}}`
	files := map[string]string{
		"apps/web/package.json":                    nuxt,
		"apps/shop/package.json":                   `{"dependencies":{"next":"16"}}`,
		"apps/api/package.json":                    `{"name":"proxy"}`,
		"apps/api/v2/package.json":                 `{"dependencies":{"@nestjs/platform-express":"11"}}`,
		"a/b/c/d/package.json":                     express,
		"a/b/c/d/e/package.json":                   express,
		"packages/x/y/z/deep/server/package.json":  express,
		"packages/x/old/package.json":              express,
		"apps/api/v2/test/fixture-app/go/setup.py": "setup(install_requires=['flask'])\n",
	}
	want := []App{{Dir: "packages/x/old", Stack: "node-express"}, {Dir: "apps/api/v2", Stack: "node-express"}, {Dir: "a/b/c/d", Stack: "node-express"}, {Dir: "apps/shop", Stack: "node-nextjs"}, {Dir: "apps/web", Stack: "generic", Framework: "Nuxt"}}
	byDir := func(a, b App) int { return strings.Compare(a.Dir, b.Dir) }
	check := func(name string, want []App) {
		t.Helper()
		stacks, _, got := Detect(tree(t, files))
		if len(stacks) > 0 || len(got) == 0 || got[len(got)-1].Framework == "" {
			t.Fatalf("%s: stacks %v, apps %v: the one with no profile is not last", name, stacks, got)
		}
		slices.SortFunc(got, byDir)
		slices.SortFunc(want, byDir)
		if !slices.Equal(got, want) {
			t.Errorf("%s: apps %v, want %v", name, got, want)
		}
	}
	check("no workspaces", slices.Clone(want))

	want = append(want, App{Dir: "packages/x/y/z/deep/server", Stack: "node-express"})
	want = slices.DeleteFunc(want, func(a App) bool { return a.Dir == "packages/x/old" })
	files["package.json"] = `{"private":true,"workspaces":["apps/*","packages/**","!packages/*/old"]}`
	check("npm's workspaces", slices.Clone(want))
	files["package.json"] = `{"private":true,"workspaces":{"packages":["packages/x/y/z/*/server","!**/old"]}}`
	check("yarn's longer form", slices.Clone(want))
	files["package.json"] = `{"private":true}`
	files["pnpm-workspace.yaml"] = "packages:\n  # the apps\n  - 'apps/*'\n\n  - \"packages/**\"\n  - '!**/old'\ncatalog:\n  - nothing\n"
	check("pnpm's file", slices.Clone(want))

	if _, err := Inspect(tree(t, files), ""); err == nil || !strings.Contains(err.Error(), "--dir") || !strings.Contains(err.Error(), "apps/web (Nuxt: add --stack generic)") {
		t.Errorf("the apps are not named with what to run: %v", err)
	}
}

func lockOf(t *testing.T, p *Project) string {
	t.Helper()
	raw, err := Propose(p)
	if err != nil {
		t.Fatalf("no plan: %v", err)
	}
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		t.Fatal(err)
	}
	return plan.Decoys[slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })].Path
}

// A route that starts with a parameter, on a router mounted anywhere, does
// not take every place from the locked endpoint. Where a mount does, the
// endpoint goes to the least likely one and the project says why.
func TestTheEndpointIsNeverWithoutAPlace(t *testing.T) {
	dir := tree(t, map[string]string{
		"package.json": `{"name":"shop","dependencies":{"express":"^4"}}`,
		"app.js":       "const router=require('express').Router(); router.get('/:base/*',h); router.get('/*/count',h); app.use('/api/v1',router)\n",
	})
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if at := lockOf(t, p); !strings.HasPrefix(at, "/api/v1/") || p.Clash != "" {
		t.Errorf("at %s, clash %q", at, p.Clash)
	}

	// The very path of a route is still the app's.
	p.Routes = append(p.Routes, "/internal/export", "/_internal/export", "/ops/export", "/backoffice/export")
	for range 8 {
		if at := lockOf(t, p); slices.Contains(p.Routes, strings.TrimPrefix(at, "/api/v1")) {
			t.Fatalf("the endpoint is on the app's route at %s", at)
		}
	}

	// Every folder under the API and at the root is somebody's.
	full := &Project{Stack: "node-express", Org: "acme", Repo: "shop", Routes: []string{"/internal/export", "/api/{x}/{y}", "/api/{x}/{y}/{z}", "/api/internal/export"}}
	for _, f := range []string{"internal", "_internal", "ops", "backoffice", "admin", "private", "staff", "svc"} {
		full.Mounts = append(full.Mounts, "/"+f)
	}
	at := lockOf(t, full)
	if full.Clash == "" || slices.Contains(full.Routes, at) {
		t.Errorf("at %s, clash %q: want a place that no route names, and what may answer there", at, full.Clash)
	}
	// And the plan made so is not in conflict with its own source.
	raw, _ := Propose(full)
	plan, _ := guard.ParsePlan(raw)
	if d, err := Compare(full, plan); err != nil || len(d.Taken) > 0 {
		t.Errorf("compared with its own source: %v, %v", d.Taken, err)
	}

	// The operator's own path wins, and a clash there is told, not hidden.
	full.Endpoint = "/v9/reports/dump"
	if at := lockOf(t, full); at != full.Endpoint || full.Clash != "" {
		t.Errorf("--endpoint: at %s, clash %q", at, full.Clash)
	}
	full.Endpoint = "/api/internal/export"
	if lockOf(t, full); !strings.Contains(full.Clash, "/api/internal/export") {
		t.Errorf("--endpoint on a route: clash %q", full.Clash)
	}
	for _, bad := range []string{"export", "/export", "/api//export", "/api/../export", "/api/export?x=1", "/api/export/", "/canary/export", "/a b/export"} {
		full.Endpoint = bad
		if _, err := Propose(full); err == nil {
			t.Errorf("the endpoint %q is taken", bad)
		}
	}
}

// Files of a kind scan does not read, such as images, do not use up the
// limit, and progress hears of each file that was read.
func TestTheLimitCountsWhatIsRead(t *testing.T) {
	defer func(n int) { MaxFiles = n }(MaxFiles)
	MaxFiles = 2
	files := map[string]string{"package.json": `{"dependencies":{"express":"5"}}`, "src/app.js": "app.get('/orders', h)\n", "src/db.js": "\n"}
	for _, n := range []string{"a", "b", "c", "d"} {
		files["assets/"+n+".png"] = "x"
	}
	dir := tree(t, files)
	var told []int
	p, err := Inspect(dir, "", func(n int) { told = append(told, n) })
	if err != nil {
		t.Fatal(err)
	}
	if p.Partial || !slices.Equal(p.Routes, []string{"/orders"}) || !slices.Equal(told, []int{1, 2}) {
		t.Errorf("partial %v, routes %v, progress %v", p.Partial, p.Routes, told)
	}
}

func TestHasSource(t *testing.T) {
	for file, want := range map[string]bool{"baitwire-plan.json": false, "notes.txt": false, "node_modules/x/index.js": false, ".git/HEAD": false,
		"index.html": true, "src/app.tsx": true, "go.mod": true, ".env.example": true, "main.rs": true} {
		if got := HasSource(tree(t, map[string]string{file: "x"})); got != want {
			t.Errorf("%s: %v", file, got)
		}
	}
}

func TestAnAppWithNoSourceIsNamedByItsHost(t *testing.T) {
	for host, want := range map[string]string{"www.Shop.example": "shop", "orders.acme.example": "orders", "localhost": "app", "192.0.2.7": "app", "": "app", "canary.example": "app"} {
		p := NoSource(host)
		if p.Repo != want {
			t.Errorf("%s: %s, want %s", host, p.Repo, want)
		}
		lockOf(t, p)
	}
}

// opensPath is what a file is asked before the costly patterns run: it
// must not miss a form they match.
func TestOpensPath(t *testing.T) {
	for text, want := range map[string]bool{"app.get('/x', h)": true, "app.get(\n\t\"/x\"": true, "f(a)(`/x`)": true, "f(": false, "f('": false, "f('x/')": false, "": false} {
		if got := opensPath(text); got != want {
			t.Errorf("%q: %v", text, got)
		}
	}
}

func TestMatches(t *testing.T) {
	for _, c := range []struct {
		p, pattern string
		want       bool
	}{
		{"/", "/", true}, {"/", "/{a}", true}, {"/a", "/", false}, {"/a", "/A/", true}, {"/a/b", "/a", false}, {"/a", "/a/b", false}, {"/a", "/a/*", true},
		{"/a/b/c", "/a/*", true}, {"/a/b", "/{x}/b", true}, {"/a/b", "/{x}", false}, {"/a/b", "/*/z", true}, {"/a", "/a/{b}", false}, {"/ab", "/a", false},
	} {
		if got := matches(c.p, c.pattern); got != c.want {
			t.Errorf("%s against %s: %v", c.p, c.pattern, got)
		}
	}
}
