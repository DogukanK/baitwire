package scan

import (
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

// dumped rebuilds a .git from the traps as a dumper does, and asks git for
// what it holds.
func dumped(t *testing.T, plan *guard.Plan, args ...string) []string {
	t.Helper()
	bin, err := exec.LookPath("git")
	if err != nil {
		t.Skip("no git here")
	}
	dir := t.TempDir()
	for _, f := range []string{"HEAD", "config", "index", "packed-refs", "logs/HEAD", "objects/", "refs/"} {
		at := filepath.Join(dir, ".git", f)
		if strings.HasSuffix(f, "/") {
			if err := os.MkdirAll(at, 0o755); err != nil {
				t.Fatal(err)
			}
			continue
		}
		d := decoy(plan, "/.git/"+f)
		body := []byte(d.Body)
		if d.Base64 {
			if body, err = base64.StdEncoding.DecodeString(d.Body); err != nil {
				t.Fatal(err)
			}
		}
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, body, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(bin, args...)
	cmd.Dir = dir
	for _, v := range os.Environ() { // a hook that runs the tests names the repository it is in
		if !strings.HasPrefix(v, "GIT_") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("git %v: %v\n%s", args, err, out)
	}
	return strings.Split(strings.TrimSuffix(string(out), "\n"), "\n")
}

// The index names the files the project has, with their folders, in git's
// order, and none that its repository would not hold or that says what it
// should not. git reads it.
func TestTheIndexListsTheProjectsFiles(t *testing.T) {
	files := map[string]string{
		"package.json": `{"name":"shop","dependencies":{"express":"^5"}}`, "yarn.lock": "", ".env.example": "PORT=3000\n",
		".gitignore": "/out/\n*.gen.js\n!keep.gen.js\ndata/**/raw\n", "src/app.js": "", "src-old/a.js": "", "src/a b.js": "", "bin/start.js": "",
		"keep.gen.js": "", "lib/.gitignore": "local.js\n", "lib/index.js": "",
	}
	want := []string{".env.example", ".gitignore", "bin/start.js", "keep.gen.js", "lib/.gitignore", "lib/index.js", "package.json", "src-old/a.js", "src/a b.js", "src/app.js", "yarn.lock"}
	for _, n := range []string{".env", ".env.production", ".envrc", "config/prod.env", "node_modules/x/index.js", "dist.gen.js", "out/a.js", "data/x/raw/a.csv", "lib/local.js",
		"certs/server.key", "config/secrets.yml", "id_rsa", "shop.sqlite", "baitwire-secret", "honeypot/a.js", "src/routes/admin-9f3.js", "other/.git", "other/a.js", ".aws/config"} {
		files[n] = "x"
	}
	dir := app(t, files)
	if err := os.Chmod(filepath.Join(dir, "bin/start.js"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("src/app.js", filepath.Join(dir, "link.js")); err != nil { // may lead anywhere
		t.Fatal(err)
	}
	p := inspectDir(t, dir)
	plan := must(t, p)
	if got := dumped(t, plan, "ls-files"); !slices.Equal(got, want) || p.Indexed != len(want) {
		t.Errorf("git ls-files:\n got %q\nwant %q", got, want)
	}
	stage := strings.Join(dumped(t, plan, "ls-files", "-s"), "\n")
	if strings.Count(stage, "100755 ") != 1 {
		t.Errorf("want one file that runs:\n%s", stage)
	}
	if got := dumped(t, plan, "status", "--porcelain"); len(got) < len(want) {
		t.Errorf("git status: %q", got)
	}
}

// Without a .gitignore nothing says a folder such as build is kept, and the
// index lists none of it. Of a tree with no source at all it lists what the
// stack's projects have.
func TestTheIndexWithoutAGitignore(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"package.json": `{"dependencies":{"express":"^5"}}`, "build/a.js": "", "index.js": ""}))
	if got := dumped(t, must(t, p), "ls-files"); !slices.Equal(got, []string{"index.js", "package.json"}) {
		t.Errorf("%q", got)
	}
	if got := dumped(t, must(t, NoSource("shop.example")), "ls-files"); !slices.Equal(got, []string{".dockerignore", ".env.example", ".gitignore", "Dockerfile", "README.md"}) {
		t.Errorf("%q", got)
	}
}

// What is in app/ and pages/ is a Next.js app's routes, which no trap tells.
// Nor does the name of another file, where it is a route's.
func TestTheIndexIsNoMapOfRoutes(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"package.json": `{"dependencies":{"next":"16"}}`, "app/layout.tsx": "", "app/page.tsx": "", "app/ops/users/page.tsx": "", "app/ops-panel.tsx": "",
		"pages/_app.tsx": "", "pages/404.tsx": "", "pages/index.tsx": "", "pages/ops-panel.tsx": "", "pages/ops2/index.tsx": "", "lib/[user]/props.ts": "", "components/ops/Users.tsx": "", "components/OpsPanel.tsx": "", "components/Menu.tsx": ""}))
	if got := dumped(t, must(t, p), "ls-files"); !slices.Equal(got, []string{"app/layout.tsx", "app/page.tsx", "components/Menu.tsx", "package.json", "pages/404.tsx", "pages/_app.tsx", "pages/index.tsx"}) {
		t.Errorf("%q", got)
	}
}

// Of a large project the index lists a part: the top whole and some files of
// each folder, not as many of each. The plan stays small enough for a ConfigMap.
func TestTheIndexOfALargeProject(t *testing.T) {
	files := map[string]string{"go.mod": "module shop\n", "main.go": "package main\n", "README.md": ""}
	for d := range 60 {
		for f := range 40 {
			files[fmt.Sprintf("internal/part%d/file%d.go", d, f)] = "package x\n"
		}
	}
	p := inspectDir(t, app(t, files))
	plan := must(t, p)
	got := dumped(t, plan, "ls-files")
	held := map[string]int{}
	for _, f := range got {
		held[filepath.Dir(f)]++
	}
	sizes := map[int]bool{}
	for _, n := range held {
		sizes[n] = true
	}
	if len(got) != maxIndexed || p.Indexed != maxIndexed || held["."] != 3 || len(held) < 45 || len(sizes) < 5 || !slices.IsSorted(got) {
		t.Errorf("%d files, %v", len(got), held)
	}
	if must(t, p, []byte(`{"omit":["/.git/index"]}`)); p.Indexed != 0 {
		t.Errorf("%d files of an index left out", p.Indexed)
	}
	if n := len(decoy(plan, "/.git/index").Body); n > 128<<10 {
		t.Errorf("the index is %d bytes of the plan", n)
	}
}

// lists are the files the index of a project at dir names, by git.
func lists(t *testing.T, dir string) []string {
	t.Helper()
	return dumped(t, must(t, inspectDir(t, dir)), "ls-files")
}

const expressPkg = `{"dependencies":{"express":"^5"}}`

// A Next.js app below the folder scanned, and the files of other stacks that
// are named for their routes.
func TestTheIndexNamesNoRouteFile(t *testing.T) {
	got := lists(t, app(t, map[string]string{"package.json": expressPkg, "apps/web/next.config.mjs": "", "apps/web/app/page.tsx": "", "apps/web/app/ops-panel/page.tsx": "", "apps/web/src/app/panel/page.tsx": "",
		"src/routes/index.js": "", "src/routes/ops-panel.js": "", "src/routes/v1/panel.js": "", "src/controllers/ops-panel.js": "", "src/ops-panel.controller.js": "", "src/OpsPanelController.js": "",
		"src/router.js": "", "src/billing.js": "app.get('/billing', x)\n", "src/db.js": "", "docs/ops-panel.md": "", "test/ops-panel.js": "", "src/ops-panel.test.js": "", "notes-on-acme.txt": "", "acme.csv": ""}))
	if want := []string{"apps/web/app/page.tsx", "apps/web/next.config.mjs", "package.json", "src/db.js", "src/router.js", "src/routes/index.js"}; !slices.Equal(got, want) {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

// A project below its repository's top is held to the ignore files above it,
// and to .git/info/exclude, wherever a linked work tree keeps that.
func TestTheIndexKeepsToTheIgnoreFilesAbove(t *testing.T) {
	files := map[string]string{".git/info/exclude": "mine.js\n", ".gitignore": "/services/api/plans.js\n*.gen.js\n/api\n", "services/.gitignore": "api/later/\n!keep.gen.js\n",
		"services/api/package.json": expressPkg, "services/api/app.js": "", "services/api/mine.js": "", "services/api/plans.js": "", "services/api/x.gen.js": "", "services/api/keep.gen.js": "", "services/api/later/a.js": ""}
	want := []string{"app.js", "keep.gen.js", "package.json"}
	dir := app(t, files)
	if got := lists(t, filepath.Join(dir, "services/api")); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}

	linked := map[string]string{".git": "gitdir: ../main/.git/worktrees/w\n"}
	for n, b := range files {
		if !strings.HasPrefix(n, ".git/") {
			linked[n] = b
		}
	}
	both := map[string]string{"main/.git/info/exclude": "mine.js\n", "main/.git/worktrees/w/commondir": "../..\n"}
	for n, b := range linked {
		both["w/"+n] = b
	}
	if got := lists(t, filepath.Join(app(t, both), "w/services/api")); !slices.Equal(got, want) {
		t.Errorf("a linked work tree: %q", got)
	}

	// Where one cannot be read, or the project is ignored itself, the index
	// has the stack's list and no name of the project's.
	generic := []string{".dockerignore", ".env.example", ".gitignore", "Dockerfile", "README.md", "package-lock.json", "package.json"}
	if err := os.Remove(filepath.Join(dir, ".gitignore")); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(filepath.Join(dir, ".gitignore"), 0o755); err != nil {
		t.Fatal(err)
	}
	if got := lists(t, filepath.Join(dir, "services/api")); !slices.Equal(got, generic) {
		t.Errorf("an ignore file that cannot be read: %q", got)
	}
	files[".gitignore"] = "/services/\n"
	if got := lists(t, filepath.Join(app(t, files), "services/api")); !slices.Equal(got, generic) {
		t.Errorf("a project ignored: %q", got)
	}
}

func TestTheIndexNamesNoSecretFolder(t *testing.T) {
	files := map[string]string{"package.json": expressPkg, "src/api-client/a.js": "", "src/monkeys/a.js": ""}
	for _, d := range []string{"secrets", ".secrets", "credentials", "Passwords", "private", ".private", "keys", "certs", "deploy/prod-secrets", "config/keys.d", "src/ssl"} {
		files[d+"/partner.yml"], files[d+"/deep/a.js"] = "", ""
	}
	if got := lists(t, app(t, files)); !slices.Equal(got, []string{"package.json", "src/api-client/a.js", "src/monkeys/a.js"}) {
		t.Errorf("%q", got)
	}
}

// A file the app serves as it is, and links to nowhere, is not told.
func TestTheIndexNamesNoServedFile(t *testing.T) {
	files := map[string]string{"package.json": expressPkg, "app.js": "app.use(express.static(path.join(__dirname, 'site')))\n", "src/main/resources/application.yml": ""}
	want := []string{"app.js", "package.json", "src/main/resources/application.yml"}
	for _, d := range []string{"public", "static", "wwwroot", "site", "src/main/resources/static", "src/main/resources/public"} {
		files[d+"/favicon.ico"], files[d+"/price-list.js"], files[d+"/old/admin.js"], files[d+"/old/favicon.ico"] = "", "", "", ""
		want = append(want, d+"/favicon.ico")
	}
	slices.Sort(want)
	if got := lists(t, app(t, files)); !slices.Equal(got, want) {
		t.Errorf("\n got %q\nwant %q", got, want)
	}
}

func TestTheIndexGoesSoDeep(t *testing.T) {
	if got := lists(t, app(t, map[string]string{"package.json": expressPkg, "a/b/c/d/e/f/x.js": "", "a/b/c/d/e/f/g/x.js": ""})); !slices.Equal(got, []string{"a/b/c/d/e/f/x.js", "package.json"}) {
		t.Errorf("%q", got)
	}
}
