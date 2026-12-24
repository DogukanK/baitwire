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
	if err := os.Symlink("lib", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}
	want = slices.Insert(want, 6, "link")
	p := inspectDir(t, dir)
	plan := must(t, p)
	if got := dumped(t, plan, "ls-files"); !slices.Equal(got, want) || p.Indexed != len(want) {
		t.Errorf("git ls-files:\n got %q\nwant %q", got, want)
	}
	stage := strings.Join(dumped(t, plan, "ls-files", "-s"), "\n")
	for _, x := range []string{"100755 ", "120000 "} {
		if strings.Count(stage, x) != 1 {
			t.Errorf("want one file of mode %s:\n%s", x, stage)
		}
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

// The folders below app/ are a Next.js app's routes, which no trap tells.
func TestTheIndexIsNoMapOfRoutes(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"package.json": `{"dependencies":{"next":"16"}}`, "app/layout.tsx": "", "app/page.tsx": "", "app/ops/users/page.tsx": "", "components/ops/Users.tsx": ""}))
	if got := dumped(t, must(t, p), "ls-files"); !slices.Equal(got, []string{"app/layout.tsx", "app/page.tsx", "components/ops/Users.tsx", "package.json"}) {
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
