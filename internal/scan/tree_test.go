package scan

import (
	"encoding/base64"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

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

// lists are the files the index of a project at dir names, by git.
func lists(t *testing.T, dir string) []string {
	t.Helper()
	return dumped(t, must(t, inspectDir(t, dir)), "ls-files")
}

const expressPkg = `{"name":"shop","dependencies":{"express":"^5"}}`

// The index names files the project has, with their folders, in git's order,
// less what its .gitignore names. git reads it.
func TestTheIndexListsTheProjectsFiles(t *testing.T) {
	want := []string{".env.example", ".gitignore", "bin/rails", "lib/index.js", "package.json", "src/config/index.js", "src/index.js", "yarn.lock"}
	files := map[string]string{"dist/index.js": "", "src/utils.js": "", "lib/types.js": "", "lib/.gitignore": "types.js\n", "node_modules/x/index.js": "", ".env": "", ".env.production": "", ".envrc": ""}
	for _, f := range want {
		files[f] = "x"
	}
	files["package.json"], files[".gitignore"] = expressPkg, "/dist/\nutils.*\n"
	dir := app(t, files)
	if err := os.Chmod(filepath.Join(dir, "bin/rails"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("index.js", filepath.Join(dir, "src/app.js")); err != nil { // may lead anywhere
		t.Fatal(err)
	}
	plan := must(t, inspectDir(t, dir))
	if got := dumped(t, plan, "ls-files"); !slices.Equal(got, want) {
		t.Errorf("git ls-files:\n got %q\nwant %q", got, want)
	}
	if stage := strings.Join(dumped(t, plan, "ls-files", "-s"), "\n"); strings.Count(stage, "100755 ") != 1 {
		t.Errorf("want one file that runs:\n%s", stage)
	}
	if got := dumped(t, plan, "status", "--porcelain"); len(got) < len(want) {
		t.Errorf("git status: %q", got)
	}
	if got := dumped(t, must(t, NoSource("shop.example")), "ls-files"); !slices.Equal(got, []string{".dockerignore", ".env.example", ".gitignore", "Dockerfile", "README.md"}) {
		t.Errorf("an app with no source: %q", got)
	}
}

// A path that projects of the stack do not commonly have is not told,
// whatever its folder: it may be a route, a file nothing links to or a secret.
func TestTheIndexNamesNothingOfTheProjectsOwn(t *testing.T) {
	const next = `{"name":"shop","dependencies":{"next":"16"}}`
	for name, c := range map[string]struct {
		pkg   string
		files []string // that the index must not name
		want  []string // and those it does, beside package.json
	}{
		"Next.js": {next, []string{"pages/ops-panel.tsx", "pages/ops/index.tsx", "app/ops-panel/page.tsx", "app/ops-panel.tsx", "app/(site)/[user]/page.tsx", "components/OpsPanel.tsx"},
			[]string{"app/layout.tsx", "pages/_app.tsx", "pages/index.tsx"}},
		"a Next.js app below, with no next.config": {expressPkg, []string{"apps/web/app/ops-panel/page.tsx", "apps/web/pages/ops-panel.tsx", "apps/ops/app/page.tsx", "sites/ops/app/page.tsx"},
			[]string{"apps/web/app/page.tsx"}},
		"routes": {expressPkg, []string{"routes/api.ops-panel.tsx", "routes/web.ops-panel.php", "src/routes/ops-panel.js", "src/routes/index.ops-panel.js", "src/controllers/ops.js", "src/ops-panel.js", "src/admin-9f3/index.js", "app/controllers/ops_controller.rb"},
			[]string{"routes/web.php", "src/routes/index.js"}},
		"served folders": {expressPkg, []string{"public/unlinked.pdf", "public/index.old.html", "client/price-list.js", "client/unlinked.html", "web/unlinked.js", "app/unlinked.js", "src/main/resources/static/unlinked.html", "wwwroot/js/unlinked.js", "static/old/favicon.ico"},
			[]string{"public/favicon.ico"}},
		"secrets": {expressPkg, []string{"secrets/partner.yml", "secrets/index.js", ".private/config.js", "config/keys/index.js", "certs/server.key", "config/master.key", "config/secrets.yml", "acme.csv", ".env.local", "src/main/resources/application-acme.yml"},
			[]string{"config/index.js"}},
	} {
		files := map[string]string{"package.json": c.pkg, "server.js": "app.use(express.static('client'))\n"}
		for _, f := range append(slices.Clone(c.files), c.want...) {
			files[f] = ""
		}
		want := append([]string{"package.json", "server.js"}, c.want...)
		slices.Sort(want)
		if got := lists(t, app(t, files)); !slices.Equal(got, want) {
			t.Errorf("%s:\n got %q\nwant %q", name, got, want)
		}
	}
}

// The project's own name, its owner's and an active profile's are in the other
// traps too, so a path may have them.
func TestTheIndexKnowsTheProjectsName(t *testing.T) {
	files := map[string]string{"src/main/java/com/acme/garage/GarageApplication.java": "", "src/main/java/com/acme/garage/ledger/Ledger.java": "", "src/main/java/com/other/garage/GarageApplication.java": ""}
	for n, b := range petclinic {
		files[n] = b
	}
	if got, want := lists(t, app(t, files)), []string{"pom.xml", "src/main/java/com/acme/garage/GarageApplication.java", "src/main/resources/application-mysql.properties", "src/main/resources/application.properties"}; !slices.Equal(got, want) {
		t.Errorf("Spring: %q", got)
	}
	got := lists(t, app(t, map[string]string{"go.mod": "module github.com/acme/order-desk\n", "cmd/order-desk/main.go": "package main\n", "cmd/ledger-dump/main.go": "package main\n", "internal/config/config.go": "package config\n"}))
	if want := []string{"cmd/order-desk/main.go", "go.mod", "internal/config/config.go"}; !slices.Equal(got, want) {
		t.Errorf("Go: %q", got)
	}
}

// A project below its repository's top is held to the ignore files above it,
// and to .git/info/exclude, wherever a linked work tree keeps that.
func TestTheIndexKeepsToTheIgnoreFilesAbove(t *testing.T) {
	files := map[string]string{".git/info/exclude": "constants.js\n", ".gitignore": "/services/api/utils.js\nerrors.*\n/api\n", "services/.gitignore": "api/lib/\n!errors.ts\n",
		"services/api/package.json": expressPkg, "services/api/app.js": "", "services/api/constants.js": "", "services/api/utils.js": "", "services/api/errors.js": "", "services/api/errors.ts": "", "services/api/lib/index.js": ""}
	want := []string{"app.js", "errors.ts", "package.json"}
	dir := app(t, files)
	if got := lists(t, filepath.Join(dir, "services/api")); !slices.Equal(got, want) {
		t.Errorf("%q", got)
	}

	linked := map[string]string{"main/.git/info/exclude": "constants.js\n", "main/.git/worktrees/w/commondir": "../..\n", "w/.git": "gitdir: ../main/.git/worktrees/w\n"}
	for n, b := range files {
		if !strings.HasPrefix(n, ".git/") {
			linked["w/"+n] = b
		}
	}
	if got := lists(t, filepath.Join(app(t, linked), "w/services/api")); !slices.Equal(got, want) {
		t.Errorf("a linked work tree: %q", got)
	}

	// Where one cannot be read, or the project is ignored itself, the index
	// has the stack's list.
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

// A part that goes by its repository's name has the repository's index, as its
// remote is the repository's too.
func TestTheIndexOfAPartIsItsRepositorys(t *testing.T) {
	files := map[string]string{"shop/.git/HEAD": "", "shop/.gitignore": "utils.js\n", "shop/README.md": "", "shop/package.json": `{"name":"shop"}`, "shop/ops-panel.js": "",
		"shop/apps/web/package.json": `{"name":"web","dependencies":{"express":"^5"}}`, "shop/apps/web/server.js": "", "shop/apps/web/utils.js": "", "shop/apps/ledger/server.js": ""}
	dir := app(t, files)
	p := inspectDir(t, filepath.Join(dir, "shop/apps/web"))
	if got, want := dumped(t, must(t, p), "ls-files"), []string{".gitignore", "README.md", "apps/web/package.json", "apps/web/server.js", "package.json"}; p.Repo != "shop" || !slices.Equal(got, want) {
		t.Errorf("%s: %q, want %q", p.Repo, got, want)
	}
}

// Of an app's own settings file the index names the sample, not the file: the
// repository has no such file, and the trap at its path is one left there.
func TestTheIndexNamesNoSettingsFile(t *testing.T) {
	got := lists(t, app(t, map[string]string{"package.json": expressPkg, "custom/conf/app.ini": "", "custom/conf/app.example.ini": "", "app.ini": "", "config.yml": "", "config/config.yaml": "", "config.sample.yml": "", "conf/app.ini.sample": ""}))
	if want := []string{"conf/app.ini.sample", "config.sample.yml", "custom/conf/app.example.ini", "package.json"}; !slices.Equal(got, want) {
		t.Errorf("%q, want %q", got, want)
	}
}

// An ignore file below that cannot be read leaves the whole list to the
// stack's: what it names is not known. A folder that is closed has none.
func TestTheIndexIsTheStacksWhereAnIgnoreFileBelowCannotBeRead(t *testing.T) {
	generic := []string{".dockerignore", ".env.example", ".gitignore", "Dockerfile", "README.md", "package-lock.json", "package.json"}
	files := map[string]string{"package.json": expressPkg, "app.js": "", "src/index.js": "", "src/.gitignore/x": "", "src/utils.js": ""}
	if got := lists(t, app(t, files)); !slices.Equal(got, generic) {
		t.Errorf("%q", got)
	}
	if os.Getuid() == 0 {
		t.Skip("root opens every folder")
	}
	dir := app(t, map[string]string{"package.json": expressPkg, "app.js": "", "data/index.js": "", "src/index.js": ""})
	if err := os.Chmod(filepath.Join(dir, "data"), 0); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Chmod(filepath.Join(dir, "data"), 0o755) })
	if got, want := lists(t, dir), []string{"app.js", "package.json", "src/index.js"}; !slices.Equal(got, want) {
		t.Errorf("beside a closed folder: %q", got)
	}
}

// A bracket expression ends at its own bracket, not at a class's in it.
func TestAnIgnoreRulesBrackets(t *testing.T) {
	for _, c := range []struct {
		rule, name string
		want       bool
	}{
		{"[[:lower:]]*", "ecosystem.config.js", true}, {"[[:lower:]]*", "Makefile", false}, {"[![:lower:]]*", "Makefile", true}, {"[![:lower:]]*", "app.js", false},
		{"v[_[:digit:]x]", "v7", true}, {"v[_[:digit:]x]", "vx", true}, {"v[_[:digit:]x]", "vy", false}, {"[[:upper:][:digit:]]*", "Makefile", true},
		{"[a-c]pp.js", "app.js", true}, {"[!a-c]pp.js", "app.js", false}, {"[[]x", "[x", true}, {"[]a]x", "]x", true}, {"[]a]x", "ax", true}, {"[!]a]x", "ax", false}, {"[!]a]x", "bx", true}, {"[[:x]y", ":y", true},
		{"src[[:punct:]]index.js", "src/index.js", false}, {"src[[:punct:]]index.js", "src-index.js", true}, {"src[!a]index.js", "src/index.js", false},
		{"src[+-9]index.js", "src/index.js", false}, {"src[+-9]index.js", "src.index.js", true}, {"src[/]index.js", "src/index.js", false}, {"src[^a]index.js", "src\u00e9index.js", true},
		{"[" + strings.Repeat("i", 255) + "]ndex.js", "index.js", true}, {"[" + strings.Repeat("ij", 5000) + "]ndex.js", "index.js", true}, {"[[:a:][:b:", "[a[b", false}, {"[!]", "[!]", false}, {"[[:word:]]*", "app.js", false}, {"[[:ascii:]]*", "app.js", false},
		{`[\d]*`, "7", false}, {`[\d]*`, "d", true}, {`[a\]b]`, "]", true}, {`[a\]b]`, "b", true}, {`[a\-c]`, "b", false}, {`[a\-c]`, "-", true}, {"[z-a]x", "zx", true}, {"[z-a]x", "ax", false}, {"[a-c-e]", "d", false}, {"[a-c-e]", "-", true}, {"[a-]", "-", true}, {"[\u00e9-\u00eb]", "\u00ea", true}, {`[a^]`, "^", true}, {"[^]", "[^]", false}, {"[]", "[]", false}, {"a[", "a[", false}, {`a\[`, "a[", true}, {"[!]]", "x", true}, {"[!]]", "]", false},
	} {
		if got := ignored(ignoreRules("", c.rule), c.name, false); got != c.want {
			t.Errorf("%s, %s: %v", c.rule, c.name, got)
		}
	}
}

// Brackets that nothing closes cost no reading of the rest for each.
func TestManyBracketsAreReadOnce(t *testing.T) {
	at := time.Now()
	for _, s := range []string{"[", "[:", "[:a:]", "[[:a:]", "[:a", "[a]", "[:a:]["} {
		globbed(strings.Repeat(s, 100_000))
	}
	if took := time.Since(at); took > 30*time.Second {
		t.Error(took)
	}
}
