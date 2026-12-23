package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInspectNeedsAKnownStack(t *testing.T) {
	if _, err := Inspect(filepath.Join("testdata", "nothing"), ""); err == nil || !strings.Contains(err.Error(), "node-express") {
		t.Fatalf("got %v", err)
	}
}

// A repository that holds several apps, as testdata does, gets the
// directories that hold one, each with the profile that fits it.
func TestInspectNamesTheAppsBelowAMonorepo(t *testing.T) {
	_, err := Inspect("testdata", "")
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{"rails-app (ruby-rails)", "node-app (node-express)", "--dir"} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("%q is not in: %v", want, err)
		}
	}
	if strings.Contains(err.Error(), "nothing") {
		t.Errorf("a directory no profile fits is named: %v", err)
	}
}

// A directory whose name holds a glob character is still read.
func TestInspectDirectoryNamedWithAGlobCharacter(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mono[1")
	app := filepath.Join(dir, "api")
	if err := os.MkdirAll(filepath.Join(app, "requirements"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(app, "requirements", "base.txt"), []byte("flask==3.0\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(dir, ""); err == nil || !strings.Contains(err.Error(), "api (python-flask)") {
		t.Fatalf("got %v", err)
	}
}

// A build file is read only if it is a regular file in the project, as the
// walk reads one: one linked to a file outside or inside it, or under a
// directory linked to one outside, is not read, so a project cannot point
// scan at a real .env.
func TestInspectReadsNoLinkedBuildFile(t *testing.T) {
	tmp := t.TempDir()
	app, out := filepath.Join(tmp, "app"), filepath.Join(tmp, "outside")
	for _, d := range []string{app, filepath.Join(out, "reqs")} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		filepath.Join(app, "requirements.txt"): "flask==3.0\n",
		filepath.Join(app, "notes.txt"):        "django==5.0\n",
		filepath.Join(out, "package.json"):     `{"dependencies":{"express":"^4.19.0"}}`,
		filepath.Join(out, "reqs", "base.txt"): "django==5.0\n",
	} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{"package.json": filepath.Join(out, "package.json"), "requirements": filepath.Join(out, "reqs"), "pyproject.toml": "notes.txt"} {
		if err := os.Symlink(target, filepath.Join(app, link)); err != nil {
			t.Fatal(err)
		}
	}
	if p, err := Inspect(app, ""); err != nil || p.Stack != "python-flask" {
		t.Fatalf("got %+v, %v", p, err)
	}
}

// A framework that the project does not run is not its stack.
func TestInspectIgnoresWhatTheAppDoesNotRun(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  string // "" when no profile fits
	}{
		"a mock server in the tests":  {map[string]string{"package.json": `{"dependencies":{"next":"16"},"devDependencies":{"express":"5"}}`}, "node-nextjs"},
		"Express beside dev packages": {map[string]string{"package.json": `{"dependencies":{"express":"5"},"devDependencies":{"fastify":"5"}}`}, "node-express"},
		"a Hugo site's theme":         {map[string]string{"go.mod": "module example.com/site\n", "hugo.toml": "title = 'x'\n"}, ""},
		"a Go app":                    {map[string]string{"go.mod": "module example.com/app\n", "cmd/api/main.go": "package main\n"}, "go-http"},
		"a keyword":                   {map[string]string{"pyproject.toml": "[project]\nkeywords = [\n  \"flask\",\n]\ndependencies = [\n  \"fastapi>=0.1\",\n]\n"}, "python-fastapi"},
		"a package named after one":   {map[string]string{"requirements.txt": "streamlit==1.4\ndjango-environ==0.11\n"}, ""},
		"an extra and a version":      {map[string]string{"requirements.txt": "Flask[async]>=3.0\n"}, "python-flask"},
		"a name alone":                {map[string]string{"requirements.txt": "flask\n"}, "python-flask"},
		"a PEP 621 list on one line":  {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"fastapi[standard]>=0.115\", \"sqlmodel\"]\n"}, "python-fastapi"},
		"one in a list on one line":   {map[string]string{"pyproject.toml": "[project]\ndependencies = [\"sqlmodel\", 'django>=5', \"flask-cors\"]\n"}, "python-django"},
		"Rails' parts alone":          {map[string]string{"Gemfile": "gem \"railties\", \"~> 7.1\"\ngem \"actionpack\"\n"}, "ruby-rails"},
		"NestJS on Fastify":           {map[string]string{"package.json": `{"dependencies":{"@nestjs/core":"10","@nestjs/platform-express":"10","@nestjs/platform-fastify":"10"}}`, "src/main.ts": "NestFactory.create<NestFastifyApplication>(AppModule, new FastifyAdapter())\n"}, "node-fastify"},
		"NestJS on Express":           {map[string]string{"package.json": `{"dependencies":{"@nestjs/core":"10","@nestjs/platform-express":"10","@nestjs/platform-fastify":"10"}}`, "src/main.ts": "const app = await NestFactory.create(AppModule)\n"}, "node-express"},
	} {
		dir := t.TempDir()
		for f, text := range c.files {
			os.MkdirAll(filepath.Join(dir, filepath.Dir(f)), 0o755)
			os.WriteFile(filepath.Join(dir, f), []byte(text), 0o644)
		}
		got := ""
		if p, err := Inspect(dir, ""); err == nil {
			got = p.Stack
		}
		if got != c.want {
			t.Errorf("%s: picked %q, want %q", name, got, c.want)
		}
	}
}

func TestInspectPicksOneStack(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte("Flask==3.0.3\nfastapi==0.115.0\n"), 0o644)
	if _, err := Inspect(dir, ""); err == nil || !strings.Contains(err.Error(), "python-flask and python-fastapi") {
		t.Fatalf("got %v", err)
	}
}

// A build file past maxSize reads as empty, as a source file that large is
// passed over.
func TestABuildFilePastTheLimitIsNotRead(t *testing.T) {
	app := t.TempDir()
	if err := os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"dependencies":{"express":"^4.19.0"}}`+strings.Repeat(" ", maxSize)), 0o600); err != nil {
		t.Fatal(err)
	}
	if p, err := Inspect(app, ""); err == nil {
		t.Fatalf("read a package.json past the limit: %s", p.Stack)
	}
}

// The apps named below a monorepo are its own: none in a vendored or
// hidden folder.
func TestInspectNamesNoVendoredApp(t *testing.T) {
	dir := t.TempDir()
	for _, d := range []string{"api", filepath.Join("node_modules", "express-app"), ".cache"} {
		if err := os.MkdirAll(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, d, "package.json"), []byte(`{"dependencies":{"express":"^4.19.0"}}`), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	_, err := Inspect(dir, "")
	if err == nil || !strings.Contains(err.Error(), "api (node-express)") || strings.Contains(err.Error(), "node_modules") || strings.Contains(err.Error(), ".cache") {
		t.Fatalf("got %v", err)
	}
}

// Detect says what Inspect would make of a directory before it is asked
// to: the one profile of an app, or the apps below a root that holds none.
func TestDetectNamesTheStackOrTheAppsBelow(t *testing.T) {
	if stacks, _, apps := Detect("testdata/node-app"); !slices.Equal(stacks, []string{"node-express"}) || apps != nil {
		t.Errorf("an app: stacks %v, apps %v", stacks, apps)
	}
	root := t.TempDir()
	for name, body := range map[string]string{
		"services/api/package.json":   `{"dependencies":{"express":"^4"}}`,
		"web/requirements.txt":        "flask==3.1.3\n",
		"node_modules/x/package.json": `{"dependencies":{"express":"^4"}}`,
	} {
		if err := os.MkdirAll(filepath.Join(root, filepath.Dir(name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	stacks, _, apps := Detect(root)
	if want := []App{{Dir: "web", Stack: "python-flask"}, {Dir: "services/api", Stack: "node-express"}}; len(stacks) != 0 || !slices.Equal(apps, want) {
		t.Errorf("a root over two apps: stacks %v, apps %v, want %v", stacks, apps, want)
	}
	if stacks, _, apps := Detect(t.TempDir()); stacks != nil || apps != nil {
		t.Errorf("an empty directory: stacks %v, apps %v", stacks, apps)
	}
}
