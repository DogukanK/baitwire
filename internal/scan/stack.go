package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// stacks are the profiles, each with what picks it: a name in one build
// file, looked for in that file alone. The module = "celery.*" of a
// pyproject.toml's mypy settings is no Go module, and a pin in a
// package.json's overrides is no dependency.
var stacks = []struct {
	name, how string
	shows     func(*build) bool
}{
	{"node-express", "package.json lists express or @nestjs/platform-express", npmLists("express", "@nestjs/platform-express")}, // NestJS's default platform is Express
	{"node-fastify", "package.json lists fastify or @nestjs/platform-fastify", npmLists("fastify", "@nestjs/platform-fastify")},
	{"node-nextjs", "package.json lists next", npmLists("next")},
	{"python-flask", "a Python dependency file lists flask, apiflask or flask-openapi3", pythonLists(`(?:flask|apiflask|flask-openapi3)`)}, // the two bring Flask with them
	{"python-fastapi", "a Python dependency file lists fastapi", pythonLists("fastapi")},
	{"python-django", "a Python dependency file lists django", pythonLists("django")},
	{"php-laravel", "composer.json requires laravel/framework", func(b *build) bool { return b.composer["laravel/framework"] }},
	{"go-http", "go.mod names a module", func(b *build) bool { return reGoModule.MatchString(b.goMod) }},
	{"java-spring", "pom.xml or build.gradle uses Spring Boot", func(b *build) bool { return reSpringBoot.MatchString(b.java) }},
	{"ruby-rails", "the Gemfile lists rails or railties", func(b *build) bool { return reRailsGem.MatchString(b.gemfile) }},
	{"dotnet-aspnet", "a .csproj uses Microsoft.NET.Sdk.Web", func(b *build) bool { return reAspWeb.MatchString(b.csproj) }},
}

// frontends are frameworks scan knows by name and has no profile for: an
// app of one is told so first, and which profile to take. They are often
// a devDependency, as nuxt is.
var frontends = []struct {
	name string
	deps []string
}{
	{"Nuxt", []string{"nuxt", "nuxt3"}},
	{"Remix", []string{"@remix-run/react", "@remix-run/node", "@remix-run/serve", "@remix-run/dev", "remix"}},
}

var (
	reSpringBoot = regexp.MustCompile(`org\.springframework\.boot|\blibs\.plugins\.spring\.boot\b`) // the plugin, or its alias in a version catalog
	reRailsGem   = regexp.MustCompile(`(?m)^\s*gem\s+['"](?:rails|railties)['"]`)                   // an API app may take Rails' parts alone
	// The lists of a pyproject.toml that describe a project and may name a
	// framework it does not use.
	reWords = regexp.MustCompile(`(?ms)^(?:keywords|classifiers)\s*=\s*\[.*?\]`)
	// A pyproject.toml's tables: the project's own and those of the tools
	// that install its dependencies. The others hold settings of linters,
	// type checkers and the like, which name packages too.
	reTOMLTable = regexp.MustCompile(`^\s*\[\[?\s*([\w."-]+)\s*\]\]?\s*(?:#.*)?$`)
	reTOMLDeps  = regexp.MustCompile(`^(?:project|dependency-groups|tool\.(?:poetry|pdm|uv|hatch|rye|flit|setuptools))(?:\.|$)`)
	// What a setup.py holds beside install_requires, as text, tests' needs
	// and extras a user may add.
	reSetupWords  = regexp.MustCompile(`(?s)\b(?:keywords|classifiers|packages|py_modules|tests_require|setup_requires)\s*=\s*\[.*?\]|\bextras_require\s*=\s*\{.*?\}`)
	reCfgRequires = regexp.MustCompile(`(?m)^install_requires[ \t]*=(.*(?:\n(?:[ \t]+.*|[ \t]*))*)`)
)

// build is what the build files of one project say, each kind apart.
type build struct {
	npm      map[string]bool // package.json's dependencies, by name
	npmDev   map[string]bool // and its devDependencies
	composer map[string]bool // what composer.json requires
	python   string          // every Python dependency file, less what is no dependency in it
	goMod    string
	java     string
	gemfile  string
	csproj   string
}

func npmLists(names ...string) func(*build) bool {
	return func(b *build) bool { return slices.ContainsFunc(names, func(n string) bool { return b.npm[n] }) }
}

func pythonLists(name string) func(*build) bool {
	re := python(name)
	return func(b *build) bool { return re.MatchString(b.python) }
}

// python finds a package in requirements.txt, a pyproject.toml's list or
// table, a Pipfile or a setup.py: by its whole name, so not flask in
// flask-cors.
func python(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?im)(?:^\s*|[\[,]\s*)["']?` + name + `(?:[^\w.-]|$)`) // a line of its own, or an item of a list on one line
}

// builds reads the build files at the top of dir, and those of its
// projects below as a .NET solution and split requirements hold them.
func builds(dir string) *build {
	read := func(name string) string { return string(readIn(dir, name)) }
	b := &build{goMod: goModule(dir), java: read("pom.xml") + "\n" + read("build.gradle") + "\n" + read("build.gradle.kts"), gemfile: read("Gemfile")}
	// A mock server in the tests of a Next.js app does not make it an
	// Express one, so devDependencies are kept apart.
	npm := manifest(read("package.json"))
	b.npm, b.npmDev = listed(npm, "dependencies", "optionalDependencies"), listed(npm, "devDependencies")
	b.composer = listed(manifest(read("composer.json")), "require")
	py := []string{read("requirements.txt"), pyproject(read("pyproject.toml")), read("Pipfile"),
		reSetupWords.ReplaceAllString(read("setup.py"), ""), first(reCfgRequires, read("setup.cfg"))}
	for _, f := range glob(dir, "requirements/*.txt") { // requirements/base.txt and the like
		py = append(py, read(f))
	}
	b.python = strings.Join(py, "\n")
	for _, f := range csprojs(dir) {
		b.csproj += read(f) + "\n"
	}
	return b
}

// specDeps are the packages that serve an API document of the app's own, at
// a path of their choosing: a trap's document beside it would contradict it.
var specDeps = map[string]func(*build) bool{
	"node":   npmLists("swagger-ui-express", "swagger-jsdoc", "@nestjs/swagger", "@fastify/swagger", "@fastify/swagger-ui", "express-jsdoc-swagger", "tsoa", "next-swagger-doc"),
	"python": pythonLists(`(?:apiflask|flask-openapi3|flask-restx|flask-smorest|flasgger|connexion|drf-spectacular|drf-yasg|django-ninja)`),
	"php": func(b *build) bool {
		return b.composer["darkaonline/l5-swagger"] || b.composer["dedoc/scramble"] || b.composer["knuckleswtf/scribe"]
	},
	"go":     func(b *build) bool { return reSpecGo.MatchString(b.goMod) },
	"ruby":   func(b *build) bool { return reSpecGem.MatchString(b.gemfile) },
	"dotnet": func(b *build) bool { return reSpecNuGet.MatchString(b.csproj) },
}

var (
	reSpecGo    = regexp.MustCompile(`github\.com/(?:swaggo/|go-swagger/|danielgtaylor/huma)`)
	reSpecGem   = regexp.MustCompile(`(?m)^\s*gem\s+['"](?:rswag(?:-api)?|grape-swagger|swagger-blocks|apipie-rails)['"]`)
	reSpecNuGet = regexp.MustCompile(`(?i)"(?:Swashbuckle\.AspNetCore|NSwag\.AspNetCore|Microsoft\.AspNetCore\.OpenApi|FastEndpoints\.Swagger)`)
)

// servesSpec tells whether the build of an app of that stack lists such a
// package. Spring's is looked for in every build file of the walk.
func servesSpec(stack string, b *build) bool {
	lang, _, _ := strings.Cut(stack, "-")
	shows := specDeps[lang]
	return shows != nil && shows(b)
}

// manifest is a package.json or composer.json, or nil for a file that is
// not there or not JSON.
func manifest(text string) (m map[string]json.RawMessage) {
	if json.Unmarshal([]byte(strings.TrimPrefix(text, "\ufeff")), &m) != nil {
		return nil
	}
	return m
}

// listed are the packages the lists of a manifest name.
func listed(m map[string]json.RawMessage, lists ...string) map[string]bool {
	out := map[string]bool{}
	for _, l := range lists {
		var deps map[string]json.RawMessage
		json.Unmarshal(m[l], &deps) // a list left out, or of another form, names none
		for n := range deps {
			out[n] = true
		}
	}
	return out
}

// pyproject is a pyproject.toml's tables that may list dependencies.
func pyproject(text string) string {
	var out []string
	keep := true
	for line := range strings.Lines(text) {
		if m := reTOMLTable.FindStringSubmatch(line); m != nil {
			keep = reTOMLDeps.MatchString(strings.ReplaceAll(m[1], `"`, ""))
		}
		if keep {
			out = append(out, line)
		}
	}
	return reWords.ReplaceAllString(strings.Join(out, ""), "")
}

// Stacks names the profiles scan has, generic last: it fits any app and
// knows none of its routes.
func Stacks() []string {
	var out []string
	for _, st := range stacks {
		out = append(out, st.name)
	}
	return append(out, "generic")
}

// fits names the profiles whose dependency shows in the build files at the
// top of dir and, where none does, the framework it has no profile for.
func fits(dir string) (found []string, framework string) {
	b := builds(dir)
	for _, st := range stacks {
		if st.shows(b) {
			found = append(found, st.name)
		}
	}
	// An app that lists Express or Fastify too has a server of its own in
	// front of Next.js, and that is what clients meet.
	if i := slices.Index(found, "node-nextjs"); i > 0 {
		found = slices.Delete(found, i, i+1)
	} else if len(found) == 0 && b.npmDev["next"] && len(slices.Concat(glob(dir, "next.config.*"), glob(dir, "app/layout.*"), glob(dir, "src/app/layout.*"), glob(dir, "pages/index.*"), glob(dir, "src/pages/index.*"))) > 0 {
		return []string{"node-nextjs"}, "" // an app, not a library whose tests use Next.js
	}
	// NestJS may list both platforms; its main.ts creates the one it runs on.
	if slices.Equal(found, []string{"node-express", "node-fastify"}) && b.npm["@nestjs/core"] {
		if main := string(readIn(dir, "src/main.ts")); strings.Contains(main, "FastifyAdapter") {
			return []string{"node-fastify"}, ""
		} else if strings.Contains(main, "NestFactory.create") {
			return []string{"node-express"}, ""
		}
	}
	if len(found) > 0 {
		return found, ""
	}
	for _, f := range frontends {
		if slices.ContainsFunc(f.deps, func(d string) bool { return b.npm[d] || b.npmDev[d] }) {
			return nil, f.name
		}
	}
	return nil, ""
}

// goModule is go.mod, if the module holds Go code: a Hugo site has one for
// its theme alone.
func goModule(dir string) string {
	mod := string(readIn(dir, "go.mod"))
	if mod == "" {
		return ""
	}
	for _, g := range []string{"*.go", "*/*.go", "*/*/*.go", "*/*/*/*.go"} {
		if len(glob(dir, g)) > 0 {
			return mod
		}
	}
	return ""
}

// pick is the profile to scan dir with: the one named, or the one its
// dependencies show. Where neither gives one, the error says first what to
// run instead, and then why.
func pick(dir, stack string) (string, error) {
	if stack != "" {
		if !slices.Contains(Stacks(), stack) {
			return "", fmt.Errorf("no profile %q: scan has %s", stack, strings.Join(Stacks(), ", "))
		}
		return stack, nil
	}
	found, framework := fits(dir)
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		apps := below(dir)
		if framework != "" {
			msg := "This looks like " + framework + ", which has no profile of its own yet. Run again with --stack generic."
			msg += "\nThat reads the app's setting names and any OpenAPI file, and sets the traps every stack has."
			if len(apps) > 0 {
				msg += "\nIf baitwire stands in front of another app in here, name that one with --dir: " + Held(apps) + "."
			}
			return "", errors.New(msg)
		}
		if len(apps) > 0 {
			return "", errors.New("no profile fits the top of this folder, but there are apps below it. Run again with --dir and the one baitwire stands in front of: " + Held(apps))
		}
		var known []string
		for _, st := range stacks {
			known = append(known, st.name+" ("+st.how+")")
		}
		return "", errors.New("no profile fits this project. Run again with --stack generic, which fits any app.\nscan knows " + strings.Join(known, ", ") + ". Python dependency files are requirements.txt, requirements/*.txt, pyproject.toml, Pipfile, setup.py and setup.cfg.")
	}
	return "", fmt.Errorf("%s are all dependencies here; scan the app's own directory with --dir, or name its profile with --stack", strings.Join(found, " and "))
}

// App is a directory under a project's root that one profile fits.
type App struct {
	Dir       string // relative to the root, with forward slashes
	Stack     string // generic for an app of a framework with no profile
	Framework string // that framework's name, such as Nuxt
}

// Held lists apps in a line, each with the profile it takes.
func Held(apps []App) string {
	const most = 12
	var out []string
	for _, a := range apps[:min(len(apps), most)] {
		if a.Framework != "" {
			out = append(out, a.Dir+" ("+a.Framework+": add --stack generic)")
		} else {
			out = append(out, a.Dir+" ("+a.Stack+")")
		}
	}
	if more := len(apps) - most; more > 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return strings.Join(out, ", ")
}

// Detect tells what Inspect would make of dir with no stack named: the
// profiles its build files show, one for a project it can read, and, when
// they show none, the framework they name that has no profile and the
// directories below that hold an app.
func Detect(dir string) (stacks []string, framework string, apps []App) {
	if stacks, framework = fits(dir); len(stacks) == 0 {
		apps = below(dir)
	}
	return stacks, framework, apps
}

// How far below looks: this many levels, or as far as the workspaces of a
// monorepo go, and no more than maxDirs directories in all.
const (
	appLevels = 4
	maxLevels = 8
	maxDirs   = 5000
)

// buildFiles are what a directory that holds an app has at its top.
var buildFiles = map[string]bool{"package.json": true, "composer.json": true, "go.mod": true, "pom.xml": true, "build.gradle": true, "build.gradle.kts": true,
	"Gemfile": true, "requirements.txt": true, "requirements": true, "pyproject.toml": true, "Pipfile": true, "setup.py": true, "setup.cfg": true}

// below lists the directories under dir that one profile fits, or that are
// an app of a framework with none, as a repository holding several services
// has them: nearest first, and those without a profile last.
func below(dir string) []App {
	var apps, plain []App
	in, out := workspaces(dir)
	level := []string{""}
	for depth, seen := 1, 0; depth <= maxLevels && len(level) > 0; depth++ {
		var next []string
		for _, at := range level {
			entries, _ := os.ReadDir(filepath.Join(dir, filepath.FromSlash(at))) // a folder scan may not open holds no app it can read
			for _, e := range entries {
				if !e.IsDir() || skipDirs[e.Name()] || strings.HasPrefix(e.Name(), ".") || reTestDir.MatchString(e.Name()) {
					continue
				}
				if seen++; seen > maxDirs {
					return append(apps, plain...)
				}
				rel := path.Join(at, e.Name())
				segs := strings.Split(rel, "/")
				if depth > appLevels && !slices.ContainsFunc(in, func(w []string) bool { return leads(w, segs) }) {
					continue
				}
				next = append(next, rel)
				if sub := filepath.Join(dir, filepath.FromSlash(rel)); depth <= 2 || holdsBuild(sub) {
					if slices.ContainsFunc(out, func(w []string) bool { return member(w, segs) }) {
						continue // the workspaces leave it out by name
					}
					if f, framework := fits(sub); len(f) == 1 {
						apps = append(apps, App{Dir: rel, Stack: f[0]})
					} else if framework != "" {
						plain = append(plain, App{Dir: rel, Stack: "generic", Framework: framework})
					}
				}
			}
		}
		level = next
	}
	return append(apps, plain...)
}

// holdsBuild tells whether a build file is at the top of dir. Deep in a
// tree only such a folder is worth reading as a project.
func holdsBuild(dir string) bool {
	entries, _ := os.ReadDir(dir)
	return slices.ContainsFunc(entries, func(e os.DirEntry) bool {
		ext := filepath.Ext(e.Name())
		return buildFiles[e.Name()] || ext == ".csproj" || ext == ".sln" || ext == ".slnx"
	})
}

// workspaces are the folders a monorepo names as its packages, npm's and
// yarn's in package.json and pnpm's in its own file, each split at its
// slashes; out are those a pattern with a ! leaves out.
func workspaces(dir string) (in, out [][]string) {
	var pkg struct{ Workspaces json.RawMessage }
	json.Unmarshal(readIn(dir, "package.json"), &pkg)
	var list []string
	if json.Unmarshal(pkg.Workspaces, &list) != nil {
		var held struct{ Packages []string } // yarn's longer form
		json.Unmarshal(pkg.Workspaces, &held)
		list = held.Packages
	}
	for _, m := range rePnpmItem.FindAllStringSubmatch(first(rePnpmPackages, string(readIn(dir, "pnpm-workspace.yaml"))), -1) {
		list = append(list, m[1])
	}
	for _, w := range list {
		w, not := strings.CutPrefix(w, "!")
		segs := strings.Split(strings.Trim(strings.TrimPrefix(w, "./"), "/"), "/")
		if not {
			out = append(out, segs)
		} else {
			in = append(in, segs)
		}
	}
	return in, out
}

var (
	rePnpmPackages = regexp.MustCompile(`(?m)^packages:[ \t]*(?:#.*)?\r?\n((?:[ \t]*(?:-.*|#.*)?\r?\n?)*)`)
	rePnpmItem     = regexp.MustCompile(`(?m)^[ \t]*-[ \t]*['"]?([^'"#\s]+)`)
)

// member tells whether a workspace pattern names the folder at segs: a *
// is one name or a part of one, and ** any number of folders.
func member(pattern, segs []string) bool {
	if len(pattern) == 0 {
		return len(segs) == 0
	}
	if pattern[0] == "**" {
		return member(pattern[1:], segs) || len(segs) > 0 && member(pattern, segs[1:])
	}
	if len(segs) == 0 {
		return false
	}
	ok, _ := path.Match(pattern[0], segs[0])
	return ok && member(pattern[1:], segs[1:])
}

// leads tells whether a folder a workspace pattern names is at segs or may
// be below it.
func leads(pattern, segs []string) bool {
	for i, s := range segs {
		if i >= len(pattern) {
			return false
		}
		if pattern[i] == "**" {
			return true
		}
		if ok, _ := path.Match(pattern[i], s); !ok {
			return false
		}
	}
	return true
}

// csprojs are the project files of a .NET solution: the root's, src/X/X.csproj and the like.
func csprojs(dir string) []string {
	var out []string
	for _, g := range []string{"*.csproj", "*/*.csproj", "*/*/*.csproj"} {
		out = append(out, glob(dir, g)...)
	}
	return out
}

// readIn reads the file name, or a path glob gave, under the project at dir
// as the walk reads one: only a regular file of at most maxSize, never
// through a link. A package.json that links to a real .env, or to a device,
// reads as empty, as a missing file does.
func readIn(dir, name string) []byte {
	if g := filepath.Clean(dir) + string(filepath.Separator); strings.HasPrefix(name, g) {
		name = name[len(g):] // a path glob gave
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil
	}
	defer root.Close()
	if fi, err := root.Lstat(name); err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSize {
		return nil
	}
	b, _ := root.ReadFile(name)
	return b
}

// glob matches pattern under dir, whose own name may hold *, ? or [.
func glob(dir, pattern string) []string {
	m, _ := filepath.Glob(filepath.Join(strings.NewReplacer("*", "[*]", "?", "[?]", "[", "[[]").Replace(dir), filepath.FromSlash(pattern)))
	return m
}
