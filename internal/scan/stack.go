package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var stacks = []struct {
	name, how string
	dep       *regexp.Regexp
}{
	{"node-express", "package.json lists express or @nestjs/platform-express", regexp.MustCompile(`"(?:express|@nestjs/platform-express)"\s*:`)}, // NestJS's default platform is Express
	{"node-fastify", "package.json lists fastify or @nestjs/platform-fastify", regexp.MustCompile(`"(?:fastify|@nestjs/platform-fastify)"\s*:`)},
	{"python-flask", "a Python dependency file lists flask, apiflask or flask-openapi3", python(`(?:flask|apiflask|flask-openapi3)`)}, // the two bring Flask with them
	{"python-fastapi", "a Python dependency file lists fastapi", python("fastapi")},
	{"python-django", "a Python dependency file lists django", python("django")},
	{"php-laravel", "composer.json requires laravel/framework", regexp.MustCompile(`"laravel/framework"\s*:`)},
	{"go-http", "go.mod names a module", regexp.MustCompile(`(?m)^module\s`)},
	{"java-spring", "pom.xml or build.gradle uses Spring Boot", regexp.MustCompile(`org\.springframework\.boot|\blibs\.plugins\.spring\.boot\b`)}, // the plugin, or its alias in a version catalog
	{"ruby-rails", "the Gemfile lists rails or railties", regexp.MustCompile(`(?m)^\s*gem\s+['"](?:rails|railties)['"]`)},                         // an API app may take Rails' parts alone
	{"dotnet-aspnet", "a .csproj uses Microsoft.NET.Sdk.Web", regexp.MustCompile(`Microsoft\.NET\.Sdk\.Web`)},
}

// python finds a package in requirements.txt, a pyproject.toml's list or
// table, or a Pipfile: by its whole name, so not flask in flask-cors.
func python(name string) *regexp.Regexp {
	return regexp.MustCompile(`(?im)(?:^\s*|[\[,]\s*)["']?` + name + `(?:[^\w.-]|$)`) // a line of its own, or an item of a list on one line
}

// reWords are the lists of a pyproject.toml that describe a project and may
// name a framework it does not use.
var reWords = regexp.MustCompile(`(?ms)^(?:keywords|classifiers)\s*=\s*\[.*?\]`)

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
// top of dir.
func fits(dir string) []string {
	deps := dependencies(dir)
	var found []string
	for _, st := range stacks {
		if st.dep.MatchString(deps) {
			found = append(found, st.name)
		}
	}
	// NestJS may list both platforms; its main.ts creates the one it runs on.
	if slices.Equal(found, []string{"node-express", "node-fastify"}) && strings.Contains(deps, `"@nestjs/core"`) {
		if main := string(readIn(dir, "src/main.ts")); strings.Contains(main, "FastifyAdapter") {
			return []string{"node-fastify"}
		} else if strings.Contains(main, "NestFactory.create") {
			return []string{"node-express"}
		}
	}
	return found
}

// dependencies are the build files at the top of dir, and those of its
// projects below as a .NET solution and split requirements hold them.
func dependencies(dir string) string {
	read := func(name string) string { return string(readIn(dir, name)) }
	deps := runtimeDeps(read("package.json")) + "\n" + read("composer.json") + "\n" + goModule(dir) + "\n" + read("pom.xml") + "\n" + read("build.gradle") + "\n" + read("build.gradle.kts") + "\n" + read("Gemfile") + "\n" + read("requirements.txt") + "\n" + reWords.ReplaceAllString(read("pyproject.toml"), "") + "\n" + read("Pipfile")
	split := glob(dir, "requirements/*.txt") // requirements/base.txt and the like
	for _, f := range append(csprojs(dir), split...) {
		deps += "\n" + read(f)
	}
	return deps
}

// runtimeDeps is a package.json without its devDependencies: a mock server
// in the tests of a Next.js app does not make it an Express one.
func runtimeDeps(pkg string) string {
	var m map[string]json.RawMessage
	if json.Unmarshal([]byte(pkg), &m) != nil || m["devDependencies"] == nil {
		return pkg
	}
	delete(m, "devDependencies")
	b, _ := json.Marshal(m)
	return string(b)
}

// goModule is go.mod, if the module holds Go code: a Hugo site has one for
// its theme alone.
func goModule(dir string) string {
	for _, g := range []string{"*.go", "*/*.go", "*/*/*.go", "*/*/*/*.go"} {
		if len(glob(dir, g)) > 0 {
			return string(readIn(dir, "go.mod"))
		}
	}
	return ""
}

// pick is the profile to scan dir with: the one named, or the one its
// dependencies show.
func pick(dir, stack string) (string, error) {
	if stack != "" {
		if !slices.Contains(Stacks(), stack) {
			return "", fmt.Errorf("no profile %q: scan has %s", stack, strings.Join(Stacks(), ", "))
		}
		return stack, nil
	}
	found := fits(dir)
	switch len(found) {
	case 1:
		return found[0], nil
	case 0:
		if apps := below(dir); len(apps) > 0 {
			var held []string
			for _, a := range apps {
				held = append(held, a.Dir+" ("+a.Stack+")")
			}
			return "", errors.New("no profile fits the top of this directory, but these hold an app: " + strings.Join(held, ", ") + "; scan the one baitwire stands in front of with --dir")
		}
		var known []string
		for _, st := range stacks {
			known = append(known, st.name+" ("+st.how+")")
		}
		return "", errors.New("no profile fits this project: scan knows " + strings.Join(known, ", ") + "; Python dependency files are requirements.txt, requirements/*.txt, pyproject.toml and Pipfile. --stack generic fits any app")
	}
	return "", fmt.Errorf("%s are all dependencies here; scan the app's own directory, or name its profile with --stack", strings.Join(found, " and "))
}

// App is a directory under a project's root that one profile fits.
type App struct {
	Dir   string // relative to the root, with forward slashes
	Stack string
}

// Detect tells what Inspect would make of dir with no stack named: the
// profiles its build files show, one for a project it can read, and, when
// they show none, the directories below that hold an app.
func Detect(dir string) (stacks []string, apps []App) {
	if stacks = fits(dir); len(stacks) == 0 {
		apps = below(dir)
	}
	return stacks, apps
}

// below lists the directories one or two levels under dir that one profile
// fits, as a repository holding several services has them.
func below(dir string) []App {
	var apps []App
	for _, g := range []string{"*", "*/*"} {
		for _, sub := range glob(dir, g) {
			rel, _ := filepath.Rel(dir, sub)
			if fi, err := os.Lstat(sub); err != nil || !fi.IsDir() || slices.ContainsFunc(strings.Split(rel, string(filepath.Separator)), func(n string) bool { return skipDirs[n] || strings.HasPrefix(n, ".") }) {
				continue
			}
			if f := fits(sub); len(f) == 1 {
				apps = append(apps, App{filepath.ToSlash(rel), f[0]})
			}
		}
	}
	return apps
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
