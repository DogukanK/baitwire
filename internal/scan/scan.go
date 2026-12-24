// Package scan reads a project's source tree and proposes a trap plan that
// fits it: the stack's own files, the project's own setting names, and an
// endpoint beside the project's own API. It never reads a real .env file.
package scan

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

// Var is one setting name, with the value its example file gives, if any.
type Var struct {
	Name, Example string
}

// Project is what a scan learned.
type Project struct {
	Stack       string // a profile name: node-express, node-fastify, node-nextjs, python-flask, python-fastapi, python-django, php-laravel, go-http, java-spring, ruby-rails or dotnet-aspnet
	Org, Repo   string
	Env         []Var           // in the order found, example files first
	Routes      []string        // path patterns the app answers, params as {name}, rest-of-path as *
	Mounts      []string        // prefixes routes are mounted at (Express, FastAPI, Flask blueprints, Django include, Laravel's API routes); the routes written there may be relative
	HasSpec     bool            // an OpenAPI file is in the tree, or the build lists a package that serves one, such as springdoc, APIFlask or Swashbuckle, so the app likely does
	HasPprof    bool            // the app imports net/http/pprof, so it serves /debug/pprof/ itself
	HasActuator bool            // the build lists Spring Boot's actuator, so the app serves /actuator and /actuator/health itself
	HidesEnv    bool            // the settings name the actuator endpoints exposed, and env is not among them
	HidesMaps   bool            // the same of the actuator's mappings
	SpringBoot  int             // Spring Boot's major version as the build files say it, or 0 when none does
	ContextPath string          // Spring's server.servlet.context-path, or Next.js's basePath: the app's routes, and Spring's actuator, are under it
	KeyPair     bool            // the source names an algorithm that signs tokens with a key pair, as RS256
	bare        map[string]bool // settings only the code names, and without a default
	Express     int             // the major version of Express package.json asks for: 4, 5, or 0 when it names none
	Nest        bool            // package.json lists NestJS, whose exceptions answer in its own shape on either platform
	MySQL       string          // the Gemfile's MySQL adapter, mysql2 or trilogy; "" for PostgreSQL, Rails' default in production
	GoMain      string          // the Go server's main file in its module, v2/cmd/server/main.go; the module's own path may name a private host
	PublicURL   string          // the URL clients reach the app at, from scan's --public-url, not from the tree; "" when not given
	OpenAI      bool            // the build lists an SDK that OpenAI's API, or one in its form, is asked with
	Anthropic   bool            // and Anthropic's
	S3          bool            // and S3's, or a store's that speaks as S3 does
	Endpoint    string          // where the locked endpoint goes, from scan's --endpoint; "" lets Propose place it
	Clash       string          // what of the app may answer at the locked endpoint, set by Propose where no place tried was free, or the one given is not
	Names       string          // the route that answers any one word, /{username} of an app with a page for each user, or ""
	Shadows     []string        // the traps at a word such a user may pick, set by Propose
	Dotted      bool            // the fake backup is in a folder that starts with a dot, off that route, set by Propose
	ShowsEnv    bool            // the app's own actuator shows its env, by its settings: a client can hold the fake settings against it
	tree        []treeFile      // the files its repository likely tracks: see readTree
	props       []springProp    // the properties Spring's own files give the settings to
	profiles    []string        // the profiles those files are for
	placeholder map[string]bool // whether a setting only the code reads is read as ${NAME}, which a properties file can hold, or from the environment alone
	Partial     bool            // the walk stopped at MaxFiles: routes and settings past it were not read
	Config      string          // the app's own settings file the traps hold a fake of, custom/conf/app.ini, "" for none
	Sample      string          // and the sample of it that scan read
	Thin        string          // what is missing where the fake .env holds next to nothing of the app's own, set by Propose; "" where nothing is
	own         *ownConfig      // Config as the sample shows it
	envPrefix   string          // what the app's settings start with in the environment: GITEA__, JELLYFIN_
	noSettings  bool            // an ASP.NET app that reads no appsettings.json
	Unread      []string        // folders the walk could not open, relative to the project: their routes and settings were not read
	Unaddressed []string        // settings of the app that hold the site's own address, left out of the traps by Propose as PublicURL gives none
	Unfilled    []string        // settings the app's code requires, or gives the values of, that Propose has no safe and believable value for

	allowed  map[string][]string // the values a setting's type takes, as Python's Literal names them
	required map[string]bool     // settings the app's code does not start or work without
	layout   map[string]place    // where the example env files have each setting
	forms    map[string]string   // the kind of fake secret in the form the app takes a setting's in, where it says one
	madeKey  string              // the private key of the traps, made once
}

const maxSize = 1 << 20

// MaxFiles is how many files the walk reads. A file of no kind scan reads,
// such as an image, does not count. A var so a test can reach it.
var MaxFiles = 20_000

var (
	skipDirs = map[string]bool{"node_modules": true, ".git": true, "venv": true, ".venv": true, "env": true,
		"__pycache__": true, "dist": true, "build": true, "target": true, "bin": true, "obj": true, "vendor": true, "site-packages": true, "coverage": true,
		"scripts": true} // what builds, packages or seeds the app reads settings of its own
)

var (
	reExampleEnv = regexp.MustCompile(`^\.?(?:[\w-]+\.)?env(?:[._-]\w+)*[._-](?:example|sample|template|dist)(?:[._-]\w+)*$|^(?:example|sample)[._-]env$`) // .env.example, .env.local.example, env-example-relational; never .env, .env.local or .env.production
	reSpec       = regexp.MustCompile(`(?i)^(openapi|swagger)[\w.-]*\.(json|ya?ml)$`)
	reEnvLine    = regexp.MustCompile(`(?m)^[ \t]*(#[ \t]*)?(?:export[ \t]+)?([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*['"]?([^'"\r\n#]*)`) // [ \t], not \s: an empty value must not take the next line
	reEnvOpen    = regexp.MustCompile(`^[ \t]*(?:export[ \t]+)?[A-Za-z_][A-Za-z0-9_]*[ \t]*=[ \t]*(['"])(.*)$`)                        // a value in quotes, and what follows the first
	reVarName    = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
	reTestDir    = regexp.MustCompile(`^(tests?|__tests__|__mocks__|e2e|cypress|testdata|fixtures|__fixtures__)$`)
	reTestFile   = regexp.MustCompile(`^(test_\w*\.py|conftest\.py|\w+_test\.(go|py)|[\w.-]+\.(test|spec|e2e-spec)\.[cm]?[jt]sx?|\w+_spec\.rb|\w*[a-z0-9]Tests?\.(java|kt|cs))$`) // app.test.js, users.spec.ts, orders_spec.rb, OrdersControllerTest.java
	reYAMLPath   = regexp.MustCompile(`^ {2}['"]?(/[^'"\s]*)['"]?:\s*$`)
	reParam      = regexp.MustCompile(`:(\w+)|<(?:\w+:)?(\w+)>|\{(\w+):\w+\}`)
	reRest       = regexp.MustCompile(`<path:\w+>.*$|\{\w+:path\}.*$|\{\w+\.\.\.\}.*$|\{\*\*?\w+\}.*$|\*.*$`)
	reConstraint = regexp.MustCompile(`\{(\w+):((?:[^{}]|\{[^{}]*\})*)\}`)
	reSlug       = regexp.MustCompile(`[^a-z0-9-]+`)
	reCamel      = regexp.MustCompile(`([a-z0-9])([A-Z])`)
	reAcronym    = regexp.MustCompile(`([A-Z]+)([A-Z][a-z])`) // APIGateway as API-Gateway, as Rails' underscore reads it
)

// shellVars are set by the shell, the container or a tool, never by a .env:
// Bundler's BUNDLE_GEMFILE is in every Rails app's boot.rb.
var shellVars = map[string]bool{"PWD": true, "OLDPWD": true, "HOME": true, "PATH": true, "USER": true, "LOGNAME": true, "SHELL": true, "TMPDIR": true, "TERM": true, "LANG": true, "HOSTNAME": true,
	"OSTYPE": true, "MACHTYPE": true, "HOSTTYPE": true, "COMSPEC": true, "WINDIR": true, "APPDATA": true, "USERPROFILE": true,
	"BUNDLE_GEMFILE": true, "PYTHONBREAKPOINT": true, "CI": true, "GITHUB_ACTIONS": true, "GITHUB_WORKFLOW": true} // and a debugger's and a CI run's

// inspection is an Inspect under way: the project as far as it is known, and
// what the files gave that has a meaning only once all of them are read.
type inspection struct {
	*Project
	dir       string
	files     int             // read so far
	samples   []sampleFile    // of the app's own config file
	templates []sampleFile    // and what a container's start-up fills in
	named     map[string]bool // the config files the source names
	progress  func(files int) // told of each file read, if anyone asked
	exampleIn map[string]bool // directories an example env file was read in

	above       []string        // the folders over dir in its repository, nearest first
	part        string          // dir's place in that repository, where the project has the repository's name
	listedAbove map[string]bool // settings an example env file there names
	needed      []string        // names the code may require: each is one only if it is a setting

	seen       map[string]int // each setting's place in Env
	settings   []Var          // names and defaults the source gives, as an example file does
	fromSource []string       // names the source reads, without a default

	routes, mounts map[string]bool
	outer, inner   []string // prefixes: what an app includes its routers under, and a router's own
	annotated      []string // routes of Spring and ASP.NET attributes

	fastifyAutoload bool
	nest            nestApp
	next            nextApp
	django          djangoApp
	laravel         laravelApp
	python          []pyPrefix
	spring          springApp
	asp             aspApp
	names           []rootName      // routes of one parameter, wherever they are mounted
	mounted         map[string]bool // Go functions whose routes are under a prefix
	goMain          goMain

	blocks, parts int               // of the example env files: see layOut
	cipherForms   map[string]string // by the settings the code names
	cipherSure    map[string]bool   // those whose form a call says, and not only that AES-256 is named beside them
	cipherSaid    bool              // a file names AES-256, whatever it does with it
	cipherKey     string            // the kind of fake secret in the form of the key the code encrypts with: see ciphers
}

// NoSource is an app known by its address alone, for the generic profile:
// no routes, no settings, and a name from its host.
func NoSource(host string) *Project {
	name := "app"
	if labels := strings.Split(strings.TrimPrefix(strings.ToLower(host), "www."), "."); len(labels) > 1 && net.ParseIP(host) == nil {
		name = slug(labels[0], name)
	}
	return &Project{Stack: "generic", Org: name, Repo: name, bare: map[string]bool{}}
}

// Inspect reads the project rooted at dir with the profile stack names,
// or, with stack empty, the one its dependencies show. progress, if given,
// is told how many files were read after each one.
func Inspect(dir, stack string, progress ...func(files int)) (*Project, error) {
	if fi, err := os.Stat(dir); err != nil {
		return nil, err
	} else if !fi.IsDir() {
		return nil, fmt.Errorf("%s is not a directory: --dir names the app's source directory", dir)
	}
	stack, err := pick(dir, stack)
	if err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	// --dir may be a link to the app's folder: WalkDir walks no root that is
	// a link, and would read no route or setting. Links inside stay unread.
	if dir, err = filepath.EvalSymlinks(dir); err != nil {
		return nil, err
	}
	in := &inspection{
		Project: &Project{Stack: stack, bare: map[string]bool{}, allowed: map[string][]string{}, required: map[string]bool{}, layout: map[string]place{}, forms: map[string]string{}}, dir: dir, cipherForms: map[string]string{}, cipherSure: map[string]bool{},
		above: foldersAbove(dir), listedAbove: map[string]bool{},
		exampleIn: map[string]bool{}, named: map[string]bool{}, seen: map[string]int{},
		routes: map[string]bool{}, mounts: map[string]bool{},
		laravel: laravelApp{api: "api"},
		asp:     aspApp{controllers: map[string][]controller{}, prefixers: map[string]bool{}, keys: map[string]string{}, defaults: map[string]string{}, named: map[string]bool{}, direct: map[string]bool{}},
	}
	if len(progress) > 0 {
		in.progress = progress[0]
	}
	in.name(filepath.Base(abs))
	in.nameAbove()
	if stack == "node-nextjs" {
		in.nextApp()
	}
	b := builds(dir)
	in.HasSpec = servesSpec(stack, b)
	in.talksTo(b)
	if err := filepath.WalkDir(dir, in.visit); err != nil {
		return nil, err
	}
	in.resolve()
	in.readTree()
	return in.Project, nil
}

// read gives a file at the top of the project, or "".
func (in *inspection) read(name string) string { return string(readIn(in.dir, name)) }

// name finds what the project is called, and its owner: from its package
// manifest or build file, or else from its folder.
func (in *inspection) name(folder string) {
	in.Repo = folder
	in.npm()
	if in.Repo == folder {
		in.goModule()
	}
	switch in.Stack {
	case "java-spring":
		in.springName()
	case "ruby-rails":
		in.railsName()
	case "dotnet-aspnet":
		in.aspName()
	}
	if strings.Contains(in.Repo, "/") && !strings.HasPrefix(in.Repo, "@") { // composer's vendor/name, a Go module's owner/name
		in.Repo = "@" + in.Repo
	}
	if org, repo, ok := strings.Cut(strings.TrimPrefix(in.Repo, "@"), "/"); ok && strings.HasPrefix(in.Repo, "@") {
		in.Org, in.Repo = org, repo
	}
	in.Repo = slug(in.Repo, "app")
	in.Org = slug(in.Org, in.Repo)
}

// visit reads one file of the walk, if it is of a kind that says something
// of the app.
func (in *inspection) visit(path string, d fs.DirEntry, err error) error {
	if err != nil {
		if d == nil || path == in.dir {
			return err
		}
		// A folder scan may not open, such as a database's data owned by its
		// container, leaves the rest of the tree to read.
		rel, _ := filepath.Rel(in.dir, path)
		in.Unread = append(in.Unread, filepath.ToSlash(rel))
		if d.IsDir() {
			return filepath.SkipDir
		}
		return nil
	}
	name := d.Name()
	if d.IsDir() {
		// RSpec's spec/ is a Rails app's tests; elsewhere spec/ may hold the app's OpenAPI file.
		rspec := name == "spec" && in.Stack == "ruby-rails"
		if path != in.dir && (passedOver(name) || rspec) && !(name != "node_modules" && name[0] != '.' && in.inNextRoutes(path)) {
			return filepath.SkipDir
		}
		return nil
	}
	ext := filepath.Ext(name)
	spring, next := in.Stack == "java-spring", in.Stack == "node-nextjs"
	if next && !reTestFile.MatchString(name) {
		in.nextFile(path)
	}
	var read func(path, text string)
	switch {
	case reExampleEnv.MatchString(name): // never .env itself: it may hold the real secrets
		read = in.exampleEnv
	case reSpec.MatchString(name):
		read = in.spec
	case ownsConfig(in.Stack) && sampleOf(name) != "":
		read = in.configSample
	case ownsConfig(in.Stack) && ext == ".ini":
		read = in.configTemplate
	case spring && reSpringConfig.MatchString(name):
		read = in.springConfig
	case spring && (name == "pom.xml" || strings.HasPrefix(name, "build.gradle") || strings.HasSuffix(name, ".versions.toml")): // a module's build, or a version catalog
		read = in.springBuild
	case spring && (strings.HasPrefix(name, "settings.gradle") || name == "gradle.properties"): // where Gradle builds keep their plugins' versions
		read = in.springVersion
	case spring && (strings.HasPrefix(name, "Dockerfile") || ext == ".yml" || ext == ".yaml"): // how it is deployed: compose files, manifests
		read = in.springExposure
	case in.Stack == "dotnet-aspnet" && reAppSettings.MatchString(name):
		read = in.appSettings
	case reTestFile.MatchString(name): // a test's routes and settings are not the app's
		return nil
	case sourceExt[ext], next && (ext == ".tsx" || ext == ".jsx"), in.Stack == "ruby-rails" && ext == ".yml": // config/database.yml reads ENV in ERB
		read = in.source
	default:
		return nil
	}
	if info, err := d.Info(); err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
		return nil
	}
	if in.files++; in.files > MaxFiles {
		in.Partial = true
		return fs.SkipAll
	}
	if b, err := os.ReadFile(path); err == nil {
		read(path, string(b))
		if sourceExt[ext] {
			in.rootNames(path, codeOnly(string(b), ext))
		}
	}
	if in.progress != nil {
		in.progress(in.files)
	}
	return nil
}

// passedOver tells a folder the walk does not go into: what a tool put
// there, a hidden one, and src/test, tests and the like, whose routes and
// settings are not the app's.
func passedOver(name string) bool {
	return skipDirs[name] || strings.HasPrefix(name, ".") || reTestDir.MatchString(name) || reCsTests.MatchString(name)
}

// pageExt are the kinds of file an app may be made of that scan reads
// nothing from.
var pageExt = map[string]bool{".html": true, ".htm": true, ".jsx": true, ".tsx": true, ".vue": true, ".svelte": true, ".astro": true, ".erb": true, ".scala": true,
	".groovy": true, ".ex": true, ".exs": true, ".erl": true, ".clj": true, ".rs": true, ".swift": true, ".dart": true, ".lua": true, ".pl": true, ".c": true, ".cc": true, ".cpp": true,
	".cshtml": true, ".razor": true, ".vb": true, ".fs": true, ".cr": true, ".nim": true, ".zig": true, ".hs": true, ".ml": true, ".jl": true, ".r": true}

// HasSource tells whether dir holds an app's source: a build file, or a
// file of code or a page, in a folder the walk goes into. An empty folder
// made for baitwire's own files holds none.
func HasSource(dir string) bool {
	found, seen := false, 0
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		name := ""
		if d != nil {
			name = d.Name()
		}
		switch seen++; {
		case err != nil && d != nil && d.IsDir():
			return filepath.SkipDir
		case err != nil:
			return nil
		case seen > MaxFiles:
			return fs.SkipAll
		case d.IsDir():
			if p != dir && passedOver(name) {
				return filepath.SkipDir
			}
		case buildFiles[name], sourceExt[filepath.Ext(name)], pageExt[filepath.Ext(name)], reExampleEnv.MatchString(name), reSpec.MatchString(name):
			found = true
			return fs.SkipAll
		}
		return nil
	})
	return found
}

// resolve puts together what the files gave one by one.
func (in *inspection) resolve() {
	in.resolveConfig()
	in.aspKeys()
	in.librarySettings()
	in.examplesAbove()
	for _, v := range in.settings {
		in.addVar(v.Name, v.Example)
	}
	in.resolvePython()
	in.resolveDjango()
	if len(in.outer) == 0 { // an app's prefix is where the API lives; a router's own is one section of it
		in.outer = in.inner
	}
	in.resolveLaravel()
	for _, x := range in.outer {
		in.mounts[normalize(x)] = true
	}
	in.resolveAsp()
	in.resolveSpring()
	in.resolveNest()
	in.resolveNext()
	for _, n := range in.fromSource {
		if _, ok := in.seen[n]; !ok {
			in.addVar(n, "")
			in.bare[n] = true
		}
	}
	defaulted := map[string]bool{}
	for _, v := range in.settings {
		defaulted[v.Name] = defaulted[v.Name] || v.Example != ""
	}
	for _, n := range in.needed {
		if _, ok := in.seen[n]; ok && !defaulted[n] {
			in.required[n] = true
		}
	}
	in.literalEngine()
	for _, v := range in.Env {
		if f := in.cipherForm(v.Name); f != "" && in.forms[v.Name] == "" {
			in.forms[v.Name] = f
		}
	}
	for r := range in.routes {
		in.Routes = append(in.Routes, r)
	}
	for m := range in.mounts {
		in.Mounts = append(in.Mounts, m)
	}
	sort.Strings(in.Routes)
	sort.Strings(in.Mounts)
	in.resolveNames()
	in.resolveGo()
}

func (in *inspection) addVar(name, example string) {
	if i, ok := in.seen[name]; ok {
		if in.Env[i].Example == "" { // a deployed file named it first, a default file gives its example
			in.Env[i].Example = strings.TrimSpace(example)
		}
	} else if in.Stack == "node-nextjs" && nextPublic(name) {
		return
	} else if !guard.HasTell(name) && reVarName.MatchString(name) && !shellVars[name] && !strings.HasPrefix(name, "TEST_") { // stripe-secret is no environment variable, nor a placeholder name; TEST_DB_PATH configures test runs
		in.seen[name] = len(in.Env)
		in.Env = append(in.Env, Var{name, strings.TrimSpace(example)})
	}
}

// route adds a route the source or a spec writes as it is served.
func (in *inspection) route(r string) { in.routes[normalize(r)] = true }

func (in *inspection) mount(prefix string) { in.mounts[normalize(prefix)] = true }

func (in *inspection) exampleEnv(path, text string) {
	if in.Stack == "java-spring" {
		in.springExposure(path, text)
	}
	// A second example beside the first is another way to deploy the
	// app (env-example-document beside env-example-relational): its
	// values would mix a MongoDB URL with a Postgres host, so it gives names.
	other := in.exampleIn[filepath.Dir(path)]
	in.exampleIn[filepath.Dir(path)] = true
	in.layOut(text)
	for _, v := range exampleVars(text, other) {
		in.addVar(v.Name, v.Example)
	}
}

// exampleVars are the settings an example env file lists, with other for
// their names alone.
func exampleVars(text string, other bool) (vars []Var) {
	for _, m := range reEnvLine.FindAllStringSubmatch(envLines(text), -1) {
		// A commented-out setting is one the app reads when it is set
		// (Laravel's DB_HOST and the rest); prose has no NAME= in capitals.
		if example := m[3]; m[1] == "" || m[2] == strings.ToUpper(m[2]) {
			if other {
				example = ""
			}
			vars = append(vars, Var{m[2], example})
		}
	}
	return vars
}

// envLines is an env file without the lines inside a quoted value that
// runs over lines, as a PEM key's or a JSON document's: they are no
// settings, and a base64 line may read as NAME=.
func envLines(text string) string {
	var out []string
	quote := ""
	for _, line := range strings.Split(text, "\n") {
		if quote != "" {
			if strings.Contains(line, quote) {
				quote = ""
			}
			continue
		}
		out = append(out, line)
		if m := reEnvOpen.FindStringSubmatch(line); m != nil && !strings.Contains(m[2], m[1]) {
			quote = m[1]
		}
	}
	return strings.Join(out, "\n")
}

func (in *inspection) spec(path, text string) {
	in.HasSpec = true
	for _, r := range specPaths([]byte(text), filepath.Ext(path)) {
		in.route(r)
	}
}

func specPaths(b []byte, ext string) []string {
	var out []string
	if ext == ".json" {
		var spec struct{ Paths map[string]json.RawMessage }
		if json.Unmarshal(b, &spec) == nil {
			for k := range spec.Paths {
				out = append(out, k)
			}
		}
		slices.Sort(out)
		return out
	}
	in := false
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimRight(line, "\r")
		switch {
		case line == "paths:":
			in = true
		case in && line != "" && line[0] != ' ' && line[0] != '#':
			in = false
		case in:
			if m := reYAMLPath.FindStringSubmatch(line); m != nil {
				out = append(out, m[1])
			}
		}
	}
	return out
}

// normalize writes a route in one form: :id, <int:id> and {id:int} become
// {id}, and Flask's <path:x>, FastAPI's {x:path} or Express's * matches the
// rest of the path.
func normalize(r string) string {
	r = reConstraint.ReplaceAllStringFunc(r, func(p string) string { // chi's {id:[0-9]+} and {rest:.*}
		m := reConstraint.FindStringSubmatch(p)
		switch {
		case m[2] == "path":
			return p
		case strings.HasSuffix(m[2], ".*"), strings.HasSuffix(m[2], ".+"):
			return "*"
		}
		return "{" + m[1] + "}"
	})
	r = reParam.ReplaceAllString(reRest.ReplaceAllString(r, "*"), "{$1$2$3}")
	if len(r) > 1 {
		r = strings.TrimSuffix(r, "/")
	}
	return r
}

// deployed tells a file of the settings an app runs with, such as
// appsettings.Production.json or application-prod.yml, from the defaults
// kept beside the code: scan takes only its names, never a value.
func deployed(suffix string) bool {
	switch strings.ToLower(strings.Trim(suffix, ".-")) {
	case "", "dev", "development", "local", "example", "sample":
		return false
	}
	return true
}

func unless(real bool, example string) string {
	if real {
		return ""
	}
	return example
}

// words splits a CamelCase name with hyphens: OrdersApi, APIGateway.
func words(s string) string {
	return reCamel.ReplaceAllString(reAcronym.ReplaceAllString(s, "$1-$2"), "$1-$2")
}

func first(re *regexp.Regexp, s string) string {
	if m := re.FindStringSubmatch(s); m != nil {
		return m[1]
	}
	return ""
}

func slug(s, fallback string) string {
	s = strings.Trim(reSlug.ReplaceAllString(strings.ToLower(s), "-"), "-")
	if s == "" || guard.HasTell(s) {
		return fallback
	}
	return s
}
