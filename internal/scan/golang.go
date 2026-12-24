package scan

import (
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	// Go: os.Getenv and struct tags of envconfig and caarlos0/env; routes of
	// net/http (with Go 1.22 method patterns), chi, gin, echo and fiber.
	reGoEnv = regexp.MustCompile(`\bos\.(?:Getenv|LookupEnv)\(\s*"([A-Z_][A-Z0-9_]*)"|\benv(?:config)?:"([A-Z_][A-Z0-9_]*)`)
	// A default: env:"PORT" envDefault:"8080", envconfig:"PORT" default:"8080" in either order,
	// cmp.Or(os.Getenv("PORT"), "8080"), and port := os.Getenv("PORT") followed
	// by if port == "" { port = "8080" }, whose three names are checked in code.
	reGoDefault = regexp.MustCompile("\\benv(?:config)?:\"([A-Z_][A-Z0-9_]*)[^\"]*\"[^`\\n]*?\\b(?:envDefault|default):\"([^\"]*)\"|\\b(?:envDefault|default):\"([^\"]*)\"[^`\\n]*?\\benv(?:config)?:\"([A-Z_][A-Z0-9_]*)|\\bcmp\\.Or\\(\\s*os\\.Getenv\\(\\s*\"([A-Z_][A-Z0-9_]*)\"\\s*\\)\\s*,\\s*\"([^\"]*)\"")
	reGoIfEmpty = regexp.MustCompile(`(\w+)\s*:?=\s*os\.Getenv\(\s*"([A-Z_][A-Z0-9_]*)"\s*\)\s*if\s+(\w+)\s*==\s*""\s*\{\s*(\w+)\s*=\s*"([^"]*)"`)
	reGoIfUnset = regexp.MustCompile(`(\w+)\s*,\s*(\w+)\s*:?=\s*os\.LookupEnv\(\s*"([A-Z_][A-Z0-9_]*)"\s*\)\s*if\s+!\s*(\w+)\s*\{\s*(\w+)\s*=\s*"([^"]*)"`) // port, ok := os.LookupEnv("PORT"); if !ok { port = "8080" }
	reGoRoute   = regexp.MustCompile(`\.(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS|Any|Get|Post|Put|Patch|Delete|Head|Options|All|Handle|HandleFunc|Method|MethodFunc)\(\s*(?:"[A-Z]+"\s*,\s*)?"(?:[A-Z]+ +)?(/[^"]*)"`)
	reGoGroup   = regexp.MustCompile(`\.(?:Group|Route|Mount)\(\s*"(/[^"]*)"`)
	reGoModule  = regexp.MustCompile(`(?m)^module\s+(\S+)`)
	reGoMain    = regexp.MustCompile(`(?m)^package main\b[\s\S]*^func main\(\)`)
	reGoServes  = regexp.MustCompile(`ListenAndServe|\.Run\(|\.Listen\(|\.Start\(`)
	// net/http/pprof, or gin's, echo's or fiber's pprof middleware, or chi's
	// Profiler; runtime/pprof only writes profiles.
	rePprof = regexp.MustCompile(`"(?:net/http|[^"]*\.[^"]*)/pprof"|\bmiddleware\.Profiler\(`)
)

// goMain is a main package's file, the one that serves if any does.
type goMain struct {
	file   string
	serves bool
}

// goModule names the project after its module.
func (in *inspection) goModule() {
	m := reGoModule.FindStringSubmatch(in.read("go.mod"))
	if m == nil {
		return
	}
	parts := strings.Split(m[1], "/") // github.com/acme/orders/v2
	if n := len(parts); n > 1 && reVersion.MatchString(parts[n-1]) {
		parts = parts[:n-1]
	}
	if len(parts) > 1 && strings.Contains(parts[0], ".") { // the host, which may be private: go.acme.io/billing has no organisation
		parts = parts[1:]
	}
	switch n := len(parts); {
	case n > 1:
		in.Repo = parts[n-2] + "/" + parts[n-1]
	case !strings.Contains(parts[0], "."): // a module named for a host alone keeps the folder's name
		in.Repo = parts[0]
	}
}

func (in *inspection) goSource(path, text string) {
	getenv, lookup, tag := has(text, "os.Getenv("), has(text, "os.LookupEnv("), has(text, "env:\"", "envconfig:\"")
	if getenv || lookup || tag {
		for _, m := range reGoEnv.FindAllStringSubmatch(text, -1) {
			in.fromSource = append(in.fromSource, m[1]+m[2])
		}
	}
	if tag || getenv && has(text, "cmp.Or(") {
		for _, m := range reGoDefault.FindAllStringSubmatch(text, -1) {
			in.settings = append(in.settings, Var{m[1] + m[4] + m[5], m[2] + m[3] + m[6]})
		}
	}
	if lookup {
		for _, m := range reGoIfUnset.FindAllStringSubmatch(text, -1) {
			if m[2] == m[4] && m[1] == m[5] {
				in.settings = append(in.settings, Var{m[3], m[6]})
			}
		}
	}
	if getenv {
		for _, m := range reGoIfEmpty.FindAllStringSubmatch(text, -1) {
			if m[1] == m[3] && m[1] == m[4] {
				in.settings = append(in.settings, Var{m[2], m[5]})
			}
		}
	}
	if in.envPrefix == "" && has(text, "os.Environ()") {
		if p := first(reGoEnvPrefix, text); p != "" {
			in.envPrefix = p + "__"
		}
	}
	for _, m := range reGoRoute.FindAllStringSubmatch(text, -1) {
		r := normalize(m[2])
		if len(m[2]) > 1 && strings.HasSuffix(m[2], "/") && strings.HasPrefix(m[1], "Handle") { // net/http's ServeMux serves all under a pattern that ends in a slash; gin's and chi's PUT("/x/") is /x/ alone
			r += "/*"
		}
		in.routes[r] = true
	}
	for _, m := range reGoGroup.FindAllStringSubmatch(text, -1) {
		in.mount(m[1])
	}
	in.HasPprof = in.HasPprof || has(text, "pprof", "middleware.Profiler(") && rePprof.MatchString(text)
	if !has(text, "func main()") {
		return
	}
	if serves := reGoServes.MatchString(text); reGoMain.MatchString(text) && (in.goMain.file == "" || !in.goMain.serves && serves) {
		rel, _ := filepath.Rel(in.dir, path)
		in.goMain = goMain{filepath.ToSlash(rel), serves}
	}
}

func (in *inspection) resolveGo() {
	in.onlyInCode() // resolve's last step: every file has been read
	if in.goMain.file != "" {
		v := goMajor(first(reGoModule, in.read("go.mod")))
		in.GoMain = path.Join(in.part, v, in.goMain.file) // github.com/acme/orders/v2 keeps its v2, and shop/server its folder
	}
}

// goMajor is a module path's major version suffix, v2 in .../orders/v2.
func goMajor(module string) string {
	if v := path.Base(module); reVersion.MatchString(v) && module != v {
		return v
	}
	return ""
}
