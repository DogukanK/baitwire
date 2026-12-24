package scan

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// An app with a page for each user at /{username} answers every path of one
// word. A trap at such a word stands where a user of that name has a page, so
// scan needs to know of the route, and to know it from /{id} written on a
// router that is mounted somewhere else.

var (
	reRootName = regexp.MustCompile(`^/\{(\w+)\}$`)
	// A parameter no user picks the word of, and one that takes every path, as a single-page app's does.
	reNotPicked = regexp.MustCompile(`(?i)^(\w*_)?(id|uuid|guid|pk|number|num|index|hash|sha|token|code|key|any|all|path|rest|catch_?all|wildcard|page|locale|lang|language)$|[a-z](Id|ID|Uuid|UUID)$`)
	// The same routes as their call has them, with what they are called on.
	reRootCall   = regexp.MustCompile("(@)?\\b(\\w+)(?:\\.|::)(?:route|api_route|get|post|put|patch|delete|all|any|GET|POST|Any|Get|Post|Put|Delete|All|Handle|HandleFunc|Map\\w*|match)\\(\\s*(?:\"[A-Z]+\"\\s*,\\s*)?['\"`](?:[A-Z]+ +)?/?(?::(\\w+)|<(?:\\w+:)?(\\w+)>|\\{(\\w+)\\??(?::((?:[^{}'\"`]|\\{[^{}]*\\})*))?\\})/?['\"`]")
	reDjangoName = regexp.MustCompile(`\bpath\(\s*r?['"]<(?:\w+:)?(\w+)>/?['"]`)
	reAppName    = regexp.MustCompile(`(?i)^(app|application|server|fastify|web)$|app$`)
	reGoFunc     = regexp.MustCompile(`(?m)^func (?:\([^)]*\) ?)?(\w+)\(`)
	reGoMounted  = regexp.MustCompile(`\.(?:Group|Route|Mount)\(\s*"/[^"]+"\s*,\s*(?:\w+\.)*(\w+)`)
	// A call that puts what is written in it under a prefix: chi's Route and Laravel's group.
	reUnderPrefix = regexp.MustCompile(`\.(?:Group|Route)\(\s*"/[^"]+"|\bprefix\(\s*['"]/?[^'"/][^'"]*['"]\s*\)(?:\s*->\w+\([^()]*\))*\s*->group\(`)
)

// rootName is a route of one parameter as the source writes it, on the app
// itself or on something that may be mounted at another path.
type rootName struct {
	name, file string
	onApp      bool
	fn         string // the Go function it is in
}

// rootNames keeps the routes of one parameter in a source file.
func (in *inspection) rootNames(file, text string) {
	add := func(x rootName) {
		if !reNotPicked.MatchString(x.name) {
			x.file = filepath.ToSlash(file)
			in.names = append(in.names, x)
		}
	}
	ext := filepath.Ext(file)
	if ext == ".rb" {
		if filepath.Base(file) == "routes.rb" {
			for _, r := range railsRoutes(text) {
				if m := reRootName.FindStringSubmatch(normalize(r)); m != nil && takesAName(railsConstraint(text, m[1])) {
					add(rootName{name: m[1], onApp: true})
				}
			}
		}
		return
	}
	if ext == ".go" && has(text, ".Group(", ".Route(", ".Mount(") {
		for _, m := range reGoMounted.FindAllStringSubmatch(text, -1) {
			if in.mounted == nil {
				in.mounted = map[string]bool{}
			}
			in.mounted[m[1]] = true
		}
	}
	if filepath.Base(file) == "urls.py" {
		for _, m := range reDjangoName.FindAllStringSubmatch(text, -1) {
			add(rootName{name: m[1]})
		}
	}
	if !opensPath(text) && ext != ".php" { // Laravel writes a path without its first slash
		return
	}
	for _, at := range reRootCall.FindAllStringSubmatchIndex(text, -1) {
		group := func(n int) string {
			if at[2*n] < 0 {
				return ""
			}
			return text[at[2*n]:at[2*n+1]]
		}
		recv := group(2)
		if (ext == ".py") != (group(1) != "") || underPrefix(text, at[0]) || !takesAName(group(6)) {
			continue
		}
		x := rootName{name: group(3) + group(4) + group(5)}
		switch ext {
		case ".php":
			x.onApp = recv == "Route" && filepath.Base(file) == "web.php"
			if !x.onApp { // a group's, or the API's
				continue
			}
		case ".go":
			x.onApp = true // but for a function given to a mount: see resolveNames
			if m := reGoFunc.FindAllStringSubmatch(text[:at[0]], -1); m != nil {
				x.fn = m[len(m)-1][1]
			}
		case ".py":
			x.onApp = reAppName.MatchString(recv) || regexp.MustCompile(`(?m)^\s*`+recv+`\s*(?::[^=\n]*)?=\s*(?:\w+\.)?(?:FastAPI|Flask|APIFlask|Quart)\(`).MatchString(text)
			if !x.onApp && regexp.MustCompile(`\b`+recv+`\s*(?::[^=\n]*)?=\s*(?:\w+\.)?(?:APIRouter|Blueprint)\((?:[^()]|\([^()]*\))*\b(?:url_)?prefix\s*=\s*['"]/`).MatchString(text) {
				continue
			}
		default:
			x.onApp = reAppName.MatchString(recv)
		}
		add(x)
	}
}

// railsConstraint is the regular expression a routes.rb holds a parameter to, or "".
func railsConstraint(text, name string) string {
	m := regexp.MustCompile(`\b` + name + `(?::|\s*=>)\s*(?:/((?:\\.|[^/\\\n])+)/|%r\{((?:[^{}\n]|\{[^{}]*\})+)\})`).FindStringSubmatch(text)
	if m == nil {
		return ""
	}
	return m[1] + m[2]
}

// takesAName tells whether a parameter held to a constraint may be a word
// such as the backup folder's. One that Go cannot read is taken to.
func takesAName(constraint string) bool {
	switch constraint {
	case "int", "long", "guid", "bool", "datetime", "decimal", "double", "float":
		return false
	case "", "path":
		return constraint == ""
	}
	re, err := regexp.Compile(`^(?:` + constraint + `)$`)
	return err != nil || slices.ContainsFunc(backupFolders, re.MatchString)
}

// underPrefix tells whether the call at a place in the text stands inside
// one that puts it under a prefix.
func underPrefix(text string, at int) bool {
	for _, loc := range reUnderPrefix.FindAllStringIndex(text[:at], -1) {
		depth := 0
		open := strings.IndexByte(text[loc[0]:], '(') + loc[0]
		if text[loc[1]-1] == '(' {
			open = loc[1] - 1
		}
		quote := byte(0)
		i := open
	scan:
		for ; i < at; i++ {
			switch c := text[i]; {
			case quote != 0:
				if c == '\\' && quote != '`' {
					i++
				} else if c == quote || c == '\n' && quote != '`' {
					quote = 0
				}
			case c == '/' && i+1 < at && text[i+1] == '/': // a comment, whose apostrophe opens nothing
				if n := strings.IndexByte(text[i:at], '\n'); n >= 0 {
					i += n
				} else {
					i = at
				}
			case c == '"' || c == '\'' || c == '`':
				quote = c
			case c == '(':
				depth++
			case c == ')':
				if depth--; depth == 0 {
					break scan
				}
			}
		}
		if i >= at && depth > 0 {
			return true
		}
	}
	return false
}

// resolveNames finds the route that answers any one word, /{username}, where
// the app has one.
func (in *inspection) resolveNames() {
	exact := in.Nest || slices.Contains([]string{"node-nextjs", "java-spring"}, in.Stack) // their routes are read as they are served
	apart := slices.ContainsFunc(in.Mounts, func(m string) bool { return m != "/" }) && !slices.Contains(in.Mounts, "/")
	var found []string
	if exact {
		for _, r := range in.Routes {
			if m := reRootName.FindStringSubmatch(r); m != nil && !reNotPicked.MatchString(m[1]) {
				found = append(found, r)
			}
		}
	}
	atRoot := slices.ContainsFunc(in.django.mounts, func(m struct{ file, prefix string }) bool { return m.prefix == "/" })
	for _, x := range in.names {
		onApp := x.onApp && !in.mounted[x.fn]
		if strings.HasSuffix(x.file, "urls.py") {
			onApp = atRoot || in.django.rootConf != "" && strings.HasSuffix(x.file, in.django.rootConf)
		}
		if onApp || !apart && !x.onApp { // on a router no mount says the place of
			found = append(found, "/{"+x.name+"}")
		}
	}
	// A controller's in ASP.NET is read as it is served, a group's is not.
	if in.Stack == "dotnet-aspnet" && !apart {
		for _, r := range in.annotated {
			if m := reRootName.FindStringSubmatch(normalize(r)); m != nil && m[1] != "action" && !reNotPicked.MatchString(m[1]) {
				found = append(found, normalize(r))
			}
		}
	}
	if len(found) > 0 {
		in.Names = slices.Min(found)
	}
}

// keepOffNames gives the backup's folder a name no user has where the app
// answers any word at its root: one that starts with a dot.
func (w *proposal) keepOffNames() {
	if w.p.Names != "" {
		w.d.Backup = "." + w.d.Backup
	}
}

var reWord = regexp.MustCompile(`^/[A-Za-z0-9_-]+$`)

// pickable are the traps left where a user who picks a name may have a page.
func (w *proposal) pickable(paths []string) (out []string) {
	for _, at := range paths {
		if w.p.Names != "" && reWord.MatchString(at) && !slices.Contains(out, at) {
			out = append(out, at)
		}
	}
	return out
}
