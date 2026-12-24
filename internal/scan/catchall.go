package scan

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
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
	reRootCall   = regexp.MustCompile("(@)?\\b(\\w+)(?:\\.|::)(?:route|api_route|get|post|put|patch|delete|all|any|GET|POST|Any|Get|Post|Put|Delete|All|Handle|HandleFunc|Map\\w*|match)\\(\\s*(?:\"[A-Z]+\"\\s*,\\s*)?['\"`](?:[A-Z]+ +)?/?(?::(\\w+)|<(?:(\\w+):)?(\\w+)>|\\{(\\w+)\\??(?::((?:[^{}'\"`]|\\{[^{}]*\\})*))?\\})/?['\"`]")
	reDjangoName = regexp.MustCompile(`\bpath\(\s*r?['"]<(?:(\w+):)?(\w+)>/?['"]`)
	reAppName    = regexp.MustCompile(`(?i)^(app|application|server|fastify|web)$|app$`)
	reWordAlone  = regexp.MustCompile(`^\w+$`)
	reGoFunc     = regexp.MustCompile(`(?m)^func (?:\([^)]*\) ?)?(\w+)\(`)
	reGoMounted  = regexp.MustCompile(`\.(?:Group|Route|Mount)\(\s*"/[^"]+"\s*,\s*(?:\w+\.)*(\w+)`)
	rePyApp      = regexp.MustCompile(`(?m)^[ \t]*(\w+)\s*(?::[^=\n]*)?=\s*(?:\w+\.)?(?:FastAPI|Flask|APIFlask|Quart)\(`)
	rePyPrefixed = regexp.MustCompile(`\b(\w+)\s*(?::[^=\n]*)?=\s*(?:\w+\.)?(?:APIRouter|Blueprint)\((?:[^()]|\([^()]*\))*\b(?:url_)?prefix\s*=\s*['"]/`)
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
				if m := reRootName.FindStringSubmatch(normalize(r)); m != nil && takesAName(railsConstraint(text, m[1]), ext) {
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
			if convertsAName(m[1]) {
				add(rootName{name: m[2]})
			}
		}
	}
	if !opensPath(text) && ext != ".php" && !(ext == ".go" && has(text, " /{")) { // Laravel writes a path without its first slash, and net/http may have "GET /{name}"
		return
	}
	calls := reRootCall.FindAllStringSubmatchIndex(text, -1)
	if calls == nil {
		return
	}
	spans, funcs := prefixed(text), [][]int(nil)
	if ext == ".go" {
		funcs = reGoFunc.FindAllStringSubmatchIndex(text, -1)
	}
	apps, prefixes := map[string]bool{}, map[string]bool{} // of Python's, by the names they are put in
	if ext == ".py" {
		for _, m := range rePyApp.FindAllStringSubmatch(text, -1) {
			apps[m[1]] = true
		}
		for _, m := range rePyPrefixed.FindAllStringSubmatch(text, -1) {
			prefixes[m[1]] = true
		}
	}
	fn := ""
	for _, at := range calls {
		for len(spans) > 0 && spans[0][1] <= at[0] {
			spans = spans[1:]
		}
		for len(funcs) > 0 && funcs[0][1] <= at[0] {
			fn, funcs = text[funcs[0][2]:funcs[0][3]], funcs[1:]
		}
		group := func(n int) string {
			if at[2*n] < 0 {
				return ""
			}
			return text[at[2*n]:at[2*n+1]]
		}
		recv := group(2)
		if (ext == ".py") != (group(1) != "") || len(spans) > 0 && spans[0][0] < at[0] || !convertsAName(group(4)) || !takesAName(group(7), ext) {
			continue
		}
		x := rootName{name: group(3) + group(5) + group(6)}
		switch ext {
		case ".php":
			x.onApp = recv == "Route" && filepath.Base(file) == "web.php"
			if !x.onApp { // a group's, or the API's
				continue
			}
		case ".go":
			x.onApp = true // but for a function given to a mount: see resolveNames
			x.fn = fn
		case ".py":
			x.onApp = reAppName.MatchString(recv) || apps[recv]
			if !x.onApp && prefixes[recv] {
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

// convertsAName tells whether a parameter of Flask's or Django's with this
// converter may be such a word. path takes every path.
func convertsAName(converter string) bool {
	return !slices.Contains([]string{"int", "float", "uuid", "path"}, converter)
}

// aspConstraints are the parts of int:regex(^\d+$), split at the colons that
// stand in no parentheses.
func aspConstraints(s string) (out []string) {
	depth, from := 0, 0
	for i := range len(s) {
		switch s[i] {
		case '(':
			depth++
		case ')':
			depth--
		case ':':
			if depth <= 0 {
				out, from = append(out, s[from:i]), i+1
			}
		}
	}
	return append(out, s[from:])
}

// takesAName tells whether a parameter held to a constraint may be a word
// such as the backup folder's. One that Go cannot read is taken to. ext is
// the file's extension: ASP.NET names its constraints.
func takesAName(constraint, ext string) bool {
	constraint = strings.ReplaceAll(constraint, `\\`, `\`) // as a string in quotes has them
	if ext == ".cs" {
		words := backupFolders
		for _, c := range aspConstraints(constraint) {
			c, arg, _ := strings.Cut(c, "(")
			if slices.Contains([]string{"int", "long", "guid", "bool", "datetime", "decimal", "double", "float", "min", "max", "range"}, c) {
				return false
			}
			if c != "regex" {
				continue
			}
			arg = strings.NewReplacer("[[", "[", "]]", "]").Replace(strings.TrimSuffix(arg, ")"))
			if re, err := regexp.Compile(arg); err == nil { // it may match a part of the word
				words = slices.DeleteFunc(slices.Clone(words), func(w string) bool { return !re.MatchString(w) })
			}
		}
		return len(words) > 0
	}
	switch {
	case constraint == "":
		return true
	case !reWordAlone.MatchString(constraint):
	case ext == ".php": // Laravel's {user:username} is a user by that column
		return true
	case ext == ".py": // Starlette's {username:str}
		return convertsAName(constraint)
	case constraint == "path":
		return false
	}
	re, err := regexp.Compile(`^(?:` + constraint + `)$`)
	return err != nil || slices.ContainsFunc(backupFolders, re.MatchString)
}

// prefixed gives where in the text calls stand that put what is written in
// them under a prefix, from the opening parenthesis to the one that closes it.
// One in another is not looked at, so the text is read once.
func prefixed(text string) (spans [][2]int) {
	end := 0
	for _, loc := range reUnderPrefix.FindAllStringIndex(text, -1) {
		open := strings.IndexByte(text[loc[0]:], '(') + loc[0]
		if text[loc[1]-1] == '(' {
			open = loc[1] - 1
		}
		if open < end {
			continue
		}
		depth, quote := 0, byte(0)
		i := open
	scan:
		for ; i < len(text); i++ {
			switch c := text[i]; {
			case quote != 0:
				if c == '\\' && quote != '`' {
					i++
				} else if c == quote || c == '\n' && quote != '`' {
					quote = 0
				}
			case c == '/' && i+1 < len(text) && text[i+1] == '/': // a comment, whose apostrophe opens nothing
				n := strings.IndexByte(text[i:], '\n')
				if n < 0 {
					i = len(text)
					break scan
				}
				i += n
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
		end = min(i, len(text))
		spans = append(spans, [2]int{open, end})
	}
	return spans
}

// resolveNames finds the route that answers any one word, /{username}, where
// the app has one.
func (in *inspection) resolveNames() {
	exact := in.Nest || slices.Contains([]string{"node-nextjs", "java-spring"}, in.Stack) // their routes are read as they are served
	apart := slices.ContainsFunc(in.Mounts, func(m string) bool { return m != "/" }) && !slices.Contains(in.Mounts, "/")
	var found []string
	narrow := in.narrow()
	if exact {
		for _, r := range in.Routes {
			if m := reRootName.FindStringSubmatch(r); m != nil && !reNotPicked.MatchString(m[1]) && !narrow[r] {
				found = append(found, r)
			}
		}
	}
	served := in.django.atRoot(!apart)
	for _, x := range in.names {
		onApp, unsure := x.onApp && !in.mounted[x.fn], !apart && !x.onApp // unsure: on a router no mount says the place of
		if strings.HasSuffix(x.file, "urls.py") {
			onApp, unsure = served(x.file), false
		}
		if onApp || unsure {
			found = append(found, "/{"+x.name+"}")
		}
	}
	// A controller's in ASP.NET is read as it is served, a group's is not.
	if in.Stack == "dotnet-aspnet" && !apart {
		for _, r := range in.annotated {
			if m := reRootName.FindStringSubmatch(normalize(r)); m != nil && m[1] != "action" && !reNotPicked.MatchString(m[1]) && !narrow[normalize(r)] {
				found = append(found, normalize(r))
			}
		}
	}
	if len(found) > 0 {
		in.Names = slices.Min(found)
	}
}

// narrow are the routes a controller's annotation holds to words that are no
// name, as /{username:[0-9]+}, and no other annotation answers for any.
func (in *inspection) narrow() map[string]bool {
	ext := map[string]string{"java-spring": ".java", "dotnet-aspnet": ".cs"}[in.Stack]
	out := map[string]bool{}
	for _, r := range in.annotated {
		if in.Stack == "java-spring" { // as resolveSpring has them
			r = path.Clean("/" + in.spring.contextPath + "/" + r)
		}
		held := ""
		if m := reConstraint.FindStringSubmatch(r); m != nil {
			held = m[2]
		}
		at := normalize(r)
		was, seen := out[at]
		out[at] = (was || !seen) && !takesAName(held, ext)
	}
	return out
}

// keepOffNames gives the backup's folder a name no user has where the app
// answers any word at its root: one that starts with a dot.
func (w *proposal) keepOffNames() {
	if w.p.Names != "" {
		w.d.Backup = "." + w.d.Backup
	}
}

var reWord = regexp.MustCompile(`^/[A-Za-z0-9_-]+$`)

// Beside notes how a plan, a new one or one made earlier, stands to the
// route that answers any name: whether its backup keeps off it, and which
// traps are left where a user who picks a name may have a page.
func (p *Project) Beside(plan *guard.Plan) {
	p.Dotted, p.Shadows = false, nil
	if p.Names == "" {
		return
	}
	for _, d := range plan.Decoys {
		p.Dotted = p.Dotted || strings.HasPrefix(d.ID, "backup") && strings.HasPrefix(d.Path, "/.")
		word, _, _ := strings.Cut(d.Path, "?")
		if reWord.MatchString(strings.TrimSuffix(word, "/")) && !slices.Contains(p.Shadows, d.Path) {
			p.Shadows = append(p.Shadows, d.Path)
		}
	}
}
