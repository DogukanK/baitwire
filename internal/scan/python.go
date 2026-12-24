package scan

import (
	"cmp"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Flask, FastAPI and Django.
var (
	rePyEnv = regexp.MustCompile(`os\.(?:environ\.get\(|environ\[|getenv\()\s*['"]([A-Z_][A-Z0-9_]*)['"]`)
	// dj_database_url.config() reads DATABASE_URL without naming it, and its
	// default gives the scheme; so do its kin and django-environ's env.db().
	rePyURLs   = regexp.MustCompile(`\b(dj_database_url|dj_email_url|django_cache_url)\.config\(([^\n]*(?:\n[^\n)]*)?)|\benv\.(db|db_url|cache|cache_url|email|email_url)\(\s*(?:\)|default\s*=\s*([^\n]*))`)
	rePyURLEnv = regexp.MustCompile(`\benv\s*=\s*['"]([A-Z_][A-Z0-9_]*)['"]`)
	rePyURL    = regexp.MustCompile(`default\s*=\s*f?['"]([a-z][a-z0-9+.-]*://)|^f?['"]([a-z][a-z0-9+.-]*://)`)
	rePyRoute  = regexp.MustCompile(`@\w+\.(?:route|api_route|get|post|put|patch|delete|head|options)\(\s*['"](/[^'"]*)['"]`) // Flask and FastAPI
	rePyPrefix = regexp.MustCompile(`\b(?:(\w+)\.)?(APIRouter|include_router|Blueprint|register_blueprint)\((?:[^()]|\([^()]*\))*?\b(?:url_)?prefix\s*=\s*(?:['"](/[^'"]*)['"]|(?:\w+\.)*(\w+))`)
	// Django: path() in a urls.py, a route or, with include(), a prefix; and a DRF router's resources.
	reDjangoPath = regexp.MustCompile(`\b(re_path|path|url)\(\s*r?['"]([^'"]*)['"]\s*,\s*(include\(|admin\.site\.urls)?(?:\s*\(?\s*['"]([\w.]+)['"])?`)
	reNamedGroup = regexp.MustCompile(`\(\?P<(\w+)>[^()]*\)`)
	reDRF        = regexp.MustCompile(`\.register\(\s*r?['"]\^?([\w/-]+?)/?['"]`)
	reRootConf   = regexp.MustCompile(`\bROOT_URLCONF\s*=\s*['"]([\w.]+)['"]`)
	// Fields of a BaseSettings class, or of one that takes it through the
	// app's own (AppSettings(BaseAppSettings)), read as upper-case names with
	// the class's env_prefix.
	reSettings  = regexp.MustCompile(`(?m)^class\s+\w+\(\s*(?:\w+\.)?\w*Settings\s*\)\s*:[ \t]*\r?\n((?:(?:[ \t]+.*|[ \t]*)\r?\n?)*)`)
	reEnvPrefix = regexp.MustCompile(`\benv_prefix\s*=\s*['"](\w*)['"]`)
	reField     = regexp.MustCompile(`(?m)^([ \t]+)([A-Za-z]\w*)[ \t]*:[ \t]*([^=\n]+?)(=[ \t]*['"]?([^'"\r\n#]*)['"]?)?[ \t]*(?:#.*)?$`)
	reDocstring = regexp.MustCompile(`(?s)""".*?"""|'''.*?'''`)
	// A field given as Field(...): with ... or no default it is required.
	reFieldCall    = regexp.MustCompile(`(?m)^([ \t]+)([A-Za-z]\w*)[ \t]*:[ \t]*([^=\n]+?)[ \t]*=[ \t]*(?:\w+\.)?Field\(((?:[^()]|\([^()]*\))*)\)`)
	reFieldDefault = regexp.MustCompile(`^\s*(?:default\s*=\s*)?(?:['"]([^'"\n]*)['"]|(True|False|\d[\d.]*)\b)`)
	reFieldSays    = regexp.MustCompile(`\bdefault(?:_factory)?\s*=\s*[^.\s]|\balias\w*\s*=|\b\w+_alias\s*=`) // a default, or another name in the environment
	// The types whose value one setting holds. One of a class of the app's own is made of others.
	reScalar  = regexp.MustCompile(`^(?:\w+\.)?(?:str|int|float|bool|bytes|Literal\[[^\]]*\]|\w*(?:Str|Url|Dsn|Path))(?:\s*\|\s*None)?$`)
	reLiteral = regexp.MustCompile(`(?m)^[ \t]+([A-Za-z]\w*)[ \t]*:[^=\n]*?\bLiteral\[([^\]]*)\]`)
	// One over several lines, and a line's end in it with the comment before it.
	reLiteralOver = regexp.MustCompile(`\bLiteral\[[^\]]*\]`)
	reLineEnd     = regexp.MustCompile(`(?:[ \t]+#[^\n]*)?\r?\n[ \t]*`)
	// A string or a comment, which says nothing of a call's arguments.
	rePyText = regexp.MustCompile(`"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'|#[^\n]*`)
	// The name a field has in the environment, in place of its own.
	reValidAlias = regexp.MustCompile(rePyText.String() + `|\bvalidation_alias\s*=\s*(?:(?:\w+\.)?AliasChoices\(\s*)?['"](\w+)['"]`)
	reAlias      = regexp.MustCompile(rePyText.String() + `|(?:^|[,\n])\s*alias\s*=\s*['"](\w+)['"]`)
	reOneValue   = regexp.MustCompile(`"([^"\n]*)"|'([^'\n]*)'`)
	// os.environ["X"], and env("X") and config("X") with no default, stop where X is unset.
	rePyNeeds      = regexp.MustCompile(`\b(?:os\.environ\[\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\]|(?:env(?:\.\w+)?|config)\(\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\))(\s*=[^=])?`)
	rePyConfigFile = regexp.MustCompile(`(?:^|/)(?:settings|config|conf)(?:/\w+)?(?:_\w+)?\.py$`)
	rePyDevFile    = regexp.MustCompile(`(?:dev|development|local|test|testing|ci)\.py$`)
	// An error that says a setting is missing: raise ImproperlyConfigured("X is required when DEBUG is off").
	rePyRaise  = regexp.MustCompile(`\braise\s+[\w.]+\(\s*f?(?:"([^"\n]*)"|'([^'\n]*)')`)
	reMissing  = regexp.MustCompile(`(?i)\b(?:required|missing|must be (?:set|provided|defined|given|configured)|(?:is|was|are) (?:not |un)(?:set|provided|defined|configured))\b`)
	reOption   = regexp.MustCompile(`(?i)\bto (?:enable|use|turn on)\b|\bif\b`) // required for a part of the app one may leave off
	reEnvStyle = regexp.MustCompile(`\b[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+\b`)
)

// pyPrefix is a prefix given to an APIRouter, a Blueprint or the call that
// includes one: a string, or the name of a setting.
type pyPrefix struct {
	outer         bool // the app's include_router or register_blueprint, not a router's own prefix
	path, setting string
}

// djangoApp is what Django's files say of where its URLs are.
type djangoApp struct {
	mounts   []djangoMount
	rootConf string // ROOT_URLCONF as a file path, such as config/urls.py
}

// djangoMount is a urls.py, a prefix it includes other URLs under, and the
// file of those, "" where the source does not name it.
type djangoMount struct{ file, prefix, of string }

// atRoot gives the function that tells whether the routes of a urls.py are
// served as they are written: it is the root's, or included at "" by one that
// is. unsure is its answer where the project names no root and nothing
// includes the file.
func (d *djangoApp) atRoot(unsure bool) func(file string) bool {
	by, top, open := map[string][]djangoMount{}, map[string]bool{}, false // by: what includes a file, by the name it has there
	for _, m := range d.mounts {
		top[m.file] = true
		if m.of != "" {
			by[m.of] = append(by[m.of], m)
		} else if m.prefix == "/" { // include(urls), which may be any
			open = true
		}
	}
	known := map[string]bool{}
	return func(file string) bool {
		if is, ok := known[file]; ok {
			return is
		}
		seen := map[string]bool{}
		var walk func(file string, unsure bool) bool
		walk = func(file string, unsure bool) bool {
			if seen[file] {
				return false
			}
			seen[file] = true
			included, isRoot := false, false
			for name, more := file, true; more; _, name, more = strings.Cut(name, "/") { // shop/blog/urls.py is blog.urls too
				isRoot = isRoot || name == d.rootConf
				for _, m := range by[name] {
					if included = true; m.prefix == "/" && walk(m.file, true) {
						return true
					}
				}
			}
			switch {
			case isRoot: // whatever else includes it
				return true
			case included:
				return false
			case d.rootConf != "":
				return open
			}
			return open || top[file] || unsure
		}
		known[file] = walk(file, unsure)
		return known[file]
	}
}

func (in *inspection) pythonSource(path, text string) {
	if opensPath(text) {
		for _, m := range rePyRoute.FindAllStringSubmatch(text, -1) {
			in.route(m[1])
		}
	}
	var prefixes [][]string
	if has(text, "APIRouter(", "include_router(", "Blueprint(", "register_blueprint(") {
		prefixes = rePyPrefix.FindAllStringSubmatch(text, -1)
	}
	for _, m := range prefixes {
		onApp := !strings.Contains(strings.ToLower(m[1]), "router") // app.include_router; api_router.include_router(x, prefix="/articles") is a section under it
		in.python = append(in.python, pyPrefix{(m[2] == "include_router" || m[2] == "register_blueprint") && onApp, m[3], m[4]})
	}
	var urls [][]string
	if has(text, "_url.config(", "env.") {
		urls = rePyURLs.FindAllStringSubmatch(text, -1)
	}
	for _, m := range urls {
		name := map[string]string{"dj_email_url": "EMAIL_URL", "email": "EMAIL_URL", "email_url": "EMAIL_URL",
			"django_cache_url": "CACHE_URL", "cache": "CACHE_URL", "cache_url": "CACHE_URL"}[m[1]+m[3]]
		scheme := "" // all an example URL gives
		if d := rePyURL.FindStringSubmatch(m[2] + m[4]); d != nil {
			scheme = d[1] + d[2]
		}
		in.settings = append(in.settings, Var{cmp.Or(first(rePyURLEnv, m[2]), name, "DATABASE_URL"), scheme})
	}
	var settings [][]string
	if has(text, "Settings") {
		settings = reSettings.FindAllStringSubmatch(text, -1)
	}
	for _, body := range settings {
		in.settingsClass(reDocstring.ReplaceAllString(body[1], ""))
	}
	in.pythonNeeds(path, text)
	if has(text, "ROOT_URLCONF") {
		if m := reRootConf.FindStringSubmatch(text); m != nil {
			in.django.rootConf = strings.ReplaceAll(m[1], ".", "/") + ".py"
		}
	}
	if filepath.Base(path) == "urls.py" {
		in.djangoURLs(path, text)
	}
}

// argument is what the first match of re that has a group holds in it.
func argument(re *regexp.Regexp, args string) string {
	for _, m := range re.FindAllStringSubmatch(args, -1) {
		if m[1] != "" {
			return m[1]
		}
	}
	return ""
}

// settingsClass reads the fields of a pydantic settings class: their names,
// their defaults, the values a Literal takes, and which the app does not
// start without.
func (in *inspection) settingsClass(body string) {
	body = reLiteralOver.ReplaceAllStringFunc(body, func(s string) string { return reLineEnd.ReplaceAllString(s, " ") })
	prefix, alias := first(reEnvPrefix, body), map[string]string{}
	calls := reFieldCall.FindAllStringSubmatch(body, -1)
	for _, m := range calls {
		if a := cmp.Or(argument(reValidAlias, m[4]), argument(reAlias, m[4])); a != "" {
			alias[m[2]] = a
		}
	}
	name := func(field string) string { return strings.ToUpper(cmp.Or(alias[field], prefix+field)) }
	indent := "" // the class's own; a line further in is a method's
	add := func(at, field, typ, example string, unset bool) {
		if field == "model_config" {
			return
		}
		if indent == "" {
			indent = at
		}
		in.settings = append(in.settings, Var{name(field), example})
		if unset && at == indent && reScalar.MatchString(strings.TrimSpace(typ)) {
			in.needed = append(in.needed, name(field))
		}
	}
	for _, m := range reField.FindAllStringSubmatch(body, -1) {
		ex := m[5]
		if ex == "None" || strings.Contains(ex, "Field(") { // = None leaves it unset
			ex = ""
		}
		add(m[1], m[2], m[3], ex, m[4] == "")
	}
	for _, m := range calls {
		arg, _, _ := strings.Cut(m[4], ",")
		arg = strings.TrimSpace(arg)
		d := reFieldDefault.FindStringSubmatch(m[4])
		if d == nil {
			d = make([]string, 3)
		}
		add(m[1], m[2], m[3], d[1]+d[2], (arg == "..." || arg == "" || strings.Contains(arg, "=")) && !reFieldSays.MatchString(rePyText.ReplaceAllString(m[4], `""`)))
	}
	for _, m := range reLiteral.FindAllStringSubmatch(body, -1) {
		for _, v := range reOneValue.FindAllStringSubmatch(m[2], -1) {
			in.allowed[name(m[1])] = append(in.allowed[name(m[1])], v[1]+v[2])
		}
	}
}

// pythonNeeds reads which settings the app does not start or work without:
// those its settings module reads with no default, and those an error names
// as missing.
func (in *inspection) pythonNeeds(path, text string) {
	if has(text, "os.environ[", "env(", "env.", "config(") && !rePyDevFile.MatchString(path) {
		config := rePyConfigFile.MatchString(filepath.ToSlash(path))
		for _, m := range rePyNeeds.FindAllStringSubmatchIndex(text, -1) {
			line := text[strings.LastIndexByte(text[:m[0]], '\n')+1:]
			if m[6] >= 0 || !config && (line[0] == ' ' || line[0] == '\t') || strings.HasPrefix(strings.TrimSpace(line), "#") {
				continue // set there, read by a call that may never come, or commented out
			}
			for _, g := range []int{2, 4} {
				if m[g] >= 0 {
					in.needed = append(in.needed, text[m[g]:m[g+1]])
				}
			}
		}
	}
	if !has(text, "raise ") {
		return
	}
	for _, m := range rePyRaise.FindAllStringSubmatch(text, -1) {
		if says := m[1] + m[2]; reMissing.MatchString(says) && !reOption.MatchString(says) {
			in.needed = append(in.needed, reEnvStyle.FindAllString(says, -1)...)
		}
	}
}

func (in *inspection) djangoURLs(path, text string) {
	for _, m := range reDjangoPath.FindAllStringSubmatch(text, -1) {
		r, ok := "/"+m[2], true
		if m[1] != "path" { // re_path and the older url() take a regex
			r, ok = djangoRegex(m[2])
		}
		of := ""
		if m[4] != "" { // include("blog.urls")
			of = strings.ReplaceAll(m[4], ".", "/") + ".py"
		}
		switch {
		case !ok:
		case m[3] == "include(":
			in.django.mounts = append(in.django.mounts, djangoMount{filepath.ToSlash(path), r, of})
		case m[3] != "":
			in.routes[strings.TrimSuffix(r, "/")+"/*"] = true // the admin site has pages of its own under it
		default:
			in.route(r)
		}
	}
	for _, m := range reDRF.FindAllStringSubmatch(text, -1) {
		in.route("/" + m[1])
		in.route("/" + m[1] + "/{pk}")
	}
}

// literalEngine gives a required setting for the app's database the one its
// Literal names, as an example would. Where PostgreSQL is among others, that
// is what scan takes with no example anyway.
func (in *inspection) literalEngine() {
	for i, v := range in.Env {
		if v.Example != "" || !in.required[v.Name] || !reEngine.MatchString(upperSnake(v.Name)) {
			continue
		}
		takes := slices.DeleteFunc(slices.Clone(in.allowed[v.Name]), func(s string) bool { return family(s) == "" })
		other := func(s string) bool { return family(s) != family(takes[0]) }
		if len(takes) > 0 && !(slices.ContainsFunc(takes, other) && slices.ContainsFunc(takes, func(s string) bool { return family(s) == "postgresql" })) {
			in.Env[i].Example = takes[0]
		}
	}
}

func (in *inspection) resolvePython() {
	for _, x := range in.python {
		path := x.path
		for _, v := range in.settings {
			if path == "" && strings.EqualFold(v.Name, x.setting) { // prefix=settings.API_V1_STR, or settings.api_prefix of a lower-case field
				path = v.Example
			}
		}
		switch {
		case !strings.HasPrefix(path, "/"):
		case x.outer:
			in.outer = append(in.outer, path)
		default:
			in.inner = append(in.inner, path)
		}
	}
}

func (in *inspection) resolveDjango() {
	for _, x := range in.django.mounts {
		switch {
		case x.prefix == "/": // include("app.urls") at the root adds no prefix
		case in.django.rootConf != "" && strings.HasSuffix(x.file, in.django.rootConf):
			in.outer = append(in.outer, x.prefix)
		default:
			in.inner = append(in.inner, x.prefix)
		}
	}
}

// djangoRegex writes a re_path() or url() pattern as a route, as in
// ^orders/(?P<pk>\d+)/$ to /orders/<pk>/. A pattern with any other regex
// in it is not a route scan can name, and ok is false.
func djangoRegex(re string) (route string, ok bool) {
	r := reNamedGroup.ReplaceAllString(strings.TrimSuffix(strings.TrimPrefix(re, "^"), "$"), "<$1>")
	r = strings.ReplaceAll(r, `\/`, "/")
	if strings.ContainsAny(r, `()[]{}*+?|\^$`) {
		return "", false
	}
	return "/" + r, true
}
