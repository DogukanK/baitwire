package scan

import (
	"cmp"
	"path/filepath"
	"regexp"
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
	reDjangoPath = regexp.MustCompile(`\b(re_path|path|url)\(\s*r?['"]([^'"]*)['"]\s*,\s*(include\(|admin\.site\.urls)?`)
	reNamedGroup = regexp.MustCompile(`\(\?P<(\w+)>[^()]*\)`)
	reDRF        = regexp.MustCompile(`\.register\(\s*r?['"]\^?([\w/-]+?)/?['"]`)
	reRootConf   = regexp.MustCompile(`\bROOT_URLCONF\s*=\s*['"]([\w.]+)['"]`)
	// Fields of a BaseSettings class, or of one that takes it through the
	// app's own (AppSettings(BaseAppSettings)), read as upper-case names with
	// the class's env_prefix.
	reSettings  = regexp.MustCompile(`(?m)^class\s+\w+\(\s*(?:\w+\.)?\w*Settings\s*\)\s*:[ \t]*\r?\n((?:(?:[ \t]+.*|[ \t]*)\r?\n?)*)`)
	reEnvPrefix = regexp.MustCompile(`\benv_prefix\s*=\s*['"](\w*)['"]`)
	reField     = regexp.MustCompile(`(?m)^[ \t]+([A-Za-z]\w*)[ \t]*:[ \t]*[^=\n]+?(?:=[ \t]*['"]?([^'"\r\n#]*)['"]?)?[ \t]*(?:#.*)?$`)
)

// pyPrefix is a prefix given to an APIRouter, a Blueprint or the call that
// includes one: a string, or the name of a setting.
type pyPrefix struct {
	outer         bool // the app's include_router or register_blueprint, not a router's own prefix
	path, setting string
}

// djangoApp is what Django's files say of where its URLs are.
type djangoApp struct {
	mounts   []struct{ file, prefix string } // a urls.py, and a prefix it includes other URLs under
	rootConf string                          // ROOT_URLCONF as a file path, such as config/urls.py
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
		prefix := first(reEnvPrefix, body[1])
		for _, m := range reField.FindAllStringSubmatch(body[1], -1) {
			if ex := m[2]; m[1] != "model_config" {
				if ex == "None" { // = None leaves it unset
					ex = ""
				}
				in.settings = append(in.settings, Var{strings.ToUpper(prefix + m[1]), ex})
			}
		}
	}
	if has(text, "ROOT_URLCONF") {
		if m := reRootConf.FindStringSubmatch(text); m != nil {
			in.django.rootConf = strings.ReplaceAll(m[1], ".", "/") + ".py"
		}
	}
	if filepath.Base(path) == "urls.py" {
		in.djangoURLs(path, text)
	}
}

func (in *inspection) djangoURLs(path, text string) {
	for _, m := range reDjangoPath.FindAllStringSubmatch(text, -1) {
		r, ok := "/"+m[2], true
		if m[1] != "path" { // re_path and the older url() take a regex
			r, ok = djangoRegex(m[2])
		}
		switch {
		case !ok:
		case m[3] == "include(":
			in.django.mounts = append(in.django.mounts, struct{ file, prefix string }{filepath.ToSlash(path), r})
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
