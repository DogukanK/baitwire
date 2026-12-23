package scan

import (
	"encoding/json"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Express, Fastify and NestJS.
var (
	reNodeDefault = regexp.MustCompile("process\\.env\\.([A-Z_][A-Z0-9_]*)(?:\\s*,\\s*\\d+)?\\s*\\)?\\s*(?:\\|\\||\\?\\?)\\s*(?:['\"`]([^'\"`]*)['\"`]|(\\d[\\d.]*)\\b)") // process.env.PORT ?? 3000, Number(process.env.PORT) || 3000: a default, as an example file gives one
	reNodeTernary = regexp.MustCompile(`^process\.env\.([A-Z_][A-Z0-9_]*)\s*\?\s[^:;?\n]*\s*:\s*(?:process\.env\.[A-Z_][A-Z0-9_]*\s*\?\s[^:;?\n]*\s*:\s*)*(\d[\d.]*)\b`)  // process.env.PORT ? parseInt(process.env.PORT, 10) : 3000, not ?.; a number only: 'on' : 'off' is the expression's, not the setting's
	reNodeSwitch  = regexp.MustCompile("process\\.env\\.([A-Z_][A-Z0-9_]*)\\s*[!=]==?\\s*['\"`](true|false)['\"`]")                                                       // process.env.X === 'true': a switch, not a secret, off unless set
	reNodeEnv     = regexp.MustCompile(`process\.env(?:\.([A-Z_][A-Z0-9_]*)|\[\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\])`)
	reExpress     = regexp.MustCompile("\\b(?:app|api|server|fastify|\\w*[rR]outer|\\w*[rR]outes)\\.(?:get|post|put|patch|delete|all|route)\\(\\s*['\"`](/[^'\"`]*)['\"`]") // adminRouter and userRoutes too
	reFastifyEnv  = regexp.MustCompile(`\b([A-Z][A-Z0-9_]*)\s*:\s*\{((?:[^{}'"]|'[^']*'|"[^"]*")*)\}`)                                                                      // a setting in @fastify/env's JSON schema; a pattern may hold braces
	reDefault     = regexp.MustCompile(`\bdefault\s*:\s*['"]?([^'",\s}]*)`)
	reRegister    = regexp.MustCompile("\\b(?:app|server|fastify|instance)\\.register\\(\\s*([^,]+?)\\s*,\\s*\\{[^}]*?\\bprefix\\s*:\\s*['\"`](/[^'\"`]*)['\"`]") // a Fastify plugin and the prefix its routes are under
	reMount       = regexp.MustCompile("\\b(?:app|router|api|server|Router\\(\\))\\.use\\(\\s*['\"`](/[^'\"`]*)['\"`]\\s*,\\s*([\\w.]+)")
	reNxRoot      = regexp.MustCompile(`^@[^/]+/source$`) // the root package an Nx workspace is made with: the folder names the app
	reMajor       = regexp.MustCompile(`[0-9]+`)
	reNestConfig  = regexp.MustCompile("\\b\\w*[cC]onfig\\w*\\.get(?:OrThrow)?(?:<[^>]*>)?\\(\\s*['\"`]([A-Z_][A-Z0-9_]*)['\"`]") // NestJS's ConfigService; a lower-case key is its own nested config, not a variable
	reNestCtrl    = regexp.MustCompile("@Controller\\(\\s*(?:['\"`]([^'\"`]*)['\"`]|\\{[^}]*?\\bpath\\s*:\\s*['\"`]([^'\"`]*)['\"`][^}]*\\})?\\s*\\)")
	reNestRoute   = regexp.MustCompile("@(?:Get|Post|Put|Patch|Delete|All|Options|Head)\\(\\s*(?:['\"`]([^'\"`]*)['\"`])?\\s*\\)")
	reNestVersion = regexp.MustCompile("\\bversion\\s*:\\s*\\[?\\s*['\"`]([^'\"`]+)['\"`]") // a controller's first version, as URI versioning puts it in the path
	reNestPrefix  = regexp.MustCompile("\\.setGlobalPrefix\\(\\s*['\"`]([^'\"`]*)['\"`]")
	reNestArg     = regexp.MustCompile(`\.setGlobalPrefix\(([^;]*)`)                                                  // what it is given when that is no string: a constant, or a setting
	reJSString    = regexp.MustCompile("^\\s*['\"`]([^'\"`]*)['\"`]\\s*$")                                            // a string and nothing else
	reConfigKey   = regexp.MustCompile("\\.get(?:OrThrow)?(?:<[^>]*>)?\\(\\s*['\"`](?:[\\w-]+\\.)*([a-z]\\w*)['\"`]") // ConfigService's own key, app.apiPrefix: a setting API_PREFIX
	reAPIPrefix   = regexp.MustCompile(`(?i)(^|_)(API|GLOBAL|ROUTE)_PREFIX$`)                                         // the global prefix's own setting, not REDIS_KEY_PREFIX
)

// npm reads package.json, or PHP's composer.json, for the project's name,
// and the version of Express it asks for.
func (in *inspection) npm() {
	pkg := in.read("package.json")
	for _, manifest := range []string{pkg, in.read("composer.json")} {
		var meta struct{ Name string }
		if json.Unmarshal([]byte(manifest), &meta) == nil && meta.Name != "" && meta.Name != "laravel/laravel" && !reNxRoot.MatchString(meta.Name) { // the skeleton's own name, and an Nx workspace's
			in.Repo = meta.Name
			break
		}
	}
	in.fastifyAutoload = strings.Contains(pkg, `"@fastify/autoload"`)
	var npm struct{ Dependencies map[string]string }
	if json.Unmarshal([]byte(pkg), &npm) != nil {
		return
	}
	_, in.Nest = npm.Dependencies["@nestjs/core"]
	if m := reMajor.FindString(npm.Dependencies["express"]); m != "" { // ^4.21.0, ~5.1, 4.x
		in.Express, _ = strconv.Atoi(m)
	} else if m := reMajor.FindString(npm.Dependencies["@nestjs/platform-express"]); m != "" {
		in.Express = 4
		if n, _ := strconv.Atoi(m); n >= 11 { // NestJS 11 moved to Express 5
			in.Express = 5
		}
	}
}

// nodeDefaults reads the settings process.env gives a default.
func (in *inspection) nodeDefaults(text string) {
	if !has(text, "process.env") {
		return
	}
	for _, m := range reNodeSwitch.FindAllStringSubmatch(text, -1) {
		in.settings = append(in.settings, Var{m[1], map[string]string{"true": "false", "false": "true"}[m[2]]}) // as the app takes it unset, which equals neither: MAIL_IGNORE_TLS and MAIL_REQUIRE_TLS are not both on
	}
	for _, m := range reNodeDefault.FindAllStringSubmatch(text, -1) {
		in.settings = append(in.settings, Var{m[1], m[2] + m[3]}) // a string or a number, not a variable's name
	}
	in.settings = append(in.settings, nodeTernaries(text)...)
}

// nodeTernaries reads the number a ternary on process.env falls back to,
// over lines and through a chain: process.env.APP_PORT ? ... : process.env.PORT
// ? ... : 3000 gives both 3000. Each process.env starts its own match, so
// the chain's inner one is read too.
func nodeTernaries(text string) (vars []Var) {
	for _, at := range reNodeEnv.FindAllStringIndex(text, -1) {
		if m := reNodeTernary.FindStringSubmatch(text[at[0]:]); m != nil {
			vars = append(vars, Var{m[1], m[2]})
		}
	}
	return vars
}

// expressSource reads Express and Fastify routes, the prefixes they are
// mounted at, and the settings of @fastify/env's schema.
func (in *inspection) expressSource(path, text string) {
	under := ""
	if in.fastifyAutoload { // routes are under the folders their files are in
		under = autoloaded(in.dir, path)
	}
	paths := opensPath(text)
	if paths {
		for _, m := range reExpress.FindAllStringSubmatch(text, -1) {
			in.route(under + m[1])
		}
	}
	if strings.Contains(text, "@fastify/env") {
		for _, m := range reFastifyEnv.FindAllStringSubmatch(text, -1) {
			in.settings = append(in.settings, Var{m[1], first(reDefault, m[2])})
		}
	}
	if paths && has(text, ".use(") {
		for _, m := range reMount.FindAllStringSubmatch(text, -1) {
			if !strings.Contains(strings.ToLower(m[2]), "static") { // a static directory is not where the API lives
				in.mount(m[1])
			}
		}
	}
	if !has(text, ".register(") {
		return
	}
	for _, m := range reRegister.FindAllStringSubmatch(text, -1) {
		if !strings.Contains(strings.ToLower(m[1]), "static") {
			in.mount(m[2])
		}
	}
}

// autoloaded is the prefix @fastify/autoload gives the routes of the file
// at path: the folders it is in below routes/, a _name folder as :name.
func autoloaded(dir, path string) string {
	rel, _ := filepath.Rel(dir, filepath.Dir(path))
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] == "routes" {
			prefix := ""
			for _, f := range parts[i+1:] {
				if strings.HasPrefix(f, "_") {
					f = ":" + f[1:]
				}
				prefix += "/" + f
			}
			return prefix
		}
	}
	return ""
}

// nestApp is what NestJS's files say of where its routes are.
type nestApp struct {
	routes []nestRoute
	prefix string // setGlobalPrefix's
	arg    string // what setGlobalPrefix is given when that is a setting, not a string
	uri    bool   // URI versioning: routes are under v1 and the like
}

type nestRoute struct{ version, path string }

func (in *inspection) nestSource(text string) {
	for _, c := range classesWith(text, ".ts", "@Controller") {
		if m := reNestCtrl.FindStringSubmatch(c.above); m != nil {
			version := first(reNestVersion, m[0])
			for _, r := range reNestRoute.FindAllStringSubmatch(c.body, -1) {
				in.nest.routes = append(in.nest.routes, nestRoute{version, m[1] + m[2] + "/" + r[1]})
			}
		}
	}
	in.nest.uri = in.nest.uri || strings.Contains(text, "VersioningType.URI")
	if !has(text, ".setGlobalPrefix(") {
		return
	}
	if m := reNestPrefix.FindStringSubmatch(text); m != nil {
		in.nest.prefix = m[1]
	} else if lit, expr, ok := nestPrefixArg(text); ok {
		if expr == "" {
			in.nest.prefix = lit
		} else {
			in.nest.arg = expr
		}
	}
}

func (in *inspection) resolveNest() {
	prefix := in.nest.prefix
	if prefix == "" && in.nest.arg != "" {
		prefix = nestSetting(in.nest.arg, in.settings)
	}
	for _, r := range in.nest.routes {
		if in.nest.uri && r.version != "" {
			r.path = "v" + r.version + "/" + r.path
		}
		in.route(path.Clean("/" + prefix + "/" + r.path))
	}
}

// nestPrefixArg reads what setGlobalPrefix is given when it is not a
// string: a constant the file assigns one (Nx's const globalPrefix =
// 'api') gives it as lit; anything else, as the expression that reads a
// setting, is expr.
func nestPrefixArg(text string) (lit, expr string, ok bool) {
	m := reNestArg.FindStringSubmatch(text)
	if m == nil {
		return "", "", false
	}
	arg := firstArg(m[1])
	if id := reIdentArg.FindStringSubmatch(arg); id != nil {
		if d := regexp.MustCompile(`\b(?:const|let|var)\s+` + regexp.QuoteMeta(id[1]) + `\b[^=;\n]*=\s*([^;\n]+)`).FindStringSubmatch(text); d != nil {
			arg = d[1]
		}
	}
	if s := reJSString.FindStringSubmatch(arg); s != nil {
		return s[1], "", true
	}
	return "", arg, true
}

// firstArg is the first argument of a call whose arguments start s, which
// may run over lines, as Prettier writes setGlobalPrefix(\n
// configService.getOrThrow('app.apiPrefix', { infer: true }),\n {...}).
func firstArg(s string) string {
	depth, quote := 0, rune(0)
	for i, c := range s {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case c == '(' || c == '[' || c == '{':
			depth++
		case (c == ')' || c == ']' || c == '}') && depth > 0:
			depth--
		case depth == 0 && (c == ',' || c == ')'):
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

var reIdentArg = regexp.MustCompile(`^\s*([A-Za-z_$][\w$]*)\s*(?:[,)]|$)`)

// nestSetting is the global prefix an expression gives: the default of the
// setting it reads (process.env.API_PREFIX, config.get('API_PREFIX'), or
// ConfigService's app.apiPrefix as API_PREFIX), or, where it names none
// scan knows, of the setting named for a global prefix. Only a route's
// shape is taken, as value() serves a prefix: never REDIS_KEY_PREFIX's
// default, nor one that may name a customer or a bucket.
func nestSetting(expr string, settings []Var) string {
	var names []string
	for _, re := range []*regexp.Regexp{reNodeEnv, reNestConfig} {
		for _, m := range re.FindAllStringSubmatch(expr, -1) {
			names = append(names, strings.Join(m[1:], ""))
		}
	}
	for _, m := range reConfigKey.FindAllStringSubmatch(expr, -1) {
		names = append(names, strings.ToUpper(reCamel.ReplaceAllString(m[1], "${1}_$2")))
	}
	for _, v := range settings {
		if v.Example != "" && (slices.Contains(names, v.Name) || len(names) == 0 && reAPIPrefix.MatchString(v.Name)) {
			if reRoutePath.MatchString(v.Example) || reRoutePath.MatchString("/"+v.Example) {
				return v.Example
			}
			return ""
		}
	}
	return ""
}
