package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	reClass      = regexp.MustCompile(`(?m)^[ \t]*(?:(?:export|default|public|private|protected|internal|open|final|abstract|sealed|static|partial|data|inner)[ \t]+)*(?:class|interface)[ \t]+(\w+)`)
	reKeyPair    = regexp.MustCompile(`\b(?:SigningMethod)?(?:RS|PS|ES)(?:256K?|384|512)\b|\bEdDSA\b`)                                                                                                          // algorithms that sign a JWT with a key pair; SigningMethod is golang-jwt's
	reEnvCall    = regexp.MustCompile(`\b(?:env(?:\.\w+)?|config)\(\s*['"]([A-Z_][A-Z0-9_]*)['"]`)                                                                                                              // django-environ and python-decouple
	reEnvDefault = regexp.MustCompile(`\b(?:env(?:\.\w+)?|config|os\.environ\.get|os\.getenv)\(\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*,\s*(?:default\s*=\s*)?(?:['"]([^'"]*)['"]|(true|false|True|False|\d[\d.]*)\b)`) // env('SESSION_SECURE_COOKIE', false): a literal default, not null or another call
)

// What an app that signs JWTs, or a session or a cookie, names somewhere.
var (
	namesJWT     = []string{"jwt", "jsonwebtoken", "json_web_token", `"jose"`, "python-jose"}
	namesSession = []string{"express-session", "cookie-session", "cookie-parser", "iron-session", "gorilla/sessions",
		"@fastify/session", "@fastify/secure-session", "@fastify/cookie"}
	// A setting the source compares with a switch's word is one, whatever its
	// name says, and off as the app takes it unset: ENV['X'] == 'true' in
	// Ruby, os.environ.get('X', '').lower() in ('true', '1') in Python,
	// env('X') === 'true' in PHP; and one read through a boolean cast.
	reSwitchRead = regexp.MustCompile(`(?:\bENV\[\s*|\bENV\.fetch\(\s*|\bos\.environ\[\s*|\bos\.environ\.get\(\s*|\b(?:os\.)?getenv\(\s*|\benv\(\s*|\$_ENV\[\s*)['"]([A-Z_][A-Z0-9_]*)['"]\s*` +
		`(?:,\s*(?:nil|None|null|false|False|['"][^'"]*['"])\s*)?[\])]\s*(?:\.(?:lower|upper|strip|downcase|to_s)(?:\(\))?\s*)*` +
		`(?:(===?|!==?)\s*['"]?((?i:true|false|yes|no|on|off))\b|(?:not\s+)?in\s*[\[({]\s*['"](?:true|yes|on|1|t|y)['"])`)
	reSwitchCast = regexp.MustCompile(`\benv\.bool\(\s*['"]([A-Z_][A-Z0-9_]*)['"]|\b(?:strtobool|to_bool|str2bool|parse_bool|get_bool_from_env|env_bool|filter_var|Boolean\.new\.cast)\(\s*(?:(?:os\.environ(?:\.get\(|\[)|(?:os\.)?getenv\(|env\(|ENV\[)\s*)?['"]([A-Z_][A-Z0-9_]*)['"]|` +
		`\bconfig\(\s*['"]([A-Z_][A-Z0-9_]*)['"][^()\n]*\bcast\s*=\s*bool\b`)
)

// notes keeps what the source or a build file says of how the app signs.
func (in *inspection) notes(text string) {
	if in.bare[notesJWT] && in.bare[notesSession] {
		return
	}
	text = strings.ToLower(text)
	in.bare[notesJWT] = in.bare[notesJWT] || has(text, namesJWT...)
	in.bare[notesSession] = in.bare[notesSession] || has(text, namesSession...)
}

// switches gives the settings a Ruby, Python or PHP file reads as switches.
func switches(text string) (vars []Var) {
	if !has(text, "ENV", "env", "cast") { // most files read none
		return nil
	}
	for _, m := range reSwitchRead.FindAllStringSubmatch(text, -1) {
		vars = append(vars, Var{m[1], map[bool]string{true: "true", false: "false"}[slices.Contains([]string{"false", "no", "off"}, strings.ToLower(m[3]))]})
	}
	for _, m := range reSwitchCast.FindAllStringSubmatch(text, -1) {
		vars = append(vars, Var{m[1] + m[2] + m[3], "false"})
	}
	return vars
}

// onlyInCode marks the settings no example or configuration file lists, once
// every file is read: those with a default stand as false, those without one
// resolve marked true. The example files are read again for their names, as
// the walk keeps those among the code's.
func (in *inspection) onlyInCode() {
	b := builds(in.dir)
	in.notes(strings.Join([]string{b.goMod, b.java, b.gemfile, b.csproj, b.python}, "\n"))
	for pkg := range b.npm {
		in.notes(`"` + pkg + `"`)
	}
	listed := map[string]bool{}
	for dir := range in.exampleIn {
		files, _ := os.ReadDir(dir)
		for _, f := range files {
			if reExampleEnv.MatchString(f.Name()) {
				rel, _ := filepath.Rel(in.dir, filepath.Join(dir, f.Name()))
				for _, m := range reEnvLine.FindAllStringSubmatch(envLines(string(readIn(in.dir, rel))), -1) {
					listed[m[2]] = true
				}
			}
		}
	}
	for _, v := range in.settings {
		if _, known := in.bare[v.Name]; !known && !listed[v.Name] && !in.asp.listed[v.Name] {
			in.bare[v.Name] = false
		}
	}
}

// sourceExt are the source files scan reads.
var sourceExt = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".py": true, ".php": true, ".go": true, ".java": true, ".kt": true, ".rb": true, ".cs": true}

// source reads the routes and settings of one source file. A language with
// a syntax of its own for them has its reader; JavaScript, Python and PHP
// share those for settings, whose patterns do not match in each other's files.
func (in *inspection) source(path, text string) {
	in.KeyPair = in.KeyPair || has(text, "256", "384", "512", "EdDSA") && reKeyPair.MatchString(text)
	in.notes(text)
	switch ext := filepath.Ext(path); {
	case ext == ".go":
		in.goSource(path, text)
		return
	case in.Stack == "ruby-rails":
		in.rubySource(path, text)
		return
	case ext == ".cs":
		in.csSource(text)
		return
	case ext == ".java" || ext == ".kt":
		had := len(in.annotated)
		in.javaSource(text)
		if n := len(in.annotated) - had; n > 0 {
			if in.spring.routesIn == nil {
				in.spring.routesIn = map[string]int{}
			}
			in.spring.routesIn[filepath.ToSlash(filepath.Dir(in.rel(path)))] += n
		}
		return
	case in.Stack == "node-nextjs":
		in.nextSource(path, text)
		in.nodeDefaults(text)
	case ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".ts":
		in.nestSource(text)
		in.nodeDefaults(text)
	}
	for _, x := range []struct {
		re  *regexp.Regexp
		may bool
	}{
		{reNodeEnv, has(text, "process.env")},
		{rePyEnv, has(text, "os.environ", "os.getenv")},
		{reEnvCall, has(text, "env(", "env.", "config(")},
		{reNestConfig, has(text, ".get(", ".get<", ".getOrThrow") && has(text, "onfig")},
	} {
		if !x.may {
			continue
		}
		for _, m := range x.re.FindAllStringSubmatch(text, -1) {
			in.fromSource = append(in.fromSource, strings.Join(m[1:], "")) // one group matched, the others are empty
		}
	}
	if filepath.Ext(path) == ".py" || filepath.Ext(path) == ".php" {
		in.settings = append(in.settings, switches(text)...)
	}
	if has(text, "env(", "env.", "config(", "os.environ.get", "os.getenv") {
		for _, m := range reEnvDefault.FindAllStringSubmatch(text, -1) {
			in.settings = append(in.settings, Var{m[1], m[2] + m[3]})
		}
	}
	switch ext := filepath.Ext(path); {
	case in.Stack == "node-nextjs": // its routes are its files
	case ext == ".py":
		in.pythonSource(path, text)
	case ext == ".php":
		in.laravelSource(path, text)
	default:
		in.expressSource(path, text)
	}
}

// has tells whether text holds one of words. Most files hold nothing scan
// looks for, and a plain search says so many times faster than a regular
// expression that starts with any word: each is asked for a word it cannot
// match without before it is run.
func has(text string, words ...string) bool {
	return slices.ContainsFunc(words, func(w string) bool { return strings.Contains(text, w) })
}

// opensPath tells whether a call in text has a path for its first argument,
// as get('/orders' has.
func opensPath(text string) bool {
	for i := strings.IndexByte(text, '('); i >= 0; {
		text = strings.TrimLeft(text[i+1:], " \t\r\n\f")
		if len(text) > 1 && text[1] == '/' && strings.IndexByte("'\"`", text[0]) >= 0 {
			return true
		}
		i = strings.IndexByte(text, '(')
	}
	return false
}

type class struct{ name, above, body string }

// classesWith are the classes of a file that holds word, and none of
// another: without it nothing is looked for in them.
func classesWith(text, word string) []class {
	if !has(text, word) {
		return nil
	}
	return classes(text)
}

// classes splits a Java, Kotlin or C# file at each class or interface, each
// with the annotations or attributes written right above it: a mapping
// there is the class's own, one in its body a method's.
func classes(text string) []class {
	// Only the outermost classes split the file: a nested DTO or exception
	// class is part of its controller's body.
	var at [][]int
	depth, from, outer := 0, 0, -1
	for _, i := range reClass.FindAllStringSubmatchIndex(text, -1) {
		depth += strings.Count(text[from:i[0]], "{") - strings.Count(text[from:i[0]], "}")
		from = i[0]
		if outer == -1 || depth < outer {
			at, outer = nil, depth
		}
		if depth == outer {
			at = append(at, i)
		}
	}
	starts := make([]int, len(at))
	for k, i := range at {
		s, open := i[0], 0 // a line's start, and the brackets of a decorator above still open: @Controller({ over lines })
		for s > 0 {
			prev := strings.LastIndex(text[:s-1], "\n") + 1
			l := strings.TrimSpace(text[prev : s-1])
			open += strings.Count(l, ")") + strings.Count(l, "]") - strings.Count(l, "(") - strings.Count(l, "[")
			if open <= 0 && l != "" && !strings.HasPrefix(l, "@") && !strings.HasPrefix(l, "[") && !strings.HasPrefix(l, "//") && !strings.HasPrefix(l, "/*") && !strings.HasPrefix(l, "*") && !strings.HasPrefix(l, ")") {
				break
			}
			s = prev
		}
		starts[k] = s
	}
	var out []class
	for k, i := range at {
		end := len(text)
		if k+1 < len(at) {
			end = max(starts[k+1], i[0])
		}
		out = append(out, class{text[i[2]:i[3]], text[starts[k]:i[0]], text[i[0]:end]})
	}
	return out
}
