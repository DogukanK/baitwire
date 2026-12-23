package scan

import (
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

// sourceExt are the source files scan reads.
var sourceExt = map[string]bool{".js": true, ".mjs": true, ".cjs": true, ".ts": true, ".py": true, ".php": true, ".go": true, ".java": true, ".kt": true, ".rb": true, ".cs": true}

// source reads the routes and settings of one source file. A language with
// a syntax of its own for them has its reader; JavaScript, Python and PHP
// share those for settings, whose patterns do not match in each other's files.
func (in *inspection) source(path, text string) {
	in.KeyPair = in.KeyPair || has(text, "256", "384", "512", "EdDSA") && reKeyPair.MatchString(text)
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
		in.javaSource(text)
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
