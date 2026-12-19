package scan

import (
	"path/filepath"
	"regexp"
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
// share the rest, whose patterns do not match in each other's files.
func (in *inspection) source(path, text string) {
	in.KeyPair = in.KeyPair || reKeyPair.MatchString(text)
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
	case ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".ts":
		in.nestSource(text)
		in.nodeDefaults(text)
	}
	for _, re := range []*regexp.Regexp{reNodeEnv, rePyEnv, reEnvCall, reNestConfig} {
		for _, m := range re.FindAllStringSubmatch(text, -1) {
			in.fromSource = append(in.fromSource, strings.Join(m[1:], "")) // one group matched, the others are empty
		}
	}
	for _, m := range reEnvDefault.FindAllStringSubmatch(text, -1) {
		in.settings = append(in.settings, Var{m[1], m[2] + m[3]})
	}
	in.expressSource(path, text)
	in.pythonSource(path, text)
	in.laravelSource(path, text)
}

type class struct{ name, above, body string }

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
