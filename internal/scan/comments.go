package scan

import (
	"regexp"
	"strings"
)

// codeOnly is a source file with spaces for its comments, byte for byte as
// long: a setting or a route that is commented out is none of the app's.
// Go, JavaScript, TypeScript, Java, Kotlin and C# are read by their syntax.
// In the others, and in JSX, whose text may hold any mark, only a comment
// that starts its line is one.
func codeOnly(text, ext string) string {
	switch ext {
	case ".go", ".js", ".mjs", ".cjs", ".ts", ".java", ".kt", ".cs":
		if has(text, "//", "/*") {
			_, text = maskCode(text, ext)
		}
	case ".jsx", ".tsx":
		return lineComments(text, "//", true)
	case ".php":
		return lineComments(lineComments(text, "//", true), "#", false)
	case ".py":
		return pythonComments(text)
	case ".rb", ".yml":
		return lineComments(text, "#", false)
	}
	return text
}

// rePyToken is a comment or a string of Python's; the group is an f-string
// over lines.
var rePyToken = regexp.MustCompile(`#[^\n]*|(\b(?i:f|rf|fr)(?s:"""(?:\\.|[^\\])*?"""|'''(?:\\.|[^\\])*?'''))|` +
	`(?s:"""(?:\\.|[^\\])*?"""|'''(?:\\.|[^\\])*?''')|"(?:\\.|[^"\\\n])*"|'(?:\\.|[^'\\\n])*'`)

// pythonComments is lineComments, but for the f-strings over lines: a # in
// one is text, and what braces hold there is code.
func pythonComments(text string) string {
	if !has(strings.ToLower(text), `f"""`, "f'''", `fr"""`, "fr'''") {
		return lineComments(text, "#", false)
	}
	var b strings.Builder
	at := 0
	for _, m := range rePyToken.FindAllStringSubmatchIndex(text, -1) {
		if m[2] >= 0 {
			b.WriteString(lineComments(text[at:m[2]], "#", false) + fieldComments(text[m[2]:m[3]]))
			at = m[3]
		}
	}
	return b.String() + lineComments(text[at:], "#", false)
}

// fieldComments puts spaces for the comments that start a line of the code
// that an f-string's braces hold.
func fieldComments(s string) string {
	b, depth, quote := []byte(s), 0, byte(0)
	for i := strings.IndexAny(s, `"'`) + 3; i < len(s)-3; i++ {
		switch c := s[i]; {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote || c == '\n' {
				quote = 0
			}
		case c == '{' && depth == 0 && s[i+1] == '{': // a brace of the text
			i++
		case c == '{':
			depth++
		case depth == 0:
		case c == '}':
			depth--
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && strings.TrimSpace(s[strings.LastIndexByte(s[:i], '\n')+1:i]) == "":
			for ; i < len(s)-3 && s[i] != '\n'; i++ {
				b[i] = ' '
			}
		}
	}
	return string(b)
}

// lineComments puts spaces for the lines that start with mark, and with
// blocks for a /* */ that starts its line. PHP's #[ opens an attribute.
func lineComments(text, mark string, blocks bool) string {
	if !strings.Contains(text, mark) && !(blocks && strings.Contains(text, "/*")) {
		return text
	}
	var b strings.Builder
	b.Grow(len(text))
	spaced := func(s string) {
		for i := range len(s) {
			if s[i] == '\n' {
				b.WriteByte('\n')
			} else {
				b.WriteByte(' ')
			}
		}
	}
	for text != "" {
		end := strings.IndexByte(text, '\n') + 1
		if end == 0 {
			end = len(text)
		}
		start := strings.TrimLeft(text[:end], " \t")
		switch {
		case strings.HasPrefix(start, mark) && !strings.HasPrefix(start, "#["):
			spaced(text[:end])
		case blocks && strings.HasPrefix(start, "/*"):
			from := end - len(start) + 2
			n := strings.Index(text[from:], "*/")
			if n < 0 {
				b.WriteString(text)
				return b.String()
			}
			end = from + n + 2
			spaced(text[:end])
		default:
			b.WriteString(text[:end])
		}
		text = text[end:]
	}
	return b.String()
}
