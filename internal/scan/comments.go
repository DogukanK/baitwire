package scan

import "strings"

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

// pyToken is a comment or a string of Python's: where it stands with its
// marks, and what is between them.
type pyToken struct {
	from, to, in, out int
	comment, fields   bool // fields: an f-string over lines
}

// pyTokens reads the comments and strings of a Python source once from its
// start. A mark that nothing closes opens none, and is not looked for again.
func pyTokens(text string) (out []pyToken) {
	unclosed := map[string]int{} // up to where no string with this mark ends
	closes := func(from int, mark string) int {
		for i := from; i < len(text); i++ {
			switch {
			case text[i] == '\\':
				i++
			case len(mark) == 1 && text[i] == '\n':
				unclosed[mark] = i
				return -1
			case strings.HasPrefix(text[i:], mark):
				return i
			}
		}
		unclosed[mark] = len(text)
		return -1
	}
	word := 0 // where the letters before i start
	for i := 0; i < len(text); i++ {
		switch c := text[i]; {
		case c == '#':
			end := len(text)
			if n := strings.IndexByte(text[i:], '\n'); n >= 0 {
				end = i + n
			}
			out = append(out, pyToken{from: i, to: end, in: i, out: end, comment: true})
			i = end
		case c == '"' || c == '\'':
			mark := text[i : i+1]
			if t := strings.Repeat(mark, 3); strings.HasPrefix(text[i:], t) {
				mark = t
			}
			if i < unclosed[mark] {
				i += len(mark) - 1
				break
			}
			end := closes(i+len(mark), mark)
			if end < 0 {
				i += len(mark) - 1
				break
			}
			pre := strings.ToLower(text[word:i])
			out = append(out, pyToken{from: word, to: end + len(mark), in: i + len(mark), out: end, fields: len(mark) == 3 && (pre == "f" || pre == "rf" || pre == "fr")})
			i = end + len(mark) - 1
		case c == '_' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80:
			continue
		case c == '\\':
			i++
		}
		word = i + 1
	}
	return out
}

// pythonComments is lineComments, but for the f-strings over lines: a # in
// one is text, and what braces hold there is code.
func pythonComments(text string) string {
	if !has(strings.ToLower(text), `f"""`, "f'''", `fr"""`, "fr'''") {
		return lineComments(text, "#", false)
	}
	var b strings.Builder
	at := 0
	for _, t := range pyTokens(text) {
		if t.fields {
			b.WriteString(lineComments(text[at:t.from], "#", false) + text[t.from:t.in] + fieldComments(text[t.in:t.out]) + text[t.out:t.to])
			at = t.to
		}
	}
	return b.String() + lineComments(text[at:], "#", false)
}

// pyArguments is a Python source, byte for byte as long, with spaces for its
// comments and for what its strings hold.
func pyArguments(text string) string {
	b := []byte(text)
	for _, t := range pyTokens(text) {
		for i := t.in; i < t.out; i++ {
			b[i] = ' '
		}
	}
	return string(b)
}

// fieldComments puts spaces for the comments that start a line of the code
// that the braces of an f-string's text hold.
func fieldComments(s string) string {
	b, depth, quote, blank := []byte(s), 0, byte(0), false // blank: the line has had spaces alone
	for i := 0; i < len(s); i++ {
		first := blank
		blank = s[i] == '\n' || blank && (s[i] == ' ' || s[i] == '\t')
		switch c := s[i]; {
		case quote != 0:
			if c == '\\' {
				i++
			} else if c == quote || c == '\n' {
				quote = 0
			}
		case c == '{' && depth == 0 && strings.HasPrefix(s[i:], "{{"): // a brace of the text
			i++
		case c == '{':
			depth++
		case depth == 0:
		case c == '}':
			depth--
		case c == '"' || c == '\'':
			quote = c
		case c == '#' && first:
			for ; i < len(s) && s[i] != '\n'; i++ {
				b[i] = ' '
			}
			blank = true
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
