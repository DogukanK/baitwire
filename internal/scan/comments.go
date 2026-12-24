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
	case ".py", ".rb", ".yml":
		return lineComments(text, "#", false)
	}
	return text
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
