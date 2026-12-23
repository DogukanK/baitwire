package scan

import "strings"

// maskCode gives a source file twice, byte for byte as long: as code, with
// spaces for its comments and for what its strings and regular expressions
// hold, and bare, with spaces for its comments alone. Line ends stay. What
// opens and never closes is taken for neither. ext is the file's extension:
// ".java", ".kt", ".cs", or JavaScript's and TypeScript's.
func maskCode(text, ext string) (code, bare string) {
	c, b := []byte(text), []byte(text)
	blank := func(s []byte, from, to int) {
		for i := from; i < to; i++ {
			if s[i] != '\n' {
				s[i] = ' '
			}
		}
	}
	m := masker{text: text, ext: ext, unclosed: map[string]bool{}, tries: 32}
	for i, last := 0, -1; i < len(text); {
		end, comment := m.token(i, last, 0)
		switch {
		case end < 0:
			i, last = m.step(i, last)
		case comment:
			blank(c, i, end)
			blank(b, i, end)
			i = end
		default:
			blank(c, i+1, end-1) // its first and last marks stay
			i, last = end, end-1
		}
	}
	return string(c), string(b)
}

// masker finds where the comments, strings and regular expressions of a
// file end. Code inside a string, as ${...} holds, is read as code again.
type masker struct {
	text, ext string
	unclosed  map[string]bool // marks that close nothing more in the file, not looked for again
	noRegexp  int             // the end of a line that closes no regular expression, not read for one again
	tries     int             // how many more strings may turn out to hold code that never ends, so that none makes the reading slow
}

// maxNesting is how deep strings are read inside the code of strings.
const maxNesting = 50

// step passes one byte of code, or an escape. last is where the last byte
// of code stands that is no space, or the last line's end.
func (m *masker) step(i, last int) (int, int) {
	if m.text[i] == '\n' || !isSpace(m.text[i]) {
		last = i
	}
	if m.text[i] == '\\' && i+1 < len(m.text) && m.text[i+1] != '\n' {
		i++
	}
	return i + 1, last
}

// token is the end of the comment, string or regular expression that begins
// at i, or -1 where none does.
func (m *masker) token(i, last, depth int) (end int, comment bool) {
	rest := m.text[i:]
	switch rest[0] {
	case '/':
		if strings.HasPrefix(rest, "//") {
			return i + len(line(rest)), true
		}
		if strings.HasPrefix(rest, "/*") {
			if end := m.commentEnd(i + 2); end >= 0 {
				return end, true
			}
		}
		if m.script() && i >= m.noRegexp && m.regexpMay(last) {
			if end := regexpEnd(m.text, i+1); end >= 0 {
				return end + 1, false
			}
			m.noRegexp = i + len(line(rest))
		}
	case '"', '\'', '`':
		q, from := m.quoteAt(i)
		if q.close == "" {
			break
		}
		if q.holes > 0 && depth < maxNesting && m.tries > 0 && !m.unclosed[q.key()] {
			if end := m.stringEnd(from, q, depth); end >= 0 {
				return end, false
			}
			m.tries--
		}
		q.holes = 0 // read for its closing mark alone
		return m.stringEnd(from, q, depth), false
	}
	return -1, false
}

// script tells whether the file is JavaScript or TypeScript.
func (m *masker) script() bool { return m.ext != ".java" && m.ext != ".kt" && m.ext != ".cs" }

// commentEnd is the end of a block comment whose text starts at i. Kotlin's
// nest; one that then never closes is read as the other languages' are.
func (m *masker) commentEnd(i int) int {
	if m.ext == ".kt" && !m.unclosed["/*"] {
		open := 1
		for j := i; j+1 < len(m.text); j++ {
			switch m.text[j : j+2] {
			case "/*":
				open++
				j++
			case "*/":
				j++
				if open--; open == 0 {
					return j + 1
				}
			}
		}
		m.unclosed["/*"] = true
	}
	if m.unclosed["*/"] {
		return -1
	}
	n := strings.Index(m.text[i:], "*/")
	if n < 0 {
		m.unclosed["*/"] = true
		return -1
	}
	return i + n + 2
}

// quote is how a string is written.
type quote struct {
	close   string
	lines   bool // it may run over lines
	escapes bool // a backslash takes the next byte with it
	doubled bool // C#'s verbatim string: "" stands for a quote
	dollar  bool // code in it opens with ${, else with holes braces
	holes   int  // how many braces open and close code in it, 0 for none
}

func (q quote) key() string {
	if q.doubled {
		return "@" + q.close
	}
	return q.close
}

// quoteAt is the string that the quote at i opens, and where its text
// starts; its close is empty where the language has no such string.
func (m *masker) quoteAt(i int) (quote, int) {
	q := quote{close: m.text[i : i+1], escapes: true}
	switch {
	case q.close == "`":
		switch {
		case m.script():
			q.lines, q.dollar, q.holes = true, true, 1
		case m.ext == ".kt": // a name, as fun `gives no orders`()
			q.escapes = false
		default:
			q.close = ""
		}
		return q, i + 1
	case q.close == "'" || m.script():
		return q, i + 1
	}
	if m.ext == ".kt" {
		q.dollar, q.holes = true, 1
	}
	if m.ext == ".cs" {
		for j := i - 1; j >= 0 && (m.text[j] == '$' || m.text[j] == '@'); j-- {
			if m.text[j] == '$' {
				q.holes++
			} else {
				q.doubled = true
			}
		}
		if q.doubled { // before a raw string: @"""x"" y" is "x" y
			q.lines, q.escapes, q.holes = true, false, min(q.holes, 1)
			return q, i + 1
		}
	}
	if strings.HasPrefix(m.text[i:], `"""`) && (m.ext != ".cs" || i == 0 || m.text[i-1] != '"') { // its first quote, not one further in
		n := 3
		if m.ext == ".cs" { // a raw string closes with as many as open it
			n = run(m.text, i)
		}
		raw := q
		raw.close, raw.lines, raw.escapes = m.text[i:i+n], true, m.ext == ".java"
		if !m.shut(raw) {
			return raw, i + n
		}
	}
	q.holes = min(q.holes, 1)
	return q, i + 1
}

// shut tells whether nothing after here closes q, as an earlier one found.
// Raw strings of ever other lengths are given up after a few.
func (m *masker) shut(q quote) bool {
	return m.unclosed[q.key()] || len(q.close) >= 3 && len(m.unclosed) > 16
}

// run is how many times the byte at i stands there in a row.
func run(text string, i int) int {
	n := 1
	for i+n < len(text) && text[i+n] == text[i] {
		n++
	}
	return n
}

// stringEnd is the end of a string whose text starts at i, or -1 where its
// line, or the file for one over lines, does not close it.
func (m *masker) stringEnd(i int, q quote, depth int) int {
	if q.lines && m.shut(q) {
		return -1
	}
	text := m.text
	for i < len(text) {
		switch c := text[i]; {
		case q.doubled && strings.HasPrefix(text[i:], `""`):
			i += 2
		case c == q.close[0] && len(q.close) == 1:
			return i + 1
		case c == q.close[0] && m.ext == ".java":
			if strings.HasPrefix(text[i:], q.close) {
				return i + len(q.close)
			}
			i++
		case c == q.close[0]:
			n := run(text, i)
			if n >= len(q.close) { // the last quotes close it
				return i + n
			}
			i += n
		case c == '\n' && !q.lines:
			return -1
		case c == '\\' && q.escapes && i+1 < len(text) && text[i+1] != '\n':
			i += 2
		case q.holes > 0 && q.dollar && strings.HasPrefix(text[i:], "${"):
			if i = m.holeEnd(i+2, 1, depth); i < 0 {
				return -1
			}
		case q.holes > 0 && !q.dollar && c == '{':
			n := run(text, i)
			i += n
			if len(q.close) >= 3 && n >= q.holes || len(q.close) == 1 && n%2 == 1 { // {{ is a brace, but in a raw string
				if i = m.holeEnd(i, q.holes, depth); i < 0 {
					return -1
				}
			}
		default:
			i++
		}
	}
	if q.lines && q.holes == 0 {
		m.unclosed[q.key()] = true
	}
	return -1
}

// holeEnd is the end of the code in a string that starts at i and that
// braces close, or -1 where they do not.
func (m *masker) holeEnd(i, braces, depth int) int {
	open := 0
	for last := i - 1; i < len(m.text); {
		if end, comment := m.token(i, last, depth+1); end >= 0 {
			if i = end; !comment {
				last = end - 1
			}
			continue
		}
		switch m.text[i] {
		case '{':
			open++
		case '}':
			if open--; open < 0 {
				return min(i+braces, len(m.text))
			}
		}
		i, last = m.step(i, last)
	}
	return -1
}

// regexpWords are the words a regular expression may follow, where a name
// would make the slash a division.
var regexpWords = map[string]bool{
	"return": true, "typeof": true, "case": true, "do": true, "else": true, "in": true, "of": true, "new": true,
	"delete": true, "void": true, "throw": true, "yield": true, "await": true, "instanceof": true, "default": true,
}

// regexpMay tells whether a slash after the byte of code at last begins a
// regular expression, not a division.
func (m *masker) regexpMay(last int) bool {
	if last < 0 {
		return true
	}
	c := m.text[last]
	if !isWord(c) {
		return strings.IndexByte("\n(,=:[!&|?{};", c) >= 0 || c == '>' && last > 0 && m.text[last-1] == '='
	}
	from := last
	for from > 0 && last-from < len("instanceof") && isWord(m.text[from-1]) {
		from--
	}
	return regexpWords[m.text[from:last+1]] && (from == 0 || m.text[from-1] != '.')
}

// regexpEnd is where the slash stands that closes a regular expression
// whose text starts at i, or -1 where its line has none.
func regexpEnd(text string, i int) int {
	set := false // in [...], where a slash closes nothing
	for ; i < len(text) && text[i] != '\n'; i++ {
		switch text[i] {
		case '\\':
			if i+1 < len(text) && text[i+1] != '\n' {
				i++
			}
		case '[':
			set = true
		case ']':
			set = false
		case '/':
			if !set {
				return i
			}
		}
	}
	return -1
}

// line is the first line of s.
func line(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}
