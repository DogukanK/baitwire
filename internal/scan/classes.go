package scan

import (
	"math"
	"slices"
	"strings"
)

// class is an outermost class, interface or record of a file: what stands
// between the declaration before it and its own modifiers, where its
// annotations are, and the rest, up to the next one's annotations.
type class struct{ name, above, body string }

// classesWith are the classes of a file that holds word, and none of
// another: without it nothing is looked for in them.
func classesWith(text, word string) []class {
	if !has(text, word) {
		return nil
	}
	return classes(text)
}

// classes splits a Java, Kotlin, TypeScript or C# file at each class,
// interface or record, each with the annotations, decorators or attributes
// written before it: a mapping there is the class's own, one in its body a
// method's.
func classes(text string) []class {
	code, bare := maskCode(text)
	var out []class
	for _, s := range classSpans(code) {
		// Comments are left out above the class: a mapping in one is not the class's.
		out = append(out, class{text[s.name:s.nameEnd], bare[s.start:s.decl], text[s.decl:s.end]})
	}
	return out
}

// classSpan is where a class stands in its file: its annotations from start
// to decl, its modifiers, name and body from decl to end.
// start <= decl < name < nameEnd <= end, and end <= the next one's start.
type classSpan struct{ start, decl, name, nameEnd, end int }

// classModifiers are the words that may stand before class, interface or
// record in one of the languages.
var classModifiers = map[string]bool{
	"export": true, "default": true, "declare": true, "public": true, "private": true, "protected": true, "internal": true,
	"open": true, "final": true, "abstract": true, "sealed": true, "static": true, "strictfp": true, "partial": true, "data": true,
	"inner": true, "value": true, "enum": true, "annotation": true, "fun": true, "expect": true, "actual": true, "file": true, "unsafe": true,
	"readonly": true, "new": true, "non-sealed": true,
}

// classSpans finds the classes in code whose comments and strings are
// blanked. It reads forward once: annotations and modifiers begin a
// declaration, and anything else ends it, so no class reaches back into
// the one before it. A class inside another's body, a nested DTO or
// exception, is part of that body.
func classSpans(code string) []classSpan {
	const none = math.MaxInt
	var out []classSpan
	closes := brackets(code)
	depth, parens := 0, 0
	open, openParens := none, 0 // the depths the last class found stands at, until its body closes
	start, decl := -1, -1       // where the declaration being read begins, and where its last annotation ends
	fresh := true               // whether a declaration may begin here without an annotation: at a line's start, after ; { or }
	reset := func(f bool) { start, decl, fresh = -1, -1, f }
	for i := 0; i < len(code); {
		c := code[i]
		switch {
		case c == '\n':
			fresh = true
			i++
		case isSpace(c):
			i++
		case c == '@' || c == '[' && closes[i] > 0:
			end := closes[i] + 1
			if c == '@' {
				end = annotationEnd(code, i, closes)
			}
			if code[i:end] == "@interface" { // Java's declaration of an annotation
				reset(false)
			} else {
				if start < 0 {
					start = i
				}
				decl = end
			}
			i = end
		case isWord(c):
			end := wordEnd(code, i)
			if code[i:end] == "non" && strings.HasPrefix(code[end:], "-sealed") {
				end += len("-sealed")
			}
			word := code[i:end]
			if start < 0 && !fresh {
				i = end
				continue
			}
			if start < 0 {
				start, decl = i, i
			}
			if classModifiers[word] {
				i = end
				continue
			}
			name, nameEnd := declared(code, word, end)
			if name < 0 {
				reset(false)
				i = end
				continue
			}
			if depth <= open {
				for decl < i && isSpace(code[decl]) {
					decl++
				}
				if n := len(out); n > 0 {
					out[n-1].end = max(out[n-1].nameEnd, len(strings.TrimRight(code[:start], " \t\r\n\f")))
				}
				out = append(out, classSpan{start, decl, name, nameEnd, len(code)})
				open, openParens = depth, parens
			}
			reset(false)
			i = nameEnd
		default:
			switch c {
			case '{':
				depth++
			case '}':
				depth--
				if depth == open && parens == openParens || depth < open {
					open = none
				}
			case '(':
				parens++
			case ')':
				parens--
			}
			reset(c == ';' || c == '{' || c == '}')
			i++
		}
	}
	return out
}

// declared is where the name stands that a class, interface or record
// declares, whose word ends at end, or -1 where the word declares none. In
// Java and C# record is also a name of variables: it declares one only
// before a name and what follows a record's.
func declared(code, word string, end int) (name, nameEnd int) {
	if word != "class" && word != "interface" && word != "record" {
		return -1, -1
	}
	next := func(i int) (int, int) {
		n := skipSpace(code, i)
		if n == i || n == len(code) || !isWord(code[n]) {
			return -1, -1
		}
		return n, wordEnd(code, n)
	}
	name, nameEnd = next(end)
	if name < 0 || word != "record" {
		return name, nameEnd
	}
	if w := code[name:nameEnd]; w == "class" || w == "struct" { // C#'s record struct Point(int X)
		if name, nameEnd = next(nameEnd); name < 0 {
			return -1, -1
		}
	}
	after := skipSpace(code, nameEnd)
	if after == len(code) || strings.IndexByte("(<{:;", code[after]) < 0 ||
		slices.Contains([]string{"is", "in", "as", "instanceof", "switch", "with"}, code[name:nameEnd]) {
		return -1, -1
	}
	return name, nameEnd
}

// annotationEnd is where the annotation or decorator that begins at i ends,
// past its type arguments and its arguments, whatever lines they run over.
func annotationEnd(code string, i int, closes []int) int {
	i++
	for i < len(code) && (isWord(code[i]) || code[i] == '.' || code[i] == ':') { // a qualified name, and Kotlin's @file:JvmName
		i++
	}
	if i < len(code) && code[i] == '[' && closes[i] > 0 { // Kotlin's @[A B]
		return closes[i] + 1
	}
	if i < len(code) && code[i] == '<' { // @ApiResponse<Order>({...})
		j, open := i, 0
		for ; j < len(code) && (isWord(code[j]) || strings.IndexByte("<>,.?|[] \t\r\n", code[j]) >= 0); j++ {
			if code[j] == '<' {
				open++
			} else if code[j] == '>' {
				if open--; open == 0 {
					i = j + 1
					break
				}
			}
		}
	}
	for {
		j := skipSpace(code, i)
		if j == len(code) || code[j] != '(' || closes[j] < 0 {
			return i
		}
		i = closes[j] + 1
	}
}

// brackets gives, for each ( and [ of code, where it closes, and -1 for one
// that does not and for every other byte.
func brackets(code string) []int {
	closes := make([]int, len(code))
	var round, square []int
	for i := range len(code) {
		closes[i] = -1
		stack := &round
		if code[i] == '[' || code[i] == ']' {
			stack = &square
		}
		switch code[i] {
		case '(', '[':
			*stack = append(*stack, i)
		case ')', ']':
			if n := len(*stack); n > 0 {
				closes[(*stack)[n-1]] = i
				*stack = (*stack)[:n-1]
			}
		}
	}
	return closes
}

// maskCode gives text twice, byte for byte as long: as code, with spaces
// for its comments and for what its strings and regular expressions hold,
// and bare, with spaces for its comments alone. Line ends stay. What opens
// and never closes is taken for neither.
func maskCode(text string) (code, bare string) {
	c, b := []byte(text), []byte(text)
	blank := func(s []byte, from, to int) {
		for i := from; i < to; i++ {
			if s[i] != '\n' {
				s[i] = ' '
			}
		}
	}
	unclosed := map[string]bool{} // what is not looked for again to the file's end
	until := func(from int, mark string) int {
		if unclosed[mark] {
			return -1
		}
		n := strings.Index(text[from:], mark)
		if n < 0 {
			unclosed[mark] = true
			return -1
		}
		return from + n
	}
	noRegexp := 0      // the end of a line that closes none, and is not read again
	last := byte('\n') // the last byte of code that is no space, or a line's end
	for i := 0; i < len(text); {
		rest, end := text[i:], -1
		switch {
		case strings.HasPrefix(rest, "//"):
			if end = i + strings.IndexByte(rest, '\n'); end < i {
				end = len(text)
			}
		case strings.HasPrefix(rest, "/*"):
			if end = until(i+2, "*/"); end >= 0 {
				end += 2
			}
		}
		if end >= 0 {
			blank(c, i, end)
			blank(b, i, end)
			i = end
			continue
		}
		open := 1 // how long the opening and closing marks are
		switch {
		case strings.HasPrefix(rest, `"""`): // a text block, or Kotlin's raw string
			if open, end = 3, until(i+3, `"""`); end >= 0 {
				for end+3 < len(text) && text[end+3] == '"' { // the last quotes close it
					end++
				}
			}
		case rest[0] == '"' && i > 0 && (text[i-1] == '@' || i > 1 && text[i-2:i] == "@$"): // C#'s verbatim string, "" for a quote
			end = until(i+1, `"`)
			for end >= 0 && end+1 < len(text) && text[end+1] == '"' {
				end = until(end+2, `"`)
			}
		case rest[0] == '"' || rest[0] == '\'':
			end = stringEnd(text, i+1, rest[0], false)
		case rest[0] == '`' && !unclosed["`"]:
			end = stringEnd(text, i+1, '`', true)
			unclosed["`"] = end < 0
		case rest[0] == '/' && i >= noRegexp && strings.IndexByte("\n(,=:[!&|?{};", last) >= 0: // no division: JavaScript's regular expression
			if end = regexpEnd(text, i+1); end < 0 {
				noRegexp = i + len(line(rest))
			}
		}
		if end >= 0 {
			blank(c, i+open, end)
			i = end + open
			last = '"'
			continue
		}
		if rest[0] == '\\' && len(rest) > 1 && rest[1] != '\n' {
			i++
		}
		if rest[0] == '\n' || !isSpace(rest[0]) {
			last = rest[0]
		}
		i++
	}
	return string(c), string(b)
}

// stringEnd is where the quote stands that closes a string whose text
// starts at i, or -1 where its line, or the file for one over lines, has none.
func stringEnd(text string, i int, quote byte, overLines bool) int {
	for ; i < len(text); i++ {
		switch {
		case text[i] == quote:
			return i
		case text[i] == '\n' && !overLines:
			return -1
		case text[i] == '\\' && i+1 < len(text) && text[i+1] != '\n':
			i++
		}
	}
	return -1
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

func isSpace(c byte) bool { return c == ' ' || c >= '\t' && c <= '\r' }

// isWord takes every letter outside ASCII for a name's.
func isWord(c byte) bool {
	return c == '_' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= 0x80
}

func wordEnd(s string, i int) int {
	for i < len(s) && isWord(s[i]) {
		i++
	}
	return i
}

func skipSpace(s string, i int) int {
	for i < len(s) && isSpace(s[i]) {
		i++
	}
	return i
}
