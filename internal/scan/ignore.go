package scan

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"regexp/syntax"
	"slices"
	"strings"
	"unicode/utf8"
)

var reGitDir = regexp.MustCompile(`^gitdir:\s*(\S.*?)\s*$`)

// ignoreFile reads one ignore file. It is "" where there is none; ok is
// false where there is one that cannot be read.
func ignoreFile(name string) (text string, ok bool) {
	fi, err := os.Lstat(name)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return "", true
	case err != nil || !fi.Mode().IsRegular() || fi.Size() > maxSize:
		return "", false
	}
	b, err := os.ReadFile(name)
	return string(b), err == nil
}

// outerRules are what the repository dir is in ignores from above it:
// .git/info/exclude and the .gitignore of each folder on the way down. above
// are the folders over dir there, as foldersAbove gives them. top is dir's
// path in the repository with a slash after it, "" for its own top or where
// there is none. ok is false where a file of them cannot be read, or the
// project is ignored itself.
func outerRules(dir string, above []string) (rules []ignoreRule, top string, ok bool) {
	root, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", false
	}
	abs := root
	if len(above) > 0 {
		root = above[len(above)-1]
	} else if _, err := os.Lstat(filepath.Join(root, ".git")); errors.Is(err, fs.ErrNotExist) {
		return nil, "", true
	}
	git := filepath.Join(root, ".git")
	if fi, err := os.Stat(git); err != nil {
		return nil, "", false
	} else if !fi.IsDir() { // a linked work tree, or a submodule: the file names the folder
		text, ok := ignoreFile(git)
		m := reGitDir.FindStringSubmatch(strings.TrimSpace(text))
		if !ok || m == nil {
			return nil, "", false
		}
		if git = m[1]; !filepath.IsAbs(git) {
			git = filepath.Join(root, git)
		}
		if _, err := os.Stat(git); err != nil {
			return nil, "", false
		}
		common, ok := ignoreFile(filepath.Join(git, "commondir"))
		if !ok {
			return nil, "", false
		}
		if common = strings.TrimSpace(common); filepath.IsAbs(common) {
			git = common
		} else if common != "" {
			git = filepath.Join(git, common)
		}
	}
	text, ok := ignoreFile(filepath.Join(git, "info", "exclude"))
	if !ok {
		return nil, "", false
	}
	rules = ignoreRules("", text)
	rel, err := filepath.Rel(root, abs)
	if err != nil {
		return nil, "", false
	}
	if rel == "." {
		return rules, "", true
	}
	for _, seg := range strings.Split(filepath.ToSlash(rel), "/") {
		if text, ok = ignoreFile(filepath.Join(root, filepath.FromSlash(top), ".gitignore")); !ok {
			return nil, "", false
		}
		rules = append(rules, ignoreRules(top, text)...)
		if ignored(rules, top+seg, true) {
			return nil, "", false
		}
		top += seg + "/"
	}
	return rules, top, true
}

// ignoreRule is a line of a .gitignore, for what is in its folder.
type ignoreRule struct {
	base       string // the folder with a slash after it, "" for the project's own
	re         *regexp.Regexp
	keep, dirs bool // !pattern, and pattern/
}

func ignoreRules(base, text string) (rules []ignoreRule) {
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimRight(line, " \t\r")
		if line == "" || line[0] == '#' {
			continue
		}
		r := ignoreRule{base: base}
		line, r.keep = strings.CutPrefix(line, "!")
		line, r.dirs = strings.CutSuffix(line, "/")
		pre := `^(?:.*/)?` // a name alone is looked for in every folder below
		if strings.Contains(line, "/") {
			pre = "^"
		}
		re, err := regexp.Compile(pre + globbed(strings.TrimPrefix(line, "/")) + "$")
		if err == nil && line != "" {
			r.re = re
			rules = append(rules, r)
		}
	}
	return rules
}

// globbed writes a .gitignore's pattern as a regular expression.
func globbed(p string) string {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		end := -1
		if p[i] == '[' {
			if end = bracketEnd(p[i:]); end < 0 { // git takes such a pattern for none
				return matchesNone
			}
		}
		switch rest := p[i:]; {
		case strings.HasPrefix(rest, "**/"):
			b.WriteString(`(?:.*/)?`)
			i += 2
		case strings.HasPrefix(rest, "**"):
			b.WriteString(`.*`)
			i++
		case p[i] == '*':
			b.WriteString(`[^/]*`)
		case p[i] == '?':
			b.WriteString(`[^/]`)
		case end > 0:
			b.WriteString(bracket(rest[1:end]))
			i += end
		case p[i] == '\\' && len(rest) > 1:
			i++
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		default:
			b.WriteString(regexp.QuoteMeta(p[i : i+1]))
		}
	}
	return b.String()
}

// matchesNone is an expression no text matches.
const matchesNone = `[^\x00-\x{10FFFF}]`

// gitClasses are the named classes git knows. Go has [:ascii:] and [:word:] too.
var gitClasses = []string{"alnum", "alpha", "blank", "cntrl", "digit", "graph", "lower", "print", "punct", "space", "upper", "xdigit"}

// bracket writes what stands in a bracket expression as one that matches no
// slash, as git's never do: [[:punct:]] and [!a] would.
func bracket(in string) string {
	var c strings.Builder
	c.WriteByte('[')
	if in[0] == '!' || in[0] == '^' {
		c.WriteByte('^')
		in = in[1:]
	}
	next := func(i int) (char string, after int) { // the character at i as the expression has it, past a backslash
		if in[i] == '\\' && i+1 < len(in) {
			i++
		}
		r, n := utf8.DecodeRuneInString(in[i:])
		return fmt.Sprintf(`\x{%x}`, r), i + n
	}
	for i := 0; i < len(in); {
		if n := namedClass(in[i:]); n > 0 {
			if !slices.Contains(gitClasses, in[i+2:i+n-2]) {
				return matchesNone
			}
			c.WriteString(in[i : i+n])
			i += n
			continue
		}
		from, after := next(i)
		c.WriteString(from)
		if i = after; i+1 < len(in) && in[i] == '-' {
			to, after := next(i + 1)
			if _, err := syntax.Parse("["+from+"-"+to+"]", syntax.Perl); err == nil {
				c.WriteString("-" + to)
			} // of [z-a] git takes the z alone
			i = after
		}
	}
	c.WriteByte(']')
	re, err := syntax.Parse(c.String(), syntax.Perl)
	if err != nil {
		return matchesNone
	}
	var ranges []rune
	switch re.Op {
	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return `[^/]`
	case syntax.OpLiteral:
		ranges = []rune{re.Rune[0], re.Rune[0]}
	case syntax.OpCharClass:
		ranges = re.Rune
	}
	var b strings.Builder
	for i := 0; i < len(ranges); i += 2 {
		for _, r := range [][2]rune{{ranges[i], min(ranges[i+1], '/'-1)}, {max(ranges[i], '/'+1), ranges[i+1]}} {
			if r[0] <= r[1] {
				fmt.Fprintf(&b, `\x{%x}-\x{%x}`, r[0], r[1])
			}
		}
	}
	if b.Len() == 0 {
		return matchesNone
	}
	return "[" + b.String() + "]"
}

// namedClass is how long the class is that p starts with, as [:lower:], or 0.
func namedClass(p string) int {
	if !strings.HasPrefix(p, "[:") {
		return 0
	}
	rest := strings.TrimLeft(p[2:], "abcdefghijklmnopqrstuvwxyz")
	if !strings.HasPrefix(rest, ":]") {
		return 0
	}
	return len(p) - len(rest) + 2
}

// bracketEnd is where the ] stands that closes the bracket expression p
// starts with, past those of the classes in it, as [:lower:], or -1.
func bracketEnd(p string) int {
	first := 1 // a ] there is one of the characters
	if len(p) > 1 && (p[1] == '!' || p[1] == '^') {
		first = 2
	}
	for i := 1; i < len(p); i++ {
		if p[i] == ']' && i > first {
			return i
		}
		if n := namedClass(p[i:]); n > 0 {
			i += n - 1
		} else if p[i] == '\\' {
			i++
		}
	}
	return -1
}

// ignored tells whether the last rule that names a path leaves it out.
func ignored(rules []ignoreRule, rel string, dir bool) bool {
	for _, r := range slices.Backward(rules) {
		if below, ok := strings.CutPrefix(rel, r.base); ok && (dir || !r.dirs) && r.re.MatchString(below) {
			return !r.keep
		}
	}
	return false
}
