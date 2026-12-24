package scan

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

// The fake settings file is written from what the sample was read as, and
// not copied from it. Each piece of the sample's own, a name, a value or a
// comment, has a form it must have to be served, and is left out in any other.

var (
	reServedName = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_.-]{0,63}$`)
	reServedNum  = regexp.MustCompile(`^-?\d{1,12}(?:\.\d{1,4})?$`)
	reServedSpan = regexp.MustCompile(`^\d{1,9}(?:ms|[smhdw]|[kKMGT]B?)$`)                                                            // 30s, 200M
	reServedPath = regexp.MustCompile(`^(?:\.{1,2}/)?[A-Za-z][A-Za-z_-]{0,23}(?:/[A-Za-z][A-Za-z_-]{0,23}){0,5}/?(?:\.[a-z]{2,4})?$`) // ./data, https/cert.pem
	reCommonPath = regexp.MustCompile(`^(?:\.?/)?(?:data|logs?|uploads)/?$`)
	reAnyNumber  = regexp.MustCompile(`^[+-]?(\d+)(?:\.\d*)?[A-Za-z]*$`)
	reEngineName = regexp.MustCompile(`^[A-Za-z0-9_.]{1,40}(?:\+(?:asyncpg|psycopg2?|pymysql|mysqldb|aiomysql|aiosqlite|pyodbc))?$`)
	reProse      = regexp.MustCompile(`^[A-Za-z][A-Za-z ,.;!?'"()-]{0,118}$`)
	reHostLike   = regexp.MustCompile(`\w\.\w`)
	reSecretWord = regexp.MustCompile(`(?i)pass|pwd|secret|token|\bkeys?\b|credential|login|\bpin\b`)
	reMinted     = regexp.MustCompile(`\{\{\w+ \w+\}\}`)
)

// planMarks are those of scan's templates and of the plan, and a sample's own.
var planMarks = []string{"[[", "{{", "<%"}

// servedName tells whether a setting's or a section's name may be served: a
// plain name that is no host in someone's network, nor a line of a key.
func servedName(name string) bool {
	return reServedName.MatchString(name) && !rePrivate.MatchString(name) && !guard.HasTell(name) &&
		!slices.ContainsFunc(strings.FieldsFunc(name, func(r rune) bool { return strings.ContainsRune("_.-", r) }), drawn)
}

// drawn tells a word that may be of a key: long with a digit in it, or
// with its capitals strewn about.
func drawn(w string) bool {
	if len(w) >= 16 && strings.ContainsAny(w, "0123456789") {
		return true
	}
	short := 0
	for _, part := range strings.Split(upperSnake(w), "_") {
		if len(part) <= 2 {
			short++
		}
	}
	return len(w) >= 10 && short >= 3
}

// servedValue tells whether a value the sample gives a setting may be served
// as it is: a switch, a number, a span, a common word, a database's name or a
// path. Under a name for secrets only a switch or a common word is.
func (c *ownConfig) servedValue(l confLine, v string) bool {
	if c.opensAs(l, v) || rePrivate.MatchString(v) || guard.HasTell(v) || has(v, planMarks...) {
		return false
	}
	if c.manySecrets(l) {
		return reSwitch.MatchString(v) || reSafe.MatchString(v) && !strings.ContainsAny(v, "0123456789")
	}
	return reSwitch.MatchString(v) || reServedNum.MatchString(v) || reServedSpan.MatchString(v) || reSafe.MatchString(v) || servedEngine(v) || c.servedPath(v)
}

// opensAs tells a number that may open something or name an account, as
// opens does, whatever sign, fraction or unit it is written with. One of more
// than five digits is served only under a name that says it is a number.
func (c *ownConfig) opensAs(l confLine, v string) bool {
	m := reAnyNumber.FindStringSubmatch(v)
	if m == nil {
		return false
	}
	name := c.name(l)
	return opens(name, m[1]) || len(m[1]) > 5 && !reNumber.MatchString(name)
}

// servedEngine tells a value that is a database's name and no more, as
// postgresql+asyncpg: no URL that starts with one.
func servedEngine(v string) bool {
	return reEngineName.MatchString(v) && family(v) != ""
}

// servedPath tells whether a path may be served: one any app may have, and
// where the project is public a plain relative one of the sample's. A path
// of a private sample may name a customer or a host's layout.
func (c *ownConfig) servedPath(v string) bool {
	if !strings.Contains(v, "/") {
		return false
	}
	return reCommonPath.MatchString(v) || v == "/var/lib/"+c.app ||
		c.public && reServedPath.MatchString(v) && !slices.ContainsFunc(strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune("/._-", r) }), drawn)
}

// servedProse tells whether a comment's line is plain words.
func servedProse(s string) bool {
	return s == "" || reProse.MatchString(s) && !reHostLike.MatchString(s) && !reSecretWord.MatchString(s) && !rePrivate.MatchString(s) && !guard.HasTell(s) &&
		!slices.ContainsFunc(strings.Fields(s), func(w string) bool { return len(w) > 16 || drawn(strings.Trim(w, ",.;!?'\"()-")) })
}

// named tells whether a line's own name and those of the sections it is in
// may all be served.
func (c *ownConfig) named(l confLine) bool {
	parts := []string{l.section}
	if c.yaml {
		parts = append(strings.Split(l.section, "."), l.key)
	} else if l.kind == confSetting {
		parts = append(parts, l.key)
	}
	for i, p := range parts {
		if p == "" && i == 0 { // above the first section
			continue
		}
		if !servedName(p) {
			return false
		}
	}
	return true
}

// path is what the settings in a section have for theirs.
func (c *ownConfig) path(l confLine) string {
	if c.yaml && l.section != "" {
		return l.section + "." + l.key
	} else if c.yaml {
		return l.key
	}
	return l.section
}

// write gives the file: each setting with the value that value has for it,
// where it has one, the sections that have any, and of the comments right
// above those the ones that are plain words.
func (c *ownConfig) write(value func(l confLine) (string, bool)) string {
	pieces := make([]string, len(c.lines)) // "" for what is left out
	for i, l := range c.lines {
		if l.kind != confSetting || l.off || !c.named(l) {
			continue
		}
		pad := strings.Repeat(" ", l.indent)
		if l.list {
			fits := func(v string) bool { return c.servedValue(l, v) }
			if len(l.items) > 0 && !c.manySecrets(l) && !slices.ContainsFunc(l.items, func(v string) bool { return !fits(v) }) {
				pieces[i] = pad + l.key + ":\n" + pad + "  - " + strings.Join(l.items, "\n"+pad+"  - ")
			}
			continue
		}
		v, ok := value(l)
		switch {
		case !ok:
		case !c.yaml:
			pieces[i] = strings.TrimRight(l.key+" = "+v, " ")
		case v == "" || strings.ContainsAny(v, `:#{}[],&*!|>'"%@`+"`"):
			pieces[i] = pad + l.key + ": '" + strings.ReplaceAll(v, "'", "''") + "'"
		default:
			pieces[i] = pad + l.key + ": " + v
		}
	}
	for i, l := range c.lines {
		if l.kind != confSection || l.off || !c.named(l) {
			continue
		}
		in := c.path(l)
		for j, x := range c.lines {
			if pieces[j] != "" && x.kind == confSetting && (x.section == in || c.yaml && strings.HasPrefix(x.section, in+".")) {
				if pieces[i] = "[" + in + "]"; c.yaml {
					pieces[i] = strings.Repeat(" ", l.indent) + l.key + ":"
				}
				break
			}
		}
	}
	if c.public && !c.brief {
		c.comments(pieces)
	}
	var b strings.Builder
	blank := true
	for i, l := range c.lines {
		p := pieces[i]
		if has(reMinted.ReplaceAllString(p, ""), planMarks...) { // whatever let it through
			p = ""
		}
		if p != "" {
			b.WriteString(p + "\n")
			blank = false
		} else if l.kind == confNone && !blank {
			b.WriteString("\n")
			blank = true
		}
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// comments fills in the pieces of the comments that may be served: those
// that stand over a line that is, neither it nor the one before about
// secrets, and whose every line is plain words. A line drawn across is kept
// around a title.
func (c *ownConfig) comments(pieces []string) {
	secret := func(l confLine) bool { return l.kind == confSetting && c.secret(l) || c.manySecrets(l) }
	aside := func(l confLine) bool { return l.kind == confComment || l.off }
	before := -1 // the last section or setting passed
	for i := 0; i < len(c.lines); i++ {
		if !aside(c.lines[i]) {
			if c.lines[i].kind != confNone {
				before = i
			}
			continue
		}
		end := i
		for end < len(c.lines) && aside(c.lines[end]) {
			end++
		}
		next, over := end, true // what the comment is about, and that it is about no setting commented out
		for next < len(c.lines) && (aside(c.lines[next]) || c.lines[next].kind == confNone) {
			over = over && !c.lines[next].off
			next++
		}
		if over && next < len(c.lines) && pieces[next] != "" && !secret(c.lines[next]) && (before < 0 || !secret(c.lines[before])) {
			c.paragraphs(pieces, i, end, c.lines[next].indent)
		}
		i = end - 1
	}
}

// paragraphs fills in the comment from line i to end, in parts: a title
// between two lines drawn across, and what stands outside them.
func (c *ownConfig) paragraphs(pieces []string, i, end, indent int) {
	for i < end {
		from := i
		title := c.lines[i].ruler != ""
		if title {
			i++
		}
		text := i
		for i < end && c.lines[i].ruler == "" {
			i++
		}
		fits := i > text
		for _, l := range c.lines[text:i] {
			fits = fits && !l.off && l.kind == confComment && l.indent == indent && servedProse(l.text)
		}
		if title {
			if fits = fits && i < end && c.lines[from].indent == indent; i < end && fits {
				i++ // the line under it
			}
		}
		if !fits {
			continue
		}
		for j := from; j < i; j++ {
			l := c.lines[j]
			s := strings.Repeat(l.ruler, min(l.width, 100))
			if l.ruler == "" {
				if s = l.text; l.boxed && title {
					s = fmt.Sprintf("%-*s%s", max(min(c.lines[from].width, 100)-3, 0), s, l.mark)
				}
			}
			if l.mark != "" {
				s = l.mark + " " + s
			}
			pieces[j] = strings.Repeat(" ", l.indent) + strings.TrimRight(s, " ")
		}
	}
}

// manySecrets tells whether a line, or a section it is in, is named for
// secrets or for a key's text: tokens, api_keys, credentials.
func (c *ownConfig) manySecrets(l confLine) bool {
	for _, part := range append(strings.Split(l.section, "."), l.key) {
		n := upperSnake(strings.Trim(reNotName.ReplaceAllString(part, "_"), "_"))
		for _, n := range []string{n, strings.TrimSuffix(n, "S"), strings.TrimSuffix(n, "ES")} {
			if n != "" && !reNotSecretV.MatchString(n) && !reCount.MatchString(n) && !reNoSecret.MatchString(n) && (holds(n, "") || reKeyFile.MatchString(n)) {
				return true
			}
		}
	}
	return false
}
