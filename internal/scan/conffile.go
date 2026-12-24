package scan

import (
	"regexp"
	"slices"
	"strings"
)

// confLine is one line of an INI file or of a YAML one: a setting, a
// section, or anything else, kept as it is written.
type confLine struct {
	kind       confKind
	raw        string // the line without its end
	section    string // the INI section or the YAML keys above it, joined by dots
	key, value string // of a setting; the value without its quotes
	before     string // what stands before the value: the indent, the key and its sign
	quote      string // the mark around the value, or ""
	after      string // what follows it: a comment on the same line
	off        bool   // commented out; before is as it would be were it not
	list       bool   // YAML: it is followed by a list or a block of text, which no reader here takes apart
}

type confKind int

const (
	confOther   confKind = iota // a blank line, or in YAML an item of a list
	confComment                 // a comment that is no setting
	confSection                 // [database], or db: over an indented block
	confSetting
)

var (
	reINISection = regexp.MustCompile(`^\s*\[([^\[\]]+)\]\s*(?:[;#].*)?$`)
	reINISetting = regexp.MustCompile(`^(\s*[A-Za-z][\w.-]*[ \t]*=[ \t]*)(.*)$`)
	reINIOff     = regexp.MustCompile(`^\s*[;#][ \t]?([\[A-Za-z].*)$`)
	reINITail    = regexp.MustCompile(`(?:^|\s+)[;#].*$`)
	reYAMLLine   = regexp.MustCompile(`^( *)([A-Za-z_][\w-]*):(?:([ \t]+)(.*))?$`)
	reYAMLOff    = regexp.MustCompile(`^( *)#[ \t]?( *[A-Za-z_][\w-]*:(?:[ \t].*)?)$`)
	reYAMLTail   = regexp.MustCompile(`(?:^|\s+)#.*$`)
)

// splitValue takes a value apart into its quotes, itself and the comment
// after it.
func splitValue(s string, tail *regexp.Regexp) (quote, value, after string) {
	if s != "" && strings.IndexByte("'\"`", s[0]) >= 0 {
		if end := strings.IndexByte(s[1:], s[0]); end >= 0 {
			return s[:1], s[1 : end+1], s[end+2:]
		}
	}
	if at := tail.FindStringIndex(s); at != nil {
		return "", s[:at[0]], s[at[0]:]
	}
	return "", strings.TrimRight(s, " \t"), ""
}

// readINI reads an INI file, commented-out settings among it.
func readINI(text string) []confLine {
	var out []confLine
	section := ""
	setting := func(l *confLine, s string) bool {
		m := reINISetting.FindStringSubmatch(s)
		if m == nil {
			return false
		}
		l.kind, l.before = confSetting, m[1]
		l.key = strings.TrimSpace(strings.TrimRight(strings.TrimSpace(m[1]), "="))
		l.quote, l.value, l.after = splitValue(m[2], reINITail)
		return true
	}
	for raw := range strings.SplitSeq(strings.TrimRight(text, "\r\n"), "\n") {
		raw = strings.TrimRight(raw, "\r")
		l := confLine{raw: raw, section: section}
		if m := reINISection.FindStringSubmatch(raw); m != nil {
			section = strings.TrimSpace(m[1])
			l.kind, l.section = confSection, section
		} else if m := reINIOff.FindStringSubmatch(raw); m != nil {
			// A section that is commented out has its settings under it.
			if s := reINISection.FindStringSubmatch(m[1]); s != nil {
				section = strings.TrimSpace(s[1])
				l.section, l.off = section, true
			}
			l.kind = confComment
			l.off = setting(&l, m[1]) || l.off
		} else if !setting(&l, raw) && strings.TrimSpace(raw) != "" {
			l.kind = confComment
		}
		out = append(out, l)
	}
	return out
}

// readYAML reads the YAML a person writes a config in: keys over indented
// keys, one value to a line. ok is false for a file that has more to it: an
// anchor, a tag, a tab for an indent, several documents.
func readYAML(text string) (out []confLine, ok bool) {
	type level struct {
		indent int
		key    string
	}
	var open []level
	at := func(indent int) string {
		var keys []string
		for _, l := range open {
			if l.indent < indent {
				keys = append(keys, l.key)
			}
		}
		return strings.Join(keys, ".")
	}
	block := -1 // the indent of the key whose block of text or list the lines are in
	for raw := range strings.SplitSeq(strings.TrimRight(text, "\r\n"), "\n") {
		raw = strings.TrimRight(raw, "\r")
		l, bare := confLine{raw: raw}, strings.TrimLeft(raw, " ")
		indent := len(raw) - len(bare)
		if block >= 0 && bare != "" && (indent > block || indent == block && strings.HasPrefix(bare, "- ")) {
			out = append(out, l)
			continue
		}
		off := reYAMLOff.FindStringSubmatch(raw)
		line := raw
		switch {
		case bare == "" || raw == "---" && len(open) == 0:
			out = append(out, l)
			continue
		case off != nil:
			line, l.off = off[1]+off[2], true
		case bare[0] == '#':
			l.kind = confComment
			out = append(out, l)
			continue
		}
		m := reYAMLLine.FindStringSubmatch(line)
		if m == nil && strings.HasPrefix(bare, "- ") && len(open) > 0 { // a list under the key above, at its own indent or below
			block = open[len(open)-1].indent
			for i := range slices.Backward(out) {
				if out[i].kind == confSection {
					out[i].kind, out[i].list = confSetting, true
					break
				}
			}
			out = append(out, l)
			continue
		}
		if m == nil {
			return nil, false
		}
		l.key, l.section = m[2], at(len(m[1]))
		l.before = m[1] + m[2] + ":" + m[3]
		l.quote, l.value, l.after = splitValue(m[4], reYAMLTail)
		l.kind = confSetting
		if l.off {
			if l.value == "" && l.quote == "" { // a commented-out block, which is not taken apart
				l.kind = confComment
			}
			out = append(out, l)
			continue
		}
		block = -1
		open = slices.DeleteFunc(open, func(o level) bool { return o.indent >= len(m[1]) })
		switch {
		case l.quote == "" && l.value == "":
			l.kind = confSection
			open = append(open, level{len(m[1]), l.key})
		case l.quote == "" && strings.IndexByte("|>", l.value[0]) >= 0:
			l.list, block = true, len(m[1])
		case l.quote == "" && strings.IndexByte("&*!", l.value[0]) >= 0:
			return nil, false
		}
		out = append(out, l)
	}
	return out, true
}

// set gives a setting another value, in the quotes it was written in, or in
// single ones where YAML needs them.
func (l *confLine) set(value string, yaml bool) {
	quote := l.quote
	if yaml && quote == "" && value != "" && (strings.ContainsAny(value, `:#{}[],&*!|>'"%@`+"`") || strings.TrimSpace(value) != value || whole(value) && !whole(l.value)) {
		quote = "'"
	}
	if value == "" || strings.HasSuffix(l.before, "=") && !strings.HasSuffix(l.before, " =") { // KEY= stays KEY=
	} else if !strings.HasSuffix(l.before, " ") && !strings.HasSuffix(l.before, "\t") {
		l.before += " "
	}
	l.value, l.quote, l.off = value, quote, false
	l.raw = strings.TrimRight(l.before+quote+value+quote+l.after, " ")
}
