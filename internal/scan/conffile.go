package scan

import (
	"regexp"
	"slices"
	"strings"
)

// confLine is what one line of an INI or a YAML sample says, taken apart.
// It keeps no copy of the line: what is served is written anew from the
// parts, each checked by itself (see confWriter), so a line read wrongly
// can only be left out.
type confLine struct {
	kind       confKind
	section    string   // the INI section or the YAML keys above it, joined by dots; of an INI section's own line, its name
	key, value string   // of a setting, the value without its quotes; the key of a YAML section too
	quoted     bool     // the value was in quotes
	off        bool     // commented out
	indent     int      // YAML's
	list       bool     // YAML: a list or a block of text follows
	items      []string // the list's; none where it holds anything but plain items
	text       string   // of a comment
	mark       string   // that opens the comment
	ruler      string   // the one character a line drawn across is made of,
	width      int      // and how many of them
	boxed      bool     // a comment closed with a mark at the line's end too
}

type confKind int

const (
	confNone    confKind = iota // a blank line, or one that says nothing scan reads
	confComment                 // a comment that is no setting
	confSection                 // [database], or db: over an indented block
	confSetting
)

var (
	reINISection = regexp.MustCompile(`^\s*\[([^\[\]]+)\]\s*(?:[;#].*)?$`)
	reINISetting = regexp.MustCompile(`^\s*([A-Za-z][\w.-]*)[ \t]*=[ \t]*(.*)$`)
	reINIOff     = regexp.MustCompile(`^\s*[;#][ \t]?([\[A-Za-z].*)$`)
	reINITail    = regexp.MustCompile(`(?:^|\s+)[;#].*$`)
	reYAMLLine   = regexp.MustCompile(`^( *)([A-Za-z_][\w-]*):(?:[ \t]+(.*))?$`)
	reYAMLOff    = regexp.MustCompile(`^( *)#[ \t]?( *[A-Za-z_][\w-]*:(?:[ \t].*)?)$`)
	reYAMLTail   = regexp.MustCompile(`(?:^|\s+)#.*$`)
	reComment    = regexp.MustCompile(`^\s*([;#])[;#]?[ \t]*(.*?)[ \t]*$`)
	reBoxed      = regexp.MustCompile(`[ \t]+[;#]+$`)
	reRuler      = regexp.MustCompile(`^\s*(?:([;#])[ \t]*(-{5,}|={5,}|\*{5,})|(#{5,}|;{5,}))\s*$`)
)

// splitValue takes a value out of its quotes and off the comment after it.
func splitValue(s string, tail *regexp.Regexp) (value string, quoted bool) {
	if s != "" && strings.IndexByte("'\"`", s[0]) >= 0 {
		if end := strings.IndexByte(s[1:], s[0]); end >= 0 {
			return s[1 : end+1], true
		}
	}
	if at := tail.FindStringIndex(s); at != nil {
		s = s[:at[0]]
	}
	return strings.TrimRight(s, " \t"), false
}

// comment reads a comment's line into l.
func (l *confLine) comment(raw string) {
	l.kind = confComment
	if m := reRuler.FindStringSubmatch(raw); m != nil {
		l.mark, l.ruler, l.width = m[1], (m[2] + m[3])[:1], len(m[2]+m[3])
	} else if m := reComment.FindStringSubmatch(raw); m != nil {
		l.mark, l.text = m[1], reBoxed.ReplaceAllString(m[2], "")
		l.boxed = l.text != m[2]
	}
}

// readINI reads an INI file, commented-out settings among it.
func readINI(text string) []confLine {
	var out []confLine
	section, off := "", "" // off is the last section commented out, which has only settings commented out
	for raw := range strings.SplitSeq(strings.TrimRight(text, "\r\n"), "\n") {
		raw = strings.TrimRight(raw, "\r")
		l := confLine{section: section}
		setting := func(s string) bool {
			m := reINISetting.FindStringSubmatch(s)
			if m != nil {
				l.kind, l.key = confSetting, m[1]
				l.value, l.quoted = splitValue(m[2], reINITail)
			}
			return m != nil
		}
		if m := reINISection.FindStringSubmatch(raw); m != nil {
			section, off = strings.TrimSpace(m[1]), ""
			l.kind, l.section = confSection, section
		} else if setting(raw) {
		} else if m := reINIOff.FindStringSubmatch(raw); m != nil && !reRuler.MatchString(raw) {
			if s := reINISection.FindStringSubmatch(m[1]); s != nil {
				off = strings.TrimSpace(s[1])
				l.kind, l.section, l.off = confSection, off, true
			} else if setting(m[1]) {
				if l.off = true; off != "" {
					l.section = off
				}
			} else {
				l.comment(raw)
			}
		} else if strings.HasPrefix(strings.TrimSpace(raw), ";") || strings.HasPrefix(strings.TrimSpace(raw), "#") {
			l.comment(raw)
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
	block, plain := -1, false // the setting whose list or text the lines are in, and whether that is a list of plain items so far
	item := func(bare string) {
		v, isItem := strings.CutPrefix(bare, "- ")
		if plain = plain && isItem; !plain {
			out[block].items = nil
			return
		}
		v, _ = splitValue(strings.TrimSpace(v), reYAMLTail)
		out[block].items = append(out[block].items, v)
	}
	for raw := range strings.SplitSeq(strings.TrimRight(text, "\r\n"), "\n") {
		raw = strings.TrimRight(raw, "\r")
		bare := strings.TrimLeft(raw, " ")
		l := confLine{indent: len(raw) - len(bare)}
		if bare == "" || raw == "---" && len(open) == 0 {
			out = append(out, l)
			continue
		}
		if block >= 0 && (l.indent > out[block].indent || l.indent == out[block].indent && strings.HasPrefix(bare, "- ")) {
			if bare[0] != '#' || !plain { // in a block of text # is text
				item(bare)
			}
			continue
		}
		line := raw
		if m := reYAMLOff.FindStringSubmatch(raw); m != nil {
			line, l.off = m[1]+m[2], true
		} else if bare[0] == '#' {
			l.comment(raw)
			out = append(out, l)
			continue
		}
		m := reYAMLLine.FindStringSubmatch(line)
		if m == nil && strings.HasPrefix(bare, "- ") && len(open) > 0 { // a list under the key above, at its own indent or below
			for i := range slices.Backward(out) {
				if out[i].kind == confSection && !out[i].off {
					out[i].kind, out[i].list = confSetting, true
					block, plain = i, true
					break
				}
			}
			item(bare)
			continue
		}
		if m == nil {
			return nil, false
		}
		l.kind, l.indent, l.key, l.section = confSetting, len(m[1]), m[2], at(len(m[1]))
		l.value, l.quoted = splitValue(m[3], reYAMLTail)
		empty := l.value == "" && !l.quoted
		if empty {
			l.kind = confSection
		}
		if !l.off {
			block = -1
			open = slices.DeleteFunc(open, func(o level) bool { return o.indent >= l.indent })
			switch {
			case empty:
				open = append(open, level{l.indent, l.key})
			case !l.quoted && strings.IndexByte("|>", l.value[0]) >= 0:
				l.list, l.value = true, ""
				block, plain = len(out), false
			case !l.quoted && strings.IndexByte("&*!", l.value[0]) >= 0:
				return nil, false
			}
		}
		out = append(out, l)
	}
	return out, true
}
