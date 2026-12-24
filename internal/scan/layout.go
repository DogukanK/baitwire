package scan

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

// A person makes a .env by filling in the example, so the fake one keeps the
// example's order, its blank lines and those of its comments that are plain
// words. The example is read, and nothing of it is copied but such words.

// place is where an example env file has a setting.
type place struct {
	block int  // the run of lines it is in, with no blank one between them
	part  int  // and what of that run stands under one comment
	first bool // it is the first there

	comment []string // the comment over the part as it may be served, none where it may not
	heading []string // and its first line alone, where that is a title
}

var (
	reCommentLine = regexp.MustCompile(`^[ \t]*(#+)[ \t]*(.*?)[ \t]*$`)
	reDrawnLine   = regexp.MustCompile(`^[-*#=_~]{3,}$`)      // a line drawn across
	reTitleEnd    = regexp.MustCompile(`[ \t]*[-*#=_~]{3,}$`) // and one drawn out after a title
	reUnfilled    = regexp.MustCompile(`(?i)\b(examples?|samples?|fake|dummy|placeholders?|templates?|test(ing|s)?|develop(ment|ers?)?|local(ly)?|copy)\b`)
	reTitleWord   = regexp.MustCompile(`(?i)^(a|and|the|for|of|app|application|general|common|core|server|web|http|port|url|urls|environment|config|configuration|settings?|options?|optional|variables?|` +
		`database|databases|db|sql|postgres|postgresql|mysql|mariadb|mongo|mongodb|redis|cache|caching|queues?|jobs?|workers?|sessions?|cookies?|mail|mailer|mailing|email|emails|smtp|` +
		`auth|authentication|authorization|oauth|jwt|security|secrets?|keys?|tokens?|api|apis|logs?|logging|monitoring|metrics|tracing|errors?|search|storage|files?|uploads?|media|` +
		`payments?|billing|notifications?|webhooks?|integrations?|services?|third|party|external|features?|flags?|limits?|rate|limiting|cors|proxy|admin|frontend|backend|client|production)$`)
	reOpenSSL = regexp.MustCompile(`openssl rand +-(hex|base64) +(\d+)`)
)

// opensslForms are the kinds of fake secret in the form such a command
// makes. A key of 44 characters, -base64 32, is not among them: tokens
// signed with one are not looked for.
var opensslForms = map[string]string{"hex 16": "hex", "hex 32": "hex64", "base64 24": "alnum32"}

// mostOver is how many lines of the comment over a setting may be served.
const mostOver = 20

// layOut keeps where an example env file has each setting it is the first to
// name, and what a comment over one says of its secret's form.
func (in *inspection) layOut(text string) {
	type line struct{ mark, text string }
	var over []line   // the comment above, up to the setting
	var said []string // and those lines of it that say a key's form, however long it is
	type part struct {
		names, said []string
		over        []line
	}
	parts := map[int]*part{}
	in.blocks++
	in.parts++
	blank := true
	for _, l := range strings.Split(envLines(text), "\n") {
		if strings.TrimSpace(l) == "" {
			if !blank {
				in.blocks++
				in.parts++
			}
			blank, over, said = true, nil, nil
			continue
		}
		if m := reEnvLine.FindStringSubmatch(l); m != nil && (m[1] == "" || m[2] == strings.ToUpper(m[2]) && (over == nil || !strings.Contains(strings.TrimSpace(m[3]), " "))) { // FILESYSTEM_DISK=s3. Set it so: a comment goes on
			if over != nil {
				in.parts++
			}
			p := parts[in.parts]
			if p == nil {
				p = &part{over: over, said: said}
				parts[in.parts] = p
			}
			if _, known := in.layout[m[2]]; !known {
				in.layout[m[2]] = place{block: in.blocks, part: in.parts, first: len(p.names) == 0}
			}
			p.names = append(p.names, m[2])
			blank, over, said = false, nil, nil
		} else if m := reCommentLine.FindStringSubmatch(l); m != nil {
			if len(over) < mostOver {
				over = append(over, line{m[1], m[2]})
			} else if len(over) == mostOver { // too long to be served whole
				over = append(over, line{m[1], "..."})
			}
			if reOpenSSL.MatchString(m[2]) || reAES256.MatchString(m[2]) {
				said = append(said, m[2])
			}
			blank = false
		}
	}
	public := in.published()
	for _, p := range parts {
		var texts, drawn []string
		for _, l := range p.over {
			t := l.text
			if reTitleEnd.MatchString(t) {
				t = strings.TrimLeft(reTitleEnd.ReplaceAllString(t, ""), "-*#=_~ \t")
			}
			switch {
			case t != "":
				texts, drawn = append(texts, t), append(drawn, "")
			case reDrawnLine.MatchString(l.text) && !strings.Contains(l.text, "="): // a = is never served
				drawn = append(drawn, l.mark+" "+l.text[:min(len(l.text), 100)])
			}
		}
		lines, next := slices.Clone(drawn), 0 // one for all the part's settings
		for i, d := range drawn {             // with the lines drawn across around it
			if d == "" {
				lines[i] = p.over[0].mark + " " + texts[next]
				next++
			}
		}
		var first []string
		if len(texts) > 0 {
			first = []string{p.over[0].mark + " " + texts[0]}
		}
		form := formSaid(strings.Join(p.said, "\n"))
		for _, n := range p.names {
			at := in.layout[n]
			if parts[at.part] != p {
				continue
			}
			// Asked for each name: the title may go with it alone.
			comment, heading := servedComment(texts, n, public)
			switch {
			case heading:
				at.heading = first
			case comment && len(texts) == 1:
				at.comment, at.heading = lines, lines
			case comment:
				at.comment = lines
			}
			in.layout[n] = at
			if form != "" && in.forms[n] == "" {
				in.forms[n] = form
			}
		}
	}
}

// servedComment tells whether a comment over some settings may be served
// whole, and if not, whether its first line may alone, as the section's
// title. What a private project's comment says may be its own: of one, only
// a title of common words, or of those in the name it stands over, is served.
func servedComment(texts []string, name string, public bool) (whole, title bool) {
	if len(texts) == 0 || slices.Contains(texts, "") || texts[0][0] >= 'a' && texts[0][0] <= 'z' { // the end of something longer
		return false, false
	}
	common := func(s string) bool {
		if len(s) > 60 || !reProse.MatchString(s) {
			return false
		}
		return !slices.ContainsFunc(strings.FieldsFunc(s, func(r rune) bool { return strings.ContainsRune(" ,.;!?'\"()-", r) }), func(w string) bool {
			return !reTitleWord.MatchString(w) && !slices.Contains(strings.Split(upperSnake(name), "_"), strings.ToUpper(w))
		})
	}
	fits := func(s string) bool {
		return !reUnfilled.MatchString(s) && !guard.HasTell(s) && (common(s) || public && servedProse(s))
	}
	if !slices.ContainsFunc(texts, func(s string) bool { return !fits(s) }) && (public || len(texts) == 1) {
		return true, false
	}
	// A line the next one goes on from is no title.
	ends := len(texts) == 1 || strings.ContainsAny(texts[0][len(texts[0])-1:], ".!?") || len(texts[0]) <= 60 && !(texts[1][0] >= 'a' && texts[1][0] <= 'z') && !strings.HasSuffix(texts[0], ",")
	return false, ends && fits(texts[0])
}

// formSaid is the kind of fake secret in the form a comment says a secret is
// made in, or "": by an openssl command, or as a key for AES-256, which its
// 32 characters are.
func formSaid(comment string) string {
	if m := reOpenSSL.FindStringSubmatch(comment); m != nil {
		return opensslForms[m[1]+" "+m[2]]
	}
	if reAES256.MatchString(comment) {
		return "alnum32"
	}
	return ""
}

var (
	reAES256    = regexp.MustCompile(`(?i)\baes[-_]?256|\bA256GCM\b`)
	reCipherKey = regexp.MustCompile(`(ENCRYPTION|ENCRYPT|CIPHER|CRYPTO|AES(_?256)?)_?KEY$`)
	// A setting as code reads it: process.env.X, os.environ["X"], ENV['X'].
	reNamedInCode = regexp.MustCompile(`(?:\benv\.|['"])([A-Z][A-Z0-9_]*)\b`)
	reVariable    = regexp.MustCompile(`\w+`)
	rePutIn       = regexp.MustCompile(`(\w+)(?:\s*,\s*\w+)?\s*(?::\s*[\w.]+\s*)?(?::|\|\||\?\?)?=[^=]*$`) // what stands before a value put in a variable
	reToAKey      = regexp.MustCompile(`(?i)key\w*(?:\s*,\s*\w+)?\s*(?::\s*[\w.]+\s*)?(?::|\|\||\?\?)?=[^=]*$`)
	reDeclares    = regexp.MustCompile(`\b(?:const|let|var|val|final)\s+$`)
	reMaybe       = regexp.MustCompile(`^(?:\}\s*)?(?:if|elif|elsif|else|unless|except|rescue|catch)\b`) // a line that what it opens hangs on
	reDecodedAs   = regexp.MustCompile(`,\s*['"](hex|base64)['"]`)
	reDecodes     = regexp.MustCompile(`(?:(fromhex|unhexlify|hex2bin|hex\.DecodeString)|b64decode|base64_decode|base64\.\w+Encoding\.DecodeString)\(`)
	reDerived     = regexp.MustCompile(`(?i)scrypt|pbkdf2|hkdf|createHash|hashlib|sha256\.|argon2`)
	reOfAKey      = regexp.MustCompile(`(?i)key`)
	reEndsAsKey   = regexp.MustCompile(`(?i)key\w*['"]?\]?(?:\(\))?!?(?:\s+as\s+\w+)?\)?\s*$`)
	reCipherCall  = regexp.MustCompile(`(?i:create(?:de)?cipher(?:iv)?|openssl_(?:en|de)crypt|aes\.new|aesgcm|aes\.newcipher|algorithms\.aes)\(`)
)

// before is what stands before a place in the text on its line, up to a length.
func before(text string, at int) string {
	s := text[max(at-120, 0):at]
	return s[strings.LastIndexAny(s, ";\n")+1:]
}

// inCall is what a call is given, up to a length, from after its parenthesis.
func inCall(s string) string {
	s = strings.TrimLeft(s, " \t\r\n")
	s = s[:min(len(s), 200)]
	open := 1
	for i := range len(s) {
		switch s[i] {
		case '(':
			open++
		case ')':
			open--
		case ';':
			open = 0
		}
		if open == 0 {
			return s[:i]
		}
	}
	return s
}

// mostHeld is how many settings one variable is followed for: key = A || B.
const mostHeld = 8

// heldIn tells which of the settings a variable may hold at a place in the
// text: those of the last assignment before it whose block, by its
// indentation, is not over there, and of the fallbacks to it. Where there is
// none, as in another method of a class, it is the one setting ever put in the
// variable, which is not sure: a parameter may have the same name.
func heldIn(text string, names map[string]bool) func(variable string, at int) (settings []string, sure bool) {
	type put struct {
		settings             []string // its own, and those of its fallbacks
		at, end, indent, out int      // out: the one before it, in a block that goes on for longer
		of                   int      // the assignment this is a fallback of, or itself
		declares, maybe      bool     // maybe: only where a condition holds
	}
	var puts []put
	in, only := map[string][]int{}, map[string]string{} // by the variable
	for _, m := range reNamedInCode.FindAllStringSubmatchIndex(text, -1) {
		n := text[m[2]:m[3]]
		if !names[n] {
			continue
		}
		line := before(text, m[0])
		x := rePutIn.FindStringSubmatchIndex(line)
		if x == nil {
			continue
		}
		v := line[x[2]:x[3]]
		if was, ok := only[v]; !ok {
			only[v] = n
		} else if was != n {
			only[v] = ""
		}
		in[v] = append(in[v], len(puts))
		puts = append(puts, put{settings: []string{n}, at: m[0], end: len(text) + 1, out: -1, of: len(puts),
			declares: reDeclares.MatchString(line[:x[2]]) || strings.Contains(line[x[3]:], ":="),
			maybe:    strings.Contains(line[x[3]:], "||=") || strings.Contains(line[x[3]:], "??=")})
	}
	type opener struct { // a line, and whether what it opens hangs on a condition
		indent int
		maybe  bool
	}
	var open []int // of puts, those whose block goes on
	var over []opener
	next, start := 0, 0
	for l := range strings.Lines(text) {
		if code := strings.TrimLeft(l, " \t"); strings.TrimSpace(code) != "" {
			indent := len(l) - len(code)
			for len(open) > 0 && puts[open[len(open)-1]].indent > indent {
				puts[open[len(open)-1]].end = start
				open = open[:len(open)-1]
			}
			for len(over) > 0 && over[len(over)-1].indent >= indent {
				over = over[:len(over)-1]
			}
			line := opener{indent, reMaybe.MatchString(code[:min(len(code), 40)])}
			for ; next < len(puts) && puts[next].at < start+len(l); next++ {
				puts[next].indent = indent
				puts[next].maybe = puts[next].maybe || line.maybe || len(over) > 0 && over[len(over)-1].maybe
				open = append(open, next)
			}
			over = append(over, line)
		}
		start += len(l)
	}
	for _, of := range in {
		for i := 1; i < len(of); i++ {
			p, last := &puts[of[i]], of[i-1]
			out := last
			for out >= 0 && puts[out].end <= p.end {
				out = puts[out].out
			}
			p.out = out
			for last >= 0 && puts[last].end <= p.at {
				last = puts[last].out
			}
			if last < 0 || strings.ContainsAny(text[puts[last].at:p.at], ";\n") && (p.declares || !p.maybe) {
				continue
			}
			p.of = puts[last].of // key = A || B, or if (!key) key = B
			if to := &puts[p.of]; len(to.settings) < mostHeld && !slices.Contains(to.settings, p.settings[0]) {
				to.settings = append(to.settings, p.settings[0])
			}
		}
	}
	return func(variable string, at int) ([]string, bool) {
		of := in[variable]
		i, _ := slices.BinarySearchFunc(of, at, func(p, at int) int { return cmp.Compare(puts[p].at, at) })
		if i > 0 {
			for p := of[i-1]; p >= 0; p = puts[p].out {
				if puts[p].end > at {
					return puts[puts[p].of].settings, true
				}
			}
		}
		if n := only[variable]; n != "" {
			return []string{n}, false
		}
		return nil, false
	}
}

// ciphers notes how the code takes its key where it encrypts with AES-256: 32
// characters as they are, 64 of hex, or 32 bytes in base64. A key it derives
// from the setting may be any text. A file that reads the setting says it of
// that one; a helper that is given the key, of those no file does.
func (in *inspection) ciphers(text string) {
	if !has(text, "256") || !reAES256.MatchString(text) || reDerived.MatchString(text) {
		return
	}
	names := map[string]bool{}
	for _, m := range reNamedInCode.FindAllStringSubmatch(text, -1) {
		if reCipherKey.MatchString(m[1]) {
			names[m[1]] = true
		}
	}
	held := heldIn(text, names)
	// What a call with the setting itself in it says, one with a variable that
	// may be another's, and one with a key by another name.
	direct, likely, helper := map[string]string{}, map[string]string{}, ""
	says := func(at int, call, form string, isKey bool) {
		if form == "hex" {
			form = "hex64"
		}
		named := false
		for _, n := range reVariable.FindAllString(call, -1) {
			of, sure := held(n, at)
			if names[n] {
				of, sure = []string{n}, true
			}
			to := likely
			if sure {
				to = direct
			}
			for _, n := range of {
				if named = true; to[n] == "" {
					to[n] = form
				}
			}
		}
		if !named && isKey && helper == "" {
			helper = form
		}
	}
	for _, m := range reDecodedAs.FindAllStringSubmatchIndex(text, -1) { // Buffer.from(process.env.X, 'hex')
		arg := before(text, m[0])
		arg = arg[strings.LastIndexByte(arg, ',')+1:]
		plain, _, _ := strings.Cut(strings.ReplaceAll(arg, `"`, "'"), "'")
		arg = arg[strings.LastIndexByte(plain, '=')+1:] // and not the variable it is put in
		says(m[0], arg, text[m[2]:m[3]], reEndsAsKey.MatchString(arg))
	}
	for _, m := range reDecodes.FindAllStringSubmatchIndex(text, -1) { // bytes.fromhex(os.environ["X"])
		form := "base64"
		if m[2] >= 0 {
			form = "hex"
		}
		arg := inCall(text[m[1]:])
		line := before(text, m[0])
		says(m[1], arg, form, reOfAKey.MatchString(arg) || reToAKey.MatchString(line) || reCipherCall.MatchString(line)) // and not a payload
	}
	for _, at := range reCipherCall.FindAllStringIndex(text, -1) { // createCipheriv('aes-256-gcm', process.env.X, iv)
		says(at[1], inCall(text[at[1]:]), "alnum32", false)
	}
	for n := range names {
		sure := direct[n] != "" || likely[n] != "" || helper != ""
		if form := cmp.Or(direct[n], likely[n], helper, "alnum32"); in.cipherForms[n] == "" || sure && !in.cipherSure[n] {
			in.cipherForms[n], in.cipherSure[n] = form, sure
		}
	}
	in.cipherSaid = true
	if form := cmp.Or(helper, "alnum32"); len(names) == 0 && (helper != "" || reCipherCall.MatchString(text)) {
		if in.cipherKey == "" {
			in.cipherKey = form
		} else if in.cipherKey != form { // two helpers: which has whose key is not known
			in.cipherKey = "mixed"
		}
	}
}

// cipherForm is the kind of fake secret in the form the code takes a key in. A
// file that names AES-256 beside the setting and does no more says less of it
// than a helper that is given a key.
func (in *inspection) cipherForm(name string) string {
	form := in.cipherForms[name]
	switch {
	case in.cipherSure[name] || !in.cipherSaid || !reCipherKey.MatchString(upperSnake(name)):
		return form
	case in.cipherKey == "mixed":
		return ""
	}
	return cmp.Or(in.cipherKey, "alnum32")
}

// lay writes above each setting what the example has there: a blank line
// where a new run starts, and the comment. A setting no example lists goes
// with the others like it.
func (w *proposal) lay() {
	const others, export = -1, -2
	// The export's token and path stand together, at a place of the
	// deployment's own: always last, they would be a signature.
	env, pair := w.d.Env, []setting(nil)
	if i := slices.IndexFunc(env, func(s setting) bool { return s.Value == w.d.ExportURL }); i > 0 {
		pair = slices.Clone(env[i-1 : i+1])
		env = slices.Delete(env, i-1, i+1)
	}
	env = w.beside(env)
	block := func(s setting) int {
		if at, ok := w.layout[s.Name]; ok {
			return at.block
		}
		return others
	}
	spaced := map[int]bool{}
	for _, s := range env {
		if b := block(s); b != others {
			spaced[b] = true
		}
	}
	pairAt := -1
	if pair != nil { // a person puts them between two runs, not in one
		var ends []int
		for i := len(env); i > 0; i-- {
			if len(spaced) < 2 || i == len(env) || block(env[i-1]) != block(env[i]) {
				ends = append(ends, i)
			}
		}
		if pairAt = 0; len(ends) > 0 {
			pairAt = ends[w.d.Place%len(ends)]
		}
		env = slices.Insert(env, pairAt, pair...)
	}
	last, said := 0, map[int]bool{}
	for i, s := range env {
		b := block(s)
		if pairAt >= 0 && (i == pairAt || i == pairAt+1) {
			b = export
		}
		if i > 0 && b != last && len(spaced) > 1 {
			env[i].Above = "\n"
		}
		last = b
		if at, ok := w.layout[s.Name]; ok && b != export && !said[at.part] {
			said[at.part] = true
			lines := at.comment
			if !at.first || lines == nil { // what it was over is left out
				lines = at.heading
			}
			for _, l := range lines {
				env[i].Above += l + "\n"
			}
		}
	}
	w.d.Env = env
}

// beside puts a setting no example lists after those of its group that one
// does, and the rest of them by their groups.
func (w *proposal) beside(env []setting) []setting {
	names := make([]string, len(env))
	for i, s := range env {
		names[i] = s.Name
	}
	of := groupsOf(names)
	var out []setting
	var order []string
	others := map[string][]setting{}
	joined := map[string]place{}
	last := map[string]string{} // the last setting of each group an example lists
	for _, s := range env {
		if _, ok := w.layout[s.Name]; ok {
			last[of[s.Name]] = s.Name
			continue
		}
		if others[of[s.Name]] == nil {
			order = append(order, of[s.Name])
		}
		others[of[s.Name]] = append(others[of[s.Name]], s)
	}
	for _, s := range env {
		at, ok := w.layout[s.Name]
		if !ok {
			continue
		}
		out = append(out, s)
		if g := of[s.Name]; last[g] == s.Name {
			for _, o := range others[g] {
				out, joined[o.Name] = append(out, o), place{block: at.block, part: at.part}
			}
			others[g] = nil
		}
	}
	for _, g := range order {
		out = append(out, others[g]...)
	}
	maps.Copy(w.layout, joined)
	return out
}
