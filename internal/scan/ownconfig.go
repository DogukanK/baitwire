package scan

import (
	"encoding/base64"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// An app may keep its secrets in a file of its own format, app.ini or
// config.yml, and never read a .env. Its repository then has a sample of
// that file, and the source names the file. scan reads the sample, never
// the file itself, and the traps hold a fake of it.

var (
	// app.example.ini, config.sample.yml; config.yml.sample; example.config.yaml.
	reSampleMid = regexp.MustCompile(`(?i)^([\w-]+(?:\.[\w-]+)*?)[._-](?:example|sample|template|dist)\.(ini|ya?ml)$`)
	reSampleEnd = regexp.MustCompile(`(?i)^([\w-]+(?:\.[\w-]+)*\.(?:ini|ya?ml))[._-](?:example|sample|template|dist)$`)
	reSampleTop = regexp.MustCompile(`(?i)^(?:example|sample)[._-]([\w-]+(?:\.[\w-]+)*\.(?:ini|ya?ml))$`)
	reNotConfig = regexp.MustCompile(`(?i)compose|^values\.|openapi|swagger`)
	reFileNamed = regexp.MustCompile("[\"'`/]([\\w-]+(?:\\.[\\w-]+)*\\.(?:ini|ya?ml))[\"'`]") // "conf/app.ini", 'config.yml'
	reNotName   = regexp.MustCompile(`[^A-Za-z0-9]+`)
	reNotEnv    = regexp.MustCompile(`[^A-Za-z0-9_]`)
	reShellIn   = regexp.MustCompile(`\$\{?[A-Za-z_]`)
	reShellVar  = regexp.MustCompile(`^\$\{?[A-Z_][A-Z0-9_]*\}?$`)
	// "GITEA__", where a Go app reads its config's settings from the environment as well.
	reGoEnvPrefix = regexp.MustCompile(`"([A-Z][A-Z0-9_]*[A-Z0-9])__"`)

	reOpenLicense = regexp.MustCompile(`GNU (?:AFFERO |LESSER )?GENERAL PUBLIC LICENSE|Permission is hereby granted, free of charge|Apache License\s+Version 2|Mozilla Public License|Redistribution and use in source and binary forms|Permission to use, copy, modify, and(?:/or)? distribute`)
	// What even a published sample may name of someone's own network, and a login in a URL.
	rePrivate = regexp.MustCompile(`(?i)\b[\w-]+\.(?:internal|local|lan|corp|intra|intranet|home)\b|\b(?:10|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}(?:\.\d{1,3})?\b|[\w.+-]+@[\w-]+\.\w|://[^/\s]*@|(?:password|pwd)=[^\s$]`)

	reGroupHost  = regexp.MustCompile(`(^|_)(HOST|HOSTNAME|SERVER|ADDR)$`)
	reGroupUser  = regexp.MustCompile(`(^|_)(USER|USERNAME|LOGIN)$`)
	reGroupName  = regexp.MustCompile(`(^|_)(DB|DBNAME|DATABASE|NAME)$`)
	reGroupType  = regexp.MustCompile(`(^|_)(TYPE|DRIVER|DIALECT|ENGINE|CLIENT|ADAPTER)$`)
	reOwnRootURL = regexp.MustCompile(`(^|_)(ROOT|PUBLISHED_SERVER|SITE|EXTERNAL|APP|PUBLIC|BASE)_URL$`)
	reOwnHost    = regexp.MustCompile(`^(?:SERVER_)?DOMAIN$`)
	reDevHost    = regexp.MustCompile(`(?i)^(?:localhost|127\.0\.0\.1|0\.0\.0\.0|\[?::1\]?)?(?::\d+)?$`)
	reSuperuser  = regexp.MustCompile(`(?i)^(?:|root|postgres|sa|admin|user|username|changeme|your.*)$`)
	reHomeDir    = regexp.MustCompile(`_(DATA|CONFIG|CACHE|LOG)_DIR$`)
	reNotSecretV = regexp.MustCompile(`_(FILE|URI|PATH)$`) // where the secret is, not the secret
)

// compactFrom is how many lines a sample may have and still be what a
// person copies whole and fills in. A longer one is a reference, of which a
// deployed file has a few settings and no comments.
const compactFrom = 400

// sampleFile is one sample found: its text, and the path of the file it is
// a sample of, below the app's folder.
type sampleFile struct{ from, at, text string }

// ownConfig is the app's own settings file as the sample shows it.
type ownConfig struct {
	from  string // the sample, relative to --dir
	at    string // the file it is a sample of: custom/conf/app.ini
	yaml  bool
	lines []confLine

	public bool // the project has an open-source licence, so the sample's words may be served
}

// sampleOf is the file a sample's name stands for, or "".
func sampleOf(name string) string {
	of := ""
	if m := reSampleMid.FindStringSubmatch(name); m != nil {
		of = m[1] + "." + m[2]
	} else if m := reSampleEnd.FindStringSubmatch(name); m != nil {
		of = m[1]
	} else if m := reSampleTop.FindStringSubmatch(name); m != nil {
		of = m[1]
	}
	if reNotConfig.MatchString(of) || guard.HasTell(of) {
		return ""
	}
	return of
}

// ownsConfig tells the stacks whose apps may choose a config format of
// their own. Spring, Rails and Laravel have theirs, which their profiles
// write.
func ownsConfig(stack string) bool {
	return !slices.Contains([]string{"java-spring", "ruby-rails", "php-laravel"}, stack)
}

// configSample keeps a sample the walk came by.
func (in *inspection) configSample(p, text string) {
	rel := in.rel(p)
	in.samples = append(in.samples, sampleFile{rel, path.Join(path.Dir(rel), sampleOf(path.Base(rel))), text})
}

// configTemplate keeps an INI file whose values are shell variables, as a
// container's start-up fills it in: which settings a deployment has. Any
// other may be the real one, and is not kept.
func (in *inspection) configTemplate(p, text string) {
	vars := 0
	for _, l := range readINI(text) {
		if l.kind == confSetting && !l.off && reShellVar.MatchString(l.value) {
			vars++
		}
	}
	if vars >= 3 {
		in.templates = append(in.templates, sampleFile{at: filepath.Base(p), text: text})
	}
}

// ownNames keeps the config files a source file names.
func (in *inspection) ownNames(text string) {
	if !has(text, ".ini", ".yml", ".yaml") {
		return
	}
	for _, m := range reFileNamed.FindAllStringSubmatch(text, -1) {
		in.named[m[1]] = true
	}
}

// aboveSamples reads the samples at the top of the repository --dir is a
// folder of, and in the folders between: an app in backend/ may have its
// config.sample.yml beside that folder. It reads nothing else there, and
// nothing at all outside a repository.
func (in *inspection) aboveSamples() {
	var dirs []string
	for dir, n := in.dir, 0; ; n++ {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			break
		}
		up := filepath.Dir(dir)
		if up == dir || n == 4 {
			return
		}
		dir = up
		dirs = append(dirs, dir)
	}
	for _, dir := range dirs {
		entries, _ := os.ReadDir(dir)
		for _, e := range entries {
			of := sampleOf(e.Name())
			info, err := e.Info()
			if of == "" || err != nil || !info.Mode().IsRegular() || info.Size() > maxSize {
				continue
			}
			if b, err := os.ReadFile(filepath.Join(dir, e.Name())); err == nil {
				rel, _ := filepath.Rel(in.dir, filepath.Join(dir, e.Name()))
				in.samples = append(in.samples, sampleFile{filepath.ToSlash(rel), of, string(b)})
			}
		}
	}
}

// published tells whether the project is under an open-source licence, so
// that what its sample says is public already.
func (in *inspection) published() bool {
	for dir, n := in.dir, 0; n < 5; n++ {
		for _, name := range []string{"LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "COPYING"} {
			f := filepath.Join(dir, name)
			if info, err := os.Lstat(f); err == nil && info.Mode().IsRegular() && info.Size() < maxSize {
				b, _ := os.ReadFile(f)
				return reOpenLicense.Match(b)
			}
		}
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return false
		}
		dir = filepath.Dir(dir)
	}
	return false
}

// resolveConfig picks the sample of the file the app reads: one the source
// names, with a secret in it.
func (in *inspection) resolveConfig() {
	if !ownsConfig(in.Stack) {
		return
	}
	in.aboveSamples()
	most := 0
	for _, s := range in.samples {
		if !in.named[path.Base(s.at)] || odd(s.at) {
			continue
		}
		c := &ownConfig{from: s.from, at: s.at, yaml: !strings.HasSuffix(strings.ToLower(s.at), ".ini")}
		if ok := true; !c.yaml {
			c.lines = readINI(s.text)
		} else if c.lines, ok = readYAML(s.text); !ok {
			continue
		}
		secrets := 0
		for _, l := range c.lines {
			if l.kind == confSetting && c.secret(l) {
				secrets++
			}
		}
		if secrets > most {
			most, in.own = secrets, c
		}
	}
	c := in.own
	if c == nil {
		return
	}
	in.Config, in.Sample = c.at, c.from
	settings, active := 0, 0
	for _, l := range c.lines {
		if l.kind == confSetting {
			settings++
			if !l.off {
				active++
			}
		}
	}
	if len(c.lines) > compactFrom || active*4 < settings {
		// Of two templates, as a root's image and a rootless one's, the one
		// that says more itself: $WORK_DIR/data is filled in when it starts.
		var tmpl []confLine
		most := 0
		for _, t := range in.templates {
			if t.at != path.Base(c.at) || c.yaml {
				continue
			}
			lines := slices.DeleteFunc(readINI(t.text), func(l confLine) bool { return !reShellVar.MatchString(l.value) && reShellIn.MatchString(l.value) })
			if len(lines) > most {
				most, tmpl = len(lines), lines
			}
		}
		c.compact(tmpl)
	} else {
		c.passwordOn()
	}
	c.keepPublic(in.published())
}

// odd tells a path that a URL writes another way, or that leads out of the
// app's folder.
func odd(p string) bool { return !fs.ValidPath(p) || strings.ContainsAny(p, " %?#{}[]\\") }

// name is a setting's name as an environment variable would have it: DB_PASS
// for db's pass.
func (c *ownConfig) name(l confLine) string {
	s := l.key
	if l.section != "" {
		s = l.section + "_" + s
	}
	return upperSnake(strings.Trim(reNotName.ReplaceAllString(s, "_"), "_"))
}

// secret tells whether a setting holds a secret by its name.
func (c *ownConfig) secret(l confLine) bool {
	n := c.name(l)
	return !reNotSecretV.MatchString(n) && !reCount.MatchString(n) && !reNoSecret.MatchString(n) && holds(n, l.value) && !reSwitch.MatchString(l.value)
}

// passwordOn takes the comment mark off the password of a section that
// names a host or a kind of database and has no password set.
func (c *ownConfig) passwordOn() {
	sect := map[string]bool{} // reaches a service
	done := map[string]bool{} // and has a password
	for _, l := range c.lines {
		if n := c.name(l); l.kind == confSetting && !l.off {
			sect[l.section] = sect[l.section] || service(n) != "" && (reGroupHost.MatchString(n) || reGroupType.MatchString(n))
			done[l.section] = done[l.section] || rePasswordName.MatchString(n)
		}
	}
	for i, l := range c.lines {
		if l.kind == confSetting && l.off && sect[l.section] && !done[l.section] && rePasswordName.MatchString(c.name(l)) {
			c.lines[i].off, c.lines[i].after, c.lines[i].raw = false, "", l.before
			done[l.section] = true
		}
	}
}

// compact makes of a reference what a deployed file has: the settings of
// the container's own template, if there is one, and those the reference
// itself sets, with no comments. A secret that signs tokens is one the app
// writes there itself when it is left empty.
func (c *ownConfig) compact(tmpl []confLine) {
	c.passwordOn()
	if c.yaml { // its order is its nesting, so what is set stays where it is
		c.lines = slices.DeleteFunc(c.lines, func(l confLine) bool { return l.off || l.kind == confComment })
		for i := range c.lines {
			c.lines[i].after = ""
			if l := &c.lines[i]; l.kind == confSetting && !l.list {
				l.set(l.value, true)
			}
		}
		return
	}
	key := func(l confLine) string { return l.section + "\x00" + l.key }
	sample, live := map[string]string{}, map[string]bool{}
	for _, l := range c.lines {
		if l.kind == confSetting {
			if _, ok := sample[key(l)]; !ok || !l.off {
				sample[key(l)] = l.value
			}
			live[l.section] = live[l.section] || !l.off
		}
	}
	var out []confLine
	have := map[string]bool{}
	add := func(l confLine) {
		if have[key(l)] {
			return
		}
		have[key(l)] = true
		l.off, l.after = false, ""
		last := -1
		for i, o := range out {
			if o.section == l.section {
				last = i
			}
		}
		if last < 0 && l.section != "" {
			out = append(out, confLine{kind: confSection, section: l.section, raw: "[" + l.section + "]"})
			last = len(out) - 1
		}
		out = slices.Insert(out, last+1, l)
	}
	for _, l := range tmpl {
		if l.kind != confSetting || l.off {
			continue
		}
		if reShellVar.MatchString(l.value) {
			v, ok := sample[key(l)]
			if l.value = v; v == "" && !c.secret(l) && !(ok && reOwnRootURL.MatchString(c.name(l))) && !reOwnHost.MatchString(c.name(l)) {
				continue
			}
		}
		add(l)
	}
	for _, l := range c.lines {
		if l.kind == confSetting && !l.list && (!l.off || live[l.section] && l.value == "" && strings.HasSuffix(c.name(l), "JWT_SECRET")) {
			add(l)
		}
	}
	c.lines = out
	for i := len(out) - 1; i > 0; i-- { // a blank line before each section
		if out[i].kind == confSection {
			c.lines = slices.Insert(c.lines, i, confLine{})
		}
	}
}

// keepPublic leaves out what a sample says that may name something of the
// operator's: a host in someone's own network always, and where the project
// has no open-source licence its comments too, and every value that is not
// one any deployment may have.
func (c *ownConfig) keepPublic(public bool) {
	c.lines = slices.DeleteFunc(c.lines, func(l confLine) bool {
		if has(l.raw, "[[", "{{", "<%") { // a template's own marks, which the plan's would be taken for
			return true
		}
		if l.kind == confSection {
			return false
		}
		if l.kind == confSetting && !l.off && !l.list {
			return false // its value is looked at when it is filled in
		}
		return !public && strings.TrimSpace(l.raw) != "" || rePrivate.MatchString(l.raw) || guard.HasTell(l.raw)
	})
	for i := range c.lines {
		if l := &c.lines[i]; !public || guard.HasTell(l.after) || rePrivate.MatchString(l.after) {
			l.after = ""
			if l.kind == confSection && c.yaml {
				l.raw, _, _ = strings.Cut(l.raw, " #")
			}
		}
		if l := &c.lines[i]; l.kind == confSetting && l.list && !public {
			l.list, l.value, l.quote = false, "", ""
		}
	}
	c.public = public
}

// ownSettings are the settings of an app's own config file as the .env
// beside it has them, and the file itself with its fake secrets.
type ownSettings struct {
	vars []Var
	text string
	db   bool // the file says where the database is
}

// environ is the variable a setting may come from instead of the file:
// GITEA__database__PASSWD, or without such a prefix the plain name.
func (c *ownConfig) environ(prefix string, l confLine) string {
	if prefix == "" {
		return c.name(l)
	}
	code := func(s string) string {
		return reNotEnv.ReplaceAllStringFunc(s, func(x string) string { return fmt.Sprintf("_0x%02X_", x) })
	}
	return prefix + "__" + code(l.section) + "__" + code(l.key)
}

// made are values an app writes in a form of its own, by the last words of
// the setting's name.
var made = []struct {
	app, name string
	value     func(name string, since int64) string
}{
	{"GITEA", "SECURITY_SECRET_KEY", func(n string, _ int64) string { return "{{hex64 " + n + "}}" }},
	{"GITEA", "JWT_SECRET", func(n string, _ int64) string { return "{{urlsafe43 " + n + "}}" }}, // 32 bytes, which it decodes when it starts
	{"GITEA", "SECURITY_INTERNAL_TOKEN", func(n string, since int64) string {
		return jwtHead + jwtPart(fmt.Sprintf(`{"nbf":%d}`, since)) + ".{{urlsafe43 " + n + "}}" // the signature is the fake secret
	}},
	{"", "INSTALL_LOCK", func(string, int64) string { return "true" }}, // false is an app nobody has set up yet
}

// ownConfig fills in the app's own config file, and gives the .env the
// settings of it that the app also reads from the environment.
func (w *proposal) ownConfig() error {
	site := ""
	u, err := siteOf(w.p)
	if err != nil {
		return err
	}
	domain := w.d.Mail
	if u != nil {
		site = u.Scheme + "://" + u.Host
		domain = strings.TrimPrefix(u.Hostname(), "www.")
	}
	for _, v := range w.p.Env {
		if pre := w.p.envPrefix; pre != "" && w.defaults[v.Name] == "" {
			if dir, ok := homeDirs(v.Name, pre); ok {
				w.defaults[v.Name] = dir
			} else if site != "" && strings.HasPrefix(v.Name, pre) && reOwnRootURL.MatchString(upperSnake(v.Name)) {
				w.defaults[v.Name] = site
			}
		}
	}
	c := w.p.own
	if c == nil {
		return nil
	}
	own := &ownSettings{}
	w.own = own
	repo := w.p.Repo
	for _, s := range []string{"-backend", "-server", "-api"} {
		repo = strings.TrimSuffix(repo, s)
	}
	prefix := ""
	if !c.yaml {
		prefix = strings.TrimSuffix(w.p.envPrefix, "__")
	}
	reaches := map[string]string{} // the service each section reaches, by its host
	for _, l := range c.lines {
		if n := c.name(l); l.kind == confSetting && !l.off && (reGroupHost.MatchString(n) || rePasswordName.MatchString(n)) && reaches[l.section] == "" {
			reaches[l.section] = service(n)
		}
	}
	since := w.d.Cloned // when the app was set up: before the older copy was made, which has the same secrets
	if t, err := time.Parse(http.TimeFormat, w.d.Retired); err == nil {
		since = t.Unix() - 1 - since%86400
	}
	lines := slices.Clone(c.lines)
	for i := range lines {
		l := &lines[i]
		if l.kind != confSetting || l.off || l.list {
			continue
		}
		name, env, to := c.name(*l), c.environ(prefix, *l), reaches[l.section]
		k := w.d.make.classify(name, l.value)
		value, keep, share := l.value, true, false
		shape := ""
		for _, m := range made {
			if strings.HasPrefix(prefix, m.app) && strings.HasSuffix(name, m.name) && shape == "" {
				shape = m.value(env, since)
			}
		}
		switch {
		case shape != "":
			value, share = shape, prefix != ""
		case c.secret(*l), k == address, k == provider:
			if k != password && k != secret && k != address && k != provider { // the profile's own default is of the .env's setting
				k = secret
				if rePasswordName.MatchString(name) {
					k = password
				}
			}
			value, share = w.d.make.render(k, env, l.value), true
		case reOwnRootURL.MatchString(name):
			if value, share = site, true; site == "" {
				keep = false
			}
		case reOwnHost.MatchString(name):
			if keep = u != nil; keep {
				value, share = u.Hostname(), true
			}
		case to != "" && reGroupHost.MatchString(name):
			share = true
			host := to
			if c.public && !reDevHost.MatchString(l.value) && !rePrivate.MatchString(l.value) && !strings.Contains(l.value, ".") {
				host, _, _ = strings.Cut(l.value, ":") // postgres, the name of a container
			}
			if _, port, ok := strings.Cut(l.value, ":"); ok && whole(port) {
				host += ":" + port
			}
			value = host
		case to != "" && reGroupUser.MatchString(name):
			if share = true; to == "smtp" {
				value = mailbox(name) + "@" + domain
			} else if !c.public || reSuperuser.MatchString(l.value) {
				value = strings.ReplaceAll(repo, "-", "_")
			}
		case to == "db" && reGroupName.MatchString(name):
			if share = true; !c.public || reSuperuser.MatchString(l.value) {
				value = strings.ReplaceAll(repo, "-", "_")
			}
		case to != "" && reGroupType.MatchString(name):
			share = true
			fallthrough
		case c.public:
			keep = !rePrivate.MatchString(l.value) && !guard.HasTell(l.value) && !looksDrawn(l.value)
		default: // no name of something real, as in the .env
			if value = ""; l.value != "" && k != plainValue {
				value = w.d.make.render(k, env, l.value)
			}
			keep = value != ""
		}
		if !keep {
			l.kind, l.raw = confOther, dropped
			continue
		}
		if value != l.value || l.raw == "" {
			if value != l.value { // what the comment beside it said was of the sample's value
				l.after = ""
			}
			l.set(value, c.yaml)
		} else if l.after == "" {
			l.set(value, c.yaml)
		}
		own.db = own.db || to == "db" && (reGroupHost.MatchString(name) || rePasswordName.MatchString(name))
		if share && prefix != "" && value != "" {
			own.vars = append(own.vars, Var{Name: env})
			w.defaults[env] = value
		}
	}
	own.text = joinLines(lines, c.yaml)
	w.serveConfig()
	return nil
}

// dropped marks a line that is not served.
const dropped = "\x00"

// joinLines writes the lines, less those left out, and the sections and the
// comments right above them that have nothing left under them.
func joinLines(lines []confLine, yaml bool) string {
	indent := func(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }
	for i := len(lines) - 1; i >= 0; i-- {
		if lines[i].kind != confSection {
			continue
		}
		full := false
		for _, l := range lines[i+1:] {
			if l.raw == dropped {
				continue
			}
			if l.kind == confSection && (!yaml || indent(l.raw) <= indent(lines[i].raw)) || yaml && l.kind == confSetting && indent(l.raw) <= indent(lines[i].raw) && !l.off {
				break
			}
			if full = l.kind == confSetting && !l.off || l.kind == confSection; full {
				break
			}
		}
		if !full {
			lines[i].raw = dropped
		}
	}
	for i, l := range lines { // a comment is of the setting under it
		for j := i - 1; l.raw == dropped && j >= 0 && lines[j].kind == confComment; j-- {
			lines[j].raw = dropped
		}
	}
	var b strings.Builder
	blank := true
	for _, l := range lines {
		if l.raw == dropped || blank && strings.TrimSpace(l.raw) == "" {
			continue
		}
		blank = strings.TrimSpace(l.raw) == ""
		b.WriteString(l.raw + "\n")
	}
	return strings.TrimRight(b.String(), "\n") + "\n"
}

// looksDrawn tells a value that may be a key whatever its setting is named:
// long, with letters and digits mixed, and no word of a path or a URL.
func looksDrawn(v string) bool {
	return len(v) >= 20 && !strings.ContainsAny(v, " /.:,") && strings.ContainsAny(v, "0123456789") && strings.ContainsFunc(v, func(r rune) bool { return r >= 'A' && r <= 'z' })
}

// homeDirs is where a Linux package keeps an app's data, its settings, its
// cache and its logs: JELLYFIN_DATA_DIR=/var/lib/jellyfin.
func homeDirs(name, prefix string) (string, bool) {
	if !strings.HasPrefix(name, prefix) || !reHomeDir.MatchString(name) {
		return "", false
	}
	app := strings.ToLower(strings.Trim(prefix, "_"))
	return map[string]string{"DATA": "/var/lib/", "CONFIG": "/etc/", "CACHE": "/var/cache/", "LOG": "/var/log/"}[first(reHomeDir, name)] + app, true
}

// serveConfig puts the file where an attacker who knows the app asks for
// it: at its own path, at the root, and as the copy an editor or a person
// leaves beside it. The backup folder has it in place of the stack's.
func (w *proposal) serveConfig() {
	at, base := "/"+w.p.own.at, path.Base(w.p.own.at)
	contentType, headers := "application/octet-stream", map[string]string{}
	kind := ".ini"
	if w.p.own.yaml {
		kind = ".yml"
	}
	for _, d := range w.prof.Decoys {
		if d.ID == "env-old" && !d.added {
			contentType = d.ContentType
			for k, v := range d.Headers {
				headers[k] = v
			}
		}
	}
	if w.p.Stack == "node-express" || w.p.Stack == "node-fastify" { // send names a type by the ending
		contentType = map[string]string{".ini": "text/plain", ".yml": "text/yaml"}[kind] + "; charset=[[.StaticCharset]]"
	}
	file := func(id, at, written string) trap {
		h := map[string]string{}
		for k, v := range headers {
			if h[k] = v; k == "Last-Modified" {
				h[k] = written
			}
		}
		return trap{Decoy: guard.Decoy{ID: id, Path: at, Headers: h, ContentType: contentType, Body: w.own.text}}
	}
	w.d.BackupFile = base
	for i, d := range w.prof.Decoys {
		if !d.added && d.Status == 0 && strings.HasSuffix(d.Path, "/[[$.BackupFile]]") {
			w.prof.Decoys[i].Body, w.prof.Decoys[i].ContentType = w.own.text, contentType
		}
	}
	traps := []trap{file("own-config", at, "[[.Modified]]")}
	if at != "/"+base {
		traps = append(traps, file("own-config-root", "/"+base, "[[.Modified]]"))
	}
	traps = append(traps, file("own-config-old", at+".bak", "[[.Retired]]"))
	for _, t := range traps {
		if !slices.ContainsFunc(w.prof.Decoys, func(d trap) bool { return d.Path == t.Path || d.ID == t.ID }) {
			w.prof.Decoys = append(w.prof.Decoys, t)
		}
	}
}

// thinEnv says what is missing where the fake .env holds next to nothing of
// the app's own, "" where it holds enough to be taken for the app's.
func (w *proposal) thinEnv(held map[string]kind, added map[string]bool) string {
	var names []string
	secrets := 0
	for _, s := range w.d.Env {
		if added[s.Name] {
			continue
		}
		names = append(names, s.Name)
		if held[s.Name].holdsSecret() || strings.Contains(s.Value, "{{") {
			secrets++
		}
	}
	if w.own != nil || secrets > 0 && len(names) >= 3 {
		return ""
	}
	if len(names) == 0 {
		return "the fake .env holds none of the app's own settings"
	}
	found := ""
	if n := len(names); n > 0 {
		found = fmt.Sprintf("%d of the app's own settings (%s)", n, strings.Join(names[:min(n, 5)], ", "))
		if n > 5 {
			found = strings.TrimSuffix(found, ")") + ", ...)"
		}
	}
	switch {
	case secrets == 0:
		found += ", with no database, key or token among them"
	default:
		found += " and nothing more"
	}
	return "the fake .env holds " + found
}

// jwtHead is the header golang-jwt writes, and the dot after it.
var jwtHead = jwtPart(`{"alg":"HS256","typ":"JWT"}`) + "."

func jwtPart(s string) string { return base64.RawURLEncoding.EncodeToString([]byte(s)) }
