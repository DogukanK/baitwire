package scan

import (
	"cmp"
	"maps"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

var (
	// Spring: request mappings of a controller under its class's own
	// @RequestMapping, ${NAME} placeholders in application.properties and
	// application.yml and in @Value, System.getenv, and the project's name
	// from settings.gradle or pom.xml (not its parent's).
	reSpringMapping = regexp.MustCompile(`@(?:org\.springframework\.web\.bind\.annotation\.)?(?:Get|Post|Put|Patch|Delete|Request)Mapping\b(?:\(([^)]*)\))?`)
	reSpringKey     = regexp.MustCompile(`\b(?:value|path)\s*=\s*`)
	reSpringList    = regexp.MustCompile(`^\s*(?:[\[{](?:"[^"]*"|[^"\]}])*[\]}]|"[^"]*"(?:\s*,\s*"[^"]*")*)`) // {"/a", "/b"} in Java, ["/a", "/b"] or "/a", "/b" in Kotlin
	reQuoted        = regexp.MustCompile(`"([^"]*)"`)
	reJavaEnv       = regexp.MustCompile(`\bSystem\.getenv\(\s*"([A-Z_][A-Z0-9_]*)"|\$\{([A-Z_][A-Z0-9_]*)[:}]`)
	reSpringEnv     = regexp.MustCompile(`\$\{([A-Z_][A-Z0-9_]*)(?::([^}]*))?\}`)
	reURLScheme     = regexp.MustCompile(`^(jdbc:)?[a-z][a-z0-9+.-]*://`)
	reSpringConfig  = regexp.MustCompile(`^application(-[\w.-]+)?\.(properties|ya?ml)$`)
	reExposure      = regexp.MustCompile(`(?s)exposure.{0,80}?include[^\n]*(?:\n[ \t]*(?:-[^\n]*|#[^\n]*)?)*|MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE["']?\s*(?:[=:]|\n\s*value:)[^\n]*`) // as a property, a YAML line or list, or an environment variable in a Dockerfile, compose file or manifest
	reExposesEnv    = regexp.MustCompile(`\*|\benv\b`)
	reExposesMaps   = regexp.MustCompile(`\*|\bmappings\b`)
	reActuator      = regexp.MustCompile(`spring[-.]boot[-.](?:starter[-.])?actuator\b`) // a dependency, or its alias in a version catalog
	reSpringDoc     = regexp.MustCompile(`springdoc[-.]openapi|springfox`)               // they serve /v3/api-docs
	reParent        = regexp.MustCompile(`(?s)<parent>.*?</parent>`)
	rePomOthers     = regexp.MustCompile(`(?s)<dependencies>.*?</dependencies>|<dependencyManagement>.*?</dependencyManagement>|<build>.*?</build>|<profiles>.*?</profiles>`)
	reArtifact      = regexp.MustCompile(`<artifactId>\s*([^<\s]+)\s*</artifactId>`)
	reGroupID       = regexp.MustCompile(`<groupId>\s*([^<\s]+)\s*</groupId>`)
	reGradleName    = regexp.MustCompile(`rootProject\.name\s*=\s*["']([^"']+)["']`)
	reGradleGroup   = regexp.MustCompile(`(?m)^\s*group\s*=\s*["']([^"']+)["']`)
)

// springApp is what Spring's settings say across their files.
type springApp struct {
	contextPath     string         // server.servlet.context-path: every route is under it
	rank            int            // how much the file that gave it counts
	exposed, hidden bool           // whether any file exposes the actuator's env, and whether one names the exposure without it
	mapped, noMaps  bool           // the same of its mappings
	builds          []*buildFile   // the build files, for Spring Boot's version: see springboot.go
	routesIn        map[string]int // how many routes the controllers of each folder have
}

// springName names the project as settings.gradle or pom.xml does, and its
// owner by the group's second part, com.acme.billing: acme.
func (in *inspection) springName() {
	raw := rePomOthers.ReplaceAllString(in.read("pom.xml"), "") // the project's own ids, not its dependencies' or plugins'
	pom, parent := reParent.ReplaceAllString(raw, ""), first(reGroupID, reParent.FindString(raw))
	if strings.HasPrefix(parent, "org.springframework") {
		parent = "" // Spring Boot's own parent says nothing of the project
	}
	name := cmp.Or(first(reGradleName, in.read("settings.gradle")+in.read("settings.gradle.kts")), first(reArtifact, pom))
	if name == "" {
		return
	}
	in.Repo = name
	if g := strings.Split(cmp.Or(first(reGroupID, pom), first(reGradleGroup, in.read("build.gradle")+in.read("build.gradle.kts")), parent), "."); len(g) > 1 {
		in.Repo = g[1] + "/" + name
	}
}

// springConfig reads an application.properties or application.yml.
func (in *inspection) springConfig(path, text string) {
	suffix := reSpringConfig.FindStringSubmatch(filepath.Base(path))[1]
	real := deployed(suffix)
	for _, m := range reSpringEnv.FindAllStringSubmatch(text, -1) {
		// ${DB_HOST:localhost} gives an example the way an env file does; a
		// deployed profile's may be real, so only a URL's scheme, all value takes
		in.addVar(m[1], cmp.Or(unless(real, m[2]), reURLScheme.FindString(m[2])))
	}
	rank := 1 // the plain file sets it
	if real {
		rank = 2 // a deployed profile's file changes it
	} else if suffix != "" {
		rank = 0 // a local one does not count
	}
	if v := springSetting(text, "server.servlet.context-path"); strings.HasPrefix(v, "/") && rank > 0 && rank >= in.spring.rank {
		in.spring.contextPath, in.spring.rank = v, rank
	}
	in.springProps(path, strings.TrimPrefix(suffix, "-"), text)
	in.springExposure(path, text)
}

func (in *inspection) springBuild(path, text string) {
	in.springVersion(path, text)
	in.HasActuator = in.HasActuator || reActuator.MatchString(text)
	in.HasSpec = in.HasSpec || reSpringDoc.MatchString(text)
}

func (in *inspection) springExposure(_, text string) {
	for _, x := range reExposure.FindAllString(text, -1) {
		if reExposesEnv.MatchString(x) {
			in.spring.exposed = true
		} else {
			in.spring.hidden = true
		}
		if reExposesMaps.MatchString(x) {
			in.spring.mapped = true
		} else {
			in.spring.noMaps = true
		}
	}
}

func (in *inspection) javaSource(ext, text string) {
	if has(text, "System.getenv(", "${") {
		for _, m := range reJavaEnv.FindAllStringSubmatch(text, -1) {
			in.fromSource = append(in.fromSource, m[1]+m[2])
			if in.placeholder == nil {
				in.placeholder = map[string]bool{}
			}
			in.placeholder[m[1]+m[2]] = in.placeholder[m[1]+m[2]] || m[2] != ""
		}
	}
	for _, c := range classesWith(text, ext, "Mapping") {
		base := ""
		for _, m := range reSpringMapping.FindAllStringSubmatch(c.above, -1) {
			base = springPaths(m[1])[0] // the class's own @RequestMapping
		}
		for _, m := range reSpringMapping.FindAllStringSubmatch(c.body, -1) {
			for _, x := range springPaths(m[1]) {
				in.annotated = append(in.annotated, base+"/"+x)
			}
		}
	}
}

func (in *inspection) resolveSpring() {
	if in.spring.exposed { // management.endpoints.web.exposure.include names env or *: the app serves it
		in.annotated = append(in.annotated, "/actuator/env")
	}
	if in.spring.mapped {
		in.annotated = append(in.annotated, "/actuator/mappings")
	}
	in.ShowsEnv = in.HasActuator && in.spring.exposed
	in.HidesEnv = in.spring.hidden && !in.spring.exposed
	in.HidesMaps = in.spring.noMaps && !in.spring.mapped
	in.SpringBoot = in.spring.bootMajor()
	for _, r := range in.annotated {
		in.route(path.Clean("/" + in.spring.contextPath + "/" + r))
	}
	in.ContextPath = strings.TrimSuffix(in.spring.contextPath, "/")
}

// springPaths are the paths a mapping's arguments name, by position or as
// its value or path, one or many; none is the class's own path. Other
// arguments, such as produces = "application/json", are not paths.
func springPaths(args string) []string {
	if loc := reSpringKey.FindStringIndex(args); loc != nil {
		args = args[loc[1]:]
	}
	var out []string
	for _, m := range reQuoted.FindAllStringSubmatch(reSpringList.FindString(args), -1) {
		out = append(out, m[1])
	}
	if len(out) == 0 {
		out = []string{""}
	}
	return out
}

// springSetting reads one setting from application.properties or
// application.yml, written flat (server.servlet.context-path) or nested.
func springSetting(text, name string) string {
	for _, x := range springSettings(text) {
		if x[0] == name {
			return x[1]
		}
	}
	return ""
}

// springSettings are the settings of such a file that have a value, each by
// its full name.
func springSettings(text string) (out [][2]string) {
	type key struct {
		indent int
		name   string
	}
	var stack []key
	for _, line := range strings.Split(text, "\n") {
		t := strings.TrimSpace(line)
		if t == "" || t[0] == '#' || t[0] == '-' || t == "---" {
			continue
		}
		k, v, ok := strings.Cut(t, ":")
		if i := strings.IndexAny(t, "=:"); i >= 0 && t[i] == '=' {
			k, v, ok = t[:i], t[i+1:], true
		}
		if !ok {
			continue
		}
		indent := len(line) - len(strings.TrimLeft(line, " \t"))
		for len(stack) > 0 && stack[len(stack)-1].indent >= indent {
			stack = stack[:len(stack)-1]
		}
		full := strings.TrimSpace(k)
		for i := len(stack) - 1; i >= 0; i-- {
			full = stack[i].name + "." + full
		}
		v = strings.Trim(strings.TrimSpace(strings.SplitN(v, " #", 2)[0]), `"'`)
		if v != "" {
			out = append(out, [2]string{full, v})
		} else {
			stack = append(stack, key{indent, strings.TrimSpace(k)})
		}
	}
	return out
}

// springProp is a property of Spring's own files whose value holds a
// setting: spring.datasource.url of ${MYSQL_URL:jdbc:mysql://localhost/shop}.
type springProp struct {
	name    string // the setting
	key     string // the property
	value   string // what the file gives it
	profile string // whose file it is, or ""
	file    string
}

var (
	reSpringSplit = regexp.MustCompile(`(?m)^(?:---|#---|!---)[ \t]*\r?$`) // between the documents of one file
	reGlue        = regexp.MustCompile(`^(?:[^A-Za-z0-9{}$]|:\d{1,5}\b)*$`)
	reLiveProfile = regexp.MustCompile(`(?i)^(prod|production|prd|live)$`)
	// The profile of another place the app runs in, or of a run on a developer's machine: not live.
	reOtherPlace = regexp.MustCompile(`(?i)^(default|dev|develop|development|local|localhost|test|tests|testing|it|ci|e2e|int|integration|qa|uat|sit|stage|staging|stg|pre-?prod|sandbox|demo|example|sample|h2|hsqldb|derby)$`)
	reProfile    = regexp.MustCompile(`^[\w.-]+$`)
)

// springProps notes which properties of the file at path the settings go
// into, and for which profile.
func (in *inspection) springProps(path, profile, text string) {
	for _, doc := range reSpringSplit.Split(text, -1) {
		of, set := profile, springSettings(doc)
		for _, x := range set {
			if (x[0] == "spring.config.activate.on-profile" || x[0] == "spring.profiles") && reProfile.MatchString(x[1]) {
				of = x[1]
			}
		}
		if of != "" && !guard.HasTell(of) && !slices.Contains(in.profiles, of) {
			in.profiles = append(in.profiles, of)
		}
		for _, x := range set {
			for _, m := range reSpringEnv.FindAllStringSubmatch(x[1], -1) {
				in.props = append(in.props, springProp{m[1], x[0], x[1], of, path})
			}
		}
	}
}

// placeProfiles names the profiles the settings come from: MYSQL_URL is read
// by application-mysql.properties alone, so an app deployed with it runs with
// the profile mysql. The live one of a project's own comes first.
func (w *proposal) placeProfiles() {
	w.d.Profiles = []string{"prod"}
	if w.p.Stack != "java-spring" {
		return
	}
	active, set := w.p.activeProfiles(), ""
	for _, k := range slices.Sorted(maps.Keys(w.prof.given)) {
		if name, err := w.render(k); err == nil && name == "SPRING_PROFILES_ACTIVE" {
			set = w.prof.given[k]
		}
	}
	if set, err := w.render(set); set != "" && err == nil { // the operator's
		active = strings.FieldsFunc(set, func(r rune) bool { return r == ',' || r == ' ' })
	}
	if len(active) == 0 {
		return
	}
	w.d.Profiles = active
	if set == "" {
		w.prof.EnvDefaults["SPRING_PROFILES_ACTIVE"] = strings.Join(active, ",")
	}
	w.prof.ExtraEnv = slices.Insert(w.prof.ExtraEnv, 0, "SPRING_PROFILES_ACTIVE")
	files := []string{"application.properties"}
	if last := active[len(active)-1]; reProfile.MatchString(last) && !guard.HasTell(last) { // its name is in a trap's path
		files = slices.Insert(files, 0, "application-"+last+".properties")
	}
	w.d.BackupFile = files[w.d.File%len(files)]
}

// springProfiles are the active ones as the actuator's env lists them.
func (w *proposal) springProfiles() string {
	var out []string
	for _, x := range w.d.Profiles {
		out = append(out, quoted(x))
	}
	return "[" + strings.Join(out, ",") + "]"
}

// springProperties writes the settings as a properties file of the app holds
// them. A setting the app's own files read goes into the property that reads
// it, as mysql.url in a file would be read by nothing. One the code reads as
// ${NAME} keeps its name, and one it takes from the environment alone is not
// in the file.
func (w *proposal) springProperties() string {
	env, written := map[string]string{}, map[string]bool{"spring.application.name": true}
	for _, s := range w.d.Env {
		env[s.Name] = s.Value
	}
	var b strings.Builder
	write := func(key, value string) {
		if value == "" || written[key] || key == "spring.profiles.active" && w.d.BackupFile != "application.properties" { // Spring refuses it in a profile's own file
			return
		}
		written[key] = true
		b.WriteString(key + "=" + value + "\n")
	}
	// Of a property that more than one file sets, Spring takes the last active
	// profile's, then the plain file's, and of one file's documents the last.
	// One of another profile is better than none.
	rank := func(x springProp) int {
		if x.profile == "" {
			return 0
		}
		return cmp.Or(slices.Index(w.d.Profiles, x.profile)+1, -1)
	}
	wins := map[string]springProp{}
	for _, x := range w.p.props {
		if _, ok := env[x.name]; !ok || w.filled(x, env) == "" {
			continue
		}
		if best, ok := wins[x.key]; !ok || rank(x) > rank(best) || rank(x) == rank(best) && x.file == best.file && x.profile == best.profile {
			wins[x.key] = x
		}
	}
	for _, s := range w.d.Env {
		read := false
		for _, inUse := range []bool{true, false} {
			for _, x := range w.p.props {
				if x.name == s.Name && rank(x) >= 0 == inUse {
					read = true
					if best := wins[x.key]; best.profile == x.profile && best.value == x.value {
						write(x.key, w.filled(x, env))
					}
				}
			}
		}
		asIs, code := w.p.placeholder[s.Name]
		switch {
		case read, code && !asIs:
		case code:
			write(s.Name, s.Value)
		default:
			write(strings.ReplaceAll(strings.ToLower(s.Name), "_", "."), s.Value) // Spring's binding read backwards
		}
	}
	return b.String()
}

// filled is a property's value with the settings in it. Of what else the
// app's file says there it takes a URL's scheme alone, and a port: a host or
// a name may be real.
func (w *proposal) filled(x springProp, env map[string]string) string {
	if m := reSpringEnv.FindString(x.value); m == x.value {
		return env[x.name]
	}
	fake, all := "", true
	out := reSpringEnv.ReplaceAllStringFunc(x.value, func(p string) string {
		v := env[reSpringEnv.FindStringSubmatch(p)[1]]
		all = all && v != ""
		if reFakeOnly.MatchString(v) {
			fake = v
		}
		return v
	})
	if reGlue.MatchString(reSpringEnv.ReplaceAllString(x.value, "")) {
		if all {
			return out
		}
		return ""
	}
	name := strings.ToUpper(reNotName.ReplaceAllString(x.key, "_"))
	url := w.d.make.url(name, name, x.value)
	if reFakeIn.MatchString(url) {
		if fake == "" {
			return ""
		}
		url = reFakeIn.ReplaceAllLiteralString(url, fake)
	}
	return url
}

// activeProfiles are the profiles an app deployed with the settings scan found
// runs with, by the project's own files; none where these name none.
func (p *Project) activeProfiles() []string {
	if p.Stack != "java-spring" {
		return nil
	}
	var active []string
	for _, x := range p.profiles {
		if reLiveProfile.MatchString(x) && len(active) == 0 {
			active = append(active, x)
		}
	}
	engine := family((&proposal{p: p}).engine())
	for _, x := range p.props {
		read := slices.ContainsFunc(p.props, func(y springProp) bool {
			return y.name == x.name && (y.profile == "" || slices.Contains(active, y.profile))
		})
		if f := family(x.profile); !read && slices.Contains(p.profiles, x.profile) && !reLiveProfile.MatchString(x.profile) && !reOtherPlace.MatchString(x.profile) && (f == "" || f == engine) {
			active = append(active, x.profile)
		}
	}
	return active
}
