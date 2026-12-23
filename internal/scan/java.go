package scan

import (
	"cmp"
	"path"
	"path/filepath"
	"regexp"
	"strings"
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
	reSpringNoPath  = regexp.MustCompile(`^\s*(?:$|\w+\s*=)`)                                                                                                         // a mapping's arguments that give no path
	reSpringPlain   = regexp.MustCompile(`^\s*(?:[\[{]\s*""(?:\s*,\s*"")*\s*,?\s*[\]}]|""(?:\s*,\s*"")*)\s*,?\s*(?:$|\w+\s*=)`)                                       // and those, with each string written "", whose paths are all strings
	reSpringRouter  = regexp.MustCompile(`\bRouterFunctions?\b|\bRouteLocator|\broute\(|\b(?:coR|r)outer\s*\{|@(?:Repository|Base)PathAware|@RepositoryRest|@Path\(`) // routes that are no mapping: functional ones, a gateway's, Data REST's, JAX-RS's
	reSpringServes  = regexp.MustCompile(`\bdata[-.]rest\b|starter[-.]jersey|cloud[-.](?:starter[-.])?gateway`)                                                       // in a build: what serves routes that no mapping names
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
	contextPath     string // server.servlet.context-path: every route is under it
	rank            int    // how much the file that gave it counts
	exposed, hidden bool   // whether any file exposes the actuator's env, and whether one names the exposure without it
	mapped, noMaps  bool   // the same of its mappings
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
	in.springExposure(path, text)
}

func (in *inspection) springBuild(_, text string) {
	in.HasActuator = in.HasActuator || reActuator.MatchString(text)
	in.HasSpec = in.HasSpec || reSpringDoc.MatchString(text)
	in.Unseen = in.Unseen || reSpringServes.MatchString(text)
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

func (in *inspection) javaSource(text string) {
	if has(text, "System.getenv(", "${") {
		for _, m := range reJavaEnv.FindAllStringSubmatch(text, -1) {
			in.fromSource = append(in.fromSource, m[1]+m[2])
		}
	}
	in.Unseen = in.Unseen || springUnseen(text)
	for _, c := range classesWith(text, "Mapping") {
		base := ""
		for _, m := range reSpringMapping.FindAllStringSubmatch(c.above, -1) {
			all := springPaths(m[1])
			base = all[0] // the class's own @RequestMapping
			in.Unseen = in.Unseen || len(all) > 1
		}
		methods := reSpringMapping.FindAllStringSubmatch(c.body, -1)
		in.Unseen = in.Unseen || base != "" && len(methods) == 0 // they are an interface's or another class's
		for _, m := range methods {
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
	in.HidesEnv = in.spring.hidden && !in.spring.exposed
	in.HidesMaps = in.spring.noMaps && !in.spring.mapped
	for _, r := range in.annotated {
		in.route(path.Clean("/" + in.spring.contextPath + "/" + r))
	}
	in.ContextPath = strings.TrimSuffix(in.spring.contextPath, "/")
}

// springUnseen says whether a source file has routes that scan does not
// read: a mapping whose path is a constant, an expression or a setting's, or
// routes made without one.
func springUnseen(text string) bool {
	if reSpringRouter.MatchString(text) {
		return true
	}
	for _, m := range reSpringMapping.FindAllStringSubmatch(text, -1) {
		args := m[1]
		if loc := reSpringKey.FindStringIndex(args); loc != nil {
			args = args[loc[1]:]
		} else if reSpringNoPath.MatchString(args) {
			continue
		}
		if strings.ContainsAny(args, "$#") || !reSpringPlain.MatchString(reQuoted.ReplaceAllString(args, `""`)) {
			return true
		}
	}
	return false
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
		if full == name && v != "" {
			return v
		}
		if v == "" {
			stack = append(stack, key{indent, strings.TrimSpace(k)})
		}
	}
	return ""
}
