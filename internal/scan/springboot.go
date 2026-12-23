package scan

import (
	"cmp"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

var (
	rePomComment    = regexp.MustCompile(`(?s)<!--.*?-->`)
	rePomBuildPart  = regexp.MustCompile(`(?s)<dependency>.*?</dependency>|<plugin>.*?</plugin>`)
	rePomVersion    = regexp.MustCompile(`<version>\s*([^<\s]+)\s*</version>`)
	rePomProperties = regexp.MustCompile(`(?s)<properties>.*?</properties>`)
	rePomProperty   = regexp.MustCompile(`<([\w.-]+)>\s*(\d[^<\s]*|\$\{[^}<\s]+\})\s*</`)
	rePomRelative   = regexp.MustCompile(`<relativePath>\s*([^<\s]+)\s*</relativePath>`)

	// A version in Gradle is written out, or named: $springBootVersion,
	// ${property("springBootVersion")}, libs.versions.spring.boot.get().
	gradleNamed     = `(?:["']?(?:\$\{)?(?:[\w.]*\.)?(?:\w*[pP]roperty\(|extra\[|get\()\s*)?["']?`
	reBootPlugin    = regexp.MustCompile(`org\.springframework\.boot["']\s*\)?\s*\.?version\s*\(?\s*` + gradleNamed + `([^\s"')\]]+)`)
	reBootCoords    = regexp.MustCompile(`org\.springframework\.boot:(?:([a-z][\w-]*):)?` + gradleNamed + `([$\w][^\s"'@:)\]]*)`)
	reBootCatalog   = regexp.MustCompile(`["']org\.springframework\.boot(?::([\w-]+))?["'][^}\n]*?\bversion(?:\.ref)?\s*=\s*(?:\{[^}\n]*?\b(?:strictly|require|prefer|ref)\s*=\s*)?["']([^"']+)["']`)
	reGradleVersion = regexp.MustCompile(`([A-Za-z][\w.-]*)(?:\s*:\s*String)?["']?\]?\s*[=,]\s*(?:\{\s*(?:strictly|require|prefer)\s*=\s*)?(?:["']?(\[?\d+\.[\w.-]+)|["'](\$\{?[\w.-]+\}?)["'])`)
	reIncludeBuild  = regexp.MustCompile(`\bincludeBuild\s*\(?\s*["']([^"']+)["']`)
	reBootMajor     = regexp.MustCompile(`^\[?(\d+)(?:\.|$)`)
)

// bootNames are what builds call Spring Boot's version, as versionName
// spells them: spring-boot.version, springBootVersion and a catalog's
// spring-boot. One set below a company's own parent is often all there is.
var bootNames = []string{"springbootversion", "springboot", "versionspringboot"}

// buildFile is what one build file says of Spring Boot's version.
type buildFile struct {
	path     string            // in the project, with slashes
	dir      string            // whose build it is: a catalog in gradle/ is that of the folder above
	parent   string            // the pom its parent is read from, as a path in the project; "" where it names none
	includes []string          // the folders of the builds a settings.gradle includes, where convention plugins are
	versions map[string]string // the names it gives versions, as versionName spells them
	strong   []string          // the parent, the BOM or the plugin: each a version, or a name of one
	weak     []string          // one dependency's own, which may be pinned apart from the rest
}

// rel is a path in the project, with slashes.
func (in *inspection) rel(p string) string {
	r, err := filepath.Rel(in.dir, p)
	if err != nil {
		return filepath.ToSlash(p)
	}
	return filepath.ToSlash(r)
}

// springVersion reads a build file, a version catalog, settings.gradle or
// gradle.properties for Spring Boot's version.
func (in *inspection) springVersion(file, text string) {
	b := &buildFile{path: in.rel(file), versions: map[string]string{}}
	b.dir = path.Dir(b.path)
	name := func(k, v string) {
		if k = versionName(k); b.versions[k] == "" {
			b.versions[k] = v
		}
	}
	if path.Base(b.path) == "pom.xml" {
		text = rePomComment.ReplaceAllString(text, "")
		parent := reParent.FindString(text)
		if first(reGroupID, parent) == "org.springframework.boot" {
			b.strong = append(b.strong, first(rePomVersion, parent))
		} else if parent != "" {
			if b.parent = path.Join(b.dir, cmp.Or(first(rePomRelative, parent), "..")); path.Ext(b.parent) != ".xml" {
				b.parent += "/pom.xml"
			}
			b.parent = path.Clean(b.parent)
		}
		for _, m := range rePomProperty.FindAllStringSubmatch(strings.Join(rePomProperties.FindAllString(text, -1), ""), -1) {
			name(m[1], m[2])
		}
		var plugin []string
		for _, x := range rePomBuildPart.FindAllString(text, -1) {
			v := first(rePomVersion, x)
			switch id := first(reArtifact, x); {
			case v == "" || first(reGroupID, x) != "org.springframework.boot":
			case id == "spring-boot-dependencies":
				b.strong = append(b.strong, v)
			case strings.HasPrefix(x, "<plugin>"):
				plugin = append(plugin, v)
			default:
				b.weak = append(b.weak, v)
			}
		}
		b.strong = append(b.strong, plugin...)
	} else {
		if text = ungradled(text, !strings.Contains(path.Base(b.path), ".gradle")); path.Base(b.dir) == "gradle" {
			b.dir = path.Dir(b.dir)
		}
		for _, m := range reIncludeBuild.FindAllStringSubmatch(text, -1) {
			b.includes = append(b.includes, path.Join(b.dir, m[1]))
		}
		for _, m := range reGradleVersion.FindAllStringSubmatch(text, -1) {
			name(m[1], m[2]+m[3])
		}
		for _, m := range reBootPlugin.FindAllStringSubmatch(text, -1) {
			b.strong = append(b.strong, m[1])
		}
		for _, m := range append(reBootCatalog.FindAllStringSubmatch(text, -1), reBootCoords.FindAllStringSubmatch(text, -1)...) {
			switch m[1] {
			case "", "spring-boot-dependencies", "spring-boot-gradle-plugin": // "" is the plugin's own id
				b.strong = append(b.strong, m[2])
			default:
				b.weak = append(b.weak, m[2])
			}
		}
	}
	for _, n := range bootNames {
		if b.versions[n] != "" {
			b.strong = append(b.strong, n)
		}
	}
	in.spring.builds = append(in.spring.builds, b)
}

// ungradled takes the comments out of a Gradle script, or with hash those of
// a catalog or a properties file. One inside quotes, as in "https://…" or
// "src/**", is none.
func ungradled(text string, hash bool) string {
	var out strings.Builder
	var quote byte
	for i := 0; i < len(text); i++ {
		c, rest := text[i], text[i:]
		switch {
		case quote != 0:
			if c == '\\' && i+1 < len(text) {
				out.WriteByte(c)
				i++
				c = text[i]
			} else if c == quote || c == '\n' {
				quote = 0
			}
		case hash && c == '#', !hash && strings.HasPrefix(rest, "//"):
			end := strings.IndexByte(rest, '\n')
			if end < 0 {
				return out.String()
			}
			i += end
			c = '\n'
		case !hash && strings.HasPrefix(rest, "/*"):
			end := strings.Index(rest[2:], "*/")
			if end < 0 {
				return out.String()
			}
			i += end + 3
			c = ' '
		case c == '"' || c == '\'':
			quote = c
		}
		out.WriteByte(c)
	}
	return out.String()
}

// versionName spells a version's name one way for all that write it:
// ${spring-boot.version}, $springBootVersion, rootProject.ext.boot and
// libs.versions.spring.boot.get(), which the catalog calls spring-boot.
func versionName(s string) string {
	s = strings.TrimSuffix(strings.Trim(s, "${}"), ".get(")
	for _, p := range []string{"rootProject.", "project.", "ext.", "libs.versions."} {
		s = strings.TrimPrefix(s, p)
	}
	return strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(s))
}

// above are the build files that speak for the one at i: itself, its folder's
// others, the poms its parents are read from, and those of every folder above,
// each with the builds that give its modules their convention plugins:
// Gradle's buildSrc, build-logic, and those it includes. A module beside it is
// none of them.
func above(builds []*buildFile, from *buildFile) []*buildFile {
	out := []*buildFile{from}
	add := func(b *buildFile) {
		if !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	for b := from; b != nil && b.parent != ""; { // up Maven's own chain
		i := slices.IndexFunc(builds, func(p *buildFile) bool { return p.path == b.parent })
		if i < 0 || slices.Contains(out, builds[i]) {
			break
		}
		b = builds[i]
		add(b)
	}
	for dir := from.dir; ; dir = path.Dir(dir) {
		plugins := []string{path.Join(dir, "buildSrc"), path.Join(dir, "build-logic")}
		for _, b := range builds {
			if b.dir == dir {
				add(b)
				plugins = append(plugins, b.includes...)
			}
		}
		for _, p := range plugins {
			for _, b := range builds {
				if b.dir == p || strings.HasPrefix(b.dir, p+"/") {
					add(b)
				}
			}
		}
		if dir == "." || dir == "/" {
			return out
		}
	}
}

// major is the major version that text is, or that the name in it has in
// one of the files, the first that gives it. A name may stand for another.
func major(files []*buildFile, text string) int {
	for range 4 {
		if n, _ := strconv.Atoi(first(reBootMajor, text)); n > 0 {
			return n
		}
		name := versionName(text)
		if text = ""; name == "" {
			return 0
		}
		for _, b := range files {
			if text = b.versions[name]; text != "" {
				break
			}
		}
	}
	return 0
}

// bootMajor is the major version of Spring Boot, or 0 where no build file
// says it, as below a company's own parent that is elsewhere. The app is the
// module with the most routes: its build and those above it speak first, then
// the others, the nearest to the top first. In each, one dependency's version
// counts only where nothing says the whole's.
func (s *springApp) bootMajor() int {
	builds := slices.Clone(s.builds)
	slices.SortStableFunc(builds, func(a, b *buildFile) int {
		return cmp.Or(cmp.Compare(depth(a.dir), depth(b.dir)), strings.Compare(a.dir, b.dir))
	})
	var app []*buildFile
	if b := s.app(builds); b != nil {
		app = above(builds, b)
	}
	says := func(files []*buildFile, of func(*buildFile) []string) int {
		for _, b := range files {
			for _, v := range of(b) {
				names := above(builds, b)
				if slices.Contains(app, b) { // the app's module may set its parent's property anew, as Maven has it
					names = append(slices.Clone(app), names...)
				}
				if n := major(names, v); n > 0 {
					return n
				}
			}
		}
		return 0
	}
	strong, weak := func(b *buildFile) []string { return b.strong }, func(b *buildFile) []string { return b.weak }
	return cmp.Or(says(app, strong), says(app, weak), says(builds, strong), says(builds, weak))
}

// app is the build of the module that has the most routes, or nil where no
// build has any.
func (s *springApp) app(builds []*buildFile) *buildFile {
	var best *buildFile
	routes := map[string]int{}
	for dir, n := range s.routesIn {
		for ; ; dir = path.Dir(dir) {
			if slices.ContainsFunc(builds, func(b *buildFile) bool { return b.dir == dir && b.module() }) {
				routes[dir] += n
				break
			}
			if dir == "." || dir == "/" {
				break
			}
		}
	}
	for _, b := range builds {
		if b.module() && routes[b.dir] > 0 && (best == nil || routes[b.dir] > routes[best.dir]) {
			best = b
		}
	}
	return best
}

// module tells whether the file builds a module, as a catalog or
// gradle.properties does not.
func (b *buildFile) module() bool {
	base := path.Base(b.path)
	return base == "pom.xml" || strings.HasPrefix(base, "build.gradle")
}

func depth(dir string) int {
	if dir == "." {
		return 0
	}
	return strings.Count(dir, "/") + 1
}
