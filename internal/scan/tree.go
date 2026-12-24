package scan

import (
	"bytes"
	"cmp"
	"crypto/sha1"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

// treeFile is a file the project's repository likely tracks, as the fake
// .git/index lists it.
type treeFile struct {
	path string // from the project's folder, with slashes
	mode uint32 // git's: 0100644 or 0100755
	size uint32
}

const (
	maxIndexed = 600    // files the index lists: a plan has to fit a Kubernetes ConfigMap, 1 MiB
	maxWalked  = 50_000 // entries the walk for them looks at
	maxFolders = 6      // folders a file may be below, from the project's or a Java source root
	maxName    = 200
)

// The index is served to whoever asks, so it has the structure of the
// repository and is no map of it: no name of it may tell a route, a file the
// app serves that nothing links to, one its .gitignore names, or a secret.
var (
	// Folders no repository tracks, and those that some do: these count where
	// the project has a .gitignore and it does not name them.
	untrackedDirs = map[string]bool{".git": true, "node_modules": true, "venv": true, ".venv": true, "__pycache__": true, "site-packages": true, ".next": true, ".nuxt": true,
		".gradle": true, ".terraform": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true, ".turbo": true, ".idea": true, ".vs": true, ".bundle": true, ".svn": true, ".hg": true,
		".ssh": true, ".aws": true, ".kube": true, ".gnupg": true, ".claude": true, ".cursor": true}
	maybeDirs = map[string]bool{"dist": true, "build": true, "target": true, "bin": true, "obj": true, "vendor": true, "env": true, "coverage": true, "tmp": true, "log": true, "logs": true, ".cache": true, ".vscode": true}

	reSecretDir = regexp.MustCompile(`(?i)^\.?(?:[\w.-]*[_.-])?(?:secrets?|credentials?|creds?|passwords?|passwd|private|keys?|keystores?|certs?|certificates?|vaults?|ssl|tls|pki)(?:[_.-][\w.-]*)?$`)
	// Folders whose files are pages or routes by their names, and those the app
	// serves as they are. Only names every project may have are listed of them.
	reRouteDir  = regexp.MustCompile(`(?i)^(?:pages?|routes?|routers?|controllers?|handlers?|endpoints?|views?|templates?|screens?|apis?|requests?|docs?)$`)
	reServedDir = regexp.MustCompile(`(?i)^(?:public|static|staticfiles|wwwroot|www|htdocs|webroot|public_html|assets|media|uploads?|storage|downloads?|files|resources)$`)
	reTestsDir  = regexp.MustCompile(`(?i)^(?:tests?|specs?|playwright|features|.*[._-]tests?)$`)

	reRouteFile  = regexp.MustCompile(`(?i)^[\w.-]*[a-z0-9][_.-]?(?:controllers?|routers?|routes?|handlers?|endpoints?|views?|pages?|resources?|screens?)$`)
	commonRoute  = regexp.MustCompile(`(?i)^(?:_app|_document|_error|404|500|index|_layout|_viewstart|_viewimports|layout|base|error|application|application_controller|controller|web|api|console|channels|routes?|router|urls|views|__init__|mod|readme)$`)
	commonServed = regexp.MustCompile(`^(?:favicon\.ico|robots\.txt|index\.(?:php|html)|\.htaccess|web\.config|\.gitignore|\.gitkeep|\.keep)$`)
	commonApp    = regexp.MustCompile(`^(?:layout|page|loading|error|not-found|global-error|globals|providers|template)$`) // at the top of a Next.js app/
	// Words of a project's structure, which its routes may have too.
	reStructure = regexp.MustCompile(`(?i)^(?:app|src|lib|server|client|web|main|config|core|internal|cmd|pkg|backend|frontend|index|packages|modules|models|services|utils|common|shared|components|db|k8s|github|readme|license|package|dockerfile|makefile)$`)

	// The kinds of file listed: source, a build's or a tool's own. Not data, a
	// picture or a text, whose names say what is in them.
	reKind = regexp.MustCompile(`(?i)\.(?:[cm]?[jt]s|[jt]sx|vue|svelte|py|php|go|java|kts?|rb|cs|csproj|slnx?|props|targets|scala|groovy|rs|erb|s?css|less|json5?|ya?ml|toml|xml|gradle|properties|lock|mod|sum|md|rake|ru|gemspec|sh|cmd|bat|mk|sql|proto|graphql)$|` +
		`^(?:Dockerfile[\w.-]*|Makefile|Rakefile|Gemfile|Procfile|Vagrantfile|Jenkinsfile|Caddyfile|LICEN[CS]E(?:\.txt)?|NOTICE|artisan|gradlew|mvnw|VERSION|requirements[\w.-]*\.txt|runtime\.txt|go\.work)$|^\.(?:git|docker|prettier|eslint|npm)ignore$|^\.[\w-]+$|^\.\w+\.example$`)

	// What a repository should not hold, and its index here never names: keys,
	// credentials, an env file that is no example, databases and what a run or
	// an editor leaves.
	reEnvFile   = regexp.MustCompile(`(?i)^\.?(?:[\w-]+\.)?env(?:rc|[._-].*)?$|\.env$`)
	reUntracked = regexp.MustCompile(`(?i)\.(pem|key|p12|pfx|jks|keystore|ppk|kdbx|asc|gpg|ovpn|tfstate|tfvars|tfstate\.backup|sqlite3?|db|mdb|rdb|dump|bak|old|orig|save|log|pid|swp|swo|tmp|pyc|pyo|class|o|so|dll|exe|iml|suo|user)$|` +
		`^(id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|\.(netrc|pgpass|htpasswd|npmrc|pypirc|DS_Store)|Thumbs\.db|authorized_keys|known_hosts)$|~$|(^|[._-])(dump|backup)([._-]|$)|\.local\.`)
	reSecretFile = regexp.MustCompile(`(?i)^[\w.-]*(secret|credential|passw(or)?d|private|service[_-]?account)[\w.-]*\.(ya?ml|json|txt|toml|ini|cfg|conf|properties|csv|xml|sql|sh|md)$|^\.?(secret|credential|password)s?$`)
	reTokenWord  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])[a-z]*\d+[a-z]+\d[a-z0-9]*(?:[^a-z0-9]|$)`) // admin-9f3: a route kept unlisted by a word no one guesses
	rePlainName  = regexp.MustCompile(`^[\w /.,+@=~#%&!-]+$`)                                         // without [user], (group) and $id, which are a file router's, or what git writes escaped

	// A folder the source has served as it is: express.static('client'), http.Dir("./web").
	reServes   = regexp.MustCompile(`(?:\bstatic|\bserveStatic|\bhttp\.Dir|\bos\.DirFS|\.Static|\bStaticFiles|\bsend_from_directory)\([^\n;]{0,120}|\b(?:static_folder|STATIC_ROOT|MEDIA_ROOT|STATICFILES_DIRS|root)\s*[:=][^\n;]{0,120}`)
	reFolderIn = regexp.MustCompile("['\"`]([\\w./-]*\\w)/?['\"`]")
	reJavaRoot = regexp.MustCompile(`(?:^|/)src/main/(?:java|kotlin|scala)/`)
	reGitDir   = regexp.MustCompile(`^gitdir:\s*(\S.*?)\s*$`)
)

// servedFolders notes the folders a source file has served as they are.
func (in *inspection) servedFolders(text string) {
	if !has(text, "tatic", "http.Dir", "DirFS", "send_from_directory", "MEDIA_ROOT", "root") {
		return
	}
	for _, call := range reServes.FindAllString(text, -1) {
		for _, m := range reFolderIn.FindAllStringSubmatch(call, -1) {
			if in.served == nil {
				in.served = map[string]bool{}
			}
			in.served[path.Base(m[1])] = true
		}
	}
}

// readTree finds the files of the project that its repository likely tracks
// and that say nothing they should not. It opens the ignore files alone.
// Where one cannot be read it finds none, and the index is the stack's list.
func (in *inspection) readTree() {
	rules, top, ok := outerRules(in.dir)
	if !ok {
		return
	}
	routes := map[string]bool{}
	for _, r := range in.Routes {
		for _, seg := range strings.Split(r, "/") {
			if !strings.ContainsAny(seg, "{*") && !reStructure.MatchString(seg) {
				routes[bareWord(seg)] = true
			}
		}
	}
	routeWord := func(name string) bool {
		stem, _, _ := strings.Cut(strings.TrimPrefix(name, "."), ".")
		return stem != "" && routes[bareWord(stem)]
	}
	appRoots := map[string]bool{}
	if in.next.app != "" {
		appRoots[in.next.app] = true
	}
	seen, ignores := 0, len(rules) > 0
	filepath.WalkDir(in.dir, func(p string, d fs.DirEntry, err error) error {
		if seen++; seen > maxWalked {
			return fs.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, name := in.rel(p), d.Name()
		dir := path.Dir(rel)
		below := !d.IsDir() || rel != "."
		bare := below && dir != "." && (reRouteDir.MatchString(path.Base(dir)) || in.servedDir(path.Base(dir)) || appRoots[dir]) // nothing below but common names
		if d.IsDir() {
			if below && (bare || untrackedDirs[name] || maybeDirs[name] && !ignores || ignored(rules, top+rel, true) || guard.HasTell(name) || reTokenWord.MatchString(name) ||
				reSecretDir.MatchString(name) || reTestDir.MatchString(name) || reTestsDir.MatchString(name) || reCsTests.MatchString(name) || routeWord(name) || folders(rel) >= maxFolders) {
				return filepath.SkipDir
			}
			base := top
			if below {
				if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil { // a submodule, or a clone put there
					return filepath.SkipDir
				}
				base = top + rel + "/"
			}
			text, ok := ignoreFile(filepath.Join(p, ".gitignore"))
			if !ok { // what it names is not known
				if !below {
					return fs.SkipAll
				}
				return filepath.SkipDir
			}
			if text != "" {
				ignores = true
				rules = append(rules, ignoreRules(base, text)...)
			}
			for _, ext := range []string{"js", "mjs", "cjs", "ts"} { // a Next.js app in a monorepo
				if _, err := os.Lstat(filepath.Join(p, "next.config."+ext)); err == nil {
					appRoots[path.Join(rel, "app")], appRoots[path.Join(rel, "src/app")] = true, true
				}
			}
			return nil
		}
		stem, _, _ := strings.Cut(name, ".")
		switch parent := path.Base(dir); {
		case !d.Type().IsRegular() || len(rel) > maxName || !rePlainName.MatchString(rel) || !trackable(name) || ignored(rules, top+rel, false):
			return nil
		case dir != "." && in.servedDir(parent):
			if !commonServed.MatchString(name) {
				return nil
			}
		case dir != "." && reRouteDir.MatchString(parent):
			if !commonRoute.MatchString(stem) || !reKind.MatchString(name) {
				return nil
			}
		case appRoots[dir]:
			if !commonApp.MatchString(stem) || !reKind.MatchString(name) {
				return nil
			}
		case !reKind.MatchString(name), reTestFile.MatchString(name), reRouteFile.MatchString(stem) && !commonRoute.MatchString(stem), routeWord(name),
			reRouteFile.MatchString(strings.TrimSuffix(name, path.Ext(name))) && !commonRoute.MatchString(stem): // users.controller.ts
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		f := treeFile{rel, 0o100644, uint32(min(info.Size(), 1<<31))}
		if info.Mode()&0o111 != 0 {
			f.mode = 0o100755
		}
		in.tree = append(in.tree, f)
		return nil
	})
}

// servedDir tells a folder the app serves as it is. Java's src/main/resources
// is none itself, but the folders of these names in it are.
func (in *inspection) servedDir(name string) bool {
	return name != "resources" && reServedDir.MatchString(name) || in.served[name] && !reStructure.MatchString(name)
}

// bareWord is a name without its case and what joins its words.
func bareWord(s string) string {
	return strings.ToLower(strings.NewReplacer("-", "", "_", "", ".", "").Replace(s))
}

// folders counts the folders of a path, a Java package's from its root.
func folders(rel string) int {
	if at := reJavaRoot.FindStringIndex(rel); at != nil {
		rel = rel[at[1]:]
	}
	return strings.Count(rel, "/")
}

// trackable tells whether a repository may track a file of this name, and
// the name says nothing it should not.
func trackable(name string) bool {
	return !(reEnvFile.MatchString(name) && !reExampleEnv.MatchString(name)) && !reUntracked.MatchString(name) && !reSecretFile.MatchString(name) &&
		!reTokenWord.MatchString(name) && !guard.HasTell(name)
}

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

// outerRules are what the work tree that dir is in ignores from above it:
// .git/info/exclude and the .gitignore of each folder on the way down. top is
// dir's path in the work tree with a slash after it, "" for the tree's own
// top or where there is none. ok is false where a file of them cannot be
// read, or the project is ignored itself.
func outerRules(dir string) (rules []ignoreRule, top string, ok bool) {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return nil, "", false
	}
	root := abs
	for {
		_, err := os.Lstat(filepath.Join(root, ".git"))
		if err == nil {
			break
		}
		if !errors.Is(err, fs.ErrNotExist) {
			return nil, "", false
		}
		up := filepath.Dir(root)
		if up == root {
			return nil, "", true // in no work tree
		}
		root = up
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

// indexed are the files the index lists, in its order: bytewise by path. Of a
// large tree it takes a part, drawn by the plan's commit: the top of the
// project whole, then some files of each folder, the shallow ones first.
func (w *proposal) indexed() []treeFile {
	files := slices.Clone(w.p.tree)
	if len(files) == 0 { // an app known by its address alone
		for _, n := range append([]string{".dockerignore", ".gitignore", "Dockerfile", "README.md"}, tracked[w.p.Stack]...) {
			sum := sha1.Sum([]byte(n + w.d.Commit))
			files = append(files, treeFile{n, 0o100644, 200 + uint32(sum[0])<<4})
		}
	}
	if len(files) > maxIndexed {
		type ranked struct {
			treeFile
			draw, dir [20]byte
			turn      int // which round of its folder's it is in
		}
		all := make([]ranked, len(files))
		for i, f := range files {
			all[i] = ranked{f, sha1.Sum([]byte(w.d.Commit + f.path)), sha1.Sum([]byte(w.d.Commit + path.Dir(f.path) + "/")), 0}
		}
		slices.SortFunc(all, func(a, b ranked) int { return bytes.Compare(a.draw[:], b.draw[:]) })
		held := map[string]int{}
		for i, f := range all {
			if dir := path.Dir(f.path); dir != "." {
				all[i].turn = held[dir] / (4 + int(f.dir[0])%16) // folders of one length each would be a tell
				held[dir]++
			}
		}
		slices.SortFunc(all, func(a, b ranked) int {
			return cmp.Or(a.turn-b.turn, strings.Count(a.path, "/")-strings.Count(b.path, "/"), bytes.Compare(a.dir[:], b.dir[:]), bytes.Compare(a.draw[:], b.draw[:]))
		})
		files = files[:0]
		for _, f := range all[:maxIndexed] {
			files = append(files, f.treeFile)
		}
	}
	slices.SortFunc(files, func(a, b treeFile) int { return strings.Compare(a.path, b.path) })
	return files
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
		case p[i] == '[' && strings.IndexByte(rest, ']') > 1:
			end := strings.IndexByte(rest, ']')
			class := strings.ReplaceAll(rest[1:end], `\`, `\\`)
			if class[0] == '!' {
				class = "^" + class[1:]
			}
			b.WriteString("[" + class + "]")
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

// ignored tells whether the last rule that names a path leaves it out.
func ignored(rules []ignoreRule, rel string, dir bool) bool {
	for _, r := range slices.Backward(rules) {
		if below, ok := strings.CutPrefix(rel, r.base); ok && (dir || !r.dirs) && r.re.MatchString(below) {
			return !r.keep
		}
	}
	return false
}
