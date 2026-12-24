package scan

import (
	"bytes"
	"cmp"
	"crypto/sha1"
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
	mode uint32 // git's: 0100644, 0100755 or, for a link, 0120000
	size uint32
}

const (
	maxIndexed = 600    // files the index lists: a plan has to fit a Kubernetes ConfigMap, 1 MiB
	maxWalked  = 50_000 // entries the walk for them looks at
	maxName    = 200
)

var (
	// Folders no repository tracks, and those that some do: these count where
	// the project has a .gitignore and it does not name them.
	untrackedDirs = map[string]bool{".git": true, "node_modules": true, "venv": true, ".venv": true, "__pycache__": true, "site-packages": true, ".next": true, ".nuxt": true,
		".gradle": true, ".terraform": true, ".tox": true, ".mypy_cache": true, ".pytest_cache": true, ".ruff_cache": true, ".turbo": true, ".idea": true, ".vs": true, ".bundle": true, ".svn": true, ".hg": true,
		".ssh": true, ".aws": true, ".kube": true, ".gnupg": true, ".claude": true, ".cursor": true}
	maybeDirs = map[string]bool{"dist": true, "build": true, "target": true, "bin": true, "obj": true, "vendor": true, "env": true, "coverage": true, "tmp": true, "log": true, "logs": true, ".cache": true, ".vscode": true}

	// What a repository should not hold, and its index here never names: keys,
	// credentials, an env file that is no example, databases and what a run or
	// an editor leaves.
	reEnvFile   = regexp.MustCompile(`(?i)^\.?(?:[\w-]+\.)?env(?:rc|[._-].*)?$|\.env$`)
	reUntracked = regexp.MustCompile(`(?i)\.(pem|key|p12|pfx|jks|keystore|ppk|kdbx|asc|gpg|ovpn|tfstate|tfvars|tfstate\.backup|sqlite3?|db|mdb|rdb|dump|bak|old|orig|save|log|pid|swp|swo|tmp|pyc|pyo|class|o|so|dll|exe|iml|suo|user)$|` +
		`^(id_(rsa|dsa|ecdsa|ed25519)(\.pub)?|\.(netrc|pgpass|htpasswd|npmrc|pypirc|DS_Store)|Thumbs\.db|authorized_keys|known_hosts)$|~$`)
	reSecretFile = regexp.MustCompile(`(?i)^[\w.-]*(secret|credential|passw(or)?d|private|service[_-]?account)[\w.-]*\.(ya?ml|json|txt|toml|ini|cfg|conf|properties|csv|xml)$|^\.?(secret|credential|password)s?$`)
	reTokenWord  = regexp.MustCompile(`(?i)(?:^|[^a-z0-9])[a-z]*\d+[a-z]+\d[a-z0-9]*(?:[^a-z0-9]|$)`) // admin-9f3: a route kept unlisted by a word no one guesses
	rePlainName  = regexp.MustCompile(`^[ !#-\[\]-~]+$`)                                              // printable, without a quote or a backslash, which git writes escaped
)

// readTree finds the files of the project its repository likely tracks. It
// opens the .gitignore files alone.
func (in *inspection) readTree() {
	var rules []ignoreRule
	seen, ignores := 0, false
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
		if d.IsDir() {
			if p != in.dir {
				if untrackedDirs[name] || maybeDirs[name] && !ignores || ignored(rules, rel, true) || guard.HasTell(name) || reTokenWord.MatchString(name) {
					return filepath.SkipDir
				}
				if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil { // a submodule, or a clone put there
					return filepath.SkipDir
				}
				if in.inNextRoutes(p) { // its name is a part of a URL: the index would be a map of the app's routes
					return filepath.SkipDir
				}
			}
			base := rel + "/"
			if rel == "." {
				base = ""
			}
			if b := readIn(in.dir, base+".gitignore"); b != nil {
				ignores = true
				rules = append(rules, ignoreRules(base, string(b))...)
			}
			return nil
		}
		if !trackable(name) || len(rel) > maxName || !rePlainName.MatchString(rel) || ignored(rules, rel, false) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		f := treeFile{rel, 0o100644, uint32(min(info.Size(), 1<<31))}
		switch {
		case info.Mode()&fs.ModeSymlink != 0:
			f.mode = 0o120000
		case !info.Mode().IsRegular():
			return nil
		case info.Mode()&0o111 != 0:
			f.mode = 0o100755
		}
		in.tree = append(in.tree, f)
		return nil
	})
}

// trackable tells whether a repository may track a file of this name, and
// the name says nothing it should not.
func trackable(name string) bool {
	return !(reEnvFile.MatchString(name) && !reExampleEnv.MatchString(name)) && !reUntracked.MatchString(name) && !reSecretFile.MatchString(name) &&
		!reTokenWord.MatchString(name) && !guard.HasTell(name)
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
