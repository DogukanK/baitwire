package scan

import (
	"encoding/json"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// reRoleName is a part's name that says what it does in a project, and not
// which project it is: backend, web, api-v2. A database is not called so.
var reRoleName = regexp.MustCompile(`^(?:` + roles + `)(?:-(?:` + roles + `))*$`)

const roles = `apps?|web|website|webapp|www|site|apis?|rest|backend|frontend|fullstack|server|client|services?|gateway|admin|dashboard|portal|main|core|src|source|code|project|monorepo|repo|root|v\d+`

// reWorkspace is what a monorepo's root package adds to the project's name.
var reWorkspace = regexp.MustCompile(`-(?:monorepo|mono|workspaces?|root|repo)$`)

// foldersAbove are the folders over dir in the repository it is a part of, nearest
// first and the repository's top last; none where dir is the top, or in no
// repository. A home folder kept in git is no project.
func foldersAbove(dir string) []string {
	dir, err := filepath.Abs(dir)
	if err != nil {
		return nil
	}
	home, _ := os.UserHomeDir()
	top := func(d string) bool { _, err := os.Lstat(filepath.Join(d, ".git")); return err == nil }
	var out []string
	for !top(dir) {
		up := filepath.Dir(dir)
		if up == dir || up == home {
			return nil
		}
		dir = up
		out = append(out, dir)
	}
	return out
}

// nameAbove takes the repository's name for a part named for its role alone,
// or for the repository and its role, as wiki-backend in wiki: the traps'
// database, accounts and git remote are the project's.
func (in *inspection) nameAbove() {
	if len(in.above) == 0 {
		return
	}
	root := in.above[len(in.above)-1]
	up := &inspection{Project: &Project{Stack: in.Stack, bare: map[string]bool{}}, dir: root}
	up.name(filepath.Base(root))
	repo := reWorkspace.ReplaceAllString(up.Repo, "")
	if reRoleName.MatchString(repo) || !reRoleName.MatchString(strings.TrimPrefix(in.Repo, repo+"-")) {
		return
	}
	if in.Org == in.Repo {
		if in.Org = up.Org; up.Org == up.Repo {
			in.Org = repo
		}
	}
	in.Repo = repo
	if rel, err := filepath.Rel(root, in.dir); err == nil {
		in.part = filepath.ToSlash(rel)
	}
}

// examplesAbove reads the example env files of the folders above the app,
// where a repository with several parts keeps one for all. Of their names
// it takes those the app's code reads and, for an app with no example of its
// own, those of the workspace packages it is built with.
func (in *inspection) examplesAbove() {
	var uses map[string]bool
	for _, dir := range in.above {
		entries, _ := os.ReadDir(dir)
		var files []string
		for _, e := range entries {
			if reExampleEnv.MatchString(e.Name()) {
				files = append(files, e.Name())
			}
		}
		// The plain .env.example gives the values, before one for a part of
		// the settings such as .env.appStore.example.
		slices.SortStableFunc(files, func(a, b string) int { return len(a) - len(b) })
		for i, f := range files {
			if uses == nil {
				uses = in.reads()
			}
			text := string(readIn(dir, f))
			in.layOut(text)
			for _, v := range exampleVars(text, i > 0) {
				if uses[v.Name] {
					in.addVar(v.Name, v.Example)
					in.listedAbove[v.Name] = true
				}
			}
		}
	}
}

// reads are the names of the settings the app's code reads. Where the app
// lists none itself, the code of the workspace packages it is built with
// counts too.
func (in *inspection) reads() map[string]bool {
	out := map[string]bool{}
	for n := range in.seen {
		out[n] = true
	}
	for _, v := range in.settings {
		out[v.Name] = true
	}
	for _, n := range in.fromSource {
		out[n] = true
	}
	if in.exampleIn[in.dir] {
		return out
	}
	root, files := in.above[len(in.above)-1], 0
	for _, dir := range packages(root, in.dir) {
		filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
			switch {
			case err != nil:
				if d != nil && d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			case d.IsDir():
				if p != dir && passedOver(d.Name()) {
					return filepath.SkipDir
				}
				return nil
			}
			if ext := filepath.Ext(p); !sourceExt[ext] && ext != ".tsx" && ext != ".jsx" && ext != ".prisma" || reTestFile.MatchString(d.Name()) {
				return nil
			}
			if files++; files > MaxFiles {
				return fs.SkipAll
			}
			text := codeOnly(string(readIn(dir, p)), filepath.Ext(p))
			in.ciphers(text)
			if has(text, "process.env", "env(") {
				for _, m := range slices.Concat(reNodeEnv.FindAllStringSubmatch(text, -1), reEnvCall.FindAllStringSubmatch(text, -1)) {
					out[strings.Join(m[1:], "")] = true
				}
			}
			return nil
		})
	}
	return out
}

// packages are the folders of the packages of the workspace at root that the
// one at dir is built with, and those they are built with in turn.
func packages(root, dir string) []string {
	type member struct {
		dir  string
		deps map[string]bool
	}
	at := map[string]member{}
	in, _ := workspaces(root)
	for _, w := range in {
		for _, f := range glob(root, path.Join(path.Join(w...), "package.json")) {
			m := manifest(string(readIn(root, f)))
			var name string
			if json.Unmarshal(m["name"], &name) == nil && name != "" {
				at[name] = member{filepath.Dir(f), listed(m, "dependencies", "peerDependencies")}
			}
		}
	}
	var out []string
	seen := map[string]bool{}
	var add func(deps map[string]bool)
	add = func(deps map[string]bool) {
		for n := range deps {
			if m, ok := at[n]; ok && !seen[n] {
				seen[n] = true
				out = append(out, m.dir)
				add(m.deps)
			}
		}
	}
	add(listed(manifest(string(readIn(dir, "package.json"))), "dependencies"))
	return out
}
