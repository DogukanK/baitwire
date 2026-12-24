package scan

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var reGitDir = regexp.MustCompile(`^gitdir:\s*(\S.*?)\s*$`)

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
