package scan

import (
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	// Rails: ENV["NAME"] and ENV.fetch("NAME") in Ruby and in config/*.yml,
	// the app's module name, and config/routes.rb read block by block.
	reRubyEnv = regexp.MustCompile(`\bENV(?:\[\s*|\.fetch\(\s*)['"]([A-Z_][A-Z0-9_]*)['"]`)
	// ENV.fetch("PORT", 3000), ENV.fetch("PORT") { 3000 } and ENV["X"] || "y": a default, as an example file gives one.
	reRubyDefault   = regexp.MustCompile(`\bENV(?:\.fetch\(\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*(?:,\s*|\)\s*\{\s*)|\[\s*['"]([A-Z_][A-Z0-9_]*)['"]\s*\]\s*\|\|\s*)(?:['"]([^'"]*)['"]|(\d[\d.]*)\b)`)
	reRailsPassword = regexp.MustCompile(`(?m)^\s*(?:password|url):.*\bENV\b`) // in config/database.yml
	reRailsModule   = regexp.MustCompile(`(?m)^module\s+(\w+)`)
	reMySQLGem      = regexp.MustCompile(`(?m)^\s*gem\s+['"](mysql2|trilogy)['"]`)
	reRailsScope    = regexp.MustCompile(`^(?:namespace|scope)\b\s*\(?\s*(?::(\w+)|['"]/?([^'"(]*)['"]|path:\s*['"]/?([^'"]*)['"])`)
	reRailsRes      = regexp.MustCompile(`^(resources|resource)\b\s*\(?\s*:(\w+)`)
	reRailsVerb     = regexp.MustCompile(`^(?:get|post|put|patch|delete|match)\b\s*\(?\s*(?:['"]/?([^'"]*)['"]|:(\w+))`)
	reRailsMount    = regexp.MustCompile(`^mount\b.*(?:=>|\bat:)\s*['"]/?([^'"]*)['"]`)
	reRailsPath     = regexp.MustCompile(`\bpath:\s*['"]/?([^'"]*)['"]`)
	reRubyEnd       = regexp.MustCompile(`^end\b`)
	reRubyOpener    = regexp.MustCompile(`^(?:if|unless|case|while|until|begin|def)\b`)
	reDoBlock       = regexp.MustCompile(`\bdo\s*(?:\|[^|]*\|)?\s*$`)
)

// railsName names the project after its module, OrdersApi: orders-api, and
// reads its database adapter.
func (in *inspection) railsName() {
	if m := reRailsModule.FindStringSubmatch(in.read("config/application.rb")); m != nil {
		in.Repo = words(m[1])
	}
	in.MySQL = first(reMySQLGem, in.read("Gemfile"))
	in.bare[notesRailsKey] = in.read("config/credentials.yml.enc") != "" || in.read("config/credentials/production.yml.enc") != ""
}

func (in *inspection) rubySource(path, text string) {
	if filepath.Base(path) == "database.yml" && reRailsPassword.MatchString(text) {
		in.bare[notesRailsDB] = true
	}
	in.settings = append(in.settings, switches(text)...)
	for _, m := range reRubyEnv.FindAllStringSubmatch(text, -1) {
		in.fromSource = append(in.fromSource, m[1])
	}
	for _, m := range reRubyDefault.FindAllStringSubmatch(text, -1) {
		in.settings = append(in.settings, Var{m[1] + m[2], m[3] + m[4]})
	}
	if filepath.Base(path) == "routes.rb" && filepath.Base(filepath.Dir(path)) == "config" {
		for _, r := range railsRoutes(text) {
			in.route(r)
		}
	}
}

// railsRoutes reads config/routes.rb. Each do-block nests what is in it
// under its namespace, scope or resource; a member block stays under the
// resource's {id}, a collection block goes back up from it. Every other
// block (if, unless, case, begin, def) nests nothing, but its end closes it.
func railsRoutes(src string) []string {
	var out, stack []string
	at := func(p ...string) string {
		return path.Clean("/" + strings.Join(append(slices.Clone(stack), p...), "/"))
	}
	pending := ""
	for _, line := range strings.Split(src, "\n") {
		line = strings.TrimSpace(rubyCode(line))
		if strings.HasSuffix(line, ",") || strings.HasSuffix(line, "\\") { // the call goes on to the next line
			pending += strings.TrimSuffix(line, "\\") + " "
			continue
		}
		line, pending = pending+line, ""
		name := func(n string) string { // path: "bills" names the resource's path
			if m := reRailsPath.FindStringSubmatch(line); m != nil {
				return m[1]
			}
			return n
		}
		block := ""
		if m := reRailsScope.FindStringSubmatch(line); m != nil {
			block = m[1] + m[2] + m[3]
			if m[1] != "" {
				block = name(m[1])
			}
		} else if strings.HasPrefix(line, "scope") { // scope module: :api, path: "v1"
			block = name("")
		} else if m := reRailsRes.FindStringSubmatch(line); m != nil && m[1] == "resources" {
			n := name(m[2])
			out = append(out, at(n), at(n, "new"), at(n, "{id}"), at(n, "{id}", "edit"))
			block = n + "/{id}"
		} else if m != nil {
			n := name(m[2])
			out = append(out, at(n), at(n, "new"), at(n, "edit"))
			block = n
		} else if m := reRailsVerb.FindStringSubmatch(line); m != nil {
			if strings.Contains(line, "on: :collection") {
				out = append(out, at("..", m[1]+m[2]))
			} else {
				out = append(out, at(m[1]+m[2]))
			}
		} else if m := reRailsMount.FindStringSubmatch(line); m != nil {
			out = append(out, at(m[1], "*"))
		} else if strings.HasPrefix(line, "root") {
			out = append(out, at())
		} else if strings.HasPrefix(line, "collection") {
			block = ".."
		} else if reRubyEnd.MatchString(line) && len(stack) > 0 {
			stack = stack[:len(stack)-1]
		}
		if reDoBlock.MatchString(line) || reRubyOpener.MatchString(line) {
			stack = append(stack, block)
		}
	}
	return out
}

// rubyCode cuts a line's comment, a # outside quotes.
func rubyCode(line string) string {
	quote := rune(0)
	for i, c := range line {
		switch {
		case quote != 0 && c == quote:
			quote = 0
		case quote == 0 && (c == '"' || c == '\''):
			quote = c
		case quote == 0 && c == '#':
			return line[:i]
		}
	}
	return line
}
