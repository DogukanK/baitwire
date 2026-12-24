package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"text/template"

	"github.com/DogukanK/baitwire/internal/guard"
)

// render fills in one of the profile's templates.
func (w *proposal) render(s string) (string, error) {
	t, err := template.New("").Delims("[[", "]]").Option("missingkey=error").Funcs(w.funcs()).Parse(s)
	if err != nil {
		return "", err
	}
	var b strings.Builder
	err = t.Execute(&b, w.d)
	return b.String(), err
}

func (w *proposal) funcs() template.FuncMap {
	return template.FuncMap{
		// What a listing shows as a trap file's size: the length it is served at.
		// nginx's autoindex pads a name to 50 columns, then a space, before its date.
		"autoindex": func(name string) string { return strings.Repeat(" ", max(51-len(name), 1)) },
		"size": func(p string) (int, error) {
			b, ok := w.bodies[p]
			if w.gone[p] {
				return 0, errGone
			}
			if !ok && w.bodies != nil {
				return 0, fmt.Errorf("size: no trap at %s", p)
			}
			return guard.Size(b), nil
		},
		"gitindex":       w.gitIndex,
		"mappings":       w.mappings,
		"actuator":       w.actuator, // its index
		"property":       w.property, // one of its env's, with where it is from
		"environ":        func(name, value string) string { return w.property(value, `System Environment Property "`+name+`"`) },
		"lower":          strings.ToLower,
		"upper":          strings.ToUpper,
		"flag":           func(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", "-") }, // DATABASE_URL as -database-url
		"prop":           func(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", ".") }, // DB_PASSWORD as db.password, Spring's binding read backwards
		"appsettings":    appsettings,
		"hasAppsettings": func() bool { return !w.p.noSettings },
		"dotenv":         dotenv,
		"properties":     w.springProperties, // the settings as Spring's own files name them
		"profiles":       w.springProfiles,
		"py":             py,
		"yaml":           yaml,
		"snake":          func(s string) string { return strings.ReplaceAll(s, "-", "_") },       // orders-api as orders_api, as Rails names its databases
		"heap":           func(off uint64) string { return fmt.Sprintf("%#x", w.d.Go.Heap+off) }, // an object this far into the process's heap
		"poll":           func(off uint64) string { return fmt.Sprintf("%#x", w.d.Go.Poll+off) }, // and a poll descriptor
		"code":           func(pc uint64) string { return fmt.Sprintf("%#x", pc+w.d.Go.Code) },   // the standard library's code past the runtime, where this app's binary has it
		"mainpc":         func(pc uint64) string { return fmt.Sprintf("%#x", pc+w.d.Go.Main) },   // its main package's
		"static":         func(a uint64) string { return fmt.Sprintf("%#x", a+w.d.Go.Data) },     // and its static data's
		"plus":           func(a, b int) int { return a + b },
		// A setting's name as a config file nests it: ADMIN_API_TOKEN under admin as apiToken, or .NET's Admin__ApiToken.
		"section": func(s string) string { return strings.ToLower(strings.SplitN(s, "_", 2)[0]) },
		"rest":    func(s string) string { _, r, _ := strings.Cut(s, "_"); return r },
		"camel":   func(s string) string { w := titled(s); return strings.ToLower(w[1]) + strings.Join(w[2:], "") },
		"dotnet":  func(s string) string { w := titled(s); return w[0] + "__" + strings.Join(w[1:], "") },
	}
}

// appsettings writes the settings .NET reads from the environment as
// Section__Key into the nested JSON of an appsettings file. A name in
// capitals with no section is an environment variable only, and is left out.
// So is one with no value: .NET reads "" as set, and configuration["X"] ??
// "default" would then never reach its default.
func appsettings(env []setting) (string, error) {
	root := map[string]any{}
	for _, s := range env {
		if s.Value == "" || !strings.Contains(s.Name, "__") && s.Name == strings.ToUpper(s.Name) {
			continue
		}
		parts := strings.Split(s.Name, "__")
		m := root
		for _, p := range parts[:len(parts)-1] {
			p = keyIn(m, p)
			sub, ok := m[p].(map[string]any)
			if !ok { // a section wins over a value of the same name: JSON cannot hold both
				sub = map[string]any{}
				m[p] = sub
			}
			m = sub
		}
		last := keyIn(m, parts[len(parts)-1])
		if _, section := m[last].(map[string]any); section {
			continue
		}
		var v any = s.Value
		if n, err := strconv.Atoi(s.Value); err == nil {
			v = n
		} else if b, err := strconv.ParseBool(s.Value); err == nil && (s.Value == "true" || s.Value == "false") {
			v = b
		}
		m[last] = v
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	err := enc.Encode(root)
	return b.String(), err
}

// keyIn is the key m already has for k in any case, as .NET reads
// configuration keys, or k.
func keyIn(m map[string]any, k string) string {
	for x := range m {
		if strings.EqualFold(x, k) {
			return x
		}
	}
	return k
}

// py writes a setting as a Python settings module holds it: a switch as a
// bool, a whole number as an int, ALLOWED_HOSTS as a list, the rest quoted.
// DEBUG = 'False' would be a tell: Django reads that string as true.
func py(name, value string) string {
	quote := func(s string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`).Replace(s) + "'"
	}
	switch {
	case reAllHosts.MatchString(name):
		hosts := []string{}
		for h := range strings.SplitSeq(value, ",") {
			if h = strings.TrimSpace(h); h != "" {
				hosts = append(hosts, quote(h))
			}
		}
		return "[" + strings.Join(hosts, ", ") + "]"
	case strings.EqualFold(value, "true"):
		return "True"
	case strings.EqualFold(value, "false"):
		return "False"
	case whole(value):
		return value
	}
	return quote(value)
}

// yaml writes a setting as a YAML config holds it: a switch or a whole
// number bare, as a typed field reads it (yaml.v3 refuses "8080" for an
// int), the rest double-quoted.
func yaml(value string) string {
	if strings.EqualFold(value, "true") || strings.EqualFold(value, "false") {
		return strings.ToLower(value)
	}
	if whole(value) {
		return value
	}
	return strconv.Quote(value)
}

var reFake = regexp.MustCompile(`\{\{\w+ \w+\}\}`)

// dotenv writes a value as an env file holds it: as it is, or in quotes
// when it has a space, a quote or a #, as APP_NAME="Acme Billing". Single
// quotes keep a double quote as it is; double quotes escape it. A fake
// secret's {{hex NAME}} is served with no space in it, and a profile's
// default already in quotes, as Laravel's MAIL_FROM_NAME="${APP_NAME}", is
// kept.
func dotenv(value string) string {
	switch {
	case !strings.ContainsAny(reFake.ReplaceAllString(value, ""), " \t\"'#"),
		len(value) > 1 && strings.ContainsRune(`"'`, rune(value[0])) && value[len(value)-1] == value[0]:
		return value
	case strings.Contains(value, `"`) && !strings.Contains(value, "'"):
		return "'" + value + "'"
	}
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(value) + `"`
}

// whole reports whether a value is a whole number as a config writes one:
// 0755 is a mode, kept as a string.
func whole(value string) bool {
	return value == "0" || value != "" && value[0] != '0' && strings.Trim(value, "0123456789") == "" || reRatio.MatchString(value)
}

// titled splits ADMIN_API_TOKEN into Admin, Api, Token.
func titled(s string) []string {
	w := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return r == '_' })
	for i, x := range w {
		w[i] = strings.ToUpper(x[:1]) + x[1:]
	}
	return append(w, "", "") // a name of one word nests under itself
}
