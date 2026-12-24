package scan

import (
	"cmp"
	"encoding/json"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

// Next.js. Its routes are the names of its files: app/orders/[id]/page.tsx
// answers /orders/{id}, and pages/api/health.ts answers /api/health.
var (
	reNextConfig = regexp.MustCompile(`^next\.config\.[cm]?[jt]s$`)
	reNextGate   = regexp.MustCompile(`^(?:middleware|proxy)\.[cm]?[jt]s$`)                                                                // Next.js 16 calls middleware proxy
	reNextBase   = regexp.MustCompile("\\bbasePath\\s*[:=]\\s*(?:process\\.env\\.\\w+\\s*(?:\\|\\||\\?\\?)\\s*)?['\"`](/[^'\"`$]*)['\"`]") // a literal, or the default of a setting
	reNextExts   = regexp.MustCompile(`\bpageExtensions\s*:\s*\[([^\]]*)\]`)
	reNextSource = regexp.MustCompile("\\bsource\\s*:\\s*['\"`](/[^'\"`$]*)['\"`]")
	reNextTarget = regexp.MustCompile(`\bdestination\s*:`)
	reNextNoBase = regexp.MustCompile(`\bbasePath\s*:\s*false\b`)
	reNextMatch  = regexp.MustCompile("\\bmatcher\\s*:\\s*(\\[[^\\]]*\\]|['\"`][^'\"`]*['\"`])")
	reJSPath     = regexp.MustCompile("['\"`](/[^'\"`$]*)['\"`]")
	reJSWord     = regexp.MustCompile("['\"`]([^'\"`]+)['\"`]")
	reNextOver   = regexp.MustCompile(`^\((?:\.{1,3})\)`) // (.)photo, (..)(..)photo and (...)photo show a route of another folder over the page
	reNextParam  = regexp.MustCompile(`:(\w+)`)
	reT3Setting  = regexp.MustCompile(`(?m)^\s*([A-Z][A-Z0-9_]*)\s*:`)
)

// nextApp is what a Next.js app's files say of where it answers.
type nextApp struct {
	app, pages string            // the folders its routes are in, src/app or app; "" for one it has not
	exts       []string          // of the files that are pages
	base       string            // next.config's basePath, which every route is under
	routes     []string          // below base
	outside    []string          // and those a rewrite puts beside it, with basePath: false
	deps       map[string]string // package.json's dependencies, for the settings a library reads itself
}

// next finds a Next.js app's folders and reads its configuration, which
// says how the files in them are read.
func (in *inspection) nextApp() {
	x := &in.next
	x.exts = []string{"tsx", "ts", "jsx", "js"}
	holds := func(name string) bool {
		fi, err := os.Lstat(filepath.Join(in.dir, filepath.FromSlash(name)))
		return err == nil && fi.IsDir()
	}
	switch app, pages := holds("app"), holds("pages"); {
	case app || pages: // Next.js leaves src/app and src/pages unread beside either
		x.app, x.pages = when(app, "app"), when(pages, "pages")
	default:
		x.app, x.pages = when(holds("src/app"), "src/app"), when(holds("src/pages"), "src/pages")
	}
	var npm struct{ Dependencies, DevDependencies map[string]string }
	json.Unmarshal([]byte(in.read("package.json")), &npm)
	if x.deps = npm.Dependencies; x.deps == nil {
		x.deps = map[string]string{}
	}
	entries, _ := os.ReadDir(in.dir)
	for _, e := range entries {
		if reNextConfig.MatchString(e.Name()) {
			in.nextConfig(uncommented(in.read(e.Name())))
		}
	}
	// What stands in public/ is served at the root: a trap in a folder of
	// that name would be in the app's place.
	public, _ := os.ReadDir(filepath.Join(in.dir, "public"))
	for _, e := range public {
		if e.IsDir() {
			x.routes = append(x.routes, "/"+url.PathEscape(e.Name())+"/*")
		}
	}
}

func when(is bool, s string) string {
	if is {
		return s
	}
	return ""
}

func (in *inspection) nextConfig(text string) {
	x := &in.next
	x.base = strings.TrimSuffix(cmp.Or(x.base, first(reNextBase, text)), "/")
	if m := reNextExts.FindStringSubmatch(text); m != nil {
		if exts := reJSWord.FindAllStringSubmatch(m[1], -1); exts != nil {
			x.exts = nil
			for _, e := range exts {
				x.exts = append(x.exts, e[1])
			}
		}
	}
	// A rewrite or a redirect has a destination beside its source; a rule
	// for headers has a source alone, and no page of its own.
	for _, at := range reNextSource.FindAllStringSubmatchIndex(text, -1) {
		rule := object(text, at[0])
		if !reNextTarget.MatchString(rule) {
			continue
		}
		if r := nextPattern(text[at[2]:at[3]]); reNextNoBase.MatchString(rule) {
			x.outside = append(x.outside, r)
		} else {
			x.routes = append(x.routes, r)
		}
	}
}

// object is the text of the braces around the byte at, or "".
func object(text string, at int) string {
	from, to := -1, -1
	for i, depth := at, 0; i >= 0 && from < 0; i-- {
		switch text[i] {
		case '}':
			depth++
		case '{':
			if depth--; depth < 0 {
				from = i
			}
		}
	}
	for i, depth := at, 0; i < len(text) && to < 0; i++ {
		switch text[i] {
		case '{':
			depth++
		case '}':
			if depth--; depth < 0 {
				to = i
			}
		}
	}
	if from < 0 || to < 0 {
		return ""
	}
	return text[from:to]
}

// nextPattern writes a path-to-regexp source as scan writes a route:
// /blog/:slug as /blog/{slug}, /old/:path* and /(.*) as a rest of the path.
func nextPattern(source string) string {
	var out []string
	for _, seg := range strings.Split(strings.Trim(source, "/"), "/") {
		switch {
		case strings.HasSuffix(seg, "*") || strings.HasSuffix(seg, "+") || strings.Contains(seg, ".*") || strings.Contains(seg, "(?"):
			return "/" + strings.Join(append(out, "*"), "/")
		case strings.ContainsAny(seg, ":("):
			out = append(out, "{"+cmp.Or(first(reNextParam, seg), "x")+"}")
		default:
			out = append(out, seg)
		}
	}
	return "/" + strings.Join(out, "/")
}

// uncommented is JavaScript without its comments: a next.config is often
// the documentation's, with the settings it does not use commented out.
func uncommented(text string) string {
	var b strings.Builder
	quote := byte(0)
	for i := 0; i < len(text); i++ {
		c := text[i]
		switch {
		case quote != 0:
			if c == '\\' && i+1 < len(text) {
				b.WriteByte(c)
				i++
				c = text[i]
			} else if c == quote || c == '\n' && quote != '`' {
				quote = 0
			}
		case c == '\'' || c == '"' || c == '`':
			quote = c
		case strings.HasPrefix(text[i:], "//"):
			if end := strings.IndexByte(text[i:], '\n'); end >= 0 {
				i += end
				c = '\n'
			} else {
				return b.String()
			}
		case strings.HasPrefix(text[i:], "/*"):
			end := strings.Index(text[i+2:], "*/")
			if end < 0 {
				return b.String()
			}
			i += end + 3
			c = ' '
		}
		b.WriteByte(c)
	}
	return b.String()
}

// inNextRoutes tells a folder below app/ or pages/: its name is a part of
// a URL there, so app/build and app/api/test are no build output or tests.
func (in *inspection) inNextRoutes(p string) bool {
	rel, _ := filepath.Rel(in.dir, p)
	rel = filepath.ToSlash(rel)
	return slices.ContainsFunc([]string{in.next.app, in.next.pages}, func(root string) bool {
		return root != "" && strings.HasPrefix(rel, root+"/")
	})
}

// nextFile adds the route a file is, by its name alone. A route handler
// answers its path whichever methods it exports, the others with a 405, so
// they make no difference to where a trap may stand.
func (in *inspection) nextFile(p string) {
	rel, _ := filepath.Rel(in.dir, p)
	rel = filepath.ToSlash(rel)
	x := &in.next
	for _, ext := range x.exts {
		file, ok := strings.CutSuffix(rel, "."+ext)
		if !ok || strings.HasSuffix(rel, ".d.ts") {
			continue
		}
		if under, ok := strings.CutPrefix(file, x.app+"/"); ok && x.app != "" {
			if dir, name := path.Split(under); name == "page" || name == "route" {
				in.nextRoute(dir, true)
			}
		} else if under, ok := strings.CutPrefix(file, x.pages+"/"); ok && x.pages != "" {
			switch under {
			case "_app", "_document", "_error", "404", "500":
			default:
				if dir, name := path.Split(under); name == "index" {
					under = dir
				}
				in.nextRoute(under, false)
			}
		}
		return
	}
}

// nextRoute adds the route at a folder of app/, or a file of pages/.
func (in *inspection) nextRoute(at string, app bool) {
	var out []string
	rest := false // [[...slug]]: the folder itself is a page too
	for _, seg := range strings.Split(strings.Trim(at, "/"), "/") {
		if app {
			switch {
			case reNextOver.MatchString(seg), strings.HasPrefix(seg, "_"): // a route of another folder, or a folder of none
				return
			case strings.HasPrefix(seg, "@"), strings.HasPrefix(seg, "(") && strings.HasSuffix(seg, ")"): // a slot of a page, or a group of them
				continue
			}
		}
		switch name := strings.Trim(seg, "[]"); {
		case seg == "":
		case strings.HasPrefix(seg, "[") && strings.HasPrefix(name, "..."):
			rest = strings.HasPrefix(seg, "[[")
			out = append(out, "*")
		case strings.HasPrefix(seg, "["):
			out = append(out, "{"+name+"}")
		default:
			out = append(out, seg) // %5Fx, a folder for /_x, is as a request writes it
		}
	}
	in.next.routes = append(in.next.routes, "/"+strings.Join(out, "/"))
	if rest {
		in.next.routes = append(in.next.routes, "/"+strings.Join(out[:len(out)-1], "/"))
	}
}

// nextSource reads what a source file of a Next.js app says beside its
// settings. Its calls such as api.get('/orders') are a client's, not routes.
func (in *inspection) nextSource(p, text string) {
	if has(text, "@t3-oss/env-") { // its schema names the settings the server reads, which it reads by itself
		for _, m := range reT3Setting.FindAllStringSubmatch(text, -1) {
			in.fromSource = append(in.fromSource, m[1])
		}
	}
	dir := filepath.Dir(p)
	if !reNextGate.MatchString(filepath.Base(p)) || dir != in.dir && dir != filepath.Join(in.dir, "src") {
		return
	}
	// The matcher of a middleware is a hint: the app has something at
	// /admin/:path*. One for all of the API or the site says only that the
	// middleware looks at every request, and would leave no trap a place.
	for _, m := range reJSPath.FindAllStringSubmatch(first(reNextMatch, uncommented(text)), -1) {
		if r := nextPattern(m[1]); r != "/*" && r != "/api/*" && r != "/" {
			in.next.routes = append(in.next.routes, r)
		}
	}
}

// nextLibraries are the settings a library reads by its own name for them,
// which the app's code need not name. Of names that stand for one thing,
// the app has the one it names, or else the first.
var nextLibraries = []struct {
	dep   string
	names []string
}{
	{"@prisma/client", []string{"DATABASE_URL"}},
	{"@clerk/nextjs", []string{"CLERK_SECRET_KEY"}},
	{"@upstash/redis", []string{"UPSTASH_REDIS_REST_TOKEN", "KV_REST_API_TOKEN"}},
	{"resend", []string{"RESEND_API_KEY"}},
	{"openai", []string{"OPENAI_API_KEY"}},
	{"@ai-sdk/openai", []string{"OPENAI_API_KEY"}},
	{"@ai-sdk/anthropic", []string{"ANTHROPIC_API_KEY"}},
}

// resolveNext puts every route under the app's basePath, once the whole
// configuration is read.
func (in *inspection) resolveNext() {
	if in.Stack != "node-nextjs" {
		return
	}
	x := &in.next
	in.ContextPath = x.base
	for _, r := range x.routes {
		if x.base != "" && r == "/" {
			r = ""
		}
		in.route(x.base + r)
	}
	for _, r := range x.outside {
		in.route(r)
	}
}

// librarySettings adds the settings the app's libraries read.
func (in *inspection) librarySettings() {
	if in.Stack != "node-nextjs" {
		return
	}
	x := &in.next
	need := func(names ...string) {
		if !slices.ContainsFunc(names, func(n string) bool {
			_, ok := in.seen[n]
			return ok || slices.Contains(in.fromSource, n) || slices.ContainsFunc(in.settings, func(v Var) bool { return v.Name == n })
		}) {
			in.fromSource = append(in.fromSource, names[0])
		}
	}
	for _, l := range nextLibraries {
		if _, ok := x.deps[l.dep]; ok {
			need(l.names...)
		}
	}
	if v, ok := x.deps["next-auth"]; ok {
		if strings.Contains(v, "beta") || reMajor.FindString(v) == "5" { // Auth.js, which still takes the older name
			need("AUTH_SECRET", "NEXTAUTH_SECRET")
		} else {
			need("NEXTAUTH_SECRET", "AUTH_SECRET")
		}
	}
}

// nextPublic tells a setting that is no part of a Next.js app's secrets
// file: NEXT_PUBLIC_ ones are written into the scripts every visitor gets,
// so a fake value would contradict the real one there, and Vercel and
// Next.js set the others themselves.
func nextPublic(name string) bool {
	return strings.HasPrefix(name, "NEXT_PUBLIC_") || strings.HasPrefix(name, "VERCEL_") || name == "VERCEL" ||
		slices.Contains([]string{"NEXT_RUNTIME", "NEXT_PHASE", "NEXT_TELEMETRY_DISABLED", "ANALYZE"}, name)
}
