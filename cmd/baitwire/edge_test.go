package main

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const edgePlan = `{"robots_disallow":["/backup/"],"decoys":[
{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"},
{"id":"export","path":"/api/internal/export","content_type":"application/json","body":"{}","requires":"KEY","locked_body":"{}"},
{"id":"export-all","path":"/api/internal/export?all=1","content_type":"application/json","body":"[]"},
{"id":"backup","path":"/backup/","content_type":"text/html","body":"<html></html>"}]}`

func edge(t *testing.T, plan string, args ...string) (string, error) {
	t.Helper()
	file := filepath.Join(t.TempDir(), "plan.json")
	if err := os.WriteFile(file, []byte(plan), 0o644); err != nil {
		t.Fatal(err)
	}
	var out strings.Builder
	err := run(append([]string{"edge", "--plan", file}, args...), &out)
	return out.String(), err
}

// What is routed is every path serve answers itself, once each: a trap for
// one query of a path is reached by the path, and robots.txt is serve's
// where the plan adds to it.
func TestEdgeRoutesEveryPathServeAnswersItself(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "paths")
	if err != nil {
		t.Fatal(err)
	}
	want := "/.env\n/api/internal/export\n/backup/\n/robots.txt\n"
	if out != want {
		t.Errorf("got\n%swant\n%s", out, want)
	}
	// A plan that leaves robots.txt alone leaves it with the app.
	out, err = edge(t, strings.Replace(edgePlan, `"robots_disallow":["/backup/"],`, "", 1), "--for", "paths")
	if err != nil || strings.Contains(out, "robots") {
		t.Errorf("got %q, %v", out, err)
	}
}

func TestEdgeWritesAnExactLocationForEachPathInNginx(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "nginx")
	if err != nil {
		t.Fatal(err)
	}
	var paths []string
	for _, m := range regexp.MustCompile(`(?m)^location = (\S+) \{$`).FindAllStringSubmatch(out, -1) {
		paths = append(paths, m[1])
	}
	// /backup is no trap. nginx would answer it with a redirect of its own
	// beside an exact location for /backup/, where the app says it has no
	// such thing: so it goes to serve too, which passes it on to the app.
	if want := []string{"/.env", "/api/internal/export", "/backup", "/backup/", "/robots.txt"}; !slices.Equal(paths, want) {
		t.Errorf("locations %v, want %v", paths, want)
	}
	// Where the plan has a trap at the path without the slash, it is written once.
	both := strings.Replace(edgePlan, `{"id":"backup",`, `{"id":"backup-bare","path":"/backup","content_type":"text/html","body":"x","status":301,"headers":{"Location":"/backup/"}},{"id":"backup",`, 1)
	if out, err := edge(t, both, "--for", "nginx"); err != nil || strings.Count(out, "location = /backup {") != 1 || strings.Count(out, "\nlocation ") != 5 {
		t.Errorf("a plan with both /backup and /backup/: %v\n%s", err, out)
	}
	// Nothing but exact locations: a prefix or a pattern would take the app's own paths.
	if n := strings.Count(out, "\nlocation "); n != len(paths) {
		t.Errorf("%d locations, %d of them exact", n, len(paths))
	}
	// Each sends the request on as it came, and says itself who the client
	// is and what it asked for: a client's own word for those is not passed.
	for _, line := range []string{
		"proxy_pass http://127.0.0.1:8080;\n", // no path after the address: nginx then sends the path as the client wrote it
		"proxy_set_header Host $host;",
		"proxy_set_header X-Forwarded-For $remote_addr;",
		"proxy_set_header X-Forwarded-Host $host;",
		"proxy_set_header X-Forwarded-Proto $scheme;",
		"proxy_buffering off;",
		"proxy_cache off;", // a cache of the server's would give one client's fake secrets to the next
	} {
		if n := strings.Count(out, line); n != len(paths) {
			t.Errorf("%q is in %d of %d locations", line, n, len(paths))
		}
	}
	if out, _ := edge(t, edgePlan, "--for", "nginx", "--to", "baitwire.internal:9000"); strings.Count(out, "proxy_pass http://baitwire.internal:9000;\n") != 5 {
		t.Errorf("--to is not where the paths go:\n%s", out)
	}
}

const valuedShape = `/api/internal/tenants/[A-Za-z0-9_~-][A-Za-z0-9_.~-]*/export`

func valuedPlan() string {
	return strings.Replace(edgePlan, `"path":"/api/internal/export",`, `"path":"/api/internal/tenants/{tenant}/export",`, 1)
}

// A trap with a value of the client's in its path is routed by that path's
// shape where the edge takes a pattern: serve passes on to the app whatever
// else it is sent, past the rules the edge has for it.
func TestEdgeRoutesNoMoreThanTheTrapWithAValue(t *testing.T) {
	out := func(kind string, args ...string) string {
		t.Helper()
		out, err := edge(t, valuedPlan(), append([]string{"--for", kind}, args...)...)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		return out
	}
	part := func(text, pattern string) string {
		t.Helper()
		m := regexp.MustCompile(pattern).FindStringSubmatch(text)
		if m == nil {
			t.Fatalf("no %s in\n%s", pattern, text)
		}
		return m[1]
	}
	if got, want := out("paths"), "/.env\n/api/internal/export\n/api/internal/tenants/{tenant}/export\n/backup/\n/robots.txt\n"; got != want {
		t.Errorf("paths: %q", got)
	}
	nginx, worker := out("nginx"), out("worker", "--to", "https://t.example")
	if !strings.Contains(nginx, "\nlocation ~ ^"+valuedShape+"$ {\n") || strings.Contains(nginx, "^~ /") || strings.Contains(nginx, "tenants {") || !strings.Contains(nginx, "# Include it before every location of the server's that has a pattern") {
		t.Errorf("nginx:\n%s", nginx)
	}
	if plain, _ := edge(t, edgePlan, "--for", "nginx"); strings.Contains(plain, "Include it before every location") {
		t.Error("nginx: a plan with no such trap is told where to include the piece")
	}
	if !strings.Contains(worker, "if (!(TRAPS.has(url.pathname) || SHAPES.some((shape) => shape.test(url.pathname)))) {") {
		t.Errorf("worker:\n%s", worker)
	}
	var shapes []string
	if err := json.Unmarshal([]byte(part(worker, `const SHAPES = (\[.*\])\.map`)), &shapes); err != nil || len(shapes) != 1 {
		t.Fatalf("worker: %v %v", shapes, err)
	}
	for name, sent := range map[string]*regexp.Regexp{
		"nginx":  regexp.MustCompile(part(nginx, `\nlocation ~ (\S+) \{`)),
		"caddy":  regexp.MustCompile(part(out("caddy"), "matches\\(r\"(.*)\"\\)`")),
		"worker": regexp.MustCompile(shapes[0]),
	} {
		for path, want := range map[string]bool{
			"/api/internal/tenants/0b9f1c52-6a53-4c0e-9d5e-3f1f0a7b2c11/export": true,
			"/api/internal/tenants/42/export":                                   true,
			"/api/internal/tenants/0b9f1c...2c11/export":                        true, // as a tool masks it
			"/api/internal/tenants":                                             false,
			"/api/internal/tenants/":                                            false,
			"/api/internal/tenants/42":                                          false,
			"/api/internal/tenants/42/export/":                                  false,
			"/api/internal/tenants/42/exports":                                  false,
			"/api/internal/tenants/42/users/export":                             false,
			"/api/internal/tenants//export":                                     false,
			"/api/internal/tenants/./export":                                    false,
			"/api/internal/tenants/../export":                                   false,
			"/api/internal/tenants/../../admin":                                 false,
			"/api/internal/tenants/../../admin/export":                          false,
			"/api/internal/tenants/42/../../../admin/export":                    false,
			"/api/internal/tenants/%2e%2e/export":                               false,
			"/api/internal/tenants/%2E%2e%2f%2e%2e%2fadmin/export":              false,
			"/api/internal/tenants/42%2f..%2f..%2fadmin/export":                 false,
			"/api/internal/tenants/42%5c..%5cadmin/export":                      false,
			"/api/internal/tenants/42;/export":                                  false,
			"/x/api/internal/tenants/42/export":                                 false,
		} {
			if sent.MatchString(path) != want {
				t.Errorf("%s: %q routed: %v, want %v", name, path, !want, want)
			}
		}
	}
	// What the pattern takes, serve has a trap for.
	if d := (guard.Decoy{Path: "/api/internal/tenants/{tenant}/export"}); !d.Serves("/api/internal/tenants/0b9f1c...2c11/export") {
		t.Error("serve does not take what is routed to it")
	}
}

// An Ingress and an HTTPRoute take no pattern everywhere: there the folder
// is a prefix, and the piece says what that asks of the operator.
func TestEdgeSaysWhatAFolderAsksForOnKubernetes(t *testing.T) {
	for kind, c := range map[string]struct {
		args []string
		want string
	}{
		"ingress":   {[]string{"--host", "shop.example"}, "- path: \"/api/internal/tenants\"\n            pathType: Prefix\n"},
		"httproute": {[]string{"--host", "shop.example", "--gateway", "web"}, "type: PathPrefix\n            value: \"/api/internal/tenants\"\n"},
		"helm":      {nil, `    - "/api/internal/tenants/*"` + "\n"},
	} {
		args := append([]string{"--for", kind}, c.args...)
		out, err := edge(t, valuedPlan(), args...)
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{c.want, "# NOTE: /api/internal/tenants is routed whole, as a prefix.", "must be repeated here", "must resolve /../ in a path"} {
			if !strings.Contains(out, want) {
				t.Errorf("%s: no %q in\n%s", kind, want, out)
			}
		}
		if out, _ := edge(t, edgePlan, args...); strings.Contains(out, "NOTE:") || strings.Contains(out, "PathPrefix") || strings.Contains(out, "pathType: Prefix") || strings.Contains(out, "/*") {
			t.Errorf("%s: a plan of exact paths has a prefix or the note:\n%s", kind, out)
		}
	}
}

func TestEdgeWritesOneMatcherForCaddy(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "caddy", "--to", "127.0.0.1:9000")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		// The request as it was sent, before a try_files or a rewrite of the site's.
		"\n@baitwire expression `{http.request.orig_uri}.matches(r\"^(?:/\\.env|/api/internal/export|/backup/|/robots\\.txt)(?:[?].*)?$\")`\n",
		"\nhandle @baitwire {\n\trewrite * {http.request.orig_uri}\n\treverse_proxy 127.0.0.1:9000\n}\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	// The pattern the matcher holds takes each path with any query, and
	// nothing else: not a longer path, another spelling, or the path inside
	// a query.
	pattern := regexp.MustCompile("matches\\(r\"(.*)\"\\)`")
	m := pattern.FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no pattern in\n%s", out)
	}
	sent := regexp.MustCompile(m[1])
	for uri, want := range map[string]bool{
		"/.env": true, "/.env?": true, "/.env?a=b": true, "/robots.txt": true, "/backup/": true, "/api/internal/export?all=1": true,
		"/.env/": false, "/.envx": false, "/x/.env": false, "/%2eenv": false, "/.ENV": false, "/aenv": false, "/robotsxtxt": false,
		"/backup": false, "/cart?next=/.env": false, "/": false, "/.env\n": false,
	} {
		if got := sent.MatchString(uri); got != want {
			t.Errorf("%q routed: %v, want %v", uri, got, want)
		}
	}
	// A path with a character the pattern would read as its own is written so that it is not.
	out, err = edge(t, `{"decoys":[{"id":"x","path":"/a+b/c.d","content_type":"text/plain","body":"x"}]}`, "--for", "caddy")
	if err != nil {
		t.Fatal(err)
	}
	sent = regexp.MustCompile(pattern.FindStringSubmatch(out)[1])
	if !sent.MatchString("/a+b/c.d") || sent.MatchString("/aab/c.d") || sent.MatchString("/ab/c.d") || sent.MatchString("/a+b/cxd") {
		t.Errorf("the pattern does not take the path to the letter:\n%s", out)
	}
}

// A closed trap may answer a folder and all below it: each edge sends that,
// and nothing beside it.
func TestEdgeRoutesAFolder(t *testing.T) {
	plan := strings.Replace(edgePlan, `{"id":"backup",`, `{"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"},{"id":"backup",`, 1)
	for kind, c := range map[string]struct{ args, want []string }{
		"ingress":   {[]string{"--host", "shop.example"}, []string{"          - path: \"/svc/llm\"\n            pathType: Prefix\n", "- path: \"/.env\"\n            pathType: Exact\n"}},
		"httproute": {[]string{"--host", "shop.example", "--gateway", "web"}, []string{"            type: PathPrefix\n            value: \"/svc/llm\"\n", "            type: Exact\n            value: \"/.env\"\n"}},
		"helm":      {nil, []string{"    - \"/svc/llm/*\"\n"}},
		"paths":     {nil, []string{"\n/svc/llm/*\n"}},
	} {
		out, err := edge(t, plan, append([]string{"--for", kind}, c.args...)...)
		if err != nil {
			t.Errorf("%s: %v", kind, err)
		}
		for _, w := range c.want {
			if strings.Count(out, w) != 1 {
				t.Errorf("%s: no %q in\n%s", kind, w, out)
			}
		}
	}
	// Where a pattern can be written, no path that the app may read as one
	// outside the folder is routed: serve would pass it on.
	for kind, c := range map[string]struct {
		args  []string
		shape *regexp.Regexp
	}{
		"nginx":  {nil, regexp.MustCompile(`location ~ (\^\S*llm\S*) \{`)},
		"caddy":  {nil, regexp.MustCompile("matches\\(r\"(.*)\"\\)`")},
		"worker": {[]string{"--to", "https://traps.shop.example"}, regexp.MustCompile(`const SHAPES = \["(.*)"\]\.map`)},
	} {
		out, err := edge(t, plan, append([]string{"--for", kind}, c.args...)...)
		if err != nil {
			t.Fatalf("%s: %v", kind, err)
		}
		m := c.shape.FindStringSubmatch(out)
		if m == nil {
			t.Fatalf("%s: no pattern in\n%s", kind, out)
		}
		sent := regexp.MustCompile(strings.ReplaceAll(m[1], `\\`, `\`))
		for uri, want := range map[string]bool{"/svc/llm": true, "/svc/llm/": true, "/svc/llm/v1/models": true, "/svc/llm/v1/files/a.b/": true,
			"/svc/llmx": false, "/svc": false, "/x/svc/llm/": false, "/svc/llm/../api/users": false, "/svc/llm/..": false, "/svc/llm/%2e%2e/users": false,
			"/svc/llm/a%2fb": false, "/svc/llm//v1": false, `/svc/llm/..\x`: false} {
			if sent.MatchString(uri) != want {
				t.Errorf("%s routes %q: %v", kind, uri, !want)
			}
		}
	}
}

// The Worker's list is the plan's paths, and what is not in it goes to the
// origin untouched.
func TestEdgeWritesTheTrapSetOfAWorker(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "worker", "--to", "https://traps.shop.example/")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)const TRAPS = new Set\((\[.*?\])\);`).FindStringSubmatch(out)
	if m == nil {
		t.Fatalf("no trap set in\n%s", out)
	}
	var paths []string
	if err := json.Unmarshal([]byte(m[1]), &paths); err != nil {
		t.Fatal(err)
	}
	if want := []string{"/.env", "/api/internal/export", "/backup/", "/robots.txt"}; !slices.Equal(paths, want) {
		t.Errorf("trap set %v, want %v", paths, want)
	}
	for _, want := range []string{
		`const BAITWIRE = "https://traps.shop.example";`,
		"if (!TRAPS.has(url.pathname)) {\n      return fetch(request);",
		`trap.headers.set("X-Forwarded-For", request.headers.get("CF-Connecting-IP") ?? "");`,
		"BAITWIRE + url.pathname + url.search, request.clone());", // a copy: the request itself is still whole for the origin
		`answer = await fetch(trap, { redirect: "manual" });`,     // a redirect of the trap's is the client's to follow
		// Only what says no baitwire was reached. An answer of its own, a
		// 404 or a 500, is the client's; so is a 504 or 524, which say it
		// was reached and took long.
		"const NOT_REACHED = new Set([521, 522, 523, 530]);",
		"const MAYBE = new Set([502, 520]);",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
}

// A path that the edge's configuration would read as more than a path is
// not written into it.
func TestEdgeRefusesAPathItCannotWriteSafely(t *testing.T) {
	for _, path := range []string{"/a;b", "/a{b}", "/a$b", "/a*", "/a%20b", "/a#b", `/a\"b`, "/a'b"} {
		raw, _ := json.Marshal(path)
		plan := `{"decoys":[{"id":"x","path":` + string(raw) + `,"content_type":"text/plain","body":"x"}]}`
		for _, kind := range []string{"nginx", "caddy"} {
			out, err := edge(t, plan, "--for", kind)
			if err == nil {
				t.Errorf("%s took %s:\n%s", kind, path, out)
			} else if out != "" {
				t.Errorf("%s refused %s (%v) and still wrote\n%s", kind, path, err, out)
			}
		}
	}
	// The plan's own rules refuse most of those before edge sees them:
	// edge's check must hold without them.
	for _, r := range "\"'`\\$;{}#*% \t\n\x7f\u00e9" {
		if special("/a"+string(r)+"b") != 2 {
			t.Errorf("%q would be written into a configuration as it is", r)
		}
	}
	if i := special("/api/internal/export-1_2.json~+,:=@&"); i >= 0 {
		t.Errorf("a plain path is refused at %d", i)
	}
	// A Worker holds the paths as strings, and compares them as sent.
	plan := `{"decoys":[{"id":"x","path":"/a%20b;c","content_type":"text/plain","body":"x"}]}`
	if out, err := edge(t, plan, "--for", "worker", "--to", "https://t.example"); err != nil || !strings.Contains(out, `"/a%20b;c"`) {
		t.Errorf("worker: %v\n%s", err, out)
	}
}

func TestEdgeAsksForWhatItNeeds(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "--for says what routes the requests"},
		{[]string{"--for", "apache"}, "--for is nginx, caddy, worker, nextjs, ingress, httproute, helm or paths"},
		{[]string{"--for", "worker"}, "as https://HOST"},
		{[]string{"--for", "worker", "--to", "http://traps.example"}, "as https://HOST"},
		{[]string{"--for", "worker", "--to", "https://traps.example/sub"}, "as https://HOST"},
		{[]string{"--for", "worker", "--to", "https://user:pw@traps.example"}, "as https://HOST"},
		{[]string{"--for", "nginx", "--to", "http://127.0.0.1:8080"}, "as host:port"},
		{[]string{"--for", "nginx", "--to", "127.0.0.1:8080; return 200"}, "as host:port"},
		{[]string{"--for", "caddy", "--to", "127.0.0.1"}, "as host:port"},
		{[]string{"--for", "caddy", "--to", "127.0.0.1:8080\nabort"}, "as host:port"},
		{[]string{"--for", "nginx", "--to", "127.0.0.1:8080\n}"}, "as host:port"},
		{[]string{"--for", "nginx", "--app", "127.0.0.1:3000\rx"}, "--app is where the app listens"},
		{[]string{"--for", "worker", "--to", "https://traps.example?q"}, "as https://HOST"},
		{[]string{"--for", "worker", "--to", "https://traps.example#f"}, "as https://HOST"},
		{[]string{"--for", "paths", "--to", "127.0.0.1:8080"}, "only lists them"},
		{[]string{"--for", "paths", "--app", "127.0.0.1:3000"}, "only lists them"},
		{[]string{"--for", "nginx", "--app", "127.0.0.1:3000; return 200"}, "--app is where the app listens"},
		{[]string{"--for", "caddy", "--app", "http://127.0.0.1:3000"}, "--app is where the app listens"},
		{[]string{"--for", "nginx", "--app", "127.0.0.1:8080"}, "one is the app's address"},
		{[]string{"--for", "worker", "--to", "https://traps.example", "--app", "127.0.0.1:3000"}, "--app is for nginx and caddy"},
	} {
		out, err := edge(t, edgePlan, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want an error about %q", c.args, err, c.want)
		}
		if out != "" {
			t.Errorf("%v: refused, and still wrote\n%s", c.args, out)
		}
	}
	if _, err := edge(t, `{"decoys":[]}`, "--for", "nginx"); err == nil {
		t.Error("a plan with no trap was routed")
	}
}

// In sensor mode serve sees the trap paths alone: it cannot block, and
// without the edge's address every client would be the edge.
func TestServeAsASensorRefusesWhatItCannotDo(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	if err := os.WriteFile(plan, []byte(edgePlan), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte(testSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	// A serve that these checks let through would start: it finds an app,
	// and fails where it would listen, so that the test ends either way.
	app := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(app.Close)
	listen = func(string, string) (net.Listener, error) { return nil, errors.New("serve got as far as listening") }
	t.Cleanup(func() { listen = net.Listen })
	base := []string{"serve", "--upstream", app.URL, "--plan", plan, "--secret-file", secret, "--alert-log", filepath.Join(dir, "a.jsonl"), "--sensor"}
	for _, c := range []struct {
		args []string
		want string
	}{
		{nil, "--trusted-proxies"},
		{[]string{"--trusted-proxies", "127.0.0.1", "--policy", "block"}, "nothing here to block"},
		{[]string{"--trusted-proxies", "127.0.0.1", "--policy", "block", "--block-suspects"}, "nothing here to block"},
		// Not "--block-suspects needs --policy block": that would send the operator to a flag a sensor refuses.
		{[]string{"--trusted-proxies", "127.0.0.1", "--block-suspects"}, "nothing here to block"},
		// What it does take gets as far as listening.
		{[]string{"--trusted-proxies", "127.0.0.1"}, "serve got as far as listening"},
		{[]string{"--trusted-proxies", "127.0.0.1", "--policy", "observe"}, "serve got as far as listening"},
	} {
		err := run(append(slices.Clone(base), c.args...), os.Stderr)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: got %v, want an error about %q", c.args, err, c.want)
		}
	}
	// A plan with no trap: an edge would send it nothing, as edge says of the same plan.
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"decoys":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run([]string{"serve", "--upstream", app.URL, "--plan", empty, "--secret-file", secret, "--alert-log", filepath.Join(dir, "a.jsonl"), "--sensor", "--trusted-proxies", "127.0.0.1"}, os.Stderr); err == nil || !strings.Contains(err.Error(), "has no trap") {
		t.Errorf("a sensor with a plan of no trap: %v", err)
	}
	if err := run([]string{"serve", "--upstream", "http://127.0.0.1:1", "--sensor", "--trusted-proxies", "127.0.0.1"}, os.Stderr); err == nil || !strings.Contains(err.Error(), "--sensor would do nothing") {
		t.Errorf("without a plan: %v", err)
	}
}

// With --app a trap path's request goes to the app while serve cannot be
// reached; without it nothing in the piece names a second place.
func TestEdgeFallsBackToTheAppWhenToldWhereItIs(t *testing.T) {
	plain, err := edge(t, edgePlan, "--for", "nginx")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(plain, "error_page") || strings.Contains(plain, "location @") {
		t.Errorf("a fallback without --app:\n%s", plain)
	}
	out, err := edge(t, edgePlan, "--for", "nginx", "--app", "127.0.0.1:3000")
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(out, "    error_page 502 504 = @baitwire_away;\n"); n != 5 {
		t.Errorf("%d of 5 locations fall back", n)
	}
	if n := strings.Count(out, "    proxy_connect_timeout 250ms;\n"); n != 5 {
		t.Errorf("%d of 5 locations give up on a serve that is away at once", n)
	}
	// Only a request for which no connection to serve was made goes to the
	// app. Where serve was reached and gave no answer in time, as with a
	// held trap, nginx's own answer stands: the app is not asked for what
	// serve was already answering. And the app is told who asks, as serve is.
	if !strings.Contains(out, `
location @baitwire_away {
    # To the app only where no connection to baitwire was made.
    set $baitwire_reached "$upstream_connect_time $upstream_status";
    if ($baitwire_reached ~ "^[0-9.]+ 502$") { return 502; }
    if ($baitwire_reached ~ "^[0-9.]+ 504$") { return 504; }
    proxy_pass http://127.0.0.1:3000;
    proxy_set_header Host $host;
    proxy_set_header X-Forwarded-For $remote_addr;
    proxy_set_header X-Forwarded-Host $host;
    proxy_set_header X-Forwarded-Proto $scheme;
}
`) {
		t.Errorf("no fallback to the app in\n%s", out)
	}
	// The app is named once, in the fallback: a trap path never goes there first.
	if n := strings.Count(out, "proxy_pass http://127.0.0.1:3000;"); n != 1 {
		t.Errorf("the app is passed to %d times", n)
	}

	// Caddy: the app is a second upstream behind serve, taken while the
	// first is down. Nothing is written outside the handle, so no other
	// path of the site, and no error page of its own, is touched.
	plain, _ = edge(t, edgePlan, "--for", "caddy")
	if strings.Contains(plain, "handle_errors") || strings.Contains(plain, "lb_policy") {
		t.Errorf("a fallback without --app:\n%s", plain)
	}
	out, err = edge(t, edgePlan, "--for", "caddy", "--app", "127.0.0.1:3000")
	if err != nil {
		t.Fatal(err)
	}
	if want := "handle @baitwire {\n\trewrite * {http.request.orig_uri}\n\treverse_proxy 127.0.0.1:8080 127.0.0.1:3000 {\n\t\tlb_policy first\n\t\tlb_try_duration 1s\n\t\tlb_try_interval 50ms\n\t\tfail_duration 5s\n\t\ttransport http {\n\t\t\tdial_timeout 250ms\n\t\t}\n\t}\n}\n"; !strings.HasSuffix(out, want) {
		t.Errorf("the piece does not end with %q:\n%s", want, out)
	}
	if strings.Contains(out, "handle_errors") {
		t.Errorf("an error handler for the whole site:\n%s", out)
	}
}

// sensorEdge is an edge as baitwire edge sets one up: the plan's paths go
// to serve, once it listens, and every other request to the app.
// sensorEdge is an edge in front of an app: it sends the paths in routed
// to serve, for requests with the Host forHost if that is set, and all
// else to the app, as it does everything under /direct/ with that prefix
// taken off.
func sensorEdge(t *testing.T, serve *atomic.Pointer[url.URL], routed []string, forHost string) (edge, app *httptest.Server, asked, turned *atomic.Int32) {
	asked, turned = new(atomic.Int32), new(atomic.Int32)
	app = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked.Add(1)
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	appURL, _ := url.Parse(app.URL)
	toApp := httputil.NewSingleHostReverseProxy(appURL)
	edge = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if rest, ok := strings.CutPrefix(r.URL.Path, "/direct"); ok {
			r.URL.Path = rest
			toApp.ServeHTTP(w, r)
			return
		}
		to := serve.Load()
		if to == nil || !slices.Contains(routed, r.URL.Path) || forHost != "" && r.Host != forHost {
			toApp.ServeHTTP(w, r)
			return
		}
		turned.Add(1)
		p := &httputil.ReverseProxy{ErrorLog: log.New(os.Stderr, "", 0), Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(to) // as an edge sends it: to serve, with the Host the client named and the client's address
			pr.Out.Host = pr.In.Host
			pr.SetXForwarded()
		}}
		p.ServeHTTP(w, r)
	}))
	t.Cleanup(edge.Close)
	return edge, app, asked, turned
}

// locked is a writer several goroutines may write to.
type locked struct {
	mu sync.Mutex
	b  strings.Builder
}

func (l *locked) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *locked) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

// An upstream that is the edge would send serve its own requests back. At
// start serve asks it for each trap path and does not go on if one returns;
// one that returns later is answered at once, and said.
func TestServeAsASensorRefusesAnUpstreamThatIsTheEdge(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	if err := os.WriteFile(plan, []byte(edgePlan), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secret, []byte(testSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	all := []string{"/.env", "/api/internal/export", "/backup/", "/robots.txt"}
	for _, c := range []struct {
		name     string
		routed   []string
		forHost  string
		upstream string // "edge", "edge/direct" or "app"
		ends     bool   // serve must not go on
	}{
		{"the edge", all, "", "edge", true},
		// An edge made from an older plan, with only its last path still a trap's: the first path asked says nothing.
		{"an edge that routes one path", []string{"/robots.txt"}, "", "edge", true},
		// The edge's own way to the app, under a path: what serve passes on there does not return.
		{"the edge's way to the app", all, "", "edge/direct", false},
		{"an edge that routes by Host", all, "shop.example", "edge", false},
		{"the app", all, "", "app", false},
	} {
		t.Run(c.name, func(t *testing.T) {
			var at atomic.Pointer[url.URL]
			edgeSrv, app, asked, turned := sensorEdge(t, &at, c.routed, c.forHost)
			opened := make(chan net.Listener, 1)
			listen = func(network, addr string) (net.Listener, error) {
				l, err := net.Listen(network, "127.0.0.1:0")
				if err == nil {
					at.Store(&url.URL{Scheme: "http", Host: l.Addr().String()})
				}
				opened <- l
				return l, err
			}
			t.Cleanup(func() { listen = net.Listen })
			live := make(chan struct{})
			upstreamAsked = func() { close(live) }
			t.Cleanup(func() { upstreamAsked = func() {} })
			said := &locked{}
			log.SetOutput(said)
			t.Cleanup(func() { log.SetOutput(os.Stderr) })
			upstream := map[string]string{"edge": edgeSrv.URL, "edge/direct": edgeSrv.URL + "/direct", "app": app.URL}[c.upstream]
			alerts, access := filepath.Join(dir, c.name+".jsonl"), filepath.Join(dir, c.name+"-access.jsonl")
			done := make(chan error, 1)
			go func() {
				done <- run([]string{"serve", "--upstream", upstream, "--plan", plan, "--secret-file", secret,
					"--alert-log", alerts, "--access-log", access, "--sensor", "--trusted-proxies", "127.0.0.1"}, os.Stderr)
			}()
			l := <-opened
			if l == nil {
				t.Fatal("no listener")
			}
			if c.ends {
				select {
				case err := <-done:
					if err == nil || !strings.Contains(err.Error(), "it is the edge that routes the trap paths") || !strings.Contains(err.Error(), edgeSrv.URL) {
						t.Fatalf("got %v", err)
					}
				case <-time.After(20 * time.Second):
					l.Close()
					t.Fatal("serve went on with the edge as its upstream")
				}
				// The marked request was answered by serve itself: no trap
				// was read, nobody alerted, and it is no line of the access log.
				if b, _ := os.ReadFile(alerts); len(b) != 0 {
					t.Errorf("the question raised an alert:\n%s", b)
				}
				if b, _ := os.ReadFile(access); len(b) != 0 {
					t.Errorf("the question is in the access log:\n%s", b)
				}
				return
			}
			// serve goes on, and serves the trap through the edge.
			get := func(path string) (int, string) {
				req, _ := http.NewRequest(http.MethodGet, edgeSrv.URL+path, nil)
				if c.forHost != "" {
					req.Host = c.forHost
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					return 0, ""
				}
				defer resp.Body.Close()
				b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
				return resp.StatusCode, string(b)
			}
			before := asked.Load()
			var body string
			for i := 0; i < 200 && !strings.HasPrefix(body, "KEY="); i++ {
				time.Sleep(10 * time.Millisecond)
				_, body = get("/.env")
			}
			if !strings.HasPrefix(body, "KEY=") {
				t.Errorf("the trap through the edge: %q", body)
			}
			if c.forHost == "" && asked.Load() == before {
				t.Error("the app was not asked beside the trap")
			}
			if c.forHost != "" {
				// The question at start had the upstream's Host and went to
				// the app. A client's request has the site's: what serve
				// passes on for it comes back, once, and is answered 508
				// in place of going round.
				select { // until serve has asked for each path, they went to the app, and it took that in
				case <-live:
				case <-time.After(20 * time.Second):
					t.Fatal("serve did not finish asking its upstream")
				}
				if int(asked.Load()) < len(all) {
					t.Errorf("serve asked the app for %d paths, want %d", asked.Load(), len(all))
				}
				turns := turned.Load()
				status, _ := get("/robots.txt")
				if status != http.StatusLoopDetected {
					t.Errorf("robots.txt through an edge that sends serve's own request back: %d", status)
				}
				if n := turned.Load() - turns; n != 2 {
					t.Errorf("the edge sent %d requests to serve for one robots.txt, want the client's and the one that came back", n)
				}
				if log := said.String(); !strings.Contains(log, "came back (GET /robots.txt)") || !strings.Contains(log, edgeSrv.URL) {
					t.Errorf("the log does not say that a request came back:\n%s", log)
				}
			}
			if !strings.Contains(said.String(), "sensor mode: only the trap paths are expected here, so a fake secret sent to the app is not seen") {
				t.Errorf("the line at start does not say what a sensor does not see:\n%s", said.String())
			}
			// Each line of its access log says that a sensor wrote it. What
			// serve asked at start, and what came back to it, is no line of it.
			var lines []byte
			for i := 0; i < 200 && (len(lines) == 0 || c.forHost != "" && !strings.Contains(string(lines), "/robots.txt")); i++ { // written behind the answers
				time.Sleep(10 * time.Millisecond)
				lines, _ = os.ReadFile(access)
			}
			robots := 0
			for _, line := range strings.Split(strings.TrimSpace(string(lines)), "\n") {
				if strings.Contains(line, `"path":"/robots.txt"`) {
					robots++
				} else if !strings.Contains(line, `"path":"/.env"`) {
					t.Errorf("access log line: %s", line)
				}
				if !strings.Contains(line, `"sensor":true`) {
					t.Errorf("no sensor mark: %s", line)
				}
			}
			if want := map[bool]int{true: 1, false: 0}[c.forHost != ""]; robots != want {
				t.Errorf("%d lines for robots.txt, want %d:\n%s", robots, want, lines)
			}
			select {
			case err := <-done:
				t.Fatalf("serve ended: %v", err)
			default:
			}
			l.Close()
			<-done
		})
	}
}

// What serve passes on to its upstream carries the mark, and the request
// it logs and searches does not: a client cannot see it, and one that
// sends a mark of its own guess is a client like any other.
func TestASensorMarksOnlyWhatItPassesOn(t *testing.T) {
	up, _ := url.Parse("http://app.internal:3000")
	c := newCircle(up)
	now := time.Now()
	if other := newCircle(up); other.own(c.mark("GET", "/x", "", now), "GET", "/x", "", now) {
		t.Fatal("two serves have one mark")
	}
	var passed string
	next := c.out(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { passed = r.Header.Get(circleHeader) }), nil)
	in := httptest.NewRequest(http.MethodGet, "/x", nil)
	next.ServeHTTP(httptest.NewRecorder(), in)
	if !c.own(passed, "GET", "/x", "", now) || in.Header.Get(circleHeader) != "" {
		t.Errorf("passed on with %q, kept %q", passed, in.Header.Get(circleHeader))
	}
	reached := false
	h := c.wrap(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true }), up)
	guess := httptest.NewRequest(http.MethodGet, "/x", nil)
	guess.Header.Set(circleHeader, strings.Repeat("0", 32))
	h.ServeHTTP(httptest.NewRecorder(), guess)
	if !reached || c.seen.Load() {
		t.Errorf("a guessed mark: reached %v, seen %v", reached, c.seen.Load())
	}
	reached = false
	own := httptest.NewRequest(http.MethodGet, "/x", nil)
	own.Header.Set(circleHeader, passed)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, own)
	if reached || !c.seen.Load() || rec.Code != http.StatusLoopDetected {
		t.Errorf("its own mark: reached %v, seen %v, %d", reached, c.seen.Load(), rec.Code)
	}
}

// An app that echoes the headers it got gives the mark to a client: it counts
// for that very request, and for a minute.
func TestAMarkIsOfOneRequest(t *testing.T) {
	up, _ := url.Parse("http://app.internal:3000/shop/")
	now := time.Now()
	c := newCircle(up, []byte(edgeKey), []byte(oldEdgeKey))
	mark := c.mark("GET", "/shop/x", "", now)
	after := now.Add(90 * time.Second)
	for name, ok := range map[string]bool{
		"itself":                      c.own(mark, "GET", "/shop/x", "", now),
		"without the upstream's path": c.own(mark, "GET", "/x", "", now),
		"half a minute on":            c.own(mark, "GET", "/x", "", now.Add(30*time.Second)),
		"spelled with dots":           c.own(c.mark("GET", `/shop/y/%2E./.\x`, "", now), "GET", "/shop/x", "", now),
		"not with another nonce":      !c.own(mark[:11]+newNonce()+mark[43:108], "GET", "/x", "", now),
		"with the old secret alone":   newCircle(up, []byte(oldEdgeKey)).own(mark, "GET", "/x", "", now),
		"with its query":              c.own(c.mark("GET", "/shop/x", "a&b=%7e", now), "GET", "/x", "a=&b=~", now),
		"not another query":           !c.own(mark, "GET", "/x", "service=git-upload-pack", now),
		"not the query in the path":   !c.own(c.mark("GET", "/shop/x", "a=b", now), "GET", "/x%3Fa=b", "", now),
		"not another path":            !c.own(mark, "GET", "/.env", "", now),
		"not another method":          !c.own(mark, "POST", "/x", "", now),
		"not later":                   !c.own(mark, "GET", "/x", "", after),
		"not with another time on it": !c.own(strconv.FormatInt(after.Unix(), 10)+mark[10:108], "GET", "/x", "", after),
		"not three":                   !c.own(mark+","+mark[:108], "GET", "/x", "", now),
		"not among 15,000 commas":     !c.own(strings.Repeat(",", 15000)+mark, "GET", "/x", "", now),
		"not cut":                     !c.own(mark[:107], "GET", "/x", "", now),
	} {
		if !ok {
			t.Error(name)
		}
	}
	for path, want := range map[string]string{"/": "/", "/a/b": "/a/b", "/a/../b": "/b", "/a/..": "/", "/a/.": "/a/", "/../../b/": "/b/", `/a\%2e%2E\b`: "/b", "/a%2Fb": "/a%2Fb", "/.env": "/.env"} {
		if got := resolved(path); got != want {
			t.Errorf("%s is %s, want %s", path, got, want)
		}
	}
}

// A nonce counts while its request is with the app, for a loop once, with the
// whole of its mark, and not for the client it was made for. It is forgotten
// however the request ends.
func TestANonceLastsAsLongAsItsRequest(t *testing.T) {
	up, _ := url.Parse("http://app.internal:3000")
	c := newCircle(up, []byte(edgeKey), []byte(oldEdgeKey))
	came := func(mark, client string) (loop, replay bool) {
		r := httptest.NewRequest(http.MethodGet, "/changed?on=its+way", nil)
		r.RemoteAddr = client + ":0"
		r.Header.Set(circleHeader, mark)
		return c.back(r)
	}
	var last string
	for name, h := range map[string]func(mark string){
		"answered": func(string) {},
		"given up": func(string) { panic(http.ErrAbortHandler) },
		"came back": func(mark string) {
			forged := newCircle(up, []byte(edgeKey[1:]+"0"), []byte(oldEdgeKey))
			at := time.Now()
			for what, m := range map[string]string{
				"nothing but its nonce":      forged.markWith(mark[11:43], "GET", "/x", "", at),
				"a mark for another request": c.markWith(mark[11:43], "GET", "/y", "", at.Add(-time.Second)),
				"one of its two marks":       mark[:108],
				"a letter changed":           mark[:len(mark)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(mark, "0")],
			} {
				if loop, replay := came(m, "192.0.2.1"); loop || replay {
					t.Errorf("%s passes for the mark", what)
				}
			}
			if loop, replay := came(mark, "203.0.113.24"); loop || !replay {
				t.Error("the client's own replay is taken for a loop")
			}
			if loop, _ := came(mark, "192.0.2.1"); !loop {
				t.Error("a loop is not known")
			}
			if loop, replay := came(mark, "192.0.2.1"); loop || replay {
				t.Error("a loop is known twice")
			}
		},
	} {
		func() {
			defer func() { recover() }()
			r := httptest.NewRequest(http.MethodGet, "/x", nil)
			r.Header.Set(proxy.EdgeHeader, edgeKey)
			r.Header.Set("X-Forwarded-For", "203.0.113.24")
			proxy.RealIP(c.out(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				last = r.Header.Get(circleHeader)
				h(last)
			}), nil), nil, []byte(edgeKey)).ServeHTTP(httptest.NewRecorder(), r)
		}()
		if loop, replay := came(last, "192.0.2.1"); len(c.away) != 0 || loop || replay {
			t.Errorf("%s: its nonce is still held", name)
		}
	}
}

// A report made from a sensor's logs says that they do not hold all the
// client did, in its text and in what an export leaves out; one made from
// the logs of a serve in front of everything says no such thing.
func TestReportSaysWhatASensorDidNotSee(t *testing.T) {
	alerts := []string{
		alertLine("10:00:00", "203.0.113.24", "trap_hit", "normal", "suspect", "env", "GET", "/.env"),
	}
	sensor := func(line string) string { return line[:len(line)-1] + `,"sensor":true}` }
	seen := []string{accessLine("10:00:00", "203.0.113.24", "GET", "/.env", 200), accessLine("10:00:01", "203.0.113.24", "GET", "/robots.txt", 200)}
	const note, left = "note: serve ran as a sensor: it saw the requests for the trap paths alone", "what else the client asked of the app: serve ran as a sensor"
	const own = "serve ran as a sensor: only the trap paths came through it"
	for name, c := range map[string]struct {
		alerts, access []string
		want           bool
	}{
		"a sensor":            {alerts, []string{sensor(seen[0]), sensor(seen[1])}, true},
		"in front of the app": {alerts, seen, false},
		// One line of a sensor's is enough, wherever in the log it stands.
		"a sensor for a while": {alerts, []string{seen[0], sensor(seen[1])}, true},
		"a sensor at first":    {alerts, []string{sensor(seen[0]), seen[1]}, true},
		// The alert says so too, for a report that reads no access log of that time.
		"a sensor's alert": {[]string{sensor(alerts[0])}, seen, true},
	} {
		out, err := reportOn(t, c.alerts, c.access)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(out, note) != c.want {
			t.Errorf("%s: note %v, want %v:\n%s", name, !c.want, c.want, out)
		}
		// And with the client's own account, where it tells what the app answered it.
		if out, err = reportOn(t, c.alerts, c.access, "--client", "203.0.113.24"); err != nil || strings.Contains(out, own) != c.want {
			t.Errorf("%s, one client: %v, want the note %v:\n%s", name, err, c.want, out)
		}
		for _, format := range []string{"md", "json"} {
			out, err := reportOn(t, c.alerts, c.access, "--client", "203.0.113.24", "--export", format)
			if err != nil {
				t.Fatal(err)
			}
			if strings.Contains(out, left) != c.want {
				t.Errorf("%s, export %s: left out %v, want %v:\n%s", name, format, !c.want, c.want, out)
			}
		}
	}

	// With no request of the client's in the access log, or no access log,
	// a sensor's alert still keeps the report from saying the client asked
	// the app for nothing.
	marked := []string{sensor(alerts[0])}
	other := []string{sensor(accessLine("10:00:00", "198.51.100.9", "GET", "/robots.txt", 200))}
	out, err := reportOn(t, marked, other, "--client", "203.0.113.24")
	if err != nil || !strings.Contains(out, "The access log has no request from it. serve ran as a sensor, so that says nothing of") {
		t.Errorf("no request of its own: %v\n%s", err, out)
	}
	if out, err = reportOn(t, alerts, []string{accessLine("10:00:00", "198.51.100.9", "GET", "/robots.txt", 200)}, "--client", "203.0.113.24"); err != nil || !strings.Contains(out, "  The access log has no request from it.\n") {
		t.Errorf("no request of its own, in front of the app: %v\n%s", err, out)
	}
	for _, format := range []string{"md", "json"} {
		if out, err = reportOn(t, marked, nil, "--client", "203.0.113.24", "--export", format); err != nil || !strings.Contains(out, left) || !strings.Contains(out, "no access log was read") {
			t.Errorf("no access log, export %s: %v\n%s", format, err, out)
		}
	}

	// A client on a schedule: "asked the app for nothing else" is what a
	// sensor cannot know.
	steady := reads("203.0.113.7", "env", "/.env", 5*time.Minute, 30)
	once := []string{accessLine("00:00:00", "203.0.113.7", "GET", "/.env", 200)}
	if out, err = reportOn(t, steady, once); err != nil || !strings.Contains(out, "last at 02:25:00; asked the app for nothing else\n") {
		t.Errorf("on a schedule, in front of the app: %v\n%s", err, out)
	}
	if out, err = reportOn(t, steady, []string{sensor(once[0])}); err != nil || strings.Contains(out, "asked the app for nothing else") || !strings.Contains(out, "last at 02:25:00; what else it asked of the app is in the edge's log\n") {
		t.Errorf("on a schedule, a sensor: %v\n%s", err, out)
	}
}

// The head of each piece names the command that made it, whole: run again
// it makes the same piece. A file name that would break out of the comment
// is written quoted.
func TestEdgeNamesTheCommandThatMadeThePiece(t *testing.T) {
	dir := t.TempDir()
	plain := filepath.Join(dir, "plan.json")
	odd := filepath.Join(dir, "plan\nlocation @x { return 200; }\n.json")
	for _, f := range []string{plain, odd} {
		if err := os.WriteFile(f, []byte(edgePlan), 0o644); err != nil {
			t.Skipf("this file system takes no such name: %v", err)
		}
	}
	for kind, args := range map[string][]string{
		"nginx":  {"--to", "10.0.0.5:8080", "--app", "10.0.0.6:3000"},
		"caddy":  {"--to", "10.0.0.5:8080", "--app", "10.0.0.6:3000"},
		"worker": {"--to", "https://traps.shop.example"},
	} {
		var out strings.Builder
		if err := run(append([]string{"edge", "--plan", plain, "--for", kind}, args...), &out); err != nil {
			t.Fatal(err)
		}
		if want := "baitwire edge --plan " + plain + " --for " + kind + " " + strings.Join(args, " ") + "\n"; !strings.Contains(out.String(), want) {
			t.Errorf("%s: no %q in\n%s", kind, want, out.String())
		}
		out.Reset()
		if err := run(append([]string{"edge", "--plan", odd, "--for", kind}, args...), &out); err != nil {
			t.Fatal(err)
		}
		mark := "#"
		if kind == "worker" {
			mark = "//"
		}
		for i, line := range strings.Split(out.String(), "\n") {
			if strings.Contains(line, "@x") && !strings.HasPrefix(line, mark) {
				t.Errorf("%s: line %d is the file name's, outside the comment: %q", kind, i+1, line)
			}
		}
		if !strings.Contains(out.String(), `\nlocation @x { return 200; }\n.json"`) {
			t.Errorf("%s: the odd name is not written quoted:\n%s", kind, out.String())
		}
	}
	// Left out, --to is written as the default it was.
	if out, _ := edge(t, edgePlan, "--for", "nginx"); !strings.Contains(out, " --for nginx --to 127.0.0.1:8080\n") {
		t.Errorf("no --to in\n%s", out)
	}
}

// workerHarness runs the Worker edge wrote, as worker.mjs beside it, with
// a fetch in place of Cloudflare's: it notes each request the Worker
// sends, to baitwire or to the origin, and answers as told.
const workerHarness = `import worker from "./worker.mjs";
const calls = [];
let mode = "ok";
globalThis.fetch = async (input, init) => {
  const req = input instanceof Request ? input : new Request(input, init);
  const trap = req.url.startsWith("https://traps.shop.example");
  const body = req.method === "GET" || req.method === "HEAD" ? "" : await req.text();
  calls.push({ to: trap ? "baitwire" : "origin", method: req.method, url: req.url, redirect: init?.redirect ?? req.redirect,
    xff: req.headers.get("x-forwarded-for"), xfh: req.headers.get("x-forwarded-host"), xfp: req.headers.get("x-forwarded-proto"), edge: req.headers.get("x-baitwire-edge"), body });
  if (!trap) return new Response("ORIGIN", { status: 200 });
  if (mode === "throw") throw new TypeError("connect failed");
  if (typeof mode === "number") return new Response("ITS OWN", { status: mode });
  return new Response("TRAP", { status: 200 });
};
const out = {};
async function run(name, answers, url, init = {}, env = { BAITWIRE_EDGE_SECRET: "the-secret\n" }) {
  calls.length = 0;
  mode = answers;
  const req = new Request(url, { ...init, headers: { "CF-Connecting-IP": "203.0.113.9", "X-Forwarded-For": "10.9.9.9", "X-Baitwire-Edge": "the client's" } });
  let got;
  try {
    const res = await worker.fetch(req, env);
    got = res.status + " " + (await res.text());
  } catch (e) {
    got = "THROWS " + e;
  }
  out[name] = { got, calls: [...calls] };
}
await run("page", "ok", "https://shop.example/cart?x=1");
await run("trap", "ok", "https://shop.example/.env?a=b");
await run("spelling", "ok", "https://shop.example/%2eenv");
await run("in a folder", "ok", "https://shop.example/svc/llm/v1/models");
await run("beside a folder", "ok", "https://shop.example/svc/llmx");
await run("post", "ok", "https://shop.example/api/internal/export", { method: "POST", body: "key=abc" });
await run("post, away", "throw", "https://shop.example/api/internal/export", { method: "POST", body: "key=abc" });
await run("no binding", "ok", "https://shop.example/.env", {}, {});
for (const status of [502, 520, 521, 530]) {
  await run("post, status " + status, status, "https://shop.example/api/internal/export", { method: "POST", body: "key=abc" });
}
await run("away", "throw", "https://shop.example/robots.txt");
for (const status of [404, 500, 502, 503, 504, 520, 521, 522, 523, 524, 530]) {
  await run("status " + status, status, "https://shop.example/robots.txt");
}
console.log(JSON.stringify(out));
`

// The Worker, run: what the text of it promises holds when it is run. It
// runs under Node where there is one, with Node's own fetch API, which is
// the one a Worker has; on Cloudflare itself it was not run.
func TestTheWorkerRoutesAsItSays(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node here to run the Worker in")
	}
	plan := strings.Replace(edgePlan, `{"id":"backup",`, `{"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"},{"id":"backup",`, 1)
	js, err := edge(t, plan, "--for", "worker", "--to", "https://traps.shop.example")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	for name, text := range map[string]string{"worker.mjs": js, "harness.mjs": workerHarness} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command(node, "harness.mjs")
	cmd.Dir = dir
	raw, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("node: %v\n%s", err, exit.Stderr)
		}
		t.Fatal(err)
	}
	type call struct{ To, Method, URL, Redirect, Xff, Xfh, Xfp, Edge, Body string }
	var out map[string]struct {
		Got   string
		Calls []call
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	to := func(name string) (where []string) {
		for _, c := range out[name].Calls {
			where = append(where, c.To)
		}
		return where
	}
	// A page of the site's, and another spelling of a trap's path, never reach baitwire.
	if got := out["in a folder"]; got.Got != "200 TRAP" || !slices.Equal(to("in a folder"), []string{"baitwire"}) {
		t.Errorf("below a trap's folder: %+v", got)
	}
	for _, name := range []string{"page", "spelling", "beside a folder"} {
		if got := out[name]; got.Got != "200 ORIGIN" || !slices.Equal(to(name), []string{"origin"}) {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A trap goes to baitwire as it was asked, with who asked it and for
	// what site: the client's own word for its address is replaced.
	trap := out["trap"]
	if trap.Got != "200 TRAP" || len(trap.Calls) != 1 {
		t.Fatalf("a trap: %+v", trap)
	}
	if c := trap.Calls[0]; c != (call{"baitwire", "GET", "https://traps.shop.example/.env?a=b", "manual", "203.0.113.9", "shop.example", "https", "the-secret", ""}) {
		t.Errorf("a trap was asked for as %+v", c)
	}
	// The origin is never sent the secret, and without the binding the
	// client's own word for it is dropped.
	for name, got := range out {
		for _, c := range got.Calls {
			if c.To == "origin" && c.Edge == "the-secret" || name == "no binding" && c.Edge != "" {
				t.Errorf("%s: %s was sent %q", name, c.To, c.Edge)
			}
		}
	}
	if !strings.Contains(js, "wrangler secret put BAITWIRE_EDGE_SECRET") {
		t.Errorf("the head does not say where the secret comes from:\n%s", js)
	}
	if c := out["post"].Calls; len(c) != 1 || c[0].Method != "POST" || c[0].Body != "key=abc" {
		t.Errorf("a POST to a trap: %+v", out["post"])
	}
	// While baitwire cannot be reached the request goes to the origin whole,
	// its body with it. One that changes something is not sent twice: where
	// baitwire may have had it, the origin may have too.
	if away := out["post, status 521"]; away.Got != "200 ORIGIN" || !slices.Equal(to("post, status 521"), []string{"baitwire", "origin"}) || away.Calls[1].Body != "key=abc" || away.Calls[1].Method != "POST" {
		t.Errorf("a POST while baitwire is away: %+v", away)
	}
	for name, want := range map[string]string{"post, away": "502 ", "post, status 502": "502 ITS OWN", "post, status 520": "520 ITS OWN"} {
		if got := out[name]; got.Got != want || !slices.Equal(to(name), []string{"baitwire"}) {
			t.Errorf("%s: %+v, want %q", name, got, want)
		}
	}
	if got := out["away"]; got.Got != "200 ORIGIN" {
		t.Errorf("a read while baitwire is away: %+v", got)
	}
	// So does one that Cloudflare answered for a baitwire it did not
	// reach. An answer of baitwire's own is the client's, and so is a 504
	// or 524: baitwire was reached and took long.
	for status, away := range map[int]bool{404: false, 500: false, 503: false, 504: false, 524: false, 502: true, 520: true, 521: true, 522: true, 523: true, 530: true} {
		name := "status " + strconv.Itoa(status)
		want, where := strconv.Itoa(status)+" ITS OWN", []string{"baitwire"}
		if away {
			want, where = "200 ORIGIN", []string{"baitwire", "origin"}
		}
		if got := out[name]; got.Got != want || !slices.Equal(to(name), where) {
			t.Errorf("baitwire's address answers %d: %+v, want %q by way of %v", status, got, want, where)
		}
	}
}
