package scan

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

func propose(t *testing.T, dir string) (*guard.Plan, []byte) {
	t.Helper()
	raw, err := Propose(inspect(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	p, err := guard.ParsePlan(raw)
	if err != nil {
		t.Fatalf("the proposed plan does not parse: %v\n%s", err, raw)
	}
	return p, raw
}

func decoy(p *guard.Plan, path string) *guard.Decoy {
	for i := range p.Decoys {
		if p.Decoys[i].Path == path {
			return &p.Decoys[i]
		}
	}
	return nil
}

func TestProposeBuildsTheTrapsFromTheProject(t *testing.T) {
	p, raw := propose(t, "node-app")
	if bytes.Contains(raw, []byte("sk_live_real_value_never_read")) {
		t.Fatal("scan read the project's real .env")
	}
	env := decoy(p, "/.env")
	if env == nil {
		t.Fatalf("no /.env trap:\n%s", raw)
	}
	for _, want := range []string{
		"NODE_ENV=production\n", "STRIPE_SECRET_KEY=sk_live_{{alnum24 STRIPE_SECRET_KEY}}\n", "JWT_SECRET={{hex JWT_SECRET}}\n",
		"DATABASE_URL=postgres://order-desk:{{hex DATABASE_URL}}@localhost:5432/order-desk\n", "SMTP_HOST=localhost\n", "PORT=8080\n",
		"LOG_FORMAT=json\n",
		"ADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}\n", "/api/v1/internal/export",
	} {
		if !strings.Contains(env.Body, want) {
			t.Errorf("/.env lacks %q:\n%s", want, env.Body)
		}
	}
	ep := decoy(p, "/api/v1/internal/export")
	if ep == nil || ep.Requires != "ADMIN_API_TOKEN" {
		t.Fatalf("no locked export endpoint beside the app's own API:\n%s", raw)
	}
	if !slices.Contains(p.RobotsDisallow, "/api/v1/internal/") || !slices.Contains(p.RobotsDisallow, "/backup/") {
		t.Fatalf("robots %v", p.RobotsDisallow)
	}
	if decoy(p, "/openapi.json") == nil || decoy(p, "/backup/config.json") == nil || decoy(p, "/.git/config") == nil {
		t.Fatalf("missing a file trap:\n%s", raw)
	}
}

func TestProposeAvoidsTheAppsOwnRoutes(t *testing.T) {
	p := inspect(t, "node-app")
	p.Routes = append(p.Routes, "/api/v1/{section}/export")
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte(`"/api/v1/internal/export"`)) {
		t.Fatalf("the endpoint trap sits on a route the app answers:\n%s", raw)
	}
}

// The locked endpoint is in no router of the app's own: scan may not have
// read what that router answers.
func TestTheEndpointIsInNoRouterOfTheApp(t *testing.T) {
	for _, c := range []struct{ mounts, routers []string }{
		{[]string{"/api", "/api/internal"}, nil},
		{[]string{"/api", "/API/Internal/"}, nil},
		{[]string{"/internal", "/api/internal"}, nil},
		{[]string{"/{tenant}"}, nil},
		{[]string{"/api", "/internal", "/ops"}, []string{"/api/internal", "/api/ops"}}, // a router's router: router.use('/internal', x) under app.use('/api', router)
	} {
		for i := range 40 { // the folder is drawn: one of them is internal
			p := &Project{Stack: "node-express", Org: "acme", Repo: "shop" + strconv.Itoa(i), Mounts: c.mounts}
			raw, err := Propose(p)
			if err != nil {
				t.Fatalf("%v: %v", c.mounts, err)
			}
			plan, _ := guard.ParsePlan(raw)
			at := plan.Decoys[slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })].Path
			for _, m := range append(c.routers, c.mounts...) {
				if m = strings.ToLower(strings.TrimSuffix(m, "/")); m != "/api" && strings.HasPrefix(at, m+"/") {
					t.Fatalf("the endpoint %s is inside the router at %s", at, m)
				}
			}
		}
	}
}

// The owner's own name may hold a word that would be a tell on its own.
func TestProposeTakesTheOwnersNames(t *testing.T) {
	for _, site := range []string{"https://smartexpress.example", "https://canary.shop.example"} {
		p := inspect(t, "node-app")
		p.PublicURL = site
		if _, err := Propose(p); err != nil {
			t.Errorf("%s: %v", site, err)
		}
	}
}

func TestProposeIsStable(t *testing.T) {
	// The backup's and the export's dates are drawn for each scan, as for each deployment.
	date := regexp.MustCompile(`[A-Z][a-z]{2}, \d{2} [A-Z][a-z]{2} \d{4} [\d:]{8} GMT|\d+/\d+/\d{4} [\d:]{7,8} [AP]M|\d{2}-[A-Z][a-z]{2}-\d{4} \d\d:\d\d|\d{4}-\d\d-\d\dT[\d:]{8}|\d{10} \+0000|"body": "RElSQ[^"]*"`)
	for _, app := range []string{"node-app", "laravel-app"} {
		_, a := propose(t, app)
		_, b := propose(t, app)
		if a, b = date.ReplaceAll(a, nil), date.ReplaceAll(b, nil); !bytes.Equal(a, b) {
			t.Fatalf("%s: two scans of the same project gave different plans", app)
		}
	}
}

func TestWriteNeverOverwrites(t *testing.T) {
	dir := t.TempDir()
	plan, secret := filepath.Join(dir, "plan.json"), filepath.Join(dir, "secret")
	if kept, err := Write(plan, secret, []byte("{}")); err != nil || kept {
		t.Fatal(kept, err)
	}
	st, _ := os.Stat(secret)
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("secret mode %v", st.Mode())
	}
	first, err := guard.LoadSecret(secret)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Write(plan, filepath.Join(dir, "other"), []byte("{}")); err == nil {
		t.Fatal("an existing plan was overwritten")
	}
	// A new plan for the same deployment keeps its secret: with another, every
	// fake secret already handed out would stop being recognised.
	if kept, err := Write(filepath.Join(dir, "p2"), secret, []byte("{}")); err != nil || !kept {
		t.Fatalf("a second scan: kept %v, %v", kept, err)
	}
	if again, err := guard.LoadSecret(secret); err != nil || !bytes.Equal(first, again) {
		t.Fatalf("the secret changed: %v", err)
	}
	// Some other file at that path is neither used nor replaced.
	notes := filepath.Join(dir, "notes")
	os.WriteFile(notes, []byte("shopping"), 0o600)
	if _, err := Write(filepath.Join(dir, "p3"), notes, []byte("{}")); err == nil {
		t.Fatal("a file that is no secret was taken for one")
	}
	if _, err := os.Stat(filepath.Join(dir, "p3")); err == nil {
		t.Fatal("a plan was written with no secret to serve it")
	}
}

func TestAMountIsAPrefixNotARoute(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"package.json": `{"name": "shop", "dependencies": {"express": "^4"}}`,
		"server.js": "app.use('/rest', router)\napp.use('/static', express.static('public'))\napp.use('/assets', serveStatic('a'))\n" +
			"router.get('/orders/:id', show)\nrouter.get('/orders', list)\nrouter.route('/carts/:id').get(show).put(save)\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(p.Routes, "/rest") || !slices.Contains(p.Routes, "/carts/{id}") || !slices.Equal(p.Mounts, []string{"/rest"}) {
		t.Fatalf("routes %v, mounts %v", p.Routes, p.Mounts)
	}
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"/rest/internal/export"`)) {
		t.Fatalf("routes on a router mounted at /rest are relative to it; the endpoint belongs under /rest:\n%s", raw)
	}
}

func TestWriteLeavesNothingWhenItFails(t *testing.T) {
	f := filepath.Join(t.TempDir(), "same")
	if _, err := Write(f, f, []byte("{}")); err == nil {
		t.Fatal("the plan and the secret cannot be one file")
	}
	if _, err := os.Stat(f); !os.IsNotExist(err) {
		t.Fatalf("a failed write left a file behind: %v", err)
	}
	// It takes back only what it wrote: a secret that was there stays.
	secret := filepath.Join(t.TempDir(), "secret")
	os.WriteFile(secret, []byte("8d1f4b7ce02a96537be8d01c4fa3629e5b70c8d9146ea2f3b5078dc1e9f6a432"), 0o600)
	if _, err := Write(filepath.Join(filepath.Dir(secret), "no such folder", "plan"), secret, []byte("{}")); err == nil {
		t.Fatal("a plan was written into a folder that is not there")
	}
	if _, err := guard.LoadSecret(secret); err != nil {
		t.Fatalf("a failed write took the old secret with it: %v", err)
	}
}

// An app no profile fits gets the generic one when asked: its example env
// file and spec, and traps any web app may have.
func TestGenericFitsAnyApp(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"mix.exs":      "defp deps, do: [{:phoenix, \"~> 1.8\"}]\n",
		".env.example": "SECRET_KEY_BASE=\nRAILS_MAX_THREADS=5\n",
		"openapi.yaml": "paths:\n  /api/v2/orders:\n    get: {}\n",
	} {
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	}
	if _, err := Inspect(dir, ""); err == nil || !strings.Contains(err.Error(), "--stack generic") {
		t.Fatalf("the error should name the generic profile: %v", err)
	}
	if _, err := Inspect(dir, "rails"); err == nil || !strings.Contains(err.Error(), "dotnet-aspnet, generic") {
		t.Fatalf("an unknown profile is refused with the list: %v", err)
	}
	p, err := Inspect(dir, "generic")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	var plan guard.Plan
	json.Unmarshal(raw, &plan)
	if e := decoy(&plan, "/.env"); e == nil || !strings.Contains(e.Body, "SECRET_KEY_BASE={{hex SECRET_KEY_BASE}}\nRAILS_MAX_THREADS=5\n") {
		t.Fatalf("got\n%s", raw)
	}
	if decoy(&plan, "/api/v2/internal/export") == nil {
		t.Fatalf("the export goes beside the spec's API:\n%s", raw)
	}
}

// A link in a trap, or a redirect's Location, leads to another trap: a
// listing or an index whose links end at the app's not-found page gives the
// traps away. "../" leads to the app's home page, and the CPU profile and
// the trace in Go's pprof index are left to the app on purpose.
func TestEveryLinkInATrapLeadsToATrap(t *testing.T) {
	reLink := regexp.MustCompile(`href=["']([^"'#?]*)|"href"\s*:\s*"https?://[^/"]+([^"?]*)"`)
	for _, dir := range []string{"node-app", "flask-app", "fastapi-app", "django-app", "laravel-app", "go-app", "spring-app", "rails-app", "dotnet-app", "nextjs-app"} {
		p, _ := propose(t, dir)
		for _, d := range p.Decoys {
			var links []string
			for _, m := range reLink.FindAllStringSubmatch(d.Body, -1) {
				links = append(links, m[1]+m[2])
			}
			if loc := d.Headers["Location"]; loc != "" {
				links = append(links, loc)
			}
			for _, link := range links {
				if link == "" || strings.Contains(link, "://") || strings.Contains(link, "{") {
					continue
				}
				if !strings.HasPrefix(link, "/") {
					dirLink := strings.HasSuffix(link, "/")
					if link = path.Join(path.Dir(d.Path+"x"), link); dirLink && link != "/" {
						link += "/"
					}
				}
				if link == "/" || link == "/debug/pprof/profile" || link == "/debug/pprof/trace" {
					continue
				}
				if decoy(p, link) == nil {
					t.Errorf("%s: %s links to %s, which is no trap", dir, d.Path, link)
				}
			}
		}
	}
}

// nginx's listing gives each file's size, right-aligned in 19 columns after
// the date; it must be the size the file is then served at.
func TestAListingGivesTheSizeAFileIsServedAt(t *testing.T) {
	reRow := regexp.MustCompile(`<a href="([^"]+)">[^<]*</a> +\d\d-\w{3}-\d{4} \d\d:\d\d ( {0,18}\d+)\r\n`)
	for _, c := range [][2]string{{"laravel-app", ""}, {"spring-app", ""}, {"rails-app", ""}, {"dotnet-app", ""}, {"nextjs-app", ""}, {"node-app", "generic"}} {
		p, err := Inspect(filepath.Join("testdata", c[0]), c[1])
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		rows := 0
		for _, d := range plan.Decoys {
			for _, m := range reRow.FindAllStringSubmatch(d.Body, -1) {
				rows++
				f := decoy(plan, d.Path+m[1])
				if f == nil || len(m[2]) != 19 || strings.TrimSpace(m[2]) != strconv.Itoa(guard.Size(f.Text())) {
					t.Errorf("%s: %s lists %s at %q", c[0], d.Path, m[1], m[2])
				}
			}
		}
		if rows == 0 {
			t.Errorf("%s: no listing row", c[0])
		}
	}
}

// A trap never stands in front of a path the app serves itself.
func TestNoTrapShadowsTheApp(t *testing.T) {
	const boot = "<project><groupId>com.acme</groupId><artifactId>billing</artifactId><parent><groupId>org.springframework.boot</groupId></parent></project>"
	for _, c := range []struct {
		name, stack string
		files       map[string]string
		gone        []string // paths no trap may take
		kept        string   // a trap that stays
	}{
		{"a route on a .NET group", "dotnet-aspnet", map[string]string{
			"Api.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
			"Program.cs": "var api = app.MapGroup(\"/api\");\napi.MapGet(\"/internal/export\", () => 1);\napi.MapGet(\"/orders\", () => 1);\n",
		}, []string{"/api/internal/export"}, "/.env"},
		{"gin's pprof middleware", "go-http", map[string]string{
			"go.mod":  "module github.com/acme/orders\n",
			"main.go": "import \"github.com/gin-contrib/pprof\"\nfunc main() { r := gin.New(); pprof.Register(r) }\n",
		}, []string{"/debug/pprof/", "/debug/pprof/heap"}, "/.env"},
		{"chi's profiler", "go-http", map[string]string{
			"go.mod":  "module github.com/acme/orders\n",
			"main.go": "func main() { r := chi.NewRouter(); r.Mount(\"/debug\", middleware.Profiler()) }\n",
		}, []string{"/debug/pprof/", "/debug/pprof/cmdline"}, "/.env"},
		{"an actuator in a module", "java-spring", map[string]string{
			"pom.xml":     boot,
			"app/pom.xml": "<project><dependencies><dependency><artifactId>spring-boot-starter-actuator</artifactId></dependency></dependencies></project>",
		}, []string{"/actuator", "/actuator/health"}, "/actuator/env"},
		{"an actuator from a version catalog", "java-spring", map[string]string{
			"pom.xml":                   boot,
			"build.gradle.kts":          "dependencies { implementation(libs.spring.boot.starter.actuator) }\n",
			"gradle/libs.versions.toml": "[libraries]\n",
		}, []string{"/actuator", "/actuator/info"}, "/.env"},
		{"springdoc", "java-spring", map[string]string{
			"pom.xml": "<project><parent><groupId>org.springframework.boot</groupId></parent><dependencies><dependency><groupId>org.springdoc</groupId><artifactId>springdoc-openapi-starter-webmvc-ui</artifactId></dependency></dependencies></project>",
		}, []string{"/v3/api-docs"}, "/actuator/env"},
		{"springdoc from a version catalog", "java-spring", map[string]string{
			"pom.xml":                   boot,
			"build.gradle.kts":          "dependencies { implementation(libs.springdoc.openapi.starter.webmvc.ui) }\n",
			"gradle/libs.versions.toml": "[libraries]\n",
		}, []string{"/v3/api-docs"}, "/actuator/env"},
		{"springfox", "java-spring", map[string]string{
			"pom.xml":      boot,
			"build.gradle": "dependencies { implementation 'io.springfox:springfox-boot-starter:3.0.0' }\n",
		}, []string{"/v3/api-docs"}, "/.env"},
		{"no API docs of its own", "java-spring", map[string]string{
			"pom.xml": boot,
		}, nil, "/v3/api-docs"},
		{"a Flask page where the backups would be", "python-flask", map[string]string{
			"requirements.txt": "flask\n",
			"app.py":           "@app.route('/backup')\ndef backup(): pass\n",
		}, []string{"/backup", "/backup/"}, "/.env"},
		{"a ServeMux subtree", "go-http", map[string]string{
			"go.mod":  "module github.com/acme/orders\n",
			"main.go": "func main() { mux := http.NewServeMux(); mux.Handle(\"/backup/\", files) }\n",
		}, []string{"/backup/", "/backup/config.yaml"}, "/.env"},
		{"a Laravel web group", "php-laravel", map[string]string{
			"composer.json":  `{"require":{"laravel/framework":"^11.0"}}`,
			"routes/web.php": "<?php\nRoute::prefix('backup')->group(function () { Route::get('/', [Backups::class, 'index']); });\n",
		}, []string{"/backup", "/backup/", "/backup/env.backup"}, "/.env"},
		{"Django's admin site", "python-django", map[string]string{ // a catch-all is not the app's API: no endpoint under it, and no error
			"requirements.txt": "django\n",
			"shop/urls.py":     "urlpatterns = [\n    path('admin/', admin.site.urls),\n    path('users/<int:pk>/', views.user),\n]\n",
		}, []string{"/admin/internal/export", "/users/internal/export"}, "/api/internal/export"},
		{"a POST route on a router of another name", "node-express", map[string]string{ // the lock answers POST, and check's GET sees Express's plain 404
			"package.json": `{"name":"shop","dependencies":{"express":"^4"}}`,
			"server.js":    "const adminRouter = express.Router()\nadminRouter.post('/internal/export', queue)\nuserRoutes.get('/backup/:file', send)\napp.use('/api', adminRouter)\n",
		}, []string{"/api/internal/export", "/backup/config.json"}, "/.env"},
		{"an API that is all a catch-all", "node-express", map[string]string{ // a proxy, maybe: the endpoint goes to the root
			"package.json": `{"name":"shop","dependencies":{"express":"^4"}}`,
			"server.js":    "app.all('/api/*', proxy)\n",
		}, []string{"/api/internal/export"}, "/internal/export"},
		{"an exposed env endpoint", "java-spring", map[string]string{
			"pom.xml":                            boot,
			"src/main/resources/application.yml": "management:\n  endpoints:\n    web:\n      exposure:\n        include:\n          - health\n          - env\n",
		}, []string{"/actuator/env"}, "/actuator/health"},
	} {
		dir := t.TempDir()
		for name, body := range c.files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
			os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
		}
		p, err := Inspect(dir, c.stack)
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		for _, g := range c.gone {
			if decoy(plan, g) != nil || slices.Contains(plan.RobotsDisallow, g) {
				t.Errorf("%s: a trap or robots.txt takes %s", c.name, g)
			}
		}
		if decoy(plan, c.kept) == nil {
			t.Errorf("%s: no trap at %s", c.name, c.kept)
		}
	}
}

// Spring's and ASP.NET's JWT bearer locks refuse a token that is no JWT as
// invalid, and a missing one with a bare "Bearer"; Rails' token lock answers
// both alike.
func TestABearerLockRefusesABadToken(t *testing.T) {
	for app, want := range map[string]string{
		"spring-app": `Bearer error="invalid_token", error_description="An error occurred while attempting to decode the Jwt: Malformed token", error_uri="https://tools.ietf.org/html/rfc6750#section-3.1"`,
		"dotnet-app": `Bearer error="invalid_token"`,
		"rails-app":  "",
	} {
		p, _ := propose(t, app)
		var lock *guard.Decoy
		for i := range p.Decoys {
			if p.Decoys[i].Requires != "" && !p.Decoys[i].Guessed {
				lock = &p.Decoys[i]
			}
		}
		if lock == nil || lock.RejectedHeaders["Www-Authenticate"] != want {
			t.Errorf("%s: %+v", app, lock)
		}
	}
}

// An app that answers under /backup/ itself keeps its routes: the file
// trap there is left out, and with it the listing that gives its size and
// the redirect to that listing; the scan still writes a plan.
func TestALeftOutFileTakesItsListingAlong(t *testing.T) {
	for _, c := range []struct{ stack, file, src string }{
		{"java-spring", "src/main/java/B.java", "@RestController\n@RequestMapping(\"/backup\")\npublic class B {\n  @GetMapping(\"/{id}\")\n  String get() { return \"\"; }\n}\n"},
		{"go-http", "main.go", "package main\n\nfunc main() { http.HandleFunc(\"GET /backup/{name}\", h) }\n"},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("org.springframework.boot"), 0o644)
		os.WriteFile(filepath.Join(dir, "go.mod"), []byte("module github.com/acme/orders\n"), 0o644)
		os.MkdirAll(filepath.Dir(filepath.Join(dir, c.file)), 0o755)
		os.WriteFile(filepath.Join(dir, c.file), []byte(c.src), 0o644)
		p, err := Inspect(dir, c.stack)
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		for _, d := range plan.Decoys {
			if strings.HasPrefix(d.Path, "/backup") && d.Requires == "" { // the export goes beside the app's routes, wherever they are
				t.Errorf("%s: %s is still a trap", c.stack, d.Path)
			}
		}
		if decoy(plan, "/.env") == nil {
			t.Errorf("%s: the other traps went too", c.stack)
		}
	}
}

// A YAML config holds a switch and a whole number bare, as a typed field
// reads them, and the rest quoted.
func TestYAMLSettingsHoldYAMLValues(t *testing.T) {
	for value, want := range map[string]string{
		"8080": "8080", "0": "0", "0755": `"0755"`, "1.5": `"1.5"`, "0.25": "0.25", "true": "true", "False": "false",
		"info": `"info"`, ":8080": `":8080"`, "": `""`, `say "hi" \ bye`: `"say \"hi\" \\ bye"`,
	} {
		if got := yaml(value); got != want {
			t.Errorf("yaml(%q) = %s, want %s", value, got, want)
		}
	}
	p, _ := propose(t, "go-app")
	if c := decoy(p, "/backup/config.yaml"); c == nil || !strings.Contains(c.Body, "\nport: 8080\n") || !strings.Contains(c.Body, "\nlisten_addr: \":8080\"\n") {
		t.Errorf("%+v", c)
	}
}

// A file with no extension, or one no server knows, goes out as
// application/octet-stream from Express, Spring, Werkzeug, Django,
// http.server and nginx's stock configuration; Go's file server sniffs it.
func TestDotfilesAreServedAsTheirServerServesThem(t *testing.T) {
	for app, want := range map[string]string{"node-app": "application/octet-stream", "flask-app": "application/octet-stream", "fastapi-app": "application/octet-stream",
		"django-app": "application/octet-stream", "spring-app": "application/octet-stream", "dotnet-app": "application/octet-stream",
		"laravel-app": "application/octet-stream", "rails-app": "application/octet-stream", "nothing": "application/octet-stream", "go-app": "text/plain; charset=utf-8"} {
		var p *guard.Plan
		if app == "nothing" {
			p = must(t, &Project{Stack: "generic", Org: "acme", Repo: "shop"})
		} else {
			p, _ = propose(t, app)
		}
		for _, path := range []string{"/.env", "/.git/HEAD", "/.git/config"} {
			if d := decoy(p, path); d == nil || d.ContentType != want {
				t.Errorf("%s %s: %+v", app, path, d)
			}
		}
	}
}

// Dates are the deployment's own, never baitwire's: the export names a time
// in the last week, and an nginx listing dates its file as the file's
// Last-Modified does, a week to two months back.
func TestDatesAreTheDeploymentsOwn(t *testing.T) {
	reExported := regexp.MustCompile(`"exported_?[aA]t": ?"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.000000)?Z"`)
	nginx := map[string]string{"laravel-app": "/backup/env.backup", "rails-app": "/backup/production.env",
		"spring-app": "/backup/application-prod.properties", "dotnet-app": "/backup/appsettings.Production.json"}
	for _, app := range []string{"django-app", "dotnet-app", "fastapi-app", "flask-app", "go-app", "laravel-app", "node-app", "rails-app", "spring-app"} {
		p, _ := propose(t, app)
		var locked *guard.Decoy
		for i := range p.Decoys {
			if p.Decoys[i].Requires != "" && !p.Decoys[i].Guessed {
				locked = &p.Decoys[i]
			}
		}
		m := reExported.FindStringSubmatch(locked.Body)
		if m == nil {
			t.Errorf("%s: no export date in %q", app, locked.Body)
			continue
		}
		if at, err := time.Parse("2006-01-02T15:04:05", m[1]); err != nil || time.Since(at) < time.Hour || time.Since(at) > 7*24*time.Hour {
			t.Errorf("%s: exported at %s", app, m[1])
		}
		if path, ok := nginx[app]; ok {
			mod, err := http.ParseTime(decoy(p, path).Headers["Last-Modified"])
			if err != nil || !strings.Contains(decoy(p, "/backup/").Body, mod.Format("02-Jan-2006 15:04")+" ") {
				t.Errorf("%s: the listing does not date %s as its Last-Modified does: %v", app, path, err)
			}
		}
	}
}

// The export and its refusal are written as the app's framework writes JSON:
// compact; with keys sorted and a newline after as Flask's jsonify does; a
// newline after as Go's json.Encoder does and nothing after as Express,
// Fastify, Starlette and Django REST framework do; with camelCase names as
// Jackson and System.Text.Json give a field.
func TestTheExportIsWrittenAsTheFrameworkWritesJSON(t *testing.T) {
	newline := map[string]bool{"flask-app": true, "go-app": true}
	camel := map[string]bool{"spring-app": true, "dotnet-app": true}
	reKey := regexp.MustCompile(`"(\w+)":`)
	for _, app := range []string{"django-app", "dotnet-app", "fastapi-app", "fastify-app", "flask-app", "go-app", "laravel-app", "nest-app", "node-app", "rails-app", "spring-app"} {
		p, _ := propose(t, app)
		i := slices.IndexFunc(p.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })
		for _, b := range []string{p.Decoys[i].Body, p.Decoys[i].LockedBody} {
			if !json.Valid([]byte(b)) {
				continue // a refusal in text, or none
			}
			one := strings.TrimSuffix(b, "\n")
			var compact bytes.Buffer
			json.Compact(&compact, []byte(one))
			if compact.String() != one || (one != b) != newline[app] {
				t.Errorf("%s: %q", app, b)
			}
			if app == "flask-app" {
				var v any
				json.Unmarshal([]byte(b), &v)
				var sorted bytes.Buffer
				enc := json.NewEncoder(&sorted)
				enc.SetEscapeHTML(false)
				enc.Encode(v)
				if sorted.String() != b {
					t.Errorf("%s: keys not sorted as jsonify sorts them: %q", app, b)
				}
			}
			for _, m := range reKey.FindAllStringSubmatch(b, -1) {
				if camel[app] && strings.Contains(m[1], "_") {
					t.Errorf("%s: key %s", app, m[1])
				}
			}
		}
	}
}

// A Spring app's pod is named as Kubernetes names it, and differently by each scan.
func TestThePodIsNamedAsKubernetesNamesIt(t *testing.T) {
	re := regexp.MustCompile(`"HOSTNAME":\{"value":"[\w.-]+?-([4-9bcdf]{1,10}-[bcdfghjklmnpqrstvwxz2456789]{5})"`)
	var names []string
	for range 2 {
		p, _ := propose(t, "spring-app")
		i := slices.IndexFunc(p.Decoys, func(d guard.Decoy) bool { return strings.HasSuffix(d.Path, "/actuator/env") })
		if i < 0 {
			t.Fatal("no actuator env")
		}
		m := re.FindStringSubmatch(p.Decoys[i].Body)
		if m == nil {
			t.Fatalf("no pod name in %s", p.Decoys[i].Body)
		}
		names = append(names, m[1])
	}
	if names[0] == names[1] {
		t.Errorf("two scans named the pod %s", names[0])
	}
}

// The endpoint's folder is published in robots.txt and the traps: it goes
// only under a prefix that reads as a public API's, never under a router
// the app may keep unlisted, nor under a word that names baitwire.
func TestTheEndpointGoesUnderAPublicPrefix(t *testing.T) {
	boot := "<project><parent><groupId>org.springframework.boot</groupId></parent></project>"
	for _, c := range []struct {
		name   string
		files  map[string]string
		under  string
		hidden string
	}{
		{"an Express admin router beside the API", map[string]string{
			"package.json": `{"name":"shop","dependencies":{"express":"^4"}}`,
			"app.js":       "app.use('/admin-hidden9f3', adminRouter)\napp.use('/api', apiRouter)\napiRouter.get('/accounts', list)\nadminRouter.get('/users', list)\n",
		}, "/api/", "hidden9f3"},
		{"a FastAPI prefix from a setting", map[string]string{
			"requirements.txt": "fastapi\n",
			"app/config.py":    "class Settings(BaseSettings):\n    API_V1_STR: str = \"/api/v1\"\n    OPS_PREFIX: str = \"/_ops-k2x9\"\n",
			"app/main.py":      "app.include_router(api, prefix=settings.API_V1_STR)\napp.include_router(ops, prefix=settings.OPS_PREFIX)\n",
		}, "/api/v1/", "k2x9"},
		{"a Django staff include", map[string]string{
			"requirements.txt": "django\n",
			"proj/settings.py": "ROOT_URLCONF = 'proj.urls'\n",
			"proj/urls.py":     "urlpatterns = [\n    path('api/', include('shop.urls')),\n    path('_staff-q9z/', include('staff.urls')),\n]\n",
		}, "/api/", "q9z"},
		{"routes under a word that names baitwire", map[string]string{
			"package.json": `{"name":"duck-shop","dependencies":{"express":"^4"}}`,
			"app.js":       "app.get('/decoys/featured', h)\napp.get('/decoys/:id', h)\napp.get('/health', h)\n",
		}, "/api/", "decoys"},
		{"a context path that names baitwire", map[string]string{
			"pom.xml": boot,
			"src/main/resources/application.properties": "server.servlet.context-path=/canary\n",
		}, "/api/", "canary"},
		{"a context path", map[string]string{
			"pom.xml": boot,
			"src/main/resources/application.properties": "server.servlet.context-path=/shop\n",
			"src/main/java/Orders.java":                 "@RestController\n@RequestMapping(\"/api/v1\")\nclass Orders {\n    @GetMapping(\"/orders\")\n    List<Order> list() { return null; }\n}\n",
		}, "/shop/api/v1/", ""},
	} {
		dir := t.TempDir()
		for name, body := range c.files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
			os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
		}
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Propose(p)
		if err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		plan, _ := guard.ParsePlan(raw)
		if at := plan.Decoys[slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })].Path; !strings.HasPrefix(at, c.under) {
			t.Errorf("%s: the endpoint is at %s, not under %s", c.name, at, c.under)
		}
		served := strings.Join(plan.RobotsDisallow, "\n")
		for _, d := range plan.Decoys {
			served += d.Path + d.Body + d.LockedBody
		}
		if c.hidden != "" && strings.Contains(served, c.hidden) {
			t.Errorf("%s: a trap or robots.txt names %s:\n%s", c.name, c.hidden, raw)
		}
	}
}

// An app whose own routers hold every folder picked first still gets a
// locked endpoint, in a folder it does not use.
func TestTheEndpointFindsAFreeFolder(t *testing.T) {
	dir := t.TempDir()
	var js strings.Builder
	for _, m := range []string{"internal", "_internal", "ops", "backoffice"} {
		js.WriteString("app.use('/api/" + m + "', r)\napp.use('/" + m + "', r)\n")
	}
	for name, body := range map[string]string{
		"package.json": `{"name": "shop", "dependencies": {"express": "^4"}}`,
		"server.js":    js.String() + "app.use('/api', api)\napi.get('/orders', list)\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Propose(p)
	if err != nil {
		t.Fatalf("every folder tried first is the app's, and scan gave up: %v", err)
	}
	if !bytes.Contains(raw, []byte(`"/api/admin/export"`)) {
		t.Fatalf("want the endpoint at /api/admin/export:\n%s", raw)
	}
}
