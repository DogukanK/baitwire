package scan

import (
	"bytes"
	"cmp"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
)

// app writes a project of the files given, and is its folder.
func app(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		at := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

const springPom = "<project><groupId>com.acme</groupId><artifactId>garage</artifactId><parent><groupId>org.springframework.boot</groupId></parent>" +
	"<dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"

// Each stack's API document is at the names its tools use, and at no more
// than two. FastAPI serves its own. An app with a document of its own has
// none of these: a second one would contradict it.
func TestTheAPIDocumentIsAtTheStacksOwnNames(t *testing.T) {
	want := map[string]string{"node-express": "/openapi.json /swagger.json", "node-fastify": "/openapi.json /swagger.json", "node-nextjs": "/swagger.json",
		"python-flask": "/openapi.json /swagger.json", "python-django": "/openapi.json /swagger.json", "python-fastapi": "", "php-laravel": "/docs",
		"go-http": "/swagger.json", "java-spring": "/v3/api-docs /openapi.json", "ruby-rails": "/swagger.json", "dotnet-aspnet": "/swagger/v1/swagger.json", "generic": "/openapi.json"}
	for _, stack := range Stacks() {
		for _, own := range []bool{false, true} {
			plan := must(t, &Project{Stack: stack, Org: "acme", Repo: "shop", HasSpec: own})
			var at []string
			for _, d := range plan.Decoys {
				if strings.Contains(d.Body, `"openapi"`) {
					at = append(at, d.Path)
					if !strings.Contains(d.Body, "/api/admin/users") || !strings.Contains(d.Body, "/api/internal/export") {
						t.Errorf("%s: %s names not both locked routes", stack, d.Path)
					}
				}
			}
			expect, known := want[stack]
			if own {
				expect = ""
			}
			if got := strings.Join(at, " "); !known || got != expect {
				t.Errorf("%s, own document %v: at %q, want %q", stack, own, got, expect)
			}
		}
	}
}

// Packages that serve a document count as one of the app's own.
func TestAPackageThatServesADocumentCounts(t *testing.T) {
	for name, files := range map[string]map[string]string{
		"express": {"package.json": `{"name":"shop","dependencies":{"express":"^5","swagger-ui-express":"^5"}}`},
		"laravel": {"composer.json": `{"require":{"laravel/framework":"^12","darkaonline/l5-swagger":"^9"}}`, "artisan": ""},
		"dotnet":  {"Api.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"><ItemGroup><PackageReference Include="Swashbuckle.AspNetCore" /></ItemGroup></Project>`},
	} {
		if p := inspectDir(t, app(t, files)); !p.HasSpec {
			t.Errorf("%s: no document found", name)
		}
	}
}

// The admin routes stand beside the API the app has, also below a service's
// name, and never where a route of the app answers. The API document names
// them only beside an API that reads as a public one: it goes to whoever
// asks, and the app may keep a service's name to itself.
func TestTheAdminRoutesAreBesideTheAPI(t *testing.T) {
	for _, c := range []struct {
		routes, mounts []string
		admin, users   string
	}{
		{[]string{"/identity/api/v2/user/login", "/identity/api/v2/user/dashboard", "/identity/api/auth/signup"}, nil, "/identity/api/v2/admin", "/identity/api/v2/admin/users"},
		{[]string{"/api/v1/orders", "/api/v1/orders/{id}"}, nil, "/api/v1/admin", "/api/v1/admin/users"},
		{nil, []string{"/api/v2"}, "/api/v2/admin", "/api/v2/admin/users"},
		{[]string{"/api/v1/orders", "/api/v1/admin"}, nil, "", "/api/v1/admin/users"},
		{[]string{"/api/v1/orders", "/api/v1/admin/users"}, nil, "", ""},
		{[]string{"/api/v1/orders", "/api/v1/admin/{page}"}, nil, "", ""},
		{[]string{"/internal/api/v1/a", "/internal/api/v1/b", "/api/orders"}, nil, "/api/admin", "/api/admin/users"}, // the app may keep that one to itself
	} {
		plan := must(t, &Project{Stack: "node-express", Org: "acme", Repo: "shop", Routes: c.routes, Mounts: c.mounts})
		got := map[string]string{}
		for _, d := range plan.Decoys {
			if d.Guessed {
				got[d.ID] = d.Path
			}
		}
		if got["admin"] != c.admin || got["admin-users"] != c.users {
			t.Errorf("%v %v: %v, want %q and %q", c.routes, c.mounts, got, c.admin, c.users)
		}
		listed := c.users != "" && !strings.HasPrefix(c.users, "/identity/")
		for _, d := range plan.Decoys { // the admin routes' own answer goes only to whoever has the token
			if d.ID == "openapi" && strings.Contains(d.Body, "/admin/users") != listed || !d.Guessed && strings.Contains(d.Body, "/identity") {
				t.Errorf("%v %v: the trap %s says %s", c.routes, c.mounts, d.ID, d.Body)
			}
		}
	}
}

// An admin route refuses who has no token, as the export does, and opens
// with the client's own fake one, which confirms the client. Asking for it
// alone is a trap read, not a trail followed.
func TestAnAdminRouteOpensWithTheClientsOwnToken(t *testing.T) {
	for _, stack := range Stacks() {
		plan := must(t, &Project{Stack: stack, Org: "acme", Repo: "shop"})
		var export, users *guard.Decoy
		for i, d := range plan.Decoys {
			if d.ID == "admin-users" {
				users = &plan.Decoys[i]
			} else if d.Requires != "" && !d.Guessed {
				export = &plan.Decoys[i]
			}
		}
		if users == nil || users.LockedBody != export.LockedBody || users.LockedHeaders["WWW-Authenticate"] != export.LockedHeaders["WWW-Authenticate"] {
			t.Errorf("%s: the admin route does not refuse as the export: %+v", stack, users)
			continue
		}
		m, _ := canary.New(bytes.Repeat([]byte{9}, 32))
		var alerts bytes.Buffer
		g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: &alerts, Sleep: func(context.Context, time.Duration) {}})
		ask := func(token string) int {
			r := httptest.NewRequest("GET", users.Path, nil)
			r.RemoteAddr = "203.0.113.7:4242"
			if token != "" {
				r.Header.Set("Authorization", "Bearer "+token)
			}
			w := httptest.NewRecorder()
			g.ServeHTTP(w, r)
			return w.Code
		}
		if code := ask(""); code != 401 || !strings.Contains(alerts.String(), `"`+guard.EvidenceTrapRead+`"`) || strings.Contains(alerts.String(), `"`+guard.EvidenceTrail+`"`) {
			t.Errorf("%s: a guess answers %d: %s", stack, code, alerts.String())
		}
		theirs, _ := m.Mint(canary.Hex, "203.0.113.8", "", users.Requires)
		if code := ask(theirs); code != 401 {
			t.Errorf("%s: another client's token answers %d", stack, code)
		}
		own, _ := m.Mint(canary.Hex, "203.0.113.7", "", users.Requires)
		if code := ask(own); code != 200 || !strings.Contains(alerts.String(), `"trap_unlocked"`) {
			t.Errorf("%s: the client's own token answers %d", stack, code)
		}
	}
}

// A Spring service below a gateway's name gets its admin routes there, and
// neither the mappings nor the API document say that name.
func TestAServicesNameIsInNoServedDocument(t *testing.T) {
	controller := "@RestController\n@RequestMapping(\"/identity/api/v2\")\nclass Users {\n"
	for _, r := range []string{"/user/login", "/user/dashboard", "/user/verify"} {
		controller += "@PostMapping(\"" + r + "\")\nString x() { return null; }\n"
	}
	p := inspectDir(t, app(t, map[string]string{"pom.xml": springPom, "src/main/java/com/acme/Users.java": controller + "}\n"}))
	plan := must(t, p)
	admin := 0
	for _, d := range plan.Decoys {
		if d.Guessed {
			admin++
			if !strings.HasPrefix(d.Path, "/identity/api/v2/admin") {
				t.Errorf("the admin route %s is not beside the service's API", d.Path)
			}
		} else if strings.Contains(d.Body, "identity") {
			t.Errorf("%s at %s names the service: %s", d.ID, d.Path, d.Body)
		}
	}
	if admin != 2 {
		t.Errorf("%d admin routes", admin)
	}
}

// Whoever asks gets the actuator's mappings and the API document, so
// neither may tell a route that the source has: they list the traps,
// made-up routes and what every Spring Boot app has.
func TestNoRouteOfTheAppIsInAServedDocument(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	controller := "@RestController\n@RequestMapping(\"/api/v1\")\nclass Garage {\n"
	routes := []string{"/vehicles", "/vehicles/{id}", "/reports", "/notes/{id}", "/messages/unread", "/tickets", "/staff-only/ledger"}
	for _, r := range routes {
		controller += "@GetMapping(\"" + r + "\")\nString x() { return null; }\n"
	}
	dir := app(t, map[string]string{"pom.xml": springPom, "src/main/java/com/acme/Garage.java": controller + "}\n",
		"src/main/resources/application.properties": "server.servlet.context-path=/garage\n"})
	invented := map[string]bool{}
	for range 40 {
		p := inspectDir(t, dir)
		for _, r := range routes {
			if !slices.Contains(p.Routes, "/garage/api/v1"+r) {
				t.Fatalf("the scan did not read %s: %v", r, p.Routes)
			}
		}
		plan, listed := must(t, p), 0
		for _, d := range plan.Decoys {
			if d.ID != "actuator-mappings" && !strings.HasPrefix(d.ID, "openapi") {
				continue
			}
			listed++
			for _, m := range regexp.MustCompile(`"(/[^"]*)"`).FindAllStringSubmatch(d.Body, -1) {
				at := strings.TrimPrefix(m[1], "/garage")
				for _, r := range routes {
					if at == "/api/v1"+r {
						t.Fatalf("%s tells the app's route %s", d.Path, m[1])
					}
				}
				if d.ID == "actuator-mappings" && strings.HasPrefix(at, "/api/v1/") && !strings.Contains(at, "/admin") && !strings.Contains(at, "{") && !strings.HasSuffix(at, "/export") {
					invented[at] = true
				}
			}
			for _, word := range []string{"vehicles", "Vehicles", "ledger", "Ledger", "unread", "Garage#", "tickets", "reports"} {
				if strings.Contains(d.Body, word) {
					t.Fatalf("%s has the word %s of the app's routes", d.Path, word)
				}
			}
		}
		if listed != 3 {
			t.Fatalf("%d documents, want the mappings and two names of the API's", listed)
		}
	}
	if len(invented) < 10 {
		t.Errorf("40 scans made up only %v", invented)
	}
}

// The same for every sample app: no route its source has stands in a
// document, but one that every app of the framework has.
func TestNoSampleAppsRouteIsInAServedDocument(t *testing.T) {
	for _, name := range []string{"node-app", "flask-app", "fastapi-app", "django-app", "laravel-app", "go-app", "spring-app", "rails-app", "dotnet-app", "fastify-app", "nest-app", "nextjs-app"} {
		p := inspect(t, name)
		p.HasSpec = false // so that there is a document
		for _, d := range must(t, p).Decoys {
			if d.ID != "actuator-mappings" && !strings.HasPrefix(d.ID, "openapi") {
				continue
			}
			for _, r := range p.Routes {
				if !strings.HasPrefix(r, "/actuator") && r != "/*" && strings.Count(r, "/") > 1 && strings.Contains(d.Body, `"`+r+`"`) {
					t.Errorf("%s: %s tells the app's route %s", name, d.Path, r)
				}
			}
		}
	}
}

// Every pattern of the mappings is a path the app or a trap can have, and
// the locked ones are among them, without the context path.
func TestTheMappingsNameTheLocks(t *testing.T) {
	p := &Project{Stack: "java-spring", Org: "acme", Repo: "shop", ContextPath: "/shop", Routes: []string{"/shop/api/v1/orders"}}
	plan := must(t, p)
	d := decoy(plan, "/shop/actuator/mappings")
	if d == nil {
		t.Fatal("no mappings")
	}
	for _, at := range []string{"/api/v1/internal/export", "/api/v1/admin", "/api/v1/admin/users"} {
		if decoy(plan, "/shop"+at) == nil || !strings.Contains(d.Body, `"patterns":["`+at+`"]`) {
			t.Errorf("the mappings do not name %s", at)
		}
	}
	p.HasActuator, p.HidesMaps = true, true
	if decoy(must(t, p), "/shop/actuator/mappings") != nil {
		t.Error("mappings the app's own actuator does not expose")
	}
	p = &Project{Stack: "java-spring", Org: "acme", Repo: "shop", ContextPath: "/canary-shop"} // a word that gives a trap away
	must(t, p)
}

// The files of .git are of one clone: its log and its refs name one commit,
// the log the remote of the config, and the index is one git can read.
func TestTheGitFilesAgree(t *testing.T) {
	for _, site := range []string{"", "https://shop.example"} {
		for _, stack := range Stacks() {
			plan := must(t, &Project{Stack: stack, Org: "acme", Repo: "shop", PublicURL: site})
			text := func(at string) string {
				if d := decoy(plan, at); d != nil {
					return d.Text()
				}
				t.Fatalf("%s: no %s", stack, at)
				return ""
			}
			log, refs := strings.Fields(text("/.git/logs/HEAD")), text("/.git/packed-refs")
			if len(log[1]) != 40 || !strings.Contains(refs, "\n"+log[1]+" refs/remotes/origin/main\n") {
				t.Errorf("%s: the log has commit %s, the refs are %q", stack, log[1], refs)
			}
			remote := regexp.MustCompile(`url = (\w+://)[^@]*@(\S+)`).FindStringSubmatch(text("/.git/config"))
			if from := log[len(log)-1]; from != remote[1]+remote[2] {
				t.Errorf("%s: cloned from %s, but the remote is %s%s", stack, from, remote[1], remote[2])
			}
			index := []byte(text("/.git/index"))
			sum := sha1.Sum(index[:len(index)-20])
			if !bytes.HasPrefix(index, []byte("DIRC\x00\x00\x00\x02")) || !bytes.Equal(sum[:], index[len(index)-20:]) || !bytes.Contains(index, []byte("\x00\x09README.md\x00")) {
				t.Errorf("%s: the index is not git's", stack)
			}
			for _, name := range []string{"HEAD", "config", "index", "logs", "packed-refs"} {
				list := decoy(plan, "/.git/")
				if !strings.Contains(list.Body, name) {
					t.Errorf("%s: the listing has no %s", stack, name)
				}
			}
			// It goes out byte for byte.
			m, _ := canary.New(bytes.Repeat([]byte{9}, 32))
			g := guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard, Sleep: func(context.Context, time.Duration) {}})
			w := httptest.NewRecorder()
			g.ServeHTTP(w, httptest.NewRequest("GET", "/.git/index", nil))
			if raw, _ := base64.StdEncoding.DecodeString(decoy(plan, "/.git/index").Body); !bytes.Equal(raw, w.Body.Bytes()) {
				t.Errorf("%s: the index is served as %q", stack, w.Body)
			}
		}
	}
}

// The older .env differs from the one in use by the retired token and its
// date alone. The retired token opens nothing.
func TestTheOlderEnvHasARetiredToken(t *testing.T) {
	for _, stack := range Stacks() {
		plan := must(t, &Project{Stack: stack, Org: "acme", Repo: "shop"})
		now, old := decoy(plan, "/.env"), decoy(plan, "/.env.bak")
		if now == nil || old == nil {
			t.Fatalf("%s: %v, %v", stack, now, old)
		}
		a, b := strings.Split(now.Body, "\n"), strings.Split(old.Body, "\n")
		var differ []int
		for i := range a {
			if len(a) != len(b) || a[i] != b[i] {
				differ = append(differ, i)
			}
		}
		var lock string
		for _, d := range plan.Decoys {
			if d.Requires != "" {
				lock = d.Requires
			}
		}
		if len(differ) != 1 || !strings.Contains(a[differ[0]], "{{hex "+lock+"}}") || !strings.Contains(b[differ[0]], "{{hex "+lock+"_OLD}}") {
			t.Errorf("%s: the copies differ at %v:\n%s\n%s", stack, differ, now.Body, old.Body)
		}
		made, err := http.ParseTime(old.Headers["Last-Modified"])
		backup, _ := http.ParseTime(decoy(plan, "/.git/HEAD").Headers["Last-Modified"])
		if err != nil || !backup.IsZero() && !made.Before(backup.Add(-29*24*time.Hour)) {
			t.Errorf("%s: the older copy is of %s, the backup of %s", stack, made, backup)
		}
	}
	names := map[string]bool{}
	for range 60 {
		names[newNames("acme", "shop").OldEnv] = true
	}
	if len(names) != 4 {
		t.Errorf("drew %v", names)
	}
}

// Some plans have one of the stack's robots.txt entries alone, and the
// operator's own stay in all.
func TestSomePlansHaveOneRobotsEntry(t *testing.T) {
	t.Cleanup(func() { drawNames = fixedNames })
	for crumbs, want := range map[int]string{0: "/api/internal/ /backup/ /old/", 1: "/api/internal/ /backup/ /old/", 2: "/backup/ /old/", 3: "/api/internal/ /old/"} {
		drawNames = func(org, repo string) names {
			n := fixedNames(org, repo)
			n.Crumbs = crumbs
			return n
		}
		plan := must(t, &Project{Stack: "node-express", Org: "acme", Repo: "shop"}, []byte(`{"robots_disallow":["/old/"]}`))
		if got := strings.Join(plan.RobotsDisallow, " "); got != want {
			t.Errorf("draw %d: %s, want %s", crumbs, got, want)
		}
	}
}

// The traps on an API's path and the services on the site never answer the
// same path, wherever each was drawn.
func TestServicesKeepClearOfTheLocks(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	for i := range 150 {
		p := &Project{Stack: "node-express", Org: "acme", Repo: "shop" + strconv.Itoa(i), PublicURL: "https://shop.example", OpenAI: true, S3: true}
		if i%2 == 0 {
			p.Endpoint = lanes[1+i/2%(len(lanes)-1)] + spots["llm"][i%len(spots["llm"])] + "/export"
		}
		plan := must(t, p)
		for _, s := range plan.Decoys {
			if s.Folder() == "" {
				continue
			}
			for _, d := range plan.Decoys {
				if d.ID != s.ID && d.Folder() == "" && !d.Closed && s.Serves(d.Path) {
					t.Fatalf("%s is in the service's folder %s", d.Path, s.Path)
				}
			}
		}
		if _, err := json.Marshal(plan); err != nil {
			t.Fatal(err)
		}
	}
}

// A client that asks for what the mappings list never gets the app's 404:
// each route is a trap's, or one every Spring Boot app has. The made-up ones
// refuse as the locked endpoint does, in folders where nothing of the app
// and no other trap is.
func TestEveryRouteOfTheMappingsAnswers(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	sample := func() *Project { return inspect(t, "spring-app") }
	spring := func(edit func(*Project)) func() *Project {
		return func() *Project {
			p := &Project{Stack: "java-spring", Org: "acme", Repo: "shop", Routes: []string{"/api/v1/orders", "/api/v1/orders/{id}", "/api/v1/notes/{id}"}}
			edit(p)
			return p
		}
	}
	patterns := regexp.MustCompile(`"methods":\["(\w+)"\],"params":\[\],"patterns":\["([^"]+)"\]`)
	for name, project := range map[string]func() *Project{
		"the sample app":               sample,
		"no route of an API":           spring(func(p *Project) { p.Routes = []string{"/ping"} }),
		"an API of a version":          spring(func(*Project) {}),
		"a context path":               spring(func(p *Project) { p.ContextPath, p.Routes = "/shop", []string{"/shop/api/v1/orders"} }),
		"a service's name":             spring(func(p *Project) { p.Routes = []string{"/identity/api/v2/user/login", "/identity/api/v2/tags"} }),
		"services on the site":         spring(func(p *Project) { p.PublicURL, p.OpenAI, p.S3 = "https://shop.example", true, true }),
		"an endpoint where one may be": spring(func(p *Project) { p.Endpoint = "/api/v1/jobs/export" }),
	} {
		for range 40 {
			p := project()
			plan := must(t, p)
			d, lock := decoy(plan, p.ContextPath+"/actuator/mappings"), (*guard.Decoy)(nil)
			for i := range plan.Decoys {
				if plan.Decoys[i].ID == "export" {
					lock = &plan.Decoys[i]
				}
			}
			if d == nil || lock == nil {
				t.Fatalf("%s: no mappings or no locked endpoint", name)
			}
			used := map[string]bool{}
			for _, m := range patterns.FindAllStringSubmatch(d.Body, -1) {
				at := p.ContextPath + strings.ReplaceAll(m[2], "{id}", "42")
				i := slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Path == p.ContextPath+m[2] || d.Serves(at) })
				if i < 0 && !(p.HasActuator && m[2] == "/actuator/health") { // the app's own
					t.Fatalf("%s: no trap answers %s %s", name, m[1], at)
				}
				if i >= 0 && plan.Decoys[i].Route {
					used[plan.Decoys[i].Path] = true
				} else if m[1] != "GET" {
					t.Fatalf("%s: %s %s is no closed trap's", name, m[1], at)
				}
			}
			if len(used) < 3 {
				t.Fatalf("%s: made up %v", name, used)
			}
			for _, r := range plan.Decoys {
				if !r.Route {
					continue
				}
				if !used[r.Path] || !r.Closed || r.Status != 401 || r.Body != lock.LockedBody || !maps.Equal(r.LockedHeaders, lock.LockedHeaders) || !maps.Equal(r.RejectedHeaders, lock.RejectedHeaders) {
					t.Fatalf("%s: %+v does not refuse as %+v, or is not listed", name, r, lock)
				}
				for _, route := range p.Routes {
					if within(route, r.Folder()) {
						t.Fatalf("%s: the app's %s is in %s", name, route, r.Path)
					}
				}
				for _, o := range plan.Decoys {
					if o.ID != r.ID && (within(o.Path, r.Folder()) || o.Folder() != "" && within(r.Folder(), o.Folder())) {
						t.Fatalf("%s: the trap %s is in %s, or around it", name, o.Path, r.Path)
					}
				}
			}
		}
	}
}

// Where a route of the app may answer any name under the API, nothing is
// made up there, and an operator's own traps keep their places.
func TestMadeUpRoutesGiveWay(t *testing.T) {
	made := func(p *guard.Plan) (at []string) {
		for _, d := range p.Decoys {
			if d.Route {
				at = append(at, d.Path)
			}
		}
		return at
	}
	project := func(routes ...string) *Project {
		return &Project{Stack: "java-spring", Org: "acme", Repo: "shop", Routes: append(routes, "/api/v1/orders")}
	}
	for _, r := range []string{"/api/v1/{kind}", "/api/v1/{kind}/{id}", "/api/v1/*", "/{a}/{b}/{c}", "/api/v1/internal/{job}", "/{a}/{b}/{c}/{d}", "/api/v1/internal/jobs"} {
		at := made(must(t, project(r)))
		for _, x := range at {
			if folder := strings.TrimSuffix(x, "/*"); within(r, folder) || matches(folder, r) || matches(folder+"/{id}", r) {
				t.Errorf("%s: %s", r, x)
			}
		}
		if len(at) == 0 {
			t.Errorf("%s: nothing made up", r)
		}
	}
	for _, r := range []string{"/api/v1/internal/{job}/{id}", "/{a}/{b}/*"} { // which may answer any name in the folder
		plan := must(t, project(r))
		if at := made(plan); len(at) != 0 {
			t.Errorf("%s: %v", r, at)
		}
		for _, name := range besides {
			if strings.Contains(decoy(plan, "/actuator/mappings").Body, "/"+name) {
				t.Errorf("%s: the mappings name %s, which no trap answers", r, name)
			}
		}
	}
	own := `{"decoys":[`
	for i, name := range besides[1:] { // all but audit: at the folder, in it, with a query, of the same id
		id, at := "mine-"+name, "/api/v1/internal/"+name+[]string{"", "/list", "?all=1"}[i%3]
		if i%4 == 3 {
			id, at = madeID+name, "/elsewhere/"+name
		}
		own += `{"id":"` + id + `","path":"` + at + `","content_type":"application/json","body":"{}"},`
	}
	own = strings.TrimSuffix(own, ",") + "]}"
	if at := made(must(t, project(), []byte(own))); !slices.Equal(at, []string{"/api/v1/internal/audit/*"}) {
		t.Errorf("beside the operator's own traps: %v", at)
	}
	if at := made(must(t, project(), []byte(`{"decoys":[{"id":"actuator-mappings","path":"/actuator/mappings","content_type":"application/json","body":"{}"}]}`))); len(at) != 0 {
		t.Errorf("mappings of the operator's own, and still %v", at)
	}
	// A locked endpoint of the operator's own refuses in its own words, and
	// what it refuses with may be of no use to a trap that never opens.
	for body, want := range map[string]string{`{\"error\":\"no\"}`: `{"error":"no"}`, `{\"id\":\"{{hex X}}\"}`: ""} {
		plan := must(t, project(), []byte(`{"decoys":[{"id":"export","path":"[[.Endpoint]]","content_type":"text/plain","body":"x","requires":"[[.Token]]","locked_body":"`+body+`","locked_headers":{"content-type":"application/json"}}]}`))
		i := slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Route })
		if i < 0 || plan.Decoys[i].Body != want || want != "" && plan.Decoys[i].ContentType != "application/json" {
			t.Errorf("a lock that says %s: %+v", body, plan.Decoys[max(i, 0)])
		}
	}
	// scan --compare takes them for its own, and says when the app has one.
	p := project()
	plan := must(t, p)
	if d, err := Compare(p, plan); err != nil || len(d.Own)+len(d.Taken) != 0 {
		t.Errorf("compared with the same app: %v, %+v", err, d)
	}
	at := strings.TrimSuffix(made(plan)[0], "/*")
	if d, err := Compare(project(at+"/{id}"), plan); err != nil || len(d.Taken) != 1 || d.Taken[0].Path != at+"/*" {
		t.Errorf("an app that has %s now: %v, %+v", at, err, d)
	}
}

// A made-up route takes a folder whole, so there is none where the app may
// have routes that scan does not read, and the mappings name none.
func TestNothingIsMadeUpWhereRoutesAreUnread(t *testing.T) {
	const orders = "@RestController\n@RequestMapping(\"/api\")\nclass Orders {\n@GetMapping(\"/orders/{id}\")\nString x() { return null; }\n}\n"
	class := func(above, method string) string {
		return "@RestController\n" + above + "\nclass Comments {\n" + method + "\nString x() { return null; }\n}\n"
	}
	get := `@GetMapping("/{id}")`
	for name, c := range map[string]struct {
		pom, file, src string
		made           bool
	}{
		"plain":                      {made: true},
		"more plain mappings":        {src: class(`@RequestMapping(path = {"/api/a/{id}", }, produces = MediaType.APPLICATION_JSON_VALUE)`, `@RequestMapping(method = RequestMethod.GET) void a() {} @GetMapping() void b() {} @PostMapping(value = {"/{id}", "/x"}, consumes = X.Y) void c() {} @PutMapping`), made: true},
		"plain in Kotlin":            {file: "A.kt", src: class(`@RequestMapping("/api/a")`, `@GetMapping("/b", "/c", produces = [X.Y]) fun a() = 1; @PostMapping(value = ["/d"])`), made: true},
		"a class's constant":         {src: class(`@RequestMapping(Paths.COMMENTS)`, get)},
		"a named constant":           {src: class(`@RequestMapping(value = Paths.COMMENTS, produces = "application/json")`, get)},
		"a method's constant":        {src: class("", `@GetMapping(Paths.COMMENTS)`)},
		"a constant among strings":   {src: class("", `@GetMapping({"/api/a", Paths.COMMENTS})`)},
		"an expression":              {src: class(`@RequestMapping("/api/" + NAME)`, get)},
		"an expression at the end":   {src: class(`@RequestMapping(Paths.API + "/comments")`, get)},
		"a setting":                  {src: class(`@RequestMapping("${app.comments}")`, get)},
		"a second path of the class": {src: class(`@RequestMapping({"/api/a", "/api/comments"})`, get)},
		"methods mapped elsewhere":   {src: class(`@RequestMapping("/{kind}")`, "")},
		"Data REST":                  {pom: "<dependency><artifactId>spring-boot-starter-data-rest</artifactId></dependency>"},
		"functional routes":          {src: "class R {\n@Bean RouterFunction<ServerResponse> r(H h) { return RouterFunctions.route().GET(\"/api/comments\", h::all).build(); }\n}\n"},
		"a static import":            {src: "class R {\n@Bean Object r(H h) { return route(GET(\"/api/comments\"), h::all); }\n}\n"},
		"Kotlin's router":            {file: "R.kt", src: "class R {\n@Bean fun r(h: H) = coRouter { GET(\"/api/comments\", h::all) }\n}\n"},
	} {
		files := map[string]string{"pom.xml": strings.Replace(springPom, "<dependencies>", "<dependencies>"+c.pom, 1), "src/main/java/Orders.java": orders}
		if c.src != "" {
			files["src/main/java/"+cmp.Or(c.file, "Comments.java")] = c.src
		}
		plan := must(t, inspectDir(t, app(t, files)))
		made := slices.ContainsFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Route })
		body := decoy(plan, "/actuator/mappings").Body
		named := slices.ContainsFunc(besides, func(b string) bool { return strings.Contains(body, "/"+b) })
		if made != c.made || named != c.made || !strings.Contains(body, "/api/internal/export") {
			t.Errorf("%s: made up %v, named %v, want %v", name, made, named, c.made)
		}
	}
	for name, p := range map[string]*Project{"no route": {}, "none but an actuator's": {Routes: []string{"/shop/actuator/env"}, ContextPath: "/shop"},
		"a locked endpoint in the API itself": {Routes: []string{"/api/v1/a"}, Endpoint: "/api/v1/export"}, "and above it": {Routes: []string{"/api/v1/a"}, Endpoint: "/api/export"},
		"no free place for the lock": {Routes: []string{"/api/a", "/api/{x}/export", "/api/{x}/{y}/export", "/{x}/export"}, Mounts: []string{"/internal", "/_internal", "/ops", "/backoffice", "/admin", "/private", "/staff", "/svc"}},
		"a folder unread":            {Routes: []string{"/api/a"}, Unread: []string{"x"}}, "a walk cut short": {Routes: []string{"/api/a"}, Partial: true}} {
		p.Stack, p.Org, p.Repo = "java-spring", "acme", "shop"
		if slices.ContainsFunc(must(t, p).Decoys, func(d guard.Decoy) bool { return d.Route }) {
			t.Errorf("%s: made up all the same", name)
		}
	}
}

// Every path of a list is read, also after one with a parameter.
func TestSpringPathsAfterAParameter(t *testing.T) {
	if got := springPaths(`{"/{id}", "/comments"}`); !slices.Equal(got, []string{"/{id}", "/comments"}) {
		t.Errorf("%v", got)
	}
}

// A plan whose mappings name routes with no trap, as an earlier build's, is
// told apart from one that has them.
func TestCompareNamesTheRoutesNoTrapAnswers(t *testing.T) {
	p := &Project{Stack: "java-spring", Org: "acme", Repo: "shop", ContextPath: "/shop", Routes: []string{"/shop/api/v1/orders"}}
	plan := must(t, p)
	if d, err := Compare(p, plan); err != nil || len(d.Missing) != 0 {
		t.Errorf("a new plan: %v, %+v", err, d)
	}
	var want []string
	plan.Decoys = slices.DeleteFunc(plan.Decoys, func(d guard.Decoy) bool {
		if d.Route {
			want = append(want, d.Folder())
		}
		return d.Route
	})
	d, err := Compare(p, plan)
	if err != nil || len(want) == 0 {
		t.Fatal(err, want)
	}
	slices.Sort(want)
	slices.Sort(d.Missing)
	if !slices.Equal(d.Missing, want) {
		t.Errorf("missing %v, want %v", d.Missing, want)
	}
}

// However an app writes a public route, also in a form that scan does not
// read, no trap stands on it.
func TestNoTrapCoversARouteScanCannotRead(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	const orders = "@RestController\n@RequestMapping(\"/api\")\nclass Orders {\n@GetMapping(\"/orders/{id}\")\nString x() { return null; }\n}\n"
	const comments = "@RestController\n@RequestMapping(\"/api/comments\")\npublic class C {\n@GetMapping(\"/{id}\")\nString x() { return null; }\n}\n"
	for name, file := range map[string][2]string{
		"a generated interface": {"C.java", "@RestController\npublic class C implements CommentsApi {\n@Override public String list() { return null; }\n}\n"},
		"one line":              {"C.java", "@RestController @RequestMapping(\"/api/comments\") public class C {\n@GetMapping(\"/{id}\") String x() { return null; }\n}\n"},
		"a record":              {"C.java", "@RestController\n@RequestMapping(\"/api/comments\")\npublic record C(S s) {\n@GetMapping(\"/{id}\") String x() { return null; }\n}\n"},
		"an HTTP interface":     {"C.java", "@HttpExchange(\"/api/comments\")\npublic interface C {\n@GetExchange(\"/{id}\") String x();\n}\n"},
		"a servlet":             {"C.java", "@WebServlet(\"/api/comments/*\")\npublic class C extends HttpServlet {}\n"},
		"a registered servlet":  {"C.java", "class C {\n@Bean Object s() { return new ServletRegistrationBean<>(new S(), \"/api/comments/*\"); }\n}\n"},
		"a STOMP endpoint":      {"C.java", "class C implements WebSocketMessageBrokerConfigurer {\npublic void registerStompEndpoints(StompEndpointRegistry r) { r.addEndpoint(\"/api/comments\"); }\n}\n"},
		"a composed annotation": {"C.java", "@CommentsController\npublic class C {\n@Read(\"/{id}\") String x() { return null; }\n}\n"},
		"a fully qualified one": {"C.java", "@org.springframework.web.bind.annotation.RestController\n@org.springframework.web.bind.annotation.RequestMapping(\"/api/comments\")\npublic class C {\n@org.springframework.web.bind.annotation.GetMapping(\"/{id}\") String x() { return null; }\n}\n"},
		"Groovy":                {"C.groovy", comments},
		"a package named build": {"build/C.java", comments},
		"a package named test":  {"test/C.java", comments},
		"a file of over 1 MiB":  {"C.java", comments + strings.Repeat("// long\n", maxSize/8+1)},
	} {
		dir := app(t, map[string]string{"pom.xml": springPom, "src/main/java/com/acme/Orders.java": orders, "src/main/java/com/acme/" + file[0]: file[1]})
		p := inspectDir(t, dir)
		if seen := slices.Contains(p.Routes, "/api/comments/{id}"); (name == "one line" || name == "a fully qualified one") && !seen {
			t.Errorf("%s: scan reads %v", name, p.Routes)
		}
		for range 60 {
			for _, d := range must(t, p).Decoys {
				if d.Serves("/api/comments") || d.Serves("/api/comments/42") {
					t.Fatalf("%s: the trap %s is on the app's route", name, d.Path)
				}
				if d.Route && !slices.Contains([]string{"internal", "_internal", "ops", "backoffice"}, path.Base(path.Dir(d.Folder()))) {
					t.Fatalf("%s: %s is not in the back office", name, d.Path)
				}
			}
		}
	}
}

// Annotations on a class's own line are the class's, and its name is still
// found: Spring's in Java and Kotlin, NestJS's.
func TestAControllerOnOneLineIsRead(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"pom.xml": springPom,
		"src/main/java/A.java": "import x.Y;\n\n@RestController @RequestMapping(path = {\"/api/a\"}, produces = \"x (y)\") public final class A {\n@GetMapping(\"/{id}\") String x() { return null; }\n}\n",
		"src/main/java/B.kt":   "@RestController @RequestMapping(\"/api/b\") class B { @GetMapping(\"/list\") fun x() = 1 }\n",
		"src/main/java/D.java": "@RestController\n@Validated @RequestMapping(\"/api/d\") class D {\n@GetMapping String x() { return null; }\n}\n@Component class E {}\n",
	}))
	if !slices.Equal(p.Routes, []string{"/api/a/{id}", "/api/b/list", "/api/d"}) {
		t.Errorf("routes %v", p.Routes)
	}
	c := classes("@Controller('cats') export class Cats {\n  @Get('x') x() {}\n}\n")
	if len(c) != 1 || c[0].name != "Cats" || !strings.Contains(c[0].above, "@Controller('cats')") || !strings.HasPrefix(c[0].body, "export class") {
		t.Errorf("%+v", c)
	}
}

// A plan with made-up routes, of an app that scan can no longer read whole,
// is not called up to date.
func TestCompareSaysWhatItCannotTell(t *testing.T) {
	p := &Project{Stack: "java-spring", Org: "acme", Repo: "shop", Routes: []string{"/api/orders"}}
	plan := must(t, p)
	made := 0
	for _, d := range plan.Decoys {
		if d.Route {
			made++
		}
	}
	for name, edit := range map[string]func(*Project){"all read": func(*Project) {}, "unseen": func(p *Project) { p.Unseen = true }, "partial": func(p *Project) { p.Partial = true }, "unread": func(p *Project) { p.Unread = []string{"x"} }} {
		now := *p
		edit(&now)
		want := made
		if name == "all read" {
			want = 0
		}
		if d, err := Compare(&now, plan); err != nil || made == 0 || len(d.Unsure) != want || len(d.Taken) != 0 {
			t.Errorf("%s: %v, %+v, want %d", name, err, d, want)
		}
	}
}
