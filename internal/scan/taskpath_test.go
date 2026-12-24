package scan

import (
	"bytes"
	"context"
	"crypto/sha1"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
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
// neither may tell a route that the source has: they list the traps and what
// every Spring Boot app has.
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

// Every path of a list is read, also after one with a parameter.
func TestSpringPathsAfterAParameter(t *testing.T) {
	if got := springPaths(`{"/{id}", "/comments"}`); !slices.Equal(got, []string{"/{id}", "/comments"}) {
		t.Errorf("%v", got)
	}
}

// The mappings name the locked traps and what every Spring Boot app has, and
// nothing else, however the app writes its routes and wherever the lock is.
func TestTheMappingsNameTrapsAlone(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	spring := func(edit func(*Project)) func() *Project {
		return func() *Project {
			p := &Project{Stack: "java-spring", Org: "acme", Repo: "shop", Routes: []string{"/api/v1/orders", "/api/v1/orders/{id}"}}
			edit(p)
			return p
		}
	}
	for name, project := range map[string]func() *Project{
		"the sample app":       func() *Project { return inspect(t, "spring-app") },
		"no routes":            spring(func(p *Project) { p.Routes = nil }),
		"an API of a version":  spring(func(*Project) {}),
		"a context path":       spring(func(p *Project) { p.ContextPath, p.Routes = "/shop", []string{"/shop/api/v1/orders"} }),
		"a service's name":     spring(func(p *Project) { p.Routes = []string{"/identity/api/v2/user/login", "/identity/api/v2/tags"} }),
		"services on the site": spring(func(p *Project) { p.PublicURL, p.OpenAI, p.S3 = "https://shop.example", true, true }),
		"an endpoint by hand":  spring(func(p *Project) { p.Endpoint = "/api/billing/export" }),
		"an actuator":          spring(func(p *Project) { p.HasActuator = true }),
		"a route for any name": spring(func(p *Project) { p.Routes = []string{"/api/{kind}/{id}", "/{a}/{b}/{c}"} }),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel() // each only reads drawNames, put back once all are done
			for range 60 {
				p := project()
				plan := must(t, p)
				var locks, named []string
				for _, d := range plan.Decoys {
					if d.Requires != "" && (!d.Guessed || !strings.HasPrefix(d.Path, "/identity/")) {
						locks = append(locks, strings.TrimPrefix(d.Path, p.ContextPath))
					}
				}
				for _, m := range rePatterns.FindAllStringSubmatch(decoy(plan, p.ContextPath+"/actuator/mappings").Body, -1) {
					if m[1] == "/actuator/info" && p.HasActuator {
						t.Fatalf("%s: the mappings name %s, which the app does not expose", name, m[1])
					}
					if m[1] != "/error" && !slices.Contains([]string{"/actuator", "/actuator/env", "/actuator/env/{toMatch}", "/actuator/health", "/actuator/health/**", "/actuator/info", "/actuator/mappings"}, m[1]) {
						named = append(named, m[1])
					}
				}
				slices.Sort(locks)
				slices.Sort(named)
				if len(locks) == 0 || !slices.Equal(locks, named) {
					t.Fatalf("%s: the mappings name %v, the locks are %v", name, named, locks)
				}
			}
		})
	}
}

// A plan of an earlier build, whose mappings name routes it made up, is
// told to be scanned again, and one of this build is not.
func TestCompareNamesTheRoutesNoTrapAnswers(t *testing.T) {
	p := &Project{Stack: "java-spring", Org: "acme", Repo: "shop", ContextPath: "/shop", Routes: []string{"/shop/api/v1/orders"}}
	plan := must(t, p)
	if d, err := Compare(p, plan); err != nil || len(d.Missing) != 0 {
		t.Errorf("a new plan: %v, %+v", err, d)
	}
	maps := decoy(plan, "/shop/actuator/mappings")
	for _, at := range []string{"/api/v1/notes", "/api/v1/notes/{id}", "/api/v1/tags/{id}"} {
		maps.Body += `{"patterns":["` + at + `"]}`
	}
	if d, err := Compare(p, plan); err != nil || !slices.Equal(d.Missing, []string{"/shop/api/v1/notes", "/shop/api/v1/tags"}) {
		t.Errorf("%v, %+v", err, d)
	}
}

// A class with its annotations on its own line, right above a controller,
// stops no scan, and the controller's routes are read.
func TestAnAnnotatedClassOnOneLineAboveAController(t *testing.T) {
	for file, src := range map[string]string{
		"A.java": "@Data class Dto { }\n@RestController @RequestMapping(\"/api/r\") class R {\n@GetMapping(\"/{id}\") String x() { return null; }\n}\n",
		"B.java": "@Data class Dto { }\n@RestController\n@RequestMapping(\"/api/r\")\nclass R {\n@GetMapping(\"/{id}\") String x() { return null; }\n}\n",
		"C.kt":   "@Serializable data class Dto(val a: Int)\n@RestController\n@RequestMapping(\"/api/r\")\nclass R {\n@GetMapping(\"/{id}\") fun x() = 1\n}\n",
	} {
		p := inspectDir(t, app(t, map[string]string{"pom.xml": springPom, "src/main/java/" + file: src}))
		if !slices.Equal(p.Routes, []string{"/api/r/{id}"}) {
			t.Errorf("%s: routes %v", file, p.Routes)
		}
	}
	p := inspectDir(t, app(t, map[string]string{"package.json": `{"name":"cats","dependencies":{"@nestjs/core":"^11","@nestjs/platform-express":"^11","express":"^5"}}`,
		"src/cats.ts": "@Injectable() export class S {}\n@Controller('cats')\nexport class Cats {\n  @Get('list')\n  list() {}\n}\n"}))
	if !slices.Contains(p.Routes, "/cats/list") {
		t.Errorf("NestJS: routes %v", p.Routes)
	}
}
