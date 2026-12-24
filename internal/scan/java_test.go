package scan

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
)

func TestInspectSpring(t *testing.T) {
	p := inspect(t, "spring-app")
	if p.Stack != "java-spring" || p.Org != "acme" || p.Repo != "billing-service" || !p.HasActuator {
		t.Fatalf("got %+v", p)
	}
	for _, n := range []string{"DB_HOST", "DB_PASSWORD", "STRIPE_SECRET_KEY", "JWT_SIGNING_KEY", "JWT_TTL_SECONDS", "BILLING_WEBHOOK_SECRET", "INVOICE_SIGNING_KEY"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("setting %s not found: %+v", n, p.Env)
		}
	}
	for _, n := range []string{"TEST_ONLY_SETTING", "BUILD_OUTPUT_ONLY"} {
		if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("%s comes from src/test or target/: %+v", n, p.Env)
		}
	}
	want := []string{"/api/internal/ping", "/api/v1/customers/{id}", "/api/v1/invoices", "/api/v1/invoices/files/*", "/api/v1/invoices/{id}", "/api/v1/invoices/{id}/refund"}
	if !slices.Equal(p.Routes, want) {
		t.Errorf("routes under the context path and each class's own mapping:\n got %v\nwant %v", p.Routes, want)
	}
}

func TestProposeFitsASpringProject(t *testing.T) {
	p, raw := propose(t, "spring-app")
	if bytes.Contains(raw, []byte("acme-corp.example")) || bytes.Contains(raw, []byte("sk_test_123")) || bytes.Contains(raw, []byte("dev-only")) {
		t.Fatalf("an example value that is not a common word was copied:\n%s", raw)
	}
	env := decoy(p, "/api/actuator/env") // under the context path, as Spring serves its actuator
	for _, want := range []string{`"activeProfiles":["prod"]`,
		`"SPRING_DATASOURCE_URL":{"value":"jdbc:postgresql://db:5432/billing-service","origin":"System Environment Property \"SPRING_DATASOURCE_URL\""}`,
		`"DB_PASSWORD":{"value":"{{hex DB_PASSWORD}}"`, `"STRIPE_SECRET_KEY":{"value":"sk_live_{{alnum24 STRIPE_SECRET_KEY}}"`,
		`"ADMIN_EXPORT_PATH":{"value":"/api/v1/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}"`} {
		if env == nil || !strings.Contains(env.Body, want) {
			t.Fatalf("/actuator/env lacks %s:\n%s", want, raw)
		}
	}
	var shape struct {
		PropertySources []struct {
			Name       string
			Properties map[string]struct{ Value any }
		}
	}
	if err := json.Unmarshal([]byte(env.Body), &shape); err != nil || len(shape.PropertySources) != 7 {
		t.Fatalf("/actuator/env is not the actuator's JSON: %v\n%s", err, env.Body)
	}
	if b := decoy(p, "/backup/application-prod.properties"); b == nil || !strings.Contains(b.Body, "\nspring.datasource.password={{hex DB_PASSWORD}}\n") {
		t.Fatalf("the backup holds the settings as Spring properties:\n%s", raw)
	}
	if ep := decoy(p, "/api/v1/internal/export"); ep == nil || ep.LockedHeaders["Www-Authenticate"] != "Bearer" {
		t.Fatalf("the export goes beside the versioned API:\n%s", raw)
	}
	if decoy(p, "/api/actuator") != nil || decoy(p, "/api/actuator/health") != nil || decoy(p, "/actuator/env") != nil {
		t.Fatalf("an app with the actuator serves /actuator and its health itself:\n%s", raw)
	}
	// springdoc's document, under the context path, points at the locked export.
	var spec struct {
		OpenAPI string
		Paths   map[string]any
	}
	if d := decoy(p, "/api/v3/api-docs"); d == nil || json.Unmarshal([]byte(d.Body), &spec) != nil || spec.Paths["/api/v1/internal/export"] == nil || spec.OpenAPI != "3.1.0" { // springdoc's default
		t.Fatalf("no API document that lists the export:\n%s", raw)
	}

	p2 := inspect(t, "spring-app")
	p2.HasActuator = false
	raw2, err := Propose(p2)
	if err != nil || !bytes.Contains(raw2, []byte(`"path": "/api/actuator/health"`)) || !bytes.Contains(raw2, []byte(`"href\":\"http://billing-service:8080/api/actuator/env\"`)) {
		t.Fatalf("no actuator index in front of an app without one: %v\n%s", err, raw2)
	}
}

// A class's own mapping is the one written right above it, whichever class
// comes first in the file.
func TestAClassMappingBelongsToItsClass(t *testing.T) {
	for _, c := range []struct {
		stack, file, src string
		want             []string
	}{
		{"java-spring", "src/main/kotlin/Api.kt", `package acme

class NotFound : RuntimeException()

@RestController
@RequestMapping("/api/internal")
class ExportController {
    @GetMapping("/export")
    fun export() = "x"
}
`, []string{"/api/internal/export"}},
		{"java-spring", "src/main/java/OrdersApi.java", `public interface OrdersApi {
    @RequestMapping(value = "/orders/{id}", method = RequestMethod.GET)
    Order get(String id);
}
`, []string{"/orders/{id}"}},
		{"java-spring", "src/main/java/Files.java", `@RestController
@RequestMapping(path = {"/files", "/docs"}, produces = "application/json")
public class Files {
    @GetMapping({"/backup", "/archive"})
    String list() { return ""; }
    @GetMapping(produces = "text/plain", value = "/raw")
    String raw() { return ""; }
    @GetMapping(produces = "text/csv")
    String csv() { return ""; }
}
`, []string{"/files/backup", "/files/archive", "/files/raw", "/files"}},
		{"dotnet-aspnet", "OrdersController.cs", `namespace Acme;

public record OrderDto(int Id);

[ApiController, Route("api/[controller]")]
public partial class OrdersController : ControllerBase
{
    [HttpGet("{id}")]
    public IActionResult Get(int id) => Ok();
}
`, []string{"/api/orders/{id}"}},
	} {
		dir := t.TempDir()
		build := map[string]string{"java-spring": "pom.xml", "dotnet-aspnet": "Api.csproj"}[c.stack]
		os.WriteFile(filepath.Join(dir, build), []byte(`<Project Sdk="Microsoft.NET.Sdk.Web">org.springframework.boot</Project>`), 0o644)
		os.MkdirAll(filepath.Dir(filepath.Join(dir, c.file)), 0o755)
		os.WriteFile(filepath.Join(dir, c.file), []byte(c.src), 0o644)
		p, err := Inspect(dir, c.stack)
		if err != nil {
			t.Fatal(err)
		}
		for _, w := range c.want {
			if !slices.Contains(p.Routes, w) {
				t.Errorf("%s: no %s in %v", c.file, w, p.Routes)
			}
		}
		if len(p.Routes) != len(c.want) {
			t.Errorf("%s: routes %v", c.file, p.Routes)
		}
	}
}

// Only server.servlet.context-path moves the app's routes: not the
// management server's, and not a local profile's.
func TestSpringContextPath(t *testing.T) {
	for _, c := range []struct {
		files map[string]string
		want  string
	}{
		{map[string]string{"application.yml": "management:\n  server:\n    servlet:\n      context-path: /manage\n"}, "/orders"},
		{map[string]string{"application.yml": "server:\n  port: 8080\n  servlet:\n    context-path: /billing # the app\n"}, "/billing/orders"},
		{map[string]string{"application.properties": "server.servlet.context-path=/billing\n", "application-local.yml": "server:\n  servlet:\n    context-path: /dev\n"}, "/billing/orders"},
		{map[string]string{"application.properties": "server.servlet.context-path=/billing\n", "application-prod.properties": "server.servlet.context-path=/v2\n"}, "/v2/orders"},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("org.springframework.boot"), 0o644)
		os.MkdirAll(filepath.Join(dir, "src/main/resources"), 0o755)
		os.MkdirAll(filepath.Join(dir, "src/main/java"), 0o755)
		os.WriteFile(filepath.Join(dir, "src/main/java/A.java"), []byte("@RestController\npublic class A {\n  @GetMapping(\"/orders\")\n  String x() { return \"\"; }\n}\n"), 0o644)
		for n, b := range c.files {
			os.WriteFile(filepath.Join(dir, "src/main/resources", n), []byte(b), 0o644)
		}
		p, err := Inspect(dir, "java-spring")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.Routes, []string{c.want}) {
			t.Errorf("%v: routes %v, want %s", c.files, p.Routes, c.want)
		}
	}
}

// A Gradle build that takes Spring Boot's plugin from a version catalog is
// a Spring project.
func TestSpringFromAVersionCatalog(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "build.gradle.kts"), []byte("plugins {\n    alias(libs.plugins.spring.boot)\n}\n"), 0o644)
	if p, err := Inspect(dir, ""); err != nil || p.Stack != "java-spring" {
		t.Fatalf("got %v %v", p, err)
	}
}

// The actuator shows /actuator/env however the exposure is written: a YAML
// list with comments in it, or the environment variable a Dockerfile,
// compose file or manifest sets.
func TestEnvExposureWrittenAnyWay(t *testing.T) {
	for file, body := range map[string]string{
		"src/main/resources/application.yml": "management:\n  endpoints:\n    web:\n      exposure:\n        include:\n          # ops\n          - health\n\n          - env\n",
		"docker-compose.yml":                 "services:\n  app:\n    environment:\n      MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE: \"*\"\n",
		"deploy/app.yaml":                    "env:\n  - name: MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE\n    value: \"health,env\"\n",
		"Dockerfile":                         "ENV MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE=health,info,env\n",
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("org.springframework.boot"), 0o644)
		os.MkdirAll(filepath.Dir(filepath.Join(dir, file)), 0o755)
		os.WriteFile(filepath.Join(dir, file), []byte(body), 0o644)
		p, err := Inspect(dir, "java-spring")
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		if decoy(plan, "/actuator/env") != nil {
			t.Errorf("%s: a trap stands in front of the actuator's env", file)
		}
	}
}

// An app whose settings expose its actuator without env lists no env at
// its own /actuator, and answers /actuator/env with a 404: a trap there
// would contradict the index beside it. Without the actuator in the
// build, the traps' own index lists env, and the trap stays.
func TestEnvHiddenByTheExposureHasNoTrap(t *testing.T) {
	for _, c := range []struct {
		pom, file, body string
		trap            bool
	}{
		{"spring-boot-starter-actuator", "src/main/resources/application.properties", "management.endpoints.web.exposure.include=health,info\n", false},
		{"spring-boot-starter-actuator", "src/main/resources/application.yml", "management:\n  endpoints:\n    web:\n      exposure:\n        include:\n          - health\n          - prometheus\n", false},
		{"spring-boot-starter-actuator", "Dockerfile", "ENV MANAGEMENT_ENDPOINTS_WEB_EXPOSURE_INCLUDE=health\n", false},
		{"spring-boot-starter-actuator", "src/main/resources/application.properties", "server.port=8080\n", true}, // set where it is deployed, perhaps
		{"org.springframework.boot", "src/main/resources/application.properties", "management.endpoints.web.exposure.include=health\n", true},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(c.pom), 0o644)
		os.MkdirAll(filepath.Dir(filepath.Join(dir, c.file)), 0o755)
		os.WriteFile(filepath.Join(dir, c.file), []byte(c.body), 0o644)
		p, err := Inspect(dir, "java-spring")
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		if got := decoy(plan, "/actuator/env") != nil; got != c.trap {
			t.Errorf("%s in %s, %s: a trap at /actuator/env is %v, want %v", c.body, c.file, c.pom, got, c.trap)
		}
	}
}

// An annotation or attribute whose arguments span lines is still above its
// class: Spring's @RequestMapping as Java and Kotlin wrap it, and C#'s [Route].
func TestClassesKeepAnAnnotationOverLines(t *testing.T) {
	for ext, src := range map[string]string{
		".java": "import x;\n\n@RestController\n@RequestMapping(\n    value = \"/api/invoices\",\n    produces = \"application/json\"\n)\npublic class InvoiceController {\n}\n",
		".cs":   "using X;\n\n[ApiController]\n[Route(\n    \"api/invoices\"\n)]\npublic class InvoiceController : ControllerBase\n{\n}\n",
	} {
		c := classes(src, ext)
		if len(c) != 1 || !strings.Contains(c[0].above, "invoices") || strings.Contains(c[0].above, "import") || strings.Contains(c[0].above, "using") {
			t.Errorf("got %+v", c)
		}
	}
}

// A deployed profile's default may name a real host, so it is no example;
// but a URL's scheme is all value takes from one, and without it a URL
// setting beside its user and password was empty. From
// spring-projects/spring-petclinic's application-mysql.properties.
func TestADeployedProfileGivesAURLsSchemeOnly(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "spring-petclinic")
	for name, body := range map[string]string{
		"pom.xml": "<project><groupId>org.springframework.samples</groupId><artifactId>spring-petclinic</artifactId>" +
			"<dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>",
		"src/main/resources/application-mysql.properties": "spring.datasource.url=${MYSQL_URL:jdbc:mysql://db.acme.internal/petclinic}\n" +
			"spring.datasource.username=${MYSQL_USER:petclinic}\nspring.datasource.password=${MYSQL_PASS:petclinic}\n",
		"src/main/resources/application-prod.properties": "app.cache=${CACHE_URL:redis://cache.acme.internal:6379}\napp.region=${REGION:eu-central-1}\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "java-spring")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Var{{"MYSQL_URL", "jdbc:mysql://"}, {"MYSQL_USER", ""}, {"MYSQL_PASS", ""}, {"CACHE_URL", "redis://"}, {"REGION", ""}} {
		if !slices.Contains(p.Env, e) {
			t.Errorf("want %+v: %+v", e, p.Env)
		}
	}
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`MYSQL_URL=jdbc:mysql://db:3306/spring-petclinic\n`, `CACHE_URL=redis://`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("want %s in:\n%s", want, raw)
		}
	}
	if bytes.Contains(raw, []byte("acme.internal")) {
		t.Errorf("a deployed profile's host is served:\n%s", raw)
	}
}

// A value with a quote or a backslash in it leaves the served env JSON that
// gives the value back: an example of the app's, which scan does not repeat
// where it is no common word, and one the operator sets with --add.
func TestAQuoteInAValueLeavesTheEnvJSON(t *testing.T) {
	const value = `say "hi" to C:\new\shop & <all>`
	dir := app(t, map[string]string{"pom.xml": springPom, "src/main/resources/application.properties": "shop.greeting=${SHOP_GREETING:" + value + "}\nshop.db=${DB_PASSWORD:a\"b}\n"})
	set, _ := json.Marshal(map[string]any{"env_defaults": map[string]string{"SHOP_GREETING": value}})
	for _, c := range []struct {
		name  string
		added [][]byte
		want  any
	}{{"the app's own", nil, nil}, {"the operator's", [][]byte{set}, value}} {
		for _, major := range []int{2, 3, 4} {
			p := inspectDir(t, dir)
			if !slices.Contains(p.Env, Var{"SHOP_GREETING", value}) {
				t.Fatalf("scan read %q", p.Env)
			}
			p.SpringBoot = major
			raw, err := Propose(p, c.added...)
			if err != nil {
				t.Fatalf("%s, version %d: %v", c.name, major, err)
			}
			plan, err := guard.ParsePlan(raw)
			if err != nil {
				t.Fatal(err)
			}
			m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
			w := httptest.NewRecorder()
			guard.New(http.NotFoundHandler(), guard.Config{Plan: plan, Minter: m, Alerts: io.Discard}).ServeHTTP(w, httptest.NewRequest("GET", "/actuator/env", nil))
			var env struct {
				PropertySources []struct {
					Properties map[string]struct{ Value any }
				}
			}
			if err := json.Unmarshal(w.Body.Bytes(), &env); err != nil || len(env.PropertySources) < 4 {
				t.Fatalf("%s, version %d: %v\n%s", c.name, major, err, w.Body)
			}
			vars := env.PropertySources[3].Properties
			if got := vars["SHOP_GREETING"].Value; got != c.want {
				t.Errorf("%s, version %d: %q, want %q", c.name, major, got, c.want)
			}
			if pw, _ := vars["DB_PASSWORD"].Value.(string); len(pw) < 20 || strings.Contains(w.Body.String(), "{{") || strings.Contains(w.Body.String(), `\u00`) {
				t.Errorf("%s, version %d: a placeholder left, or an escape Jackson does not write: %s", c.name, major, w.Body)
			}
		}
	}
}

// petclinic is an app as spring-projects/spring-petclinic is: each database
// has a profile, whose file alone reads its settings.
var petclinic = map[string]string{
	"pom.xml": strings.Replace(springPom, "</dependencies>", "<dependency><artifactId>spring-boot-starter-actuator</artifactId></dependency></dependencies>", 1),
	"src/main/resources/application.properties":          "database=h2\n",
	"src/main/resources/application-mysql.properties":    "database=mysql\nspring.datasource.url=${MYSQL_URL:jdbc:mysql://localhost/petclinic}\nspring.datasource.username=${MYSQL_USER:petclinic}\nspring.datasource.password=${MYSQL_PASS:petclinic}\n",
	"src/main/resources/application-postgres.properties": "database=postgres\nspring.datasource.url=${POSTGRES_URL:jdbc:postgresql://localhost/petclinic}\nspring.datasource.password=${POSTGRES_PASS:petclinic}\n",
}

// A setting is in the backup as the property that reads it, and the profile
// whose file does so is active wherever the traps say which is.
func TestSpringNamesThePropertyAndTheProfile(t *testing.T) {
	t.Cleanup(func() { drawNames = fixedNames })
	for file, name := range []string{"application-mysql.properties", "application.properties"} {
		drawNames = func(org, repo string) names {
			n := fixedNames(org, repo)
			n.File = file
			return n
		}
		plan := must(t, inspectDir(t, app(t, petclinic)))
		b := decoy(plan, "/backup/"+name)
		if b == nil {
			t.Fatalf("no %s", name)
		}
		for _, want := range []string{"\nspring.datasource.url=jdbc:mysql://db:3306/garage\n", "\nspring.datasource.username=garage\n", "\nspring.datasource.password={{hex MYSQL_PASS}}\n"} {
			if strings.Count(b.Body, want) != 1 {
				t.Errorf("%s: want%sin:\n%s", name, want, b.Body)
			}
		}
		// Spring Boot stops at spring.profiles.active in a profile's own file.
		if strings.Contains(b.Body, "mysql.") || strings.Contains(b.Body, "\nspring.profiles.active=mysql\n") != (name == "application.properties") {
			t.Errorf("%s:\n%s", name, b.Body)
		}
		if env := decoy(plan, "/.env").Body; !strings.Contains(env, "\nSPRING_PROFILES_ACTIVE=mysql\n") || strings.Contains(env, "POSTGRES") {
			t.Errorf("the .env:\n%s", env)
		}
		if env := decoy(plan, "/actuator/env").Body; !strings.Contains(env, `"activeProfiles":["mysql"]`) || !json.Valid([]byte(env)) {
			t.Errorf("the actuator's env:\n%s", env)
		}
	}
	plan := must(t, inspectDir(t, app(t, petclinic)), []byte(`{"env_defaults":{"SPRING_PROFILES_ACTIVE":"mysql,cloud"}}`))
	if env := decoy(plan, "/.env").Body; !strings.Contains(env, "\nSPRING_PROFILES_ACTIVE=mysql,cloud\n") {
		t.Errorf("not the operator's profiles:\n%s", env)
	}
}

func TestSpringsActiveProfiles(t *testing.T) {
	const url = "spring.datasource.url=${DB_URL:jdbc:postgresql://localhost/x}\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"the plain file alone":         {map[string]string{"application.properties": url}, "prod"},
		"a developer's":                {map[string]string{"application-dev.properties": url, "application-test.yml": "a: ${B}\n"}, "prod"},
		"production's, not staging's":  {map[string]string{"application-staging.properties": url, "application-production.properties": url}, "production"},
		"production's and a feature's": {map[string]string{"application-prod.properties": url, "application-s3.properties": "files.bucket=${FILES_BUCKET}\n"}, "prod,s3"},
		"documents of one file":        {map[string]string{"application.yml": "a: b\n---\nspring:\n  config:\n    activate:\n      on-profile: cloud\n  datasource:\n    url: ${DB_URL}\n---\nspring:\n  config:\n    activate:\n      on-profile: dev\nx: ${OTHER_KEY}\n"}, "cloud"},
	} {
		files := map[string]string{"pom.xml": springPom}
		for n, b := range c.files {
			files["src/main/resources/"+n] = b
		}
		w, _, err := draft(inspectDir(t, app(t, files)), nil)
		if err != nil {
			t.Fatal(err)
		}
		if got := strings.Join(w.d.Profiles, ","); got != c.want {
			t.Errorf("%s: %s, want %s", name, got, c.want)
		}
	}
}

// What stands around a setting in the app's file is not repeated, but for a
// URL's scheme and a port. A setting the code takes from the environment is in
// no properties file, and one it reads as ${NAME} has that name there.
func TestSpringPropertiesAroundASetting(t *testing.T) {
	plan := must(t, inspectDir(t, app(t, map[string]string{"pom.xml": springPom,
		"src/main/resources/application.yml": "spring:\n  datasource:\n    url: jdbc:mysql://${DB_HOST:localhost}:3306/acme_ledger\n    password: ${DB_PASSWORD}\n" +
			"  data:\n    redis:\n      url: redis://:${REDIS_PASSWORD}@cache.acme.example:6379\nledger:\n  addr: ${DB_HOST}:9092\n  note: ledger.acme.example/${DB_HOST}\n",
		"src/main/java/A.java": "class A { @Value(\"${STRIPE_SECRET_KEY}\") String k; String s = System.getenv(\"HOOK_SECRET\"); }\n"})))
	body := decoy(plan, "/backup/application-prod.properties").Body
	for _, want := range []string{"\nspring.datasource.url=jdbc:mysql://db:3306/garage\n", "\nspring.datasource.password={{hex DB_PASSWORD}}\n", "\nspring.data.redis.url=redis://:{{hex REDIS_PASSWORD}}@redis:6379/0\n",
		"\nledger.addr=db:9092\n", "\nSTRIPE_SECRET_KEY=sk_live_{{alnum24 STRIPE_SECRET_KEY}}\n"} {
		if strings.Count(body, want) != 1 {
			t.Errorf("want%sin:\n%s", want, body)
		}
	}
	if strings.Contains(body, "acme") || strings.Contains(strings.ToLower(body), "hook") || !strings.Contains(decoy(plan, "/.env").Body, "HOOK_SECRET=") {
		t.Errorf("the app's own words, or a setting no file holds:\n%s", body)
	}
}

// The app's own actuator tells what the fake settings contradict.
func TestTheAppShowsItsOwnEnv(t *testing.T) {
	for include, want := range map[string]bool{"*": true, "health,env": true, "health": false} {
		p := inspectDir(t, app(t, map[string]string{"pom.xml": petclinic["pom.xml"], "src/main/resources/application.properties": "management.endpoints.web.exposure.include=" + include + "\n"}))
		if p.ShowsEnv != want {
			t.Errorf("%s: %v", include, p.ShowsEnv)
		}
	}
}

// springdoc's document is the app's own where the build lists springdoc, and
// a trap where it does not.
func TestTheAPIDocumentStandsWhereSpringdocIsNot(t *testing.T) {
	for dep, trap := range map[string]bool{"": true, "<dependency><artifactId>springdoc-openapi-starter-webmvc-ui</artifactId></dependency>": false} {
		p := inspectDir(t, app(t, map[string]string{"pom.xml": strings.Replace(springPom, "</dependencies>", dep+"</dependencies>", 1)}))
		if got := decoy(must(t, p), "/v3/api-docs") != nil; got != trap {
			t.Errorf("%q: a trap %v", dep, got)
		}
	}
}

// The profiles the operator names are the ones of every trap that names any,
// and choose the properties and the backup's file.
func TestTheOperatorsSpringProfiles(t *testing.T) {
	t.Cleanup(func() { drawNames = fixedNames })
	drawNames = func(org, repo string) names {
		n := fixedNames(org, repo)
		n.File = 0
		return n
	}
	files := map[string]string{"src/main/resources/application-cloud.properties": "spring.datasource.url=${CLOUD_URL:jdbc:mysql://localhost/x}\n"}
	for n, b := range petclinic {
		files[n] = b
	}
	files["src/main/resources/application-mysql.properties"] += "ledger.addr=${DB_HOST}:9092\n"
	files["src/main/resources/application-cloud.properties"] += "ledger.addr=${DB_HOST}:9093\n"
	for _, c := range []struct{ set, env, active, file, addr string }{
		{"", "cloud,mysql", `["cloud","mysql"]`, "application-mysql.properties", "9092"},
		{"mysql, cloud", "mysql, cloud", `["mysql","cloud"]`, "application-cloud.properties", "9093"},
		{"cloud,mysql", "cloud,mysql", `["cloud","mysql"]`, "application-mysql.properties", "9092"},
		{"prod", "prod", `["prod"]`, "application-prod.properties", "9093"},
		{"mysql,a+b", "mysql,a+b", `["mysql","a+b"]`, "application.properties", "9092"},
	} {
		var added [][]byte
		if c.set != "" {
			added = append(added, []byte(`{"env_defaults":{"SPRING_PROFILES_ACTIVE":"`+c.set+`"}}`))
		}
		plan := must(t, inspectDir(t, app(t, files)), added...)
		b := decoy(plan, "/backup/"+c.file)
		if b == nil || !strings.Contains(b.Body, "\nledger.addr=db:"+c.addr+"\n") {
			t.Errorf("%q: %+v", c.set, b)
		}
		if env := decoy(plan, "/.env").Body; strings.Trim(lines(env)["SPRING_PROFILES_ACTIVE"], `"`) != c.env {
			t.Errorf("%q: the .env:\n%s", c.set, env)
		}
		if env := decoy(plan, "/actuator/env").Body; !strings.Contains(env, `"activeProfiles":`+c.active) {
			t.Errorf("%q: the actuator's env:\n%s", c.set, env)
		}
	}
	// Where the app's files name no profile, the operator's are still the ones.
	plan := must(t, inspectDir(t, app(t, map[string]string{"pom.xml": petclinic["pom.xml"]})), []byte(`{"env_defaults":{"[[ \"SPRING_PROFILES_ACTIVE\" ]]":"cloud"}}`))
	if env := decoy(plan, "/actuator/env").Body; !strings.Contains(env, `"activeProfiles":["cloud"]`) || decoy(plan, "/backup/application-cloud.properties") == nil {
		t.Errorf("the actuator's env:\n%s", env)
	}
}

// A property two of the app's files set has the value of the one Spring takes:
// an active profile's before the plain file's, whichever setting comes first.
func TestTheActiveProfilesPropertyWins(t *testing.T) {
	const doc = "ledger:\n  addr: ${DB_HOST}:9092\n---\nspring:\n  config:\n    activate:\n      on-profile: prod\nledger:\n  addr: ${DB_HOST}:9093\n---\nspring:\n  config:\n    activate:\n      on-profile: dev\nledger:\n  addr: ${DB_HOST}:9094\ndebug:\n  addr: ${DB_HOST}:9095\n"
	const one = "spring:\n  config:\n    activate:\n      on-profile: prod\nauth:\n  secret: "
	const twice = one + "${API_SECRET}\n---\n" + one + "${PROD_SECRET}\n"
	for name, c := range map[string]struct {
		files     map[string]string
		want, not []string
	}{
		"documents of one file": {map[string]string{"src/main/resources/application.yml": doc}, []string{"ledger.addr=db:9093", "debug.addr=db:9095"}, []string{"9092", "9094"}},
		"settings in the example's order": {map[string]string{".env.example": "API_SECRET=changeme\n", "src/main/resources/application.properties": "auth.secret=${API_SECRET}\nmail.secret=${API_SECRET}\n",
			"src/main/resources/application-prod.properties": "auth.secret=${PROD_SECRET}\n"}, []string{"auth.secret={{hex PROD_SECRET}}", "mail.secret={{hex API_SECRET}}"}, []string{"auth.secret={{hex API_SECRET}}"}},
		"two documents of one profile":   {map[string]string{".env.example": "API_SECRET=changeme\nPROD_SECRET=changeme\n", "src/main/resources/application.yml": twice}, []string{"auth.secret={{hex PROD_SECRET}}"}, []string{"auth.secret={{hex API_SECRET}}"}},
		"the same, listed the other way": {map[string]string{".env.example": "PROD_SECRET=changeme\nAPI_SECRET=changeme\n", "src/main/resources/application.yml": twice}, []string{"auth.secret={{hex PROD_SECRET}}"}, []string{"auth.secret={{hex API_SECRET}}"}},
		"a value the file cannot have": {map[string]string{"src/main/resources/application.properties": "auth.realm=${DB_HOST}\n",
			"src/main/resources/application-prod.properties": "auth.realm=${PROD_REALM}\n"}, []string{"auth.realm=db"}, nil},
	} {
		c.files["pom.xml"] = springPom
		body := decoy(must(t, inspectDir(t, app(t, c.files))), "/backup/application-prod.properties").Body
		for _, want := range c.want {
			if strings.Count(body, "\n"+want+"\n") != 1 {
				t.Errorf("%s: no %s in\n%s", name, want, body)
			}
		}
		lacks(t, body, c.not...)
	}
}
