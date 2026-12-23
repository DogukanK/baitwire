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
	if b := decoy(p, "/backup/application-prod.properties"); b == nil || !strings.Contains(b.Body, "\ndb.password={{hex DB_PASSWORD}}\n") {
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
