package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func inspect(t *testing.T, dir string) *Project {
	t.Helper()
	p, err := Inspect(filepath.Join("testdata", dir), "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// An OpenAPI file written as JSON gives its paths as one in YAML does.
func TestInspectReadsAJSONOpenAPIFile(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"requirements.txt": "flask==3.0\n",
		"swagger.json":     `{"openapi":"3.0.0","paths":{"/reports/v2":{"get":{}},"/reports/v2/{id}":{"delete":{}}}}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil || !p.HasSpec || !slices.Contains(p.Routes, "/reports/v2") || !slices.Contains(p.Routes, "/reports/v2/{id}") {
		t.Fatalf("got %+v, %v", p, err)
	}
}

// A test's settings and routes are not the app's: test folders and files
// are skipped, as the docs say, in every stack's layout.
func TestInspectSkipsTests(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"requirements.txt":                "flask\n",
		"app.py":                          "import os\nSECRET_KEY = os.environ['SECRET_KEY']\n@app.route('/orders')\ndef orders(): pass\n",
		"tests/conftest.py":               "import os\nHUB = os.getenv('SELENIUM_HUB_URL')\n",
		"test_app.py":                     "import os\nT = os.environ['TEST_DATABASE_URL']\n@app.route('/backup/<f>')\ndef f(): pass\n",
		"web/__tests__/setup.js":          "const w = process.env.JEST_WORKER_ID\n",
		"web/src/orders.test.js":          "const k = process.env.STRIPE_TEST_KEY\n",
		"cypress/support/e2e.js":          "const u = process.env.CYPRESS_BASE_URL\n",
		"test/integration/server_test.py": "import os\nX = os.environ['CI_RUNNER_TOKEN']\n",
		"fixtures/.env.example":           "FIXTURE_CUSTOMER_TOKEN=abc\n",
		"web/__fixtures__/.env.example":   "RECORDED_HOST=api.acme.internal\n",
	} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700)
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Env, []Var{{"SECRET_KEY", ""}}) || slices.Contains(p.Routes, "/backup/{f}") {
		t.Fatalf("settings %v, routes %v", p.Env, p.Routes)
	}
}

// --dir given as a link to the app's folder is walked as the folder is:
// fits read package.json through it, but the walk read nothing, so no
// route kept a trap off the app's own /backup/:file.
func TestInspectWalksALinkedDir(t *testing.T) {
	app := filepath.Join(t.TempDir(), "shop-2024")
	os.MkdirAll(app, 0o700)
	os.WriteFile(filepath.Join(app, "package.json"), []byte(`{"dependencies":{"express":"^4.21.0"}}`), 0o600)
	os.WriteFile(filepath.Join(app, "server.js"), []byte("app.get('/backup/:file', h)\nconst s = process.env.SESSION_SECRET\n"), 0o600)
	link := filepath.Join(t.TempDir(), "shop")
	if err := os.Symlink(app, link); err != nil {
		t.Skip(err)
	}
	p, err := Inspect(link, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(p.Routes, "/backup/{file}") || !slices.Contains(p.Env, Var{"SESSION_SECRET", ""}) || p.Repo != "shop" {
		t.Fatalf("routes %v, settings %v, name %s", p.Routes, p.Env, p.Repo)
	}
}

// A --dir that is no directory is an error, not an app with nothing in it.
func TestInspectNeedsADirectory(t *testing.T) {
	file := filepath.Join(t.TempDir(), "app.py")
	os.WriteFile(file, []byte("print(1)\n"), 0o644)
	for _, dir := range []string{filepath.Join(t.TempDir(), "gone"), file} {
		for _, stack := range []string{"", "generic"} {
			if p, err := Inspect(dir, stack); err == nil || p != nil {
				t.Errorf("%s --stack %q: %+v", dir, stack, p)
			}
		}
	}
}

// The files an app is deployed with hold its real settings: scan takes
// their names, and examples only from the defaults kept beside the code.
func TestDeployedSettingsGiveNamesOnly(t *testing.T) {
	for stack, files := range map[string]map[string]string{
		"dotnet-aspnet": {
			"Api.csproj":                  `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
			"appsettings.Production.json": `{"Feature":{"Pin":"4821"},"Cache":{"Size":"512"}}`,
			"appsettings.json":            `{"Cache":{"Size":"64"}}`,
		},
		"java-spring": {
			"pom.xml": "<project><artifactId>api</artifactId><dependencies><dependency><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies><parent><artifactId>spring-boot-starter-parent</artifactId></parent></project>",
			"src/main/resources/application-prod.properties": "feature.pin=${FEATURE_PIN:4821}\ncache.size=${CACHE_SIZE:512}\n",
			"src/main/resources/application.properties":      "cache.size=${CACHE_SIZE:64}\n",
		},
	} {
		dir := t.TempDir()
		for name, body := range files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
			os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
		}
		p, err := Inspect(dir, stack)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Propose(p)
		if err != nil {
			t.Fatal(err)
		}
		examples := map[string]string{}
		for _, v := range p.Env {
			examples[strings.ToUpper(strings.ReplaceAll(v.Name, "__", "_"))] = v.Example
		}
		if bytes.Contains(raw, []byte("4821")) || examples["FEATURE_PIN"] != "" || examples["CACHE_SIZE"] != "64" {
			t.Errorf("%s: %v\n%s", stack, p.Env, raw)
		}
	}
}

// A project's own ids name it, not a dependency's; a .NET test project of
// any kind is skipped, and a two-part project name is one name.
func TestProjectNames(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "pom.xml"), []byte(`<project>
  <parent><groupId>com.acme.platform</groupId><artifactId>acme-parent</artifactId></parent>
  <artifactId>billing</artifactId>
  <dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies>
</project>`), 0o644)
	p, err := Inspect(dir, "java-spring")
	if err != nil || p.Org != "acme" || p.Repo != "billing" {
		t.Fatalf("pom: %s/%s %v", p.Org, p.Repo, err)
	}

	dir = t.TempDir()
	for name, body := range map[string]string{
		"src/Ordering.API/Ordering.API.csproj":                             `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
		"tests/Ordering.IntegrationTests/Ordering.IntegrationTests.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
		"tests/Ordering.IntegrationTests/appsettings.json":                 `{"TestOnly":{"Secret":"x"}}`,
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	}
	if p, err = Inspect(dir, "dotnet-aspnet"); err != nil || p.Repo != "ordering-api" || len(p.Env) != 0 {
		t.Fatalf(".NET: %s/%s %v %v", p.Org, p.Repo, p.Env, err)
	}
}

func TestWords(t *testing.T) {
	for in, want := range map[string]string{"OrdersApi": "Orders-Api", "APIGateway": "API-Gateway", "Ordering-API": "Ordering-API", "ShopFront2": "Shop-Front2"} {
		if got := words(in); got != want {
			t.Errorf("%s: %s", in, got)
		}
	}
}

// An example env file is read under the names projects give it; a file
// that may hold the deployment's own secrets never is.
func TestExampleEnvNames(t *testing.T) {
	for _, n := range []string{".env.example", ".env.sample", ".env.template", ".env.dist", "example.env", "sample.env", "env.example", "env-example-relational", ".env.local.example", ".env.production.example", ".env-example", ".env_sample", "docker.env.example"} {
		if !reExampleEnv.MatchString(n) {
			t.Errorf("%s is not read", n)
		}
	}
	for _, n := range []string{".env", ".env.local", ".env.production", ".env.prod", ".env.development.local", "production.env", "prod.env", ".envrc", "env", "environment.example", ".env.examples"} {
		if reExampleEnv.MatchString(n) {
			t.Errorf("%s is read", n)
		}
	}
}

// Two example files side by side are two ways to deploy the app: the first
// gives values, the other names only, so a MongoDB URL is not served beside
// a Postgres host. An example in another directory still gives its values.
func TestASecondExampleBesideTheFirstGivesNames(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"shop","dependencies":{"express":"^4"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "env-example-document"), []byte("DATABASE_TYPE=mongodb\nDATABASE_URL=mongodb://mongo:27017\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "env-example-relational"), []byte("DATABASE_TYPE=postgres\nDATABASE_HOST=postgres\n"), 0o644)
	os.MkdirAll(filepath.Join(dir, "worker"), 0o755)
	os.WriteFile(filepath.Join(dir, "worker", ".env.example"), []byte("QUEUE_CONCURRENCY=4\n"), 0o644)
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Var{{"DATABASE_TYPE", "mongodb"}, {"DATABASE_URL", "mongodb://mongo:27017"}, {"DATABASE_HOST", ""}, {"QUEUE_CONCURRENCY", "4"}} {
		if !slices.Contains(p.Env, e) {
			t.Errorf("%+v not in %+v", e, p.Env)
		}
	}
	plan := must(t, p)
	if b := decoy(plan, "/.env").Body; !strings.Contains(b, "\nDATABASE_TYPE=mongodb\n") || !strings.Contains(b, "\nDATABASE_HOST=mongo\n") { // a driver's name, as postgres is, and the host of the made-up URL
		t.Errorf("trap:\n%s", b)
	}
}

// A nested class stays in its controller; ASP.NET's routes match in any
// case, and a controller routed by convention answers under its name.
func TestRoutesSurviveNestingCaseAndConvention(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "pom.xml"), []byte("org.springframework.boot"), 0o644)
	os.MkdirAll(filepath.Join(dir, "src/main/java"), 0o755)
	os.WriteFile(filepath.Join(dir, "src/main/java/OrderController.java"), []byte(`@RestController
@RequestMapping("/api/orders")
public class OrderController {
    public static class OrderDto { String id; }

    @GetMapping("/{id}")
    OrderDto get(String id) { return null; }
}
`), 0o644)
	p, err := Inspect(dir, "java-spring")
	if err != nil || !slices.Equal(p.Routes, []string{"/api/orders/{id}"}) {
		t.Fatalf("nested: %v %v", p.Routes, err)
	}

	for name, src := range map[string]string{
		"attribute":  "[Route(\"Backup\")]\npublic class BackupController : ControllerBase\n{\n    [HttpGet]\n    public IActionResult Get() => Ok();\n}\n",
		"convention": "public class BackupController : Controller\n{\n    public IActionResult Index() => View();\n}\n",
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "Web.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`), 0o644)
		os.WriteFile(filepath.Join(dir, "Program.cs"), []byte("app.MapControllerRoute(name: \"default\", pattern: \"{controller=Home}/{action=Index}/{id?}\");\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "BackupController.cs"), []byte(src), 0o644)
		p, err := Inspect(dir, "dotnet-aspnet")
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		for _, d := range plan.Decoys {
			if (d.Path == "/backup" || d.Path == "/backup/" || name == "convention" && strings.HasPrefix(d.Path, "/backup")) && d.Requires == "" {
				t.Errorf("%s: %s stands in front of BackupController (routes %v)", name, d.Path, p.Routes)
			}
		}
	}
}

// An appsettings key no environment variable can name is left out, not
// turned into a placeholder the plan refuses.
func TestADashedSettingIsLeftOut(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "Web.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`), 0o644)
	os.WriteFile(filepath.Join(dir, "appsettings.json"), []byte(`{"Stripe":{"stripe-secret":"x","SecretKey":""}}`), 0o644)
	p, err := Inspect(dir, "dotnet-aspnet")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Propose(p); err != nil {
		t.Fatal(err)
	}
}

// A tree past the file limit is read in part, and says so, where it had
// stopped in silence.
func TestAWalkPastTheLimitIsPartial(t *testing.T) {
	if p := inspect(t, "node-app"); p.Partial {
		t.Fatal("a small project is read whole")
	}
	defer func(n int) { maxFiles = n }(maxFiles)
	maxFiles = 2
	if p := inspect(t, "node-app"); !p.Partial {
		t.Fatal("the walk stopped at the limit without saying so")
	}
}

// The walk reads only the project's own regular files, of at most maxSize,
// outside the folders it hides or vendors: an example linked to the real
// .env, a source file linked outside the project, one past maxSize and one
// in a hidden folder give none of their settings.
func TestTheWalkReadsOnlyTheProjectsOwnFiles(t *testing.T) {
	tmp := t.TempDir()
	app, out := filepath.Join(tmp, "app"), filepath.Join(tmp, "outside")
	for _, d := range []string{filepath.Join(app, ".private"), filepath.Join(app, "node_modules", "lib"), out} {
		if err := os.MkdirAll(d, 0o700); err != nil {
			t.Fatal(err)
		}
	}
	for name, body := range map[string]string{
		filepath.Join(app, "package.json"):                    `{"dependencies":{"express":"^4.19.0"}}`,
		filepath.Join(app, "app.js"):                          "const s = process.env.SESSION_SECRET\n",
		filepath.Join(app, ".env"):                            "REAL_SECRET=not-a-trap-value\n",
		filepath.Join(out, "config.js"):                       "process.env.LINKED_NAME\n",
		filepath.Join(app, ".private", "x.js"):                "process.env.HIDDEN_NAME\n",
		filepath.Join(app, "node_modules", "lib", "index.js"): "process.env.VENDORED_NAME\n",
		filepath.Join(app, "big.js"):                          "process.env.BIG_NAME\n" + strings.Repeat(" ", maxSize),
	} {
		if err := os.WriteFile(name, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{".env.example": ".env", "config.js": filepath.Join(out, "config.js")} {
		if err := os.Symlink(target, filepath.Join(app, link)); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(app, "")
	if err != nil {
		t.Fatal(err)
	}
	read := map[string]bool{}
	for _, v := range p.Env {
		read[v.Name] = true
		if strings.Contains(v.Example, "not-a-trap-value") {
			t.Errorf("%s holds the real .env's value", v.Name)
		}
	}
	if !read["SESSION_SECRET"] {
		t.Fatalf("the app's own setting is missing: %+v", p.Env)
	}
	for _, name := range []string{"REAL_SECRET", "LINKED_NAME", "HIDDEN_NAME", "VENDORED_NAME", "BIG_NAME"} {
		if read[name] {
			t.Errorf("%s was read", name)
		}
	}
}

// RSpec's spec/ is a Rails app's tests, with its fixtures and a dummy app.
func TestInspectSkipsRSpec(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"Gemfile":                         "gem \"rails\"\n",
		"config/routes.rb":                "Rails.application.routes.draw do\n  resources :orders\nend\n",
		"spec/fixtures/.env.example":      "FIXTURE_CUSTOMER_TOKEN=abc\n",
		"spec/dummy/config/routes.rb":     "Rails.application.routes.draw do\n  get \"/backup\", to: \"x#y\"\nend\n",
		"spec/requests/orders_request.rb": "ENV.fetch(\"SPEC_ONLY_URL\")\n",
	} {
		os.MkdirAll(filepath.Join(dir, filepath.Dir(name)), 0o700)
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600)
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(p.Env) != 0 || slices.Contains(p.Routes, "/backup") || !slices.Contains(p.Routes, "/orders") {
		t.Fatalf("settings %v, routes %v", p.Env, p.Routes)
	}
}

// A folder scan may not open is left out, and said so: the rest is read.
func TestAnUnreadableFolderIsSkipped(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens every folder")
	}
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"odd","dependencies":{"express":"4"}}`), 0o600)
	os.WriteFile(filepath.Join(dir, "app.js"), []byte("app.get('/api/orders', list)\n"), 0o600)
	os.Mkdir(filepath.Join(dir, "pgdata"), 0o700)
	os.Chmod(filepath.Join(dir, "pgdata"), 0)
	defer os.Chmod(filepath.Join(dir, "pgdata"), 0o700) // so TempDir can remove it
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Unread, []string{"pgdata"}) || !slices.Contains(p.Routes, "/api/orders") {
		t.Fatalf("unread %v, routes %v", p.Unread, p.Routes)
	}
}

// A quoted value may run over lines: what is inside it names no setting.
func TestAMultiLineValueNamesNoSetting(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"svc","dependencies":{"express":"4"}}`), 0o600)
	os.WriteFile(filepath.Join(dir, ".env.example"), []byte("PORT=3000\nJWT_PRIVATE_KEY=\"-----BEGIN PRIVATE KEY-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7AgEAAkEAq7\nPEMTAIL=\n-----END PRIVATE KEY-----\"\n"+
		"GOOGLE_SERVICE_ACCOUNT='{\n  \"private_key_id\": \"abc\",\nKEYID=x\n}'\nexport TITLE=\"one line\"\nLOG_LEVEL=info\n"), 0o600)
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, v := range p.Env {
		names = append(names, v.Name)
	}
	if want := []string{"PORT", "JWT_PRIVATE_KEY", "GOOGLE_SERVICE_ACCOUNT", "TITLE", "LOG_LEVEL"}; !slices.Equal(names, want) {
		t.Fatalf("got %v, want %v", names, want)
	}
}
