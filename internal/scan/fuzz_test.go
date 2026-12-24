package scan

import (
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

// Setting names and examples come from the scanned project's files.
// Whatever they hold, value neither panics nor writes a second line into
// the trap file, and every fake secret it asks for is a known kind under
// the setting's own name.
func FuzzValue(f *testing.F) {
	for _, s := range [][3]string{
		{"DATABASE_URL", "postgres://u:p@localhost/x", "shop"},
		{"SESSION_COOKIE_NAME", "sid", "shop-front"},
		{"GCP_PROJECT_ID", "", "0"},
		{"ConnectionStrings__Db", "Host=x;Port=5432", "billing"},
		{"API_PREFIX", "/api/v1", ""},
		{"DEBUG", "True\nEVIL=1", "a"},
		{"X_COOKIE", "a\nb", "-"},
		{"_", "{{hex OTHER}}", "@acme/x"},
		{"S3_BUCKET_PREFIX", "acme-prod-uploads", "shop"},
		{"ConnectionStrings__Db", "Server=sql01.acme.internal;Database=Pay;User Id=sa;Password=Hunter2x9;", "shop"},
		{"ADDR", "api.acme.internal:8080", "shop"},
		{"MYSQL_URL", "jdbc:mysql://db7.acme.internal:3306/pay?user=a&password=Zq81kLm2", "shop"},
		{"REDIS_HOST", "cache.acme.internal", "shop"},
		{"AUTH_COOKIE", "Yz9fK2mQ8vXw3LpR7tNb", "shop"},
		{"OPENAPI_URL", "/openapi.json", "shop"},
		{"TITLE", "FastAPI example application", "shop"},
		{"TITLE", "api.acme.internal", "shop"},
		{"APP_TITLE", "Orders Zq81kLm2Xy", "shop"},
		{"AppEnv", "prod", "shop"}, // .NET's names are read in words
		{"Api__Title", "Orders API", "shop"},
		{"DB_URL", "postgresql+asyncpg://u:p@db7.acme.internal/pay", "shop"},
		{"MONGO_URI", "mongodb+srv://u:Zq81kLm2Xy@cluster0.ab1cd.mongodb.net/pay", "shop"},
		{"CACHE_KEY", "app.sessions.Key", "shop"},
		{"DB", "postgres://0", "0"},      // the user is the app's name, not the example's
		{"DB", "jdbc:mysql://d", "shop"}, // and the host scan's own db
	} {
		f.Add(s[0], s[1], s[2])
	}
	token := regexp.MustCompile(`\{\{(\w+) ([^}]*)\}\}`)
	f.Fuzz(func(t *testing.T, name, example, repo string) {
		if name == "" || strings.ContainsAny(name, " \t\r\n={}") {
			return // a setting's name is one word
		}
		repo = slug(repo, "app")
		got := value(name, example, repo, nil)
		if strings.ContainsAny(got, "\r\n") {
			t.Fatalf("%s=%q in %s: a second line, %q", name, example, repo, got)
		}
		rest := token.ReplaceAllStringFunc(got, func(m string) string {
			k := token.FindStringSubmatch(m)
			if !slices.Contains([]string{"hex", "aws", "aws_secret", "google_secret", "github", "npm", "slack", "sendgrid", "resend", "openai", "anthropic",
				"openrouter", "groq", "huggingface", "google_api", "gitlab", "telegram", "turnstile", "azure_storage", "ses_smtp", "uuid", "alnum24", "alnum32", "urlsafe43"}, k[1]) || k[2] != name {
				t.Fatalf("%s=%q in %s: %q asks for %s", name, example, repo, got, m)
			}
			return ""
		})
		if strings.Contains(rest, "{{") || strings.Contains(rest, "}}") {
			t.Fatalf("%s=%q in %s: %q has a stray template mark", name, example, repo, got)
		}
		// Nothing of the app's own is served but a shape that is public
		// anyway: a new one is added here on purpose, not by a wider case.
		// A name is read in words, as value reads .NET's AppEnv as APP_ENV.
		key := upperSnake(name)
		public := reSafe.MatchString(example) || reSwitch.MatchString(example) || reDBFile.MatchString(example) ||
			fuzzListen.MatchString(example) || fuzzRoute.MatchString(example) || fuzzRoute.MatchString("/"+example) ||
			fuzzAuth.MatchString(example) || fuzzScheme.MatchString(example) || reLive.MatchString(example) && reEnvName.MatchString(key) ||
			strings.Contains(strings.ToUpper(name), "COOKIE") && fuzzCookie.MatchString(example) ||
			reTitle.MatchString(key) && fuzzTitle.MatchString(example) ||
			slices.ContainsFunc(fuzzConnFixed, func(f string) bool { return strings.Contains(f, example) }) ||
			fuzzMadeUp(example, repo)
		// What the setting's own name or the app's holds is not the example's to give away.
		// A token is served as a fresh value, so the example is looked for around them.
		fromName := strings.Contains(strings.ToLower(name+" "+repo), strings.ToLower(example))
		served := token.ReplaceAllString(got, "\x00")
		if len(example) >= 4 && strings.Contains(served, example) && !public && !fromName {
			t.Fatalf("%s=%q in %s: the example is served as %q", name, example, repo, got)
		}
		for _, w := range fuzzTell.FindAllString(example, -1) { // a host or a token, also from inside a connection string
			if strings.Contains(got, w) && !strings.Contains(name+" "+repo, w) && !reDBFile.MatchString("./"+w) && !fuzzSpecFile.MatchString(w) {
				t.Fatalf("%s=%q in %s: %q is served in %q", name, example, repo, w, got)
			}
		}
	})
}

// fuzzMadeUp says whether a connection string is a scheme and the start of
// what scan writes after one whatever the example's is: the app's name as the
// user, as postgres://0 in an app called 0, or a host of its own, as
// jdbc:mysql://d is the start of jdbc:mysql://db:3306.
func fuzzMadeUp(example, repo string) bool {
	scheme, rest, ok := strings.Cut(example, "://")
	return ok && fuzzScheme.MatchString(scheme+"://") && slices.ContainsFunc(
		[]string{repo, "db:3306/", "db:5432/", "mongo:27017/", "redis:6379/", "rabbitmq:5672/"},
		func(s string) bool { return strings.HasPrefix(s, rest) })
}

// fuzzTell finds what may be the app's own in an example: a host name
// (letters, a dot, letters) or a token mixing letters and digits.
var fuzzTell = regexp.MustCompile(`[A-Za-z][\w-]*\.[A-Za-z][\w.-]*[A-Za-z]|\b(?:[A-Za-z]+\d|\d+[A-Za-z])[A-Za-z0-9]{6,}\b`)

// The public shapes, written apart from propose.go's own so that a wider
// regexp there fails here.
var (
	fuzzCookie   = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]{0,31}$`)
	fuzzAuth     = regexp.MustCompile(`(?i)^(bearer|token|jwt|basic)$`)
	fuzzRoute    = regexp.MustCompile(`^/(api|v\d{1,3}|docs|redoc|openapi|swagger|graphql|rest|rpc)(/([A-Za-z][A-Za-z_-]{0,31}|v\d{1,3})){0,2}(\.(json|yaml|yml))?$`)
	fuzzSpecFile = regexp.MustCompile(`^[a-z]+\.(json|yaml|yml)$`)                                                                                                                                                                       // openapi.json: no host ends in .json
	fuzzTitle    = regexp.MustCompile(`^[A-Za-z][A-Za-z'&-]*( ([A-Za-z][A-Za-z'&-]*|[0-9]{1,4})){0,9}$`)                                                                                                                                 // a title in words, as the app's API docs show it
	fuzzScheme   = regexp.MustCompile(`^(jdbc:)?(postgres|postgresql|mysql|mariadb|mysql2|trilogy|mongodb|rediss?|amqps?|postgis|psql|pgsql|sqlserver|mssql|cockroachdb|valkey|clickhouse|nats|smtps?|submission)(\+[a-z0-9.+-]+)?://$`) // a URL keeps its scheme
	fuzzListen   = regexp.MustCompile(`^(0\.0\.0\.0|127\.0\.0\.1|localhost|\[::\])?:\d{1,5}$`)
)

// fuzzConnFixed are the parts scan writes into every connection string of
// one provider, whatever the app's: an example that is one of them, as
// Port=5432 is, is served only as the default it is.
var fuzzConnFixed = []string{"Host=db;Port=5432;Database=", "Server=db;Port=3306;Database=", "Server=db,1433;Database=",
	";Username=", ";Uid=", ";User Id=", ";Password=", ";Pwd=", ";TrustServerCertificate=True"}

// fuzzPaths are files Inspect reads for one stack or another.
var fuzzPaths = []string{
	"package.json", "composer.json", "go.mod", "pom.xml", "build.gradle", "Gemfile", "requirements.txt", "pyproject.toml",
	".env.example", "app.py", "app/main.py", "config/urls.py", "config/settings.py", "src/app.js", "src/main.ts",
	"src/app.controller.ts", "routes/api.php", "config/app.php", "main.go", "config/routes.rb", "config/application.rb",
	"config/database.yml", "Program.cs", "Api.csproj", "appsettings.json", "src/main/java/App.java",
	"src/main/resources/application.properties", "src/main/resources/application.yml", "docker-compose.yml",
	"openapi.yaml", "docs/swagger.json",
}

// Whatever a project's files hold, Inspect does not panic, and a plan
// Propose makes from what it found is one the guard loads.
// No example env file stops a scan, and what of its comments is kept is one
// line each, a comment, with no =, no address and no URL.
func FuzzLayOut(f *testing.F) {
	files, _ := filepath.Glob("testdata/*/.env.example")
	more, _ := filepath.Glob("testdata/env/*/.env.example")
	for _, name := range append(files, more...) {
		b, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(string(b), true)
	}
	for _, s := range []string{laidOut, "# =====\nA=\n", "# " + strings.Repeat("-", 100) + "\nA=\n", "#\n# \nA=1\n", "## Mail ---\n#A=\nA=2\nA=3\n", "#\tDB\r\nDB_HOST=x\r\n\r\n"} {
		f.Add(s, false)
		f.Add(s, true)
	}
	f.Fuzz(func(t *testing.T, text string, public bool) {
		dir := t.TempDir()
		if public {
			if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Permission is hereby granted, free of charge"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		in := &inspection{Project: &Project{layout: map[string]place{}, forms: map[string]string{}}, dir: dir}
		in.layOut(text)
		in.layOut(text) // as a second example file
		for n, at := range in.layout {
			for _, l := range slices.Concat(at.comment, at.heading) {
				if !strings.HasPrefix(l, "#") || strings.ContainsAny(l, "\r\n=@/{[<") || reHostLike.MatchString(l) || len(strings.TrimLeft(l, "# ")) > 119 {
					t.Fatalf("over %s: %q", n, l)
				}
			}
		}
	})
}

func FuzzInspect(f *testing.F) {
	f.Add(uint8(0), uint8(0), `{"name":"shop","dependencies":{"express":"^4.21.0"}}`, uint8(13), `app.use("/api", router); router.get("/orders/:id", h)`)
	f.Add(uint8(2), uint8(6), "fastapi\npydantic-settings\n", uint8(10), "class S(BaseSettings):\n    api_prefix: str = \"/v2\"\napp.include_router(r, prefix=settings.api_prefix)\n")
	f.Add(uint8(8), uint8(5), "gem 'rails'\ngem 'mysql2'\n", uint8(19), "Rails.application.routes.draw do\n  namespace :api do\n    resources :orders\n  end\nend\n")
	f.Add(uint8(9), uint8(23), `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`, uint8(22), `app.MapGet("/orders/{id}", () => 1); var k = builder.Configuration["Jwt:Key"] ?? "x";`)
	// One seed per stack, by Stacks()'s order and fuzzPaths', so that a short nightly run reaches each parser.
	f.Add(uint8(1), uint8(0), `{"name":"shop","dependencies":{"fastify":"^5.0.0","@fastify/autoload":"^6.0.0"}}`, uint8(13), "fastify.register(routes, { prefix: '/api' })\nfastify.get('/orders/:id', h)\nconst port = process.env.PORT ?? 3000\n")
	f.Add(uint8(2), uint8(6), "flask\nflask-sqlalchemy\n", uint8(9), "@app.route('/orders/<int:id>', methods=['POST'])\ndef o(id): pass\napp.config['SECRET_KEY'] = os.environ.get('SECRET_KEY', 'dev')\n")
	f.Add(uint8(3), uint8(7), "[project]\ndependencies = [\"fastapi\", \"sqlmodel\"]\n", uint8(10), "class Settings(BaseSettings):\n    API_V1_STR: str = \"/api/v1\"\n    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60 * 24 * 8\napp.include_router(api_router, prefix=settings.API_V1_STR)\n@router.get(\"/items/{id}\")\n")
	f.Add(uint8(4), uint8(11), "urlpatterns = [path('api/orders/<int:pk>/', v), path('admin/', admin.site.urls), re_path(r'^refund/(?P<id>\\d+)$', r)]\n", uint8(12), "SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY', 'x')\nDEBUG = os.environ.get('DEBUG', '1') == '1'\nSESSION_COOKIE_NAME = 'sessionid'\n")
	f.Add(uint8(5), uint8(16), "Route::get('/orders/{id}', [OrderController::class, 'show']);\nRoute::prefix('admin')->group(function () { Route::post('/refund', RefundController::class); });\n", uint8(17), "'name' => env('APP_NAME', 'Laravel'),\n'key' => env('APP_KEY'),\n'url' => env('APP_URL', 'http://localhost'),\n")
	f.Add(uint8(6), uint8(2), "module github.com/acme/shop/v2\n\ngo 1.24\n\nrequire github.com/go-chi/chi/v5 v5.2.1\n", uint8(18), "r.Route(\"/api\", func(r chi.Router) { r.Get(\"/orders/{id}\", h) })\nmux.HandleFunc(\"GET /healthz\", ok)\naddr := os.Getenv(\"ADDR\")\nimport _ \"net/http/pprof\"\n")
	f.Add(uint8(7), uint8(25), "package com.acme.shop;\n\n@RestController\n@RequestMapping(\"/api\")\npublic class OrderController {\n    @GetMapping(\"/orders/{id}\")\n    public Order get(@PathVariable Long id) { return null; }\n    @PostMapping(value = {\"/orders/{id}/refund\", \"/refunds/{id}\"}, produces = \"application/json\")\n    public void refund() {}\n    @Value(\"${jwt.secret}\") String s;\n}\n", uint8(27), "server:\n  servlet:\n    context-path: /shop\nspring:\n  datasource:\n    url: ${DATABASE_URL:jdbc:postgresql://localhost:5432/shop}\nmanagement:\n  endpoints:\n    web:\n      exposure:\n        include: health,info\n")
	f.Add(uint8(0), uint8(0), `{"name":"@acme/shop","dependencies":{"@nestjs/core":"^11.0.0","@nestjs/swagger":"^8.0.0"}}`, uint8(15), "@Controller('orders') export class C { @Get(':id') f() {} @Post(':id/refund') r() {} }\napp.setGlobalPrefix('api')\n")
	f.Add(uint8(8), uint8(21), "production:\n  adapter: postgresql\n  database: shop_production\n  password: <%= ENV['SHOP_DATABASE_PASSWORD'] %>\n", uint8(20), "module ShopFront\n  class Application < Rails::Application\n    config.api_only = true\n  end\nend\n")
	f.Add(uint8(9), uint8(24), `{"ConnectionStrings":{"Db":"Host=localhost;Database=shop;Username=app"},"Jwt":{"Key":"","Issuer":"shop"}}`, uint8(22), `builder.Services.AddDbContext<Db>(o => o.UseNpgsql(builder.Configuration.GetConnectionString("Db"))); app.MapControllers();`)
	f.Add(uint8(0), uint8(29), "openapi: 3.0.0\npaths:\n  /orders/{id}:\n    get: {}\n  /admin/refund:\n    post: {}\n", uint8(30), `{"swagger":"2.0","basePath":"/v1","paths":{"/users/{id}":{"get":{}}}}`)
	f.Add(uint8(10), uint8(8), "DATABASE_URL=postgres://u:p@localhost:5432/shop\nREDIS_URL=redis://localhost:6379\nSTRIPE_SECRET_KEY=\n", uint8(28), "services:\n  web:\n    environment:\n      - SENTRY_DSN=\n      - AWS_ACCESS_KEY_ID=\n")
	f.Fuzz(func(t *testing.T, stack, path1 uint8, body1 string, path2 uint8, body2 string) {
		stacks := Stacks()
		dir := t.TempDir()
		for _, w := range [][2]string{{fuzzPaths[int(path1)%len(fuzzPaths)], body1}, {fuzzPaths[int(path2)%len(fuzzPaths)], body2}} {
			if err := os.MkdirAll(filepath.Join(dir, filepath.Dir(w[0])), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, w[0]), []byte(w[1]), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		p, err := Inspect(dir, stacks[int(stack)%len(stacks)])
		if err != nil {
			return
		}
		raw, err := Propose(p)
		if err != nil {
			return // no endpoint name left, say
		}
		if _, err := guard.ParsePlan(raw); err != nil {
			t.Fatalf("the guard refuses the plan proposed for %+v: %v\n%s", p, err, raw)
		}
	})
}
