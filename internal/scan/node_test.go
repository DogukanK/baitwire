package scan

import (
	"bytes"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

func TestInspectNodeExpress(t *testing.T) {
	p := inspect(t, "node-app")
	if p.Stack != "node-express" || p.Org != "acme" || p.Repo != "order-desk" {
		t.Fatalf("got %s %s/%s", p.Stack, p.Org, p.Repo)
	}
	for _, n := range []string{"NODE_ENV", "PORT", "DATABASE_URL", "STRIPE_SECRET_KEY", "SMTP_HOST", "JWT_SECRET", "REDIS_URL"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("env %s not found: %+v", n, p.Env)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "FEATURE_CANARY_RELEASE" }) {
		t.Error("a name that tells what the trap is must be dropped")
	}
	for _, r := range []string{"/api/v1/orders/{id}", "/api/v1/orders/{id}/refund", "/api/v1/customers", "/health"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
}

// A NestJS app runs on Express: it gets the Express profile, the Express
// its major version brings, its decorated routes under the global prefix,
// and the settings it reads through ConfigService.
func TestInspectNestJS(t *testing.T) {
	p := inspect(t, "nest-app")
	if p.Stack != "node-express" || p.Express != 5 || p.Repo != "ledger-api" {
		t.Fatalf("got %s, Express %d, %s", p.Stack, p.Express, p.Repo)
	}
	for _, n := range []string{"PORT", "JWT_SECRET", "DATABASE_URL"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("env %s not found: %+v", n, p.Env)
		}
	}
	for _, e := range []Var{{"PORT", "3000"}, {"API_PREFIX", "api"}, {"APP_HOST", ""}, {"DATABASE_REJECT_UNAUTHORIZED", "false"}, {"APP_PORT", "3000"}} { // process.env.X ?? default, not a variable's name, === 'true' for a switch, and X ? parseInt(X, 10) : default
		if !slices.Contains(p.Env, e) {
			t.Errorf("env %+v not found: %+v", e, p.Env)
		}
	}
	// The global prefix is a setting's default when setGlobalPrefix is given no string.
	for _, r := range []string{"/api/orders", "/api/orders/{id}", "/api/orders/{id}/refund", "/api/v1/users/{id}/avatar"} { // a decorator over lines, a version in the URI
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "PWD" }) {
		t.Error("PWD is the shell's, not a setting a .env holds")
	}
	plan, _ := propose(t, "nest-app")
	for _, d := range plan.Decoys {
		if d.Requires != "" && !strings.HasPrefix(d.LockedBody, `{"message":"`) || d.Requires != "" && !strings.HasSuffix(d.LockedBody, `","error":"Unauthorized","statusCode":401}`) {
			t.Errorf("the lock does not refuse as NestJS's UnauthorizedException does: %q", d.LockedBody)
		}
	}
}

// setGlobalPrefix given no string takes the prefix from what it is given:
// a constant (Nx's main.ts), or the setting it reads. Another setting named
// *PREFIX, as a cache's key prefix, is not the API's, and its default must
// not name the export endpoint, its robots.txt line or its path setting;
// nor does a setting's default that is no route's shape.
func TestNestGlobalPrefixIsItsOwn(t *testing.T) {
	const cache = "const prefix = process.env.CACHE_KEY_PREFIX || 'globex-prod-sessions';\n"
	for main, want := range map[string]string{
		"const globalPrefix = 'api';\napp.setGlobalPrefix(globalPrefix);\n":                                   "/api/orders/{id}",
		"const globalPrefix = process.env.API_PREFIX || 'v2';\napp.setGlobalPrefix(globalPrefix);\n":          "/v2/orders/{id}",
		"app.setGlobalPrefix(config.get('GLOBAL_PREFIX'));\nconst g = process.env.GLOBAL_PREFIX ?? 'rest';\n": "/rest/orders/{id}",
		"app.setGlobalPrefix(process.env.API_PREFIX || 'globex-internal');\n":                                 "/orders/{id}", // no route's shape
		"app.setGlobalPrefix(prefixFromSomewhere);\n":                                                         "/orders/{id}",
		// As Prettier writes it in brocoders/nestjs-boilerplate, over lines.
		"app.setGlobalPrefix(\n    configService.getOrThrow('app.apiPrefix', { infer: true }),\n    {\n      exclude: ['/'],\n    },\n  );\n" +
			"const c = { apiPrefix: process.env.API_PREFIX || 'api' };\n": "/api/orders/{id}",
		"app.setGlobalPrefix(\n  globalPrefix,\n);\nconst globalPrefix = 'v3';\n": "/v3/orders/{id}",
	} {
		dir := t.TempDir()
		for name, body := range map[string]string{
			"package.json":                    `{"name":"orders","dependencies":{"@nestjs/core":"^10.0.0","@nestjs/platform-express":"^10.0.0"}}`,
			"src/cache/cache.service.ts":      cache,
			"src/main.ts":                     "async function bootstrap() {\n  const app = await NestFactory.create(AppModule);\n" + main + "}\n",
			"src/orders/orders.controller.ts": "@Controller('orders')\nexport class OrdersController {\n  @Get(':id')\n  one() {}\n}\n",
		} {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
			os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
		}
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Propose(p)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(p.Routes, want) || bytes.Contains(raw, []byte("globex")) {
			t.Errorf("%s: routes %v, want %s; the plan names %q", main, p.Routes, want, regexp.MustCompile(`[^"\n]*globex[^"\n]*`).FindAll(raw, 3))
		}
	}
}

// A Node app's default for a setting is read as an example, however the
// app parses it; a ternary gives only a number.
func TestNodeDefaults(t *testing.T) {
	for src, want := range map[string]Var{
		"process.env.PORT || 3000":                                         {"PORT", "3000"},
		"Number(process.env.PORT) || 3000":                                 {"PORT", "3000"},
		"parseInt(process.env.PORT, 10) || 8080":                           {"PORT", "8080"},
		"parseFloat( process.env.RATE ) ?? 0.5":                            {"RATE", "0.5"},
		"process.env.HOST ?? 'localhost'":                                  {"HOST", "localhost"},
		"process.env.APP_PORT ? parseInt(process.env.APP_PORT, 10) : 3000": {"APP_PORT", "3000"},
		"process.env.TTL ? Number(process.env.TTL) : 60;":                  {"TTL", "60"},
		"process.env.MODE ? 'on' : 'off'":                                  {},
		"process.env.MODE ? 'on' : 'off'; const t = { ttl: 30 }":           {},
		"{ a: process.env.KEY?.trim(), b: 3 }":                             {},
		"process.env.KEY ?? defaults.key":                                  {},
	} {
		var got Var
		for _, m := range reNodeDefault.FindAllStringSubmatch(src, -1) {
			got = Var{m[1], m[2] + m[3]}
		}
		for _, v := range nodeTernaries(src) {
			got = v
		}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", src, got, want)
		}
	}
	// over lines, and through a chain: each setting in it falls back to 3000
	chain := "port: process.env.APP_PORT\n      ? parseInt(process.env.APP_PORT, 10)\n      : process.env.PORT\n        ? parseInt(process.env.PORT, 10)\n        : 3000,\n"
	if got := nodeTernaries(chain); !slices.Equal(got, []Var{{"APP_PORT", "3000"}, {"PORT", "3000"}}) {
		t.Errorf("chain: got %+v", got)
	}
	if got := nodeTernaries("process.env.A ? a : process.env.B ? b : process.env.C ? c : 8080"); !slices.Equal(got, []Var{{"A", "8080"}, {"B", "8080"}, {"C", "8080"}}) {
		t.Errorf("a longer chain: got %+v", got)
	}
	if got := nodeTernaries("const a = process.env.MODE ? run()\nconst b = { y: 5 }\n"); len(got) != 0 {
		t.Errorf("a ternary that is no default: got %+v", got)
	}
}

// An ES or CommonJS module by its extension is read as any other.
func TestNodeDefaultsInModules(t *testing.T) {
	for _, name := range []string{"server.js", "server.ts", "server.mjs", "server.cjs"} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"dependencies":{"express":"5"}}`), 0o600)
		os.WriteFile(filepath.Join(dir, name), []byte(`app.listen(process.env.PORT || 3000)`), 0o600)
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Contains(p.Env, Var{"PORT", "3000"}) {
			t.Errorf("%s: settings %v", name, p.Env)
		}
	}
}

// A switch the app compares to 'true' or 'false' holds what the app takes
// it as unset, which equals neither: off for === 'true', on for !== 'false'.
// So MAIL_IGNORE_TLS and MAIL_REQUIRE_TLS are never both on, and a switch
// named AUTH is no fake secret.
func TestNodeSwitchesHoldTheirUnsetValue(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"shop","dependencies":{"express":"^4"}}`), 0o644)
	os.WriteFile(filepath.Join(dir, "config.js"), []byte("module.exports = {\n  ignoreTLS: process.env.MAIL_IGNORE_TLS === 'true',\n  requireTLS: process.env.MAIL_REQUIRE_TLS == \"true\",\n  cache: process.env.CACHE_ENABLED !== 'false',\n  uniform: process.env.AUTH_UNIFORM_ERRORS === `true`,\n}\n"), 0o644)
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Var{{"MAIL_IGNORE_TLS", "false"}, {"MAIL_REQUIRE_TLS", "false"}, {"CACHE_ENABLED", "true"}, {"AUTH_UNIFORM_ERRORS", "false"}} {
		if !slices.Contains(p.Env, e) {
			t.Errorf("%+v not in %+v", e, p.Env)
		}
	}
	// No example file lists them, and nobody sets a switch to what it is unset.
	plan := must(t, p)
	if b := decoy(plan, "/.env").Body; strings.Contains(b, "AUTH_UNIFORM_ERRORS") || strings.Contains(b, "CACHE_ENABLED") {
		t.Errorf("trap:\n%s", b)
	}
}

// A Fastify app gets its routes under the prefix a plugin is registered
// with, and traps in Fastify's shapes: @fastify/static's JSON listing for
// the backup folder, and Fastify's error body on the lock.
func TestFastify(t *testing.T) {
	p := inspect(t, "fastify-app")
	if p.Stack != "node-fastify" || p.Repo != "stock-api" || !slices.Equal(p.Mounts, []string{"/api/v2"}) {
		t.Fatalf("got %s %s, mounts %v", p.Stack, p.Repo, p.Mounts)
	}
	for _, r := range []string{"/items", "/items/{sku}", "/items/{sku}/reserve", "/healthz"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
	if !slices.Contains(p.Env, Var{"PORT", "3000"}) { // Number(process.env.PORT) || 3000
		t.Errorf("PORT's default not found: %+v", p.Env)
	}
	for _, n := range []string{"PORT", "DATABASE_URL", "WAREHOUSE_KEY"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("env %s not found: %+v", n, p.Env)
		}
	}
	plan, raw := propose(t, "fastify-app")
	if bytes.Contains(raw, []byte("must-never-be-read")) {
		t.Fatal("the plan holds a value from the app's real .env")
	}
	for _, path := range []string{"/backup", "/backup/"} {
		if d := decoy(plan, path); d == nil || d.Status != 0 || d.ContentType != "application/json; charset=utf-8" || d.Body != `{"dirs":[],"files":["config.json"]}` {
			t.Errorf("%s is not @fastify/static's listing: %+v", path, d)
		}
	}
	for _, d := range plan.Decoys {
		if d.Requires != "" && !strings.HasPrefix(d.LockedBody, `{"statusCode":401,"error":"Unauthorized","message":`) {
			t.Errorf("the lock does not answer as Fastify does: %q", d.LockedBody)
		}
		if d.Requires != "" && !strings.HasPrefix(d.Path, "/api/v2/") {
			t.Errorf("the locked endpoint %s is not beside the API", d.Path)
		}
	}
}

// @fastify/autoload puts a route under the folders its file is in below
// routes/, a _name folder as a parameter; @fastify/env names the settings
// in a JSON schema, with their defaults.
func TestFastifyAutoload(t *testing.T) {
	p := inspect(t, "fastify-autoload-app")
	for _, r := range []string{"/", "/api/tasks", "/api/tasks/{id}", "/api/tasks/{id}/assign", "/api/users/{id}/password"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
	for _, r := range []string{"/{id}", "/{id}/assign", "/password"} {
		if slices.Contains(p.Routes, r) {
			t.Errorf("route %s is read without its folders: %v", r, p.Routes)
		}
	}
	for _, e := range []Var{{"MYSQL_HOST", "localhost"}, {"MYSQL_PORT", "3306"}, {"COOKIE_SECRET", ""}, {"UPLOAD_DIRNAME", "uploads"}} {
		if !slices.ContainsFunc(p.Env, func(v Var) bool { return v.Name == e.Name && v.Example == e.Example }) {
			t.Errorf("env %+v not found: %+v", e, p.Env)
		}
	}
	plan, raw := propose(t, "fastify-autoload-app")
	if bytes.Contains(raw, []byte("must-never-be-read")) {
		t.Fatal("the plan holds a value from the app's real .env")
	}
	for _, d := range plan.Decoys {
		if d.Requires != "" && !strings.HasPrefix(d.Path, "/api/") {
			t.Errorf("the locked endpoint %s is not beside the API", d.Path)
		}
	}
}

// The Express backup is served as serve-index behind express.static serves
// it: the folder asked for without its slash is serve-static's redirect, and
// its listing gives the file's size and its date as the file's headers do.
func TestTheExpressBackupIsListedAsServeIndexListsIt(t *testing.T) {
	p, _ := propose(t, "node-app")
	redirect, dir, file := decoy(p, "/backup"), decoy(p, "/backup/"), decoy(p, "/backup/config.json")
	if redirect == nil || dir == nil || file == nil {
		t.Fatalf("%v %v %v", redirect, dir, file)
	}
	if redirect.Status != 301 || redirect.Headers["Location"] != "/backup/" || redirect.Headers["Content-Security-Policy"] != "default-src 'none'" ||
		!strings.Contains(redirect.Body, "<pre>Redirecting to /backup/</pre>") {
		t.Errorf("%+v", redirect)
	}
	mod, err := http.ParseTime(file.Headers["Last-Modified"])
	if err != nil {
		t.Fatal(err)
	}
	entry := fmt.Sprintf(`<span class="name">config.json</span><span class="size">%d</span><span class="date">%s</span>`, guard.Size(file.Body), mod.Format("1/2/2006 3:04:05 PM"))
	if !dir.Page || dir.Headers["X-Content-Type-Options"] != "nosniff" || !strings.Contains(dir.Body, "<title>listing directory /backup/</title>") || !strings.Contains(dir.Body, entry) {
		t.Errorf("%+v, want %s", dir, entry)
	}
}

// express.static names the charset as the Express package.json asks for
// does: UTF-8 up to Express 4, utf-8 from Express 5, which npm installs
// where no version is named.
func TestExpressStaticNamesItsCharsetByVersion(t *testing.T) {
	if d := decoy(func() *guard.Plan { p, _ := propose(t, "node-app"); return p }(), "/backup/config.json"); d == nil || d.ContentType != "application/json; charset=UTF-8" {
		t.Errorf("express ^4.21.0: %+v", d)
	}
	for version, want := range map[string]string{"^5.1.0": "utf-8", "latest": "utf-8", "~4.18.2": "UTF-8"} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"shop","dependencies":{"express":"`+version+`"}}`), 0o644)
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p)
		if d := decoy(plan, "/backup/config.json"); d == nil || d.ContentType != "application/json; charset="+want {
			t.Errorf("express %s: %+v", version, d)
		}
	}
}

// An Nx workspace names its root package @name/source, a placeholder: the
// folder names the app. Router().use('/api', api) mounts as app.use does.
// Both from gothinkster/node-express-realworld-example-app.
func TestNxWorkspaceAndAChainedMount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conduit-api")
	if err := os.MkdirAll(filepath.Join(dir, "src"), 0o755); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"package.json":  `{"name": "@api/source", "dependencies": {"express": "^4.18.2"}}`,
		"src/routes.ts": "const api = Router()\napi.get('/articles', list)\napi.get('/articles/:slug', show)\nexport default Router().use('/api', api);\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if p.Org != "conduit-api" || p.Repo != "conduit-api" || !slices.Equal(p.Mounts, []string{"/api"}) {
		t.Errorf("got %s/%s, mounts %v", p.Org, p.Repo, p.Mounts)
	}
}
