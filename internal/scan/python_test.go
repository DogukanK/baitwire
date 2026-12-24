package scan

import (
	"bytes"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInspectFlaskWithAnOpenAPIFile(t *testing.T) {
	p := inspect(t, "flask-app")
	if p.Stack != "python-flask" || !p.HasSpec {
		t.Fatalf("got %+v", p)
	}
	for _, n := range []string{"SECRET_KEY", "SQLALCHEMY_DATABASE_URI"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("env %s not found: %+v", n, p.Env)
		}
	}
	for _, r := range []string{"/users/v1", "/users/v1/{username}/email", "/books/v1", "/status"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
}

func TestProposeFitsAFlaskProject(t *testing.T) {
	p, raw := propose(t, "flask-app")
	if decoy(p, "/backup/config.py") == nil || !strings.Contains(decoy(p, "/backup/").Body, "Directory listing for /backup/") {
		t.Fatalf("a Flask project gets a Python config and a Python-style listing:\n%s", raw)
	}
	if !strings.Contains(decoy(p, "/.env").Body, "SQLALCHEMY_DATABASE_URI=postgresql://flask-app:{{hex SQLALCHEMY_DATABASE_URI}}@db:5432/flask-app\n") {
		t.Fatalf("a database URL with no example gets fake credentials:\n%s", decoy(p, "/.env").Body)
	}
	if decoy(p, "/openapi.json") != nil {
		t.Fatal("the project serves its own OpenAPI file; a trap there would hide it")
	}
	if decoy(p, "/api/internal/export") == nil { // /users/v1 is no API prefix, and one like it may be a folder the app keeps unlisted
		t.Fatalf("the endpoint belongs under /api when no route starts as a public API's:\n%s", raw)
	}
}

func TestInspectFastAPI(t *testing.T) {
	p := inspect(t, "fastapi-app")
	if p.Stack != "python-fastapi" || p.HasSpec {
		t.Fatalf("got %+v", p)
	}
	for _, n := range []string{"API_V1_STR", "SECRET_KEY", "DATABASE_URL", "ACCESS_TOKEN_EXPIRE_MINUTES"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("setting %s not found: %+v", n, p.Env)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "MODEL_CONFIG" || e.Name == "DEF" }) {
		t.Errorf("a settings class's config or method is not a setting: %+v", p.Env)
	}
	for _, r := range []string{"/", "/{item_id}", "/{item_id}/archive", "/*", "/health"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
	if !slices.Equal(p.Mounts, []string{"/api/v1"}) {
		t.Errorf("the routers are included under settings.API_V1_STR, and that is where the API lives: %v", p.Mounts)
	}
}

func TestProposeFitsAFastAPIProject(t *testing.T) {
	p, raw := propose(t, "fastapi-app")
	if bytes.Contains(raw, []byte("real_value_never_read")) {
		t.Fatal("scan read the project's real .env")
	}
	if decoy(p, "/openapi.json") != nil {
		t.Fatal("FastAPI serves its own /openapi.json; a trap there would hide it")
	}
	env := decoy(p, "/.env")
	if env != nil && strings.Contains(env.Body, "ENVIRONMENT=") {
		t.Errorf("a setting the app never reads:\n%s", env.Body)
	}
	for _, want := range []string{"SECRET_KEY={{hex SECRET_KEY}}\n",
		"DATABASE_URL=postgresql://fastapi-app:{{hex DATABASE_URL}}@db:5432/fastapi-app\n", "ADMIN_EXPORT_PATH=/api/v1/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}\n"} {
		if env == nil || !strings.Contains(env.Body, want) {
			t.Fatalf("/.env lacks %q:\n%s", want, raw)
		}
	}
	ep := decoy(p, "/api/v1/internal/export")
	if ep == nil || !strings.HasPrefix(ep.LockedBody, `{"detail":`) || decoy(p, "/backup/config.py") == nil {
		t.Fatalf("the export answers in FastAPI's error shape beside the API, and the backup is Python:\n%s", raw)
	}
	if !slices.Contains(p.RobotsDisallow, "/api/v1/internal/") {
		t.Fatalf("robots %v", p.RobotsDisallow)
	}
}

func TestAFlaskBlueprintPrefixIsAMount(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"requirements.txt": "flask\n",
		"app.py":           "bp = Blueprint('orders', __name__, url_prefix='/orders')\napp.register_blueprint(bp, url_prefix='/api/v2')\n@bp.get('/<int:id>')\ndef show(id): pass\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Mounts, []string{"/api/v2"}) || !slices.Contains(p.Routes, "/{id}") {
		t.Fatalf("routes %v, mounts %v", p.Routes, p.Mounts)
	}
}

func TestFastAPIPrefixesAfterArgumentsAndEnvPrefix(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"requirements.txt": "fastapi\n",
		"main.py": "class Settings(BaseSettings):\n    model_config = SettingsConfigDict(env_prefix=\"shop_\")\n    secret_key: str\n\n" +
			"app.include_router(orders.router, dependencies=[Depends(auth)], prefix=\"/api/v3\")\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(p.Mounts, []string{"/api/v3"}) || !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "SHOP_SECRET_KEY" }) {
		t.Fatalf("mounts %v, env %+v", p.Mounts, p.Env)
	}
}

func TestInspectDjango(t *testing.T) {
	p := inspect(t, "django-app")
	if p.Stack != "python-django" {
		t.Fatalf("got %+v", p)
	}
	for _, n := range []string{"DEBUG", "SECRET_KEY", "DATABASE_URL", "STRIPE_API_KEY", "ALLOWED_HOSTS"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("setting %s not found: %+v", n, p.Env)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "GITHUB_WORKFLOW" }) {
		t.Errorf("GitHub Actions sets GITHUB_WORKFLOW, a deployment's .env does not: %+v", p.Env)
	}
	for _, r := range []string{"/admin/*", "/orders", "/orders/{pk}", "/orders/{pk}/refund", "/health", "/legacy/orders/{pk}"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
	if !slices.Equal(p.Mounts, []string{"/api/v1"}) {
		t.Errorf("ROOT_URLCONF includes the API under api/v1/: %v", p.Mounts)
	}
}

func TestProposeFitsADjangoProject(t *testing.T) {
	p, raw := propose(t, "django-app")
	if bytes.Contains(raw, []byte("real_value_never_read")) || bytes.Contains(raw, []byte("shop.example.com")) {
		t.Fatalf("scan read the real .env, or copied a real host name:\n%s", raw)
	}
	env := decoy(p, "/.env")
	for _, want := range []string{"DEBUG=False\n", "SECRET_KEY={{hex SECRET_KEY}}\n", "STRIPE_API_KEY=sk_live_{{alnum24 STRIPE_API_KEY}}\n",
		"DATABASE_URL=postgres://django-app:{{hex DATABASE_URL}}@localhost:5432/django-app\n", "ADMIN_EXPORT_PATH=/api/v1/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}\n"} {
		if env == nil || !strings.Contains(env.Body, want) {
			t.Fatalf("/.env lacks %q:\n%s", want, raw)
		}
	}
	if decoy(p, "/backup/settings.py") == nil || !strings.Contains(decoy(p, "/backup/").Body, `href="settings.py"`) {
		t.Fatalf("a Django backup holds settings.py:\n%s", raw)
	}
	if ep := decoy(p, "/api/v1/internal/export"); ep == nil || !strings.HasPrefix(ep.LockedBody, `{"detail":`) || decoy(p, "/openapi.json") == nil {
		t.Fatalf("the export answers in DRF's error shape beside the API, and Django serves no spec of its own:\n%s", raw)
	}
}

func TestDjangoRegexRoutes(t *testing.T) {
	for in, want := range map[string]string{
		`^orders/(?P<pk>\d+)/refund/$`: "/orders/<pk>/refund/",
		`^api/v2/`:                     "/api/v2/",
		`^$`:                           "/",
		`^files/(?P<name>.+)$`:         "/files/<name>",
		`^(?:en|de)/about/$`:           "",
		`^items/\d+/$`:                 "",
	} {
		got, ok := djangoRegex(in)
		if got != want || ok != (want != "") {
			t.Errorf("%s: got %q %v, want %q", in, got, ok, want)
		}
	}
}

// A Python backup is served as http.server serves it: the file dated, with
// no charset and no ranges, the listing not.
func TestThePythonBackupIsServedAsHTTPServerServesIt(t *testing.T) {
	for app, file := range map[string]string{"flask-app": "/backup/config.py", "fastapi-app": "/backup/config.py", "django-app": "/backup/settings.py"} {
		p, _ := propose(t, app)
		d := decoy(p, file)
		if d == nil || d.ContentType != "text/x-python" || d.Headers["Accept-Ranges"] != "" {
			t.Errorf("%s: %+v", app, d)
			continue
		}
		if _, err := http.ParseTime(d.Headers["Last-Modified"]); err != nil {
			t.Errorf("%s: %v", app, err)
		}
		if dir := decoy(p, "/backup/"); dir == nil || !dir.Page { // list_directory sends no Last-Modified
			t.Errorf("%s: listing %+v", app, dir)
		}
	}
}

// A Python settings module holds a switch as a bool and ALLOWED_HOSTS as a
// list: DEBUG = 'False' reads as true, and Django iterates a string's letters.
func TestPythonSettingsHoldPythonValues(t *testing.T) {
	for _, c := range []struct{ name, value, want string }{
		{"DEBUG", "False", "False"}, {"FLASK_DEBUG", "true", "True"},
		{"ALLOWED_HOSTS", "*", "['*']"}, {"DJANGO_ALLOWED_HOSTS", "shop.example, www.shop.example", "['shop.example', 'www.shop.example']"},
		{"ACCESS_TOKEN_EXPIRE_MINUTES", "11520", "11520"}, {"WORKERS", "0", "0"}, {"UMASK", "0755", "'0755'"}, {"VERSION", "1.2", "'1.2'"}, {"SAMPLE_RATE", "0.2", "0.2"},
		{"SECRET_KEY", "{{hex SECRET_KEY}}", "'{{hex SECRET_KEY}}'"}, {"NAME", `it's a\b`, `'it\'s a\\b'`}, {"EMPTY", "", "''"},
	} {
		if got := py(c.name, c.value); got != c.want {
			t.Errorf("py(%q, %q) = %s, want %s", c.name, c.value, got, c.want)
		}
	}
	p, _ := propose(t, "django-app")
	if d := decoy(p, "/backup/settings.py"); d == nil || !strings.Contains(d.Body, "\nDEBUG = False\n") || !strings.Contains(d.Body, "\nALLOWED_HOSTS = ['*']\n") {
		t.Errorf("%+v", d)
	}
}

// A settings class may take BaseSettings through one of the app's own, as
// nsidnev/fastapi-realworld-example-app's AppSettings(BaseAppSettings)
// does: its fields are settings too, and prefix=settings.api_prefix puts
// the API under their default.
func TestSettingsThroughTheAppsOwnBase(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "conduit")
	for name, body := range map[string]string{
		"requirements.txt":           "fastapi==0.110.0\npydantic-settings==2.2.1\n",
		"app/core/settings/base.py":  "from pydantic_settings import BaseSettings\n\n\nclass BaseAppSettings(BaseSettings):\n    app_env: str = \"prod\"\n",
		"app/core/settings/app.py":   "class AppSettings(BaseAppSettings):\n    api_prefix: str = \"/v2\"\n    secret_key: SecretStr\n    smtp_host: str | None = None\n",
		"app/main.py":                "application.include_router(api_router, prefix=settings.api_prefix)\n",
		"app/api/routes/api.py":      "router = APIRouter()\nrouter.include_router(articles_common.router, prefix=\"/articles\")\nrouter.include_router(articles_resource.router, prefix=\"/articles\")\n", // a router's own prefix, under the app's
		"app/api/routes/articles.py": "router = APIRouter()\n\n\n@router.get(\"/articles\")\ndef list_articles():\n    pass\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []Var{{"API_PREFIX", "/v2"}, {"APP_ENV", "prod"}, {"SECRET_KEY", ""}, {"SMTP_HOST", ""}} { // None is no example
		if !slices.Contains(p.Env, e) {
			t.Errorf("setting %+v not found: %+v", e, p.Env)
		}
	}
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, []byte(`"/v2/internal/export"`)) || !bytes.Contains(raw, []byte(`SMTP_HOST=smtp\n`)) {
		t.Errorf("the endpoint is not under the API's prefix, /v2, or SMTP_HOST is no host:\n%s", raw)
	}
}

// APIFlask and flask-openapi3 serve /openapi.json themselves: no trap there.
func TestAFlaskWithItsOwnSpecGetsNoSpecTrap(t *testing.T) {
	for _, deps := range []string{"flask==3.0.3\napiflask==2.2.0\n", "flask-openapi3[swagger]\n"} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "requirements.txt"), []byte(deps), 0o644)
		os.WriteFile(filepath.Join(dir, "app.py"), []byte("@app.get(\"/pets\")\ndef pets(): return []\n"), 0o644)
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		if plan := must(t, p); !p.HasSpec || decoy(plan, "/openapi.json") != nil {
			t.Errorf("%q: a trap stands where the app serves its OpenAPI document", deps)
		}
	}
}

// A # in a string of many lines is text, and what an f-string has in braces
// is code. A comment stays one, also where it holds quotes.
func TestAHashInAnFStringIsNoComment(t *testing.T) {
	for src, want := range map[string][]string{
		"text = f\"\"\"\n#{os.getenv('API_TOKEN')}\n\"\"\"\n":                                                              {"API_TOKEN"},
		"text = rf'''\n  # {os.getenv('API_TOKEN')}\n'''\n# os.getenv('OLD_TOKEN')\n":                                      {"API_TOKEN"},
		"# f\"\"\" it's\n# os.getenv('OLD_TOKEN')\nx = f\"\"\"a\"\"\"\n":                                                   nil,
		"x = 1  # f\"\"\"\n# os.getenv('OLD_TOKEN')\ny = 'f\"\"\"'\n":                                                      nil,
		"\"\"\"Set it:\n# os.getenv('OLD_TOKEN')\n\"\"\"\nx = f\"\"\"\n#{y}\"\"\"\n":                                       nil,
		"x = f\"\"\"{\n    os.getenv('API_TOKEN')\n    # os.getenv('OLD_TOKEN')\n}\n# {{ {os.getenv('NEW_TOKEN')}\"\"\"\n": {"API_TOKEN", "NEW_TOKEN"},
		"x = f\"\"\"never closed\n# os.getenv('OLD_TOKEN')\n":                                                              nil,
	} {
		p := inspectDir(t, app(t, map[string]string{"requirements.txt": "flask\n", "app.py": "import os\n" + src}))
		var got []string
		for _, v := range p.Env {
			got = append(got, v.Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", src, got, want)
		}
	}
}

// A field with an alias is read from the environment by that name, without
// the class's prefix.
func TestAFieldsAliasIsItsName(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"requirements.txt": "fastapi\n", "app/config.py": `
class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="shop_")
    webhook_secret: str = Field(alias="CALLBACK_SECRET")
    mail_token: str = Field(
        default="",
        alias="other",
        validation_alias=AliasChoices("mail_key", "MAIL_TOKEN"),
    )
    log_kind: Literal["json"] = Field("json", validation_alias="LOG_FORMAT")
    api_token: str = Field(..., serialization_alias="token")
    plain_token: str = Field(..., description="an alias = 'x'")
    quoted_token: str = Field(..., description="Use validation_alias='OTHER' to rename it, alias='THAT' too")
    old_token: str = Field(..., env="V1_TOKEN")
    db_engine: Literal["mysql"] = Field(..., alias="DB_ENGINE")
    last_token: str = Field(..., description="with 'quotes'", alias="LAST")  # alias="OLD"
`}))
	var got []string
	for _, v := range p.Env {
		got = append(got, v.Name)
	}
	slices.Sort(got)
	if want := []string{"CALLBACK_SECRET", "DB_ENGINE", "LAST", "LOG_FORMAT", "MAIL_KEY", "SHOP_API_TOKEN", "SHOP_PLAIN_TOKEN", "SHOP_QUOTED_TOKEN", "V1_TOKEN"}; !slices.Equal(got, want) {
		t.Errorf("%v, want %v", got, want)
	}
	if !p.required["SHOP_QUOTED_TOKEN"] || !p.required["DB_ENGINE"] || p.required["MAIL_KEY"] {
		t.Errorf("required: %v", p.required)
	}
	if !slices.Equal(p.allowed["LOG_FORMAT"], []string{"json"}) {
		t.Errorf("%v", p.allowed)
	}
}
