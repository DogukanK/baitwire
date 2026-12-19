package scan

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

func TestInspectLaravel(t *testing.T) {
	p := inspect(t, "laravel-app")
	if p.Stack != "php-laravel" || p.Org != "acme" || p.Repo != "storefront" {
		t.Fatalf("got %+v", p)
	}
	names := []string{}
	for _, e := range p.Env {
		names = append(names, e.Name)
	}
	if i := slices.Index(names, "DB_CONNECTION"); i < 0 || !slices.Equal(names[i:i+6], []string{"DB_CONNECTION", "DB_HOST", "DB_PORT", "DB_DATABASE", "DB_USERNAME", "DB_PASSWORD"}) {
		t.Errorf("commented-out settings are read in the example's order: %v", names)
	}
	for _, n := range []string{"APP_KEY", "DB_CONNECTION", "STRIPE_SECRET", "STRIPE_WEBHOOK_SECRET"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("setting %s not found: %+v", n, p.Env)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "VENDOR_ONLY_SETTING" }) {
		t.Errorf("a dependency's setting under vendor/ was read: %+v", p.Env)
	}
	// env('NAME', default) in config/ gives the default, as an example file would.
	for _, e := range []Var{{"SESSION_SECURE_COOKIE", "false"}, {"SESSION_LIFETIME", "120"}, {"SESSION_COOKIE", "laravel_session"}, {"SESSION_DOMAIN", ""}} {
		if !slices.Contains(p.Env, e) {
			t.Errorf("setting %+v not found: %+v", e, p.Env)
		}
	}
	for _, r := range []string{"/", "/about", "/photos", "/photos/{id}", "/photos/create", "/photos/{id}/edit", "/files/{path}",
		"/dashboard", "/contact", "/search", "/api/user", "/api/orders", "/api/orders/{id}", "/api/orders/{order}/refund"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
	if slices.Contains(p.Routes, "/q") {
		t.Errorf("$request->get('q') in a closure is not a route: %v", p.Routes)
	}
	if !slices.Equal(p.Mounts, []string{"/api/v1"}) {
		t.Errorf("routes/api.php groups its API under v1: %v", p.Mounts)
	}
}

func TestProposeFitsALaravelProject(t *testing.T) {
	p, raw := propose(t, "laravel-app")
	if bytes.Contains(raw, []byte("real_value_never_read")) {
		t.Fatalf("scan read the real .env:\n%s", raw)
	}
	env := decoy(p, "/.env")
	for _, want := range []string{"APP_NAME=storefront\n", "APP_ENV=production\n", "APP_KEY=base64:{{base64 APP_KEY}}\n", "APP_DEBUG=false\n",
		"LOG_LEVEL=error\n", "DB_CONNECTION=mysql\n", "DB_DATABASE=storefront\n", "DB_PASSWORD={{hex DB_PASSWORD}}\n", "SESSION_LIFETIME=120\n",
		"STRIPE_KEY=pk_live_{{hex STRIPE_KEY}}\n", "STRIPE_SECRET=sk_live_{{hex STRIPE_SECRET}}\n", "STRIPE_WEBHOOK_SECRET=whsec_{{hex STRIPE_WEBHOOK_SECRET}}\n",
		"AWS_ACCESS_KEY_ID={{aws AWS_ACCESS_KEY_ID}}\n", "AWS_SECRET_ACCESS_KEY={{aws_secret AWS_SECRET_ACCESS_KEY}}\n", "ADMIN_EXPORT_PATH=/api/v1/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}\n"} {
		if env == nil || !strings.Contains(env.Body, want) {
			t.Fatalf("/.env lacks %q:\n%s", want, raw)
		}
	}
	if decoy(p, "/backup/env.backup") == nil || !strings.Contains(decoy(p, "/backup/").Body, `<a href="env.backup">`) {
		t.Fatalf("a Laravel backup holds env.backup, a name nginx's listing shows:\n%s", raw)
	}
	if ep := decoy(p, "/api/v1/internal/export"); ep == nil || ep.LockedBody != `{"message":"Unauthenticated."}` || decoy(p, "/openapi.json") != nil {
		t.Fatalf("the export answers as Laravel does beside the API, and no spec is served:\n%s", raw)
	}
}

// A value with a space or a quote is quoted in the .env as dotenv files
// quote it, or the app's own loader would read it cut short.
func TestTheEnvFileQuotesAValue(t *testing.T) {
	p := must(t, &Project{Stack: "php-laravel", Org: "acme", Repo: "billing", Env: []Var{{"APP_TITLE", "Acme Billing"}, {"API_TITLE", "O'Brien Sons"}, {"PORT", "8080"}}})
	body := decoy(p, "/.env").Body
	for _, want := range []string{"\nAPP_TITLE=\"Acme Billing\"\n", "\nAPI_TITLE=\"O'Brien Sons\"\n", "\nPORT=8080\n"} {
		if !strings.Contains("\n"+body, want) {
			t.Errorf("the .env lacks %q:\n%s", want, body)
		}
	}
	for v, want := range map[string]string{"plain": "plain", "a b": `"a b"`, `O'Brien & "Sons"`: `"O'Brien & \"Sons\""`, "x#y": `"x#y"`, "sk_live_{{hex K}}": "sk_live_{{hex K}}", `"${APP_NAME}"`: `"${APP_NAME}"`, `Say "hi"`: `'Say "hi"'`} {
		if got := dotenv(v); got != want {
			t.Errorf("dotenv(%q) = %s, want %s", v, got, want)
		}
	}
}
