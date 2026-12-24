package scan

import (
	"bytes"
	"cmp"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

func TestInspectRails(t *testing.T) {
	p := inspect(t, "rails-app")
	if p.Stack != "ruby-rails" || p.Repo != "shop-front" {
		t.Fatalf("got %+v", p)
	}
	for _, n := range []string{"REDIS_URL", "SHOP_FRONT_DATABASE_PASSWORD", "DATABASE_HOST", "STRIPE_SECRET_KEY", "STRIPE_WEBHOOK_SECRET"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("setting %s not found: %+v", n, p.Env)
		}
	}
	if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == "BUNDLE_GEMFILE" }) {
		t.Error("Bundler sets BUNDLE_GEMFILE in every Rails app's boot.rb: it is no setting a .env holds")
	}
	for _, e := range []Var{{"PORT", "3000"}, {"WEB_CONCURRENCY", "2"}, {"DATABASE_HOST", "localhost"}, {"PIDFILE", ""}} { // puma.rb's and database.yml's defaults
		if !slices.Contains(p.Env, e) {
			t.Errorf("env %+v not found: %+v", e, p.Env)
		}
	}
	for src, want := range map[string]Var{
		`ENV.fetch("PORT", 3000)`:             {"PORT", "3000"},
		`ENV.fetch('PORT') { 3000 }`:          {"PORT", "3000"},
		`ENV.fetch("HOST") { "localhost" }`:   {"HOST", "localhost"},
		`ENV["LOG_LEVEL"] || "info"`:          {"LOG_LEVEL", "info"},
		`ENV.fetch("KEY")`:                    {},
		`ENV.fetch("KEY", nil)`:               {},
		`ENV.fetch("KEY") { |k| raise k }`:    {},
		`ENV["KEY"] || Rails.application.key`: {},
	} {
		var got Var
		for _, m := range reRubyDefault.FindAllStringSubmatch(src, -1) {
			got = Var{m[1] + m[2], m[3] + m[4]}
		}
		if got != want {
			t.Errorf("%s: got %+v, want %+v", src, got, want)
		}
	}
	for _, r := range []string{"/", "/up", "/account", "/api/v1/orders", "/api/v1/orders/{id}", "/api/v1/orders/{id}/refund",
		"/api/v1/orders/search", "/api/v1/orders/{id}/items/{id}", "/api/v1/reports/{year}", "/admin/sidekiq/*"} {
		if !slices.Contains(p.Routes, r) {
			t.Errorf("route %s not found: %v", r, p.Routes)
		}
	}
}

func TestProposeFitsARailsProject(t *testing.T) {
	p, raw := propose(t, "rails-app")
	if bytes.Contains(raw, []byte("real_value_never_read")) {
		t.Fatalf("scan read the real .env:\n%s", raw)
	}
	env := decoy(p, "/.env")
	for _, want := range []string{"RAILS_ENV=production\n", "STRIPE_SECRET_KEY=sk_live_{{alnum24 STRIPE_SECRET_KEY}}\n",
		"SECRET_KEY_BASE={{hex SECRET_KEY_BASE}}{{hex SECRET_KEY_BASE_2}}{{hex SECRET_KEY_BASE_3}}{{hex SECRET_KEY_BASE_4}}\n",
		"RAILS_MASTER_KEY={{hex RAILS_MASTER_KEY}}\n", "ADMIN_EXPORT_PATH=/api/v1/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}\n",
		"PORT=3000\n", "RAILS_MAX_THREADS=5\n", "DATABASE_HOST=localhost\n"} { // the profile's defaults before the app's, but on the host the example's REDIS_URL has
		if env == nil || !strings.Contains(env.Body, want) {
			t.Fatalf("/.env lacks %q:\n%s", want, raw)
		}
	}
	if db := decoy(p, "/config/database.yml"); db == nil || !strings.Contains(db.Body, "  database: shop_front_production\n") {
		t.Fatalf("database.yml names the database as Rails does:\n%s", raw)
	}
	if ep := decoy(p, "/api/v1/internal/export"); ep == nil || ep.LockedBody != "HTTP Token: Access denied.\n" || ep.LockedHeaders["Www-Authenticate"] != `Token realm="Application"` {
		t.Fatalf("the export answers as Rails' token authentication does beside the API:\n%s", raw)
	}
}

// Rails reads the production password of config/database.yml from
// APP_DATABASE_PASSWORD, and so does the leaked file: the leaked .env has it.
func TestRailsTrapsAgreeOnTheDatabasePassword(t *testing.T) {
	p, _ := propose(t, "rails-app")
	db, env := decoy(p, "/config/database.yml"), decoy(p, "/.env")
	if db == nil || env == nil || !strings.Contains(db.Body, "  password: <%= ENV[\"SHOP_FRONT_DATABASE_PASSWORD\"] %>\n") || !strings.Contains(env.Body, "SHOP_FRONT_DATABASE_PASSWORD={{hex SHOP_FRONT_DATABASE_PASSWORD}}\n") {
		t.Fatalf("database.yml:\n%v\n.env:\n%v", db, env)
	}
}

// Every end closes its own block, comments say nothing, and a call may go on
// over lines.
func TestRailsRoutesKeepTheirPlace(t *testing.T) {
	got := railsRoutes(`Rails.application.routes.draw do
  namespace :api do # JSON API
    if Rails.env.development?
      mount LetterOpenerWeb::Engine, at: "/letters"
    end
    namespace :internal do
      get "export"
    end # internal
    resources :orders,
      only: [:index, :show] do
      get :search, on: :collection
      get :receipt, on: :member
      resources :items
    end
    resources :invoices, path: "bills"
  end
  get "/up" => "rails/health#show" # health
end
`)
	for _, want := range []string{"/api/internal/export", "/api/letters/*", "/api/orders/search", "/api/orders/{id}/receipt", "/api/orders/{id}/items", "/api/bills/{id}", "/up"} {
		if !slices.Contains(got, want) {
			t.Errorf("no %s in %v", want, got)
		}
	}
	for _, r := range got {
		if strings.HasPrefix(r, "/items") || strings.HasPrefix(r, "/internal") || strings.Contains(r, "invoices") {
			t.Errorf("%s is out of its place: %v", r, got)
		}
	}
}

// A Rails scope with only a path option still nests its routes.
func TestRailsScopeWithAPathOption(t *testing.T) {
	got := railsRoutes("scope module: :api, path: \"v1\" do\n  get \"export\"\nend\n")
	if !slices.Equal(got, []string{"/v1/export"}) {
		t.Fatalf("got %v", got)
	}
}

// A Rails app on MySQL leaks a database.yml and a DATABASE_URL for MySQL,
// with the adapter its Gemfile names, not PostgreSQL's. Both name the same
// user, database and password.
func TestRailsOnMySQL(t *testing.T) {
	for adapter, url := range map[string]string{
		"mysql2":  "mysql2://shop_front:{{hex SHOP_FRONT_DATABASE_PASSWORD}}@db:3306/shop_front_production\n",
		"trilogy": "trilogy://shop_front:{{hex SHOP_FRONT_DATABASE_PASSWORD}}@db:3306/shop_front_production\n",
		"":        "postgresql://shop_front:{{hex SHOP_FRONT_DATABASE_PASSWORD}}@db:5432/shop_front_production\n",
	} {
		dir := t.TempDir()
		if err := os.CopyFS(dir, os.DirFS(filepath.Join("testdata", "rails-app"))); err != nil {
			t.Fatal(err)
		}
		if adapter != "" {
			if err := os.WriteFile(filepath.Join(dir, "Gemfile"), []byte("source \"https://rubygems.org\"\n\ngem \"rails\", \"~> 8.0.2\"\ngem \""+adapter+"\", \"~> 0.5\"\n"), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		if p, err := Inspect(dir, ""); err != nil || p.MySQL != adapter {
			t.Errorf("%q: the Gemfile's adapter is %q (%v)", adapter, p.MySQL, err)
		}
		raw, err := Propose(&Project{Stack: "ruby-rails", Org: "acme", Repo: "shop-front", MySQL: adapter}) // no DATABASE_HOST of its own, so a DATABASE_URL
		if err != nil {
			t.Fatal(err)
		}
		plan, err := guard.ParsePlan(raw)
		if err != nil {
			t.Fatal(err)
		}
		db, env := decoy(plan, "/config/database.yml"), decoy(plan, "/.env")
		want := "adapter: " + cmp.Or(adapter, "postgresql") + "\n"
		if db == nil || !strings.Contains(db.Body, want) || adapter != "" && strings.Contains(db.Body, "postgres") {
			t.Errorf("%q: database.yml:\n%v", adapter, db)
		}
		if env == nil || !strings.Contains(env.Body, "DATABASE_URL="+url) {
			t.Errorf("%q: .env:\n%v", adapter, env)
		}
	}
	if got := value("DATABASE_URL", "mysql2://root@localhost/x", "shop", nil); got != "mysql2://shop:{{hex DATABASE_URL}}@db:3306/shop" {
		t.Errorf("an example's mysql2 scheme: got %q", got)
	}
}
