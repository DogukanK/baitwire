package scan

import (
	"flag"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

var update = flag.Bool("update", false, "write testdata/env/golden from what scan makes now")

// envProjects are small projects written by hand, one for each stack, that
// hold the settings large open-source apps gave unbelievable values for.
var envProjects = []string{"laravel", "rails", "django", "fastapi", "node", "spring", "dotnet"}

// draw fixes the names, and what a plan draws of its secrets' form.
func draw(t *testing.T, secret, password string) {
	drawNames = func(org, repo string) names {
		n := fixedNames(org, repo)
		n.Secret, n.Password = secret, password
		return n
	}
	t.Cleanup(func() { drawNames = fixedNames })
}

func envOf(t *testing.T, dir, stack string) (*guard.Plan, string) {
	t.Helper()
	p, err := Inspect(dir, stack)
	if err != nil {
		t.Fatal(err)
	}
	plan := must(t, p)
	return plan, decoy(plan, "/.env").Body
}

// The whole .env each project's plan serves. After a change on purpose:
// go test ./internal/scan -run TestTheEnvFile -update
func TestTheEnvFileOfEachProject(t *testing.T) {
	draw(t, "alnum40", "alnum24")
	for _, name := range envProjects {
		_, got := envOf(t, filepath.Join("testdata", "env", name), "")
		golden := filepath.Join("testdata", "env", "golden", name+".env")
		if *update {
			if err := os.WriteFile(golden, []byte(got), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(golden)
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s: got\n%s\nwant\n%s", name, got, want)
		}
	}
}

// The names whose value is no secret, written apart from kind.go's own so
// that a wider rule there fails here.
var (
	lintPlain = regexp.MustCompile(`_(METHOD|GUARD|MODEL|BROKER|TABLE|ENDPOINT|DOMAIN|SERVER|HEADER|HEADER_NAME|BUCKET_NAME|TIME|THRESHOLD|TOLERANCE|FILE|PATH|ONLY|DIR|FETCH|ACCESS|NAME|TYPE|MODE|DRIVER|ENGINE|PORT|HOST|USER|USERNAME|REGION|ENABLED|SECONDS|TTL|LIMIT|MAX|SIZE)$`)
	lintGone  = regexp.MustCompile(`^(NEXT_PUBLIC|VITE|REACT_APP|E2E|SEED|CI|KUBERNETES|XDG)_|_TEST_|PUBLISHABLE|PRIVATE_KEY$|CREDENTIALS$|^(PATHEXT|SSH_AUTH_SOCK)$`)
	lintDev   = regexp.MustCompile(`(?i)mailhog|mailpit|^(1025|2525)$`)
	lintDB    = regexp.MustCompile(`@db:|Host=db;|Server=db[;,]|//db:1433;`)
)

// What a reader who knows the framework would reject on sight, looked for in
// every profile's settings and in the shapes a plan may draw.
func TestNoSettingGivesTheFileAway(t *testing.T) {
	dirs := [][2]string{{"testdata/node-app", "generic"}}
	apps, _ := filepath.Glob("testdata/*-app")
	for _, a := range apps {
		dirs = append(dirs, [2]string{a, ""})
	}
	for _, n := range envProjects {
		dirs = append(dirs, [2]string{"testdata/env/" + n, ""})
	}
	seen := map[string]bool{}
	for _, c := range dirs {
		for _, shape := range [][2]string{{"", ""}, {"urlsafe43", "alnum20"}} {
			draw(t, shape[0], shape[1])
			p, err := Inspect(c[0], c[1])
			if err != nil {
				t.Fatal(err)
			}
			seen[p.Stack] = true
			plan := must(t, p)
			body := decoy(plan, "/.env").Body
			lines := strings.Split(strings.TrimSuffix(body, "\n"), "\n")
			blank, logins := 0, map[string]bool{}
			for _, l := range lines {
				name, v, ok := strings.Cut(l, "=")
				if !ok && (l == "" || strings.HasPrefix(l, "#")) {
					continue
				}
				key := upperSnake(name)
				fake := reFakeIn.FindString(v)
				export := strings.HasSuffix(key, "EXPORT_PATH")
				if v == "" {
					blank++
				}
				login := service(key) == "smtp" && reMailUser.MatchString(key) && (strings.HasPrefix(v, "{{aws ") || strings.HasPrefix(v, "{{uuid ")) // whom Amazon SES and Postmark know by a key
				if fake != "" && lintPlain.MatchString(key) && !export && !login {
					t.Errorf("%s: a fake secret in %s", c[0], l)
				}
				if lintGone.MatchString(key) && key != "VAPID_PRIVATE_KEY" {
					t.Errorf("%s: %s is in the file", c[0], name)
				}
				if lintDev.MatchString(v) {
					t.Errorf("%s: a developer's mail server in %s", c[0], l)
				}
				if fake != "" && (lintDB.MatchString(v) || regexp.MustCompile(`^(DB|DATABASE|MYSQL|POSTGRES|SPRING_DATASOURCE)_(PASS|PASSWORD)$`).MatchString(key)) {
					logins[fake] = true
				}
			}
			if yml := decoy(plan, "/config/database.yml"); yml != nil {
				if m := reFakeIn.FindString(yml.Body); m != "" {
					logins[m] = true
				}
			}
			if len(logins) > 1 {
				t.Errorf("%s: one database with the passwords %v:\n%s", c[0], logins, body)
			}
			if blank*10 >= len(lines) || len(lines) > 60 {
				t.Errorf("%s: %d of %d lines are blank", c[0], blank, len(lines))
			}
		}
	}
	for _, s := range Stacks() {
		if !seen[s] {
			t.Errorf("no project of the stack %s is looked at", s)
		}
	}
}

// A default or a comparison says what a setting holds where its name does not.
func TestTheSourceSaysWhatIsNoSecret(t *testing.T) {
	m := maker{repo: "shop"}
	for _, c := range []struct{ name, example, want string }{
		{"AUTH_GUARD", "web", "web"}, {"AUTH_MODEL", `App\Models\User`, ""}, {"SESSION_KEY", "app.sessions.Key", ""},
		{"CAS_UID_KEY", "user", ""}, {"ROTATION_KEY", "90", "90"}, {"APP_KEY", "changeme", "{{hex APP_KEY}}"},
		{"DB_PASSWORD", "postgres", "{{hex DB_PASSWORD}}"}, {"SIGN_IN_TOKEN", "false", "false"}, {"TOKEN_WINDOW", "15 minutes", ""},
		{"OAUTH_CLIENT", "webapp", ""}, {"STRIPE_WEBHOOK_TOLERANCE", "300", "300"}, {"SMTP_AUTH_METHOD", "", "plain"},
		{"LLM_MAX_TOKENS", "", ""}, {"AUTH_HOST", "", "auth"}, {"PASSPORT_STRATEGY", "", ""}, {"REDIS_AUTH", "", "{{hex REDIS_AUTH}}"},
		{"SECRET_KEY_2", "", "{{hex SECRET_KEY_2}}"}, {"GOOGLE_APPLICATION_CREDENTIALS", "", ""}, {"SSH_PRIVATE_KEY", "", ""},
	} {
		if got := m.value(c.name, c.example); got != c.want {
			t.Errorf("%s=%q: got %q, want %q", c.name, c.example, got, c.want)
		}
	}
}

func TestSwitchesAreReadInEveryLanguage(t *testing.T) {
	for src, want := range map[string]Var{
		`ENV['A_TOKEN'] == 'true'`:                                   {"A_TOKEN", "false"},
		`ENV.fetch("A_TOKEN", "false") == "true"`:                    {"A_TOKEN", "false"},
		`ENV["A_TOKEN"] != "false"`:                                  {"A_TOKEN", "true"},
		`ENV['A_TOKEN'].downcase == 'yes'`:                           {"A_TOKEN", "false"},
		`os.environ.get("A_TOKEN", "").lower() in ("true", "1")`:     {"A_TOKEN", "false"},
		`os.getenv('A_TOKEN') == 'True'`:                             {"A_TOKEN", "false"},
		`os.environ["A_TOKEN"].lower() == "true"`:                    {"A_TOKEN", "false"},
		`env.bool("A_TOKEN")`:                                        {"A_TOKEN", "false"},
		`config('A_TOKEN', default=False, cast=bool)`:                {"A_TOKEN", "false"},
		`get_bool_from_env("A_TOKEN", False)`:                        {"A_TOKEN", "false"},
		`env('A_TOKEN') === 'true'`:                                  {"A_TOKEN", "false"},
		`filter_var(env('A_TOKEN', false), FILTER_VALIDATE_BOOLEAN)`: {"A_TOKEN", "false"},
	} {
		if got := switches(src); len(got) != 1 || got[0] != want {
			t.Errorf("%s: got %v", src, got)
		}
	}
	for _, src := range []string{`ENV['A_TOKEN'] == params[:token]`, `os.getenv("A_TOKEN") == token`, `ENV['A_TOKEN']`} {
		if got := switches(src); len(got) != 0 {
			t.Errorf("%s: got %v", src, got)
		}
	}
}

// Every scheme a driver or a variant is written with gives a URL.
func TestConnectionURLsKeepTheirDriver(t *testing.T) {
	m := maker{repo: "shop", password: "alnum24"}
	const pw = "{{alnum24 A_URL}}"
	for example, want := range map[string]string{
		"postgresql+asyncpg://u:p@localhost/x":           "postgresql+asyncpg://shop:" + pw + "@db:5432/shop",
		"mysql+pymysql://u:p@localhost/x":                "mysql+pymysql://shop:" + pw + "@db:3306/shop",
		"postgis://u:p@localhost/x":                      "postgis://shop:" + pw + "@db:5432/shop",
		"mongodb+srv://u:p@cluster0.x.mongodb.net/x":     "mongodb+srv://shop:" + pw + "@mongo.shop.internal/shop",
		"sqlserver://sa:p@localhost:1433?database=x":     "sqlserver://shop:" + pw + "@db:1433?database=shop",
		"sqlserver://localhost:1433;database=x;user=sa":  "sqlserver://db:1433;database=shop;user=shop;password=" + pw + ";encrypt=true",
		"jdbc:sqlserver://localhost:1433;databaseName=x": "jdbc:sqlserver://db:1433;databaseName=shop",
		"smtp://localhost:1025":                          "smtp://shop:" + pw + "@smtp:587",
		"https://api.acme.example/v1":                    "",
		"sqlite+aiosqlite:///./app.db":                   "sqlite+aiosqlite:///./app.db",
		"sqlite:////home/alice/app.db":                   "",
	} {
		if got := m.value("A_URL", example); got != want {
			t.Errorf("%s: got %q, want %q", example, got, want)
		}
	}
	for name, want := range map[string]string{"EMAIL_URL": "smtp://shop:", "MONGODB_URI": "mongodb://shop:", "RABBITMQ_URL": "amqp://shop:", "WEBHOOK_URL": ""} {
		if got := m.value(name, ""); !strings.HasPrefix(got, want) || want == "" && got != "" {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// An app's secrets take the form drawn for its plan, one form for all of
// them, but what a lock or a trap's own body asks for stays {{hex NAME}}.
func TestSecretsTakeTheFormDrawnForThePlan(t *testing.T) {
	draw(t, "urlsafe43", "alnum20")
	plan := must(t, &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: []Var{{"HOOK_SECRET", ""}, {"DB_HOST", ""}, {"DB_PASSWORD", ""}, {"MY_LOCK", ""}}})
	body := decoy(plan, "/.env").Body
	for _, want := range []string{"HOOK_SECRET={{urlsafe43 HOOK_SECRET}}\n", "DB_PASSWORD={{alnum20 DB_PASSWORD}}\n", "ADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}\n"} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s in\n%s", want, body)
		}
	}
	raw, err := Propose(&Project{Stack: "generic", Org: "acme", Repo: "shop"}, []byte(`{"extra_env":["MY_SECRET"],"decoys":[{"id":"x","path":"/x.txt","content_type":"text/plain","body":"{{hex MY_SECRET}}"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "MY_SECRET={{hex MY_SECRET}}") {
		t.Errorf("a name an added trap shows as hex has another form in the .env:\n%s", raw)
	}
	drawn := map[string]bool{}
	for range 200 {
		n := newNames("acme", "shop")
		drawn[n.Secret], drawn[n.Password] = true, true
		for _, k := range []string{n.Secret, n.Password} {
			if _, err := guard.ParsePlan([]byte(`{"decoys":[{"id":"a","path":"/a","content_type":"text/plain","body":"{{` + k + ` N}}"}]}`)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if len(drawn) < 5 {
		t.Errorf("200 scans drew %v alone", drawn)
	}
}

// A JWT secret is added only to an app that has JWTs; one with a session
// library gets the secret that signs sessions.
func TestTheProfilesSecretIsOneTheAppHas(t *testing.T) {
	for deps, want := range map[string]string{
		`"express":"^5"`:                         "",
		`"express":"^5","jsonwebtoken":"^9"`:     "JWT_SECRET",
		`"express":"^5","express-session":"^1"`:  "SESSION_SECRET",
		`"express":"^5","@fastify/session":"^1"`: "SESSION_SECRET",
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "package.json"), []byte(`{"name":"shop","dependencies":{`+deps+`}}`), 0o600)
		_, body := envOf(t, dir, "")
		var got []string
		for _, n := range []string{"JWT_SECRET", "SESSION_SECRET"} {
			if strings.Contains(body, "\n"+n+"=") {
				got = append(got, n)
			}
		}
		if strings.Join(got, " ") != want {
			t.Errorf("%s: got %v, want %s", deps, got, want)
		}
	}
}

// Where the app's database.yml names no ENV, the trap's holds the password
// the .env has.
func TestDatabaseYMLHoldsTheEnvFilesPassword(t *testing.T) {
	draw(t, "", "alnum24")
	plan := must(t, &Project{Stack: "ruby-rails", Org: "acme", Repo: "shop", Env: []Var{{"DATABASE_URL", "postgres://x"}, {"DB_PASSWORD", ""}}})
	yml, env := decoy(plan, "/config/database.yml").Body, decoy(plan, "/.env").Body
	const pw = "{{alnum24 DB_PASSWORD}}"
	if !strings.Contains(yml, "  password: "+pw+"\n") || !strings.Contains(env, "://shop:"+pw+"@db:") || !strings.Contains(env, "DB_PASSWORD="+pw+"\n") {
		t.Errorf("%s\n%s", yml, env)
	}
}

// An app that can run on either database is deployed with one, and a password
// only the code names comes with the account it is for.
func TestOneDatabaseAndTheAccountsBesidePasswords(t *testing.T) {
	plan := must(t, &Project{Stack: "java-spring", Org: "acme", Repo: "clinic", Env: []Var{
		{"MYSQL_URL", "jdbc:mysql://"}, {"MYSQL_PASS", ""}, {"POSTGRES_URL", "jdbc:postgresql://"}, {"POSTGRES_PASS", ""}}})
	if b := decoy(plan, "/.env").Body; !strings.Contains(b, "MYSQL_PASS=") || strings.Contains(b, "ostgres") || strings.Contains(b, "POSTGRES") {
		t.Errorf("two databases:\n%s", b)
	}
	plan = must(t, &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: []Var{{"FIRST_SUPERUSER", ""}, {"FIRST_SUPERUSER_PASSWORD", ""}, {"PAGE_SIZE", "20"}},
		bare: map[string]bool{"FIRST_SUPERUSER": true, "FIRST_SUPERUSER_PASSWORD": true, "PAGE_SIZE": false}})
	if b := decoy(plan, "/.env").Body; !strings.Contains(b, "FIRST_SUPERUSER=admin@") || strings.Contains(b, "PAGE_SIZE") {
		t.Errorf("a password's account, and a setting no one lists:\n%s", b)
	}
}

// Of a long example file, a plan takes what one person would set.
func TestALongExampleIsCut(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	var env []Var
	for i := range 300 {
		n := string(rune('A'+i/26)) + string(rune('A'+i%26))
		env = append(env, Var{n + "_API_KEY", ""}, Var{n + "_WORKERS", "4"})
	}
	env = append(env, Var{"DB_HOST", ""}, Var{"DB_PASSWORD", ""})
	lengths := map[int]bool{}
	for range 10 {
		plan := must(t, &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: env})
		body := decoy(plan, "/.env").Body
		n := strings.Count(body, "\n")
		lengths[n] = true
		if n < 40 || n > 60 || !strings.Contains(body, "DB_PASSWORD=") || !strings.Contains(body, "_WORKERS=4\n") || !slices.ContainsFunc(plan.Decoys, func(d guard.Decoy) bool {
			return d.Requires != "" && strings.Contains(body, d.Requires+"={{hex "+d.Requires+"}}\n")
		}) {
			t.Fatalf("%d lines:\n%s", n, body)
		}
	}
	if len(lengths) < 3 {
		t.Errorf("every scan's file has as many lines: %v", lengths)
	}
}
