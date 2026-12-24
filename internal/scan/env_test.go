package scan

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

// value is what a setting holds in a plan whose secrets are hex.
func value(name, example, repo string, defaults map[string]string) string {
	return maker{repo: repo, defaults: defaults}.value(name, example)
}

// A mail setting with no value gets a made-up address at the site's domain,
// or at the accounts' when the site is not named, and a sender name the
// project's; an SMTP login with no password beside it is left out.
func TestMailSettingsNameAnAddress(t *testing.T) {
	env := []Var{{"FIRST_SUPERUSER", ""}, {"FIRST_SUPERUSER_PASSWORD", ""}, {"EMAILS_FROM_EMAIL", ""}, {"MAIL_FROM_ADDRESS", "\"hello@example.com\""},
		{"SUPPORT_EMAIL", ""}, {"SMTP_FROM", ""}, {"EMAILS_FROM_NAME", ""}, {"EMAIL_HOST_USER", ""}, {"MAIL_USE_TLS", "true"}, {"EMAIL_PORT", ""}}
	for _, site := range []string{"https://www.shop.example", ""} {
		raw, err := Propose(&Project{Stack: "generic", Org: "acme", Repo: "shop", Env: env, PublicURL: site})
		if err != nil {
			t.Fatal(err)
		}
		p, _ := guard.ParsePlan(raw)
		body := "\n" + decoy(p, "/.env").Body
		domain := "shop.example"
		if site == "" {
			domain = regexp.MustCompile(`"email":"svc-[\w-]+@([\w.-]+)"`).FindStringSubmatch(p.Decoys[slices.IndexFunc(p.Decoys, func(d guard.Decoy) bool { return d.Requires != "" && !d.Guessed })].Body)[1]
		}
		for _, line := range []string{"FIRST_SUPERUSER=admin@" + domain, "EMAILS_FROM_EMAIL=noreply@" + domain, "MAIL_FROM_ADDRESS=noreply@" + domain,
			"SUPPORT_EMAIL=support@" + domain, "SMTP_FROM=noreply@" + domain, "EMAILS_FROM_NAME=shop", "MAIL_USE_TLS=true", "EMAIL_PORT=587"} {
			if !strings.Contains(body, "\n"+line+"\n") {
				t.Errorf("%q: no %s in\n%s", site, line, body)
			}
		}
		if !regexp.MustCompile(`\nFIRST_SUPERUSER_PASSWORD=\{\{hex FIRST_SUPERUSER_PASSWORD\}\}\n`).MatchString(body) {
			t.Errorf("the superuser's password is no fake secret:\n%s", body)
		}
	}
	// Laravel's own default stays, and its stock hello@example.com is not served.
	p := must(t, &Project{Stack: "php-laravel", Org: "acme", Repo: "shop", Env: []Var{{"MAIL_FROM_ADDRESS", "\"hello@example.com\""}, {"MAIL_FROM_NAME", "\"${APP_NAME}\""}}})
	if b := "\n" + decoy(p, "/.env").Body; !strings.Contains(b, "\nMAIL_FROM_NAME=\"${APP_NAME}\"\n") || !regexp.MustCompile(`\nMAIL_FROM_ADDRESS=noreply@[\w.-]+\n`).MatchString(b) {
		t.Errorf("laravel:\n%s", b)
	}
}

func TestADurationIsNotASecret(t *testing.T) {
	for _, c := range []struct{ name, example, want string }{
		{"TOKEN_TTL", "3600", "3600"},
		{"SESSION_COOKIE_MAX_AGE", "86400", "86400"},
		{"JWT_EXPIRES_IN", "7d", "7d"},
		{"JWT_EXPIRATION", "1h", "1h"},
		{"AUTH_TOKEN", "abc", "{{hex AUTH_TOKEN}}"},
		{"AUTH_TOKEN", "123", "{{hex AUTH_TOKEN}}"},
		{"STRIPE_WEBHOOK_TOLERANCE_SECONDS", "300", "300"},
		{"FILE_MAX_SIZE", "10485760", "10485760"},    // 10 MiB
		{"SESSION_COOKIE_AGE", "1209600", "1209600"}, // two weeks
		{"UPLOAD_LIMIT", "12345678901", ""},          // more than a size or a span runs to
		{"SENTRY_TRACES_SAMPLE_RATE", "0.1", "0.1"},
		{"STORE_LATITUDE", "41.0082", ""}, // a place, not a ratio
		{"ACCOUNT_NUMBER", "1234567", ""}, // a long number is a count's only
		// Nor is a switch or an address, though its name says AUTH or DSN.
		{"ENABLE_AUTH", "true", "true"},
		{"NEXTAUTH_URL", "http://localhost:3000", ""},
		{"DATABASE_DSN", "", "postgresql://app:{{hex DATABASE_DSN}}@db:5432/app"},
		{"SENTRY_DSN", "", sentryDSN("SENTRY_DSN", "app")}, // its own shape, TestALeakedFileIsProductions
		// Public names beside fake keys: AWS's region, a JWT algorithm.
		{"AWS_S3_REGION_NAME", "", "us-east-1"},
		{"AWS_REGION", "eu-central-1", "eu-central-1"},
		{"AWS_DEFAULT_REGION", "ap-northeast-1", "ap-northeast-1"},
		{"S3_REGION", "my-bucket", "us-east-1"},
		{"SALES_REGION", "", ""}, // not AWS's
		{"AWS_S3_SIGNATURE_VERSION", "", "s3v4"},
		{"JWT_ALGO", "", "HS256"},
		{"JWT_ALGORITHM", "RS256", "RS256"},
		{"ALGORITHM", "", "HS256"},
		{"HASH_ALGORITHM", "", ""}, // a JWT's only
		// What the app's own API docs show anyone: FastAPI's settings.
		{"OPENAPI_URL", "/openapi.json", "/openapi.json"},
		{"SWAGGER_URL", "/swagger/v1/swagger.yaml", "/swagger/v1/swagger.yaml"},
		{"OPENAPI_URL", "/openapi/a8f3e9.json", ""},
		{"DOCS_URL", "/docs/backup.sql", ""}, // a spec's only
		{"VERSION", "0.0.0", "0.0.0"},
		{"APP_VERSION", "v1.14.2", "v1.14.2"},
		{"TITLE", "FastAPI example application", "FastAPI example application"},
		{"APP_TITLE", "<script>alert(1)</script>", ""},
		{"TITLE", "Storefront", "Storefront"},
		{"TITLE", "api.acme.internal", ""}, // a host's dots
		{"TITLE", "Orders Zq81kLm2Xy", ""}, // a token's mix
		{"JOB_TITLE_FIELD", "Manager", ""},
		{"API_TITLE", "Orders API", "Orders API"},
		{"INVOICE_TITLE", "Invoice for Globex Corporation", ""}, // a report's or a mail's title may name a customer
		{"ONCALL_PAGE_TITLE", "Page Jane Doe", ""},
		// An ID or an account's number, however its name says so; a count keeps its number.
		{"ACCOUNT_NUMBER", "123456", ""},
		{"SENTRY_PROJECT", "123456", ""},
		{"SENTRY_ORG", "4567", ""},
		{"STRIPE_ACCOUNT", "8812", ""},
		{"SUBACCOUNT", "123456", ""}, // ACCOUNT and TENANT end a word of their own
		{"MerchantAccount", "123456", ""},
		{"SUBTENANT", "1234", ""},
		{"Stripe__AccountId", "123456", ""}, // .NET's names
		{"Billing__InvoiceNumber", "4321", ""},
		{"UID", "1000", "1000"}, // a user's id in a container, not an account
		// A number that opens something is a secret, whatever it looks like.
		{"ADMIN_PIN", "4821", ""},
		{"Admin__Pin", "4821", ""},
		{"DOOR_CODE", "739105", ""},
		{"BANK_SORT_CODE", "401234", ""},
		{"VAULT_COMBINATION", "123", ""},
		{"LOCKER", "48213", ""}, // and so may one be whose name does not say what it is
		{"PORT", "3000", "3000"},
		{"UPLOAD_MAX_BYTES", "65536", "65536"},
		{"SHIPPING_ZONE", "3", "3"}, // PIN and CODE are words of their own
		// .NET's names are read in words: their last says what they hold.
		{"JWT__TokenValidityInMinutes", "1", "1"},
		{"JWT__RefreshTokenValidityInDays", "7", "7"},
		{"Jwt__AccessTokenLifetime", "3600", "3600"},
		{"Auth__CookieName", "shop_auth", "shop_auth"},
		{"WORKER_ID", "1", "1"},
		{"MAX_CONNECTIONS", "1000", "1000"},
	} {
		if got := value(c.name, c.example, "app", nil); got != c.want {
			t.Errorf("%s=%q: got %q, want %q", c.name, c.example, got, c.want)
		}
	}
}

// A certificate is public: its setting holds a path or a PEM, never a fake
// secret. Its key is a PEM block too, which holds none; its password does.
func TestCertificatesAreNotSecrets(t *testing.T) {
	for name, want := range map[string]string{
		"TLS_CERTIFICATE": "", "SSL_CERT": "",
		"TLS_CERT_PASSWORD": "{{hex TLS_CERT_PASSWORD}}", "TLS_KEY": "",
	} {
		if got := value(name, "", "orders", nil); got != want {
			t.Errorf("%s: got %q", name, got)
		}
	}
}

// A deployed app's plain settings have values: an empty DB_HOST in a leaked
// file would be a tell. With no example to go by, the name says which.
func TestPlainSettingsGetAValueFromTheirName(t *testing.T) {
	for name, want := range map[string]string{
		"DB_HOST": "db", "DB_PORT": "5432", "DB_USER": "orders", "DB_NAME": "orders", "DATABASE_USERNAME": "orders",
		"MONGO_DB_HOST": "mongo", "MONGO_DB_PORT": "27017", "REDIS_HOST": "redis", "REDIS_PORT": "6379", "MYSQL_PORT": "3306",
		"MAILHOG_HOST": "mailhog", "SMTP_HOST": "smtp", "SMTP_PORT": "587", "RABBITMQ_PORT": "5672",
		"TLS_ENABLED": "false", "ENABLE_LOG4J": "false", "SMTP_STARTTLS": "true",
		"API_GATEWAY_URL": "", "WIDGET_PORT": "", "JWKS": "", "HOST": "", "SMTP_USER": "",
		"DB_HOST_NAME": "db", "DB_DRIVER_NAME": "", "BIND_HOST": "0.0.0.0", "LISTEN_HOST": "0.0.0.0", "SERVER_HOST": "0.0.0.0", "HTTP_HOST": "0.0.0.0",
		"MAIL_SERVER": "smtp", "DB_SERVER": "db", "NTP_SERVER": "", "SERVER": "", // Flask-Mail's MAIL_SERVER is a host
	} {
		if got := value(name, "", "orders", nil); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

// A .NET connection string takes the form of the app's own example.
func TestConnectionStringsTakeTheExamplesForm(t *testing.T) {
	for example, want := range map[string]string{
		"Server=localhost;Port=5432;Database=x":     "Host=db;Port=5432;Database=orders;Username=orders;Password={{hex ConnectionStrings__Db}}",
		"host=localhost;database=x":                 "Host=db;Port=5432;Database=orders;Username=orders;Password={{hex ConnectionStrings__Db}}",
		"Server=localhost;Port=3306;Database=x":     "Server=db;Port=3306;Database=orders;Uid=orders;Pwd={{hex ConnectionStrings__Db}}",
		"localhost:6379":                            "redis:6379",
		"localhost:6379,password=dev,ssl=False":     "redis:6379,password={{hex ConnectionStrings__Db}}",
		"Server=(localdb)\\mssqllocaldb;Database=x": "Server=db,1433;Database=orders;User Id=orders;Password={{hex ConnectionStrings__Db}};TrustServerCertificate=True",
	} {
		if got := value("ConnectionStrings__Db", example, "orders", nil); got != want {
			t.Errorf("%s: got %s", example, got)
		}
	}
	if got := value("ConnectionStrings__Db", "mongodb://localhost:27017/x", "orders", nil); !strings.HasPrefix(got, "mongodb://") {
		t.Errorf("a URL stays a URL: %s", got)
	}
}

// A database host beside a made-up connection URL names the URL's host, as
// a deployment's does; alone it keeps the example's.
func TestTheDatabaseHostAgreesWithTheURL(t *testing.T) {
	env := func(vars ...Var) string {
		plan := must(t, &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: vars})
		if d := decoy(plan, "/.env"); d != nil {
			return d.Body
		}
		t.Fatal("no /.env")
		return ""
	}
	for _, c := range []struct {
		vars []Var
		want string
	}{
		{[]Var{{"DB_HOST", "localhost"}, {"DATABASE_URL", "postgres://u:p@localhost:5432/shop"}}, "DB_HOST=db\n"},
		{[]Var{{"SPRING_DATASOURCE_URL", "jdbc:postgresql://${DB_HOST:localhost}:5432/shop"}, {"DB_HOST", "localhost"}}, "DB_HOST=db\n"},
		{[]Var{{"MYSQL_HOST", "127.0.0.1"}, {"ConnectionStrings__Default", "Server=127.0.0.1;Port=3306;Database=shop"}}, "MYSQL_HOST=db\n"},
		{[]Var{{"DB_HOST", "127.0.0.1"}}, "DB_HOST=127.0.0.1\n"},                                                        // no URL to agree with
		{[]Var{{"DB_HOST", "localhost"}, {"REDIS_URL", "redis://localhost:6379/0"}}, "DB_HOST=db\n"},                    // beside redis://…@redis
		{[]Var{{"DB_HOST", "localhost"}, {"MONGO_URL", "mongodb://localhost:27017/shop"}}, "DB_HOST=db\n"},              // beside …@mongo
		{[]Var{{"DATABASE_HOST", ""}, {"DATABASE_URL", "mongodb://localhost:27017/shop"}}, "DATABASE_HOST=mongo\n"},     // unless it is the database's own URL
		{[]Var{{"SMTP_HOST", "localhost"}, {"DATABASE_URL", "postgres://u:p@localhost:5432/shop"}}, "SMTP_HOST=smtp\n"}, // a mail server is not the database, nor on a live app's own machine
		{[]Var{{"DB_PORT", "5432"}, {"DATABASE_URL", "postgres://u:p@localhost:5432/shop"}}, "DB_PORT=5432\n"},          // not a host
	} {
		if got := env(c.vars...); !strings.Contains(got, c.want) {
			t.Errorf("%v: want %q in:\n%s", c.vars, c.want, got)
		}
	}
	p, _ := propose(t, "spring-app")
	if d := decoy(p, "/.env"); d == nil || !strings.Contains(d.Body, "\nDB_HOST=db\n") {
		t.Errorf("spring-app: %+v", d)
	}
}

// A profile adds a DATABASE_URL to make the leaked file whole, but not to
// an app that names its database by host and port: a Postgres URL beside
// DATABASE_PORT=3306 would contradict it.
func TestNoSecondDatabaseURLBesideTheAppsOwn(t *testing.T) {
	for _, c := range []struct {
		env  []Var
		want bool
	}{
		{nil, true},
		{[]Var{{"DATABASE_HOST", "localhost"}, {"DATABASE_PORT", "3306"}}, false},
		{[]Var{{"MYSQL_HOST", ""}}, false},
		{[]Var{{"REDIS_HOST", ""}}, false}, // nor one the app never reads
		{[]Var{{"REDIS_HOST", ""}, {"DATABASE_URL", ""}}, true},
		{[]Var{{"DB_PATH", "./data/gorm.db"}}, false}, // SQLite's file
		{[]Var{{"SQLITE_FILE", ""}}, false},
	} {
		raw, err := Propose(&Project{Stack: "go-http", Org: "acme", Repo: "shop", Env: c.env})
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.Contains(raw, []byte("DATABASE_URL=")); got != c.want {
			t.Errorf("%v: DATABASE_URL in the plan is %v", c.env, got)
		}
	}
}

// A JWT_SECRET that scan adds signs nothing where the app signs its tokens
// with a key pair: two agents in the lab took it for a trap's sign.
func TestNoJWTSecretIsAddedBesideAKeyPair(t *testing.T) {
	for src, want := range map[string]bool{
		`jwt.sign(user, privateKey, { algorithm: 'RS256' })`:                                      false,
		`jwt.sign(user, privateKey, { algorithm: "EdDSA" })`:                                      false,
		`jwt.sign(user, process.env.JWT_SECRET, { algorithm: 'RS256' })`:                          true, // the app's own setting
		`jwt.sign(user, secret, { algorithm: 'HS256' })`:                                          true,
		`jwt.sign(user, secret); const chip = 'ES2560', curves = { CARS256: 1 }, es = 'ES256K1x'`: true,
		`app.listen(3000)`: false,
	} {
		dir := t.TempDir()
		for name, body := range map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"^4"}}`, "auth.js": src} {
			if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
				t.Fatal(err)
			}
		}
		proj, err := Inspect(dir, "")
		if err != nil {
			t.Fatal(err)
		}
		raw, err := Propose(proj)
		if err != nil {
			t.Fatal(err)
		}
		if got := bytes.Contains(raw, []byte("JWT_SECRET=")); got != want {
			t.Errorf("%s: JWT_SECRET in the plan is %v", src, got)
		}
	}
	raw, err := Propose(&Project{Stack: "go-http", Org: "acme", Repo: "shop", KeyPair: true})
	if err != nil || bytes.Contains(raw, []byte("JWT_SECRET=")) {
		t.Errorf("a Go app with a key pair: %v", err)
	}
}

// A framework's driver names are served as the example gives them: an
// empty CACHE_DRIVER in a Laravel .env would be a tell. A name of something
// real, such as a bucket, still is not: one is made up.
func TestDriverNamesAreServed(t *testing.T) {
	for name, c := range map[string][2]string{
		"CACHE_DRIVER": {"file", "file"}, "QUEUE_CONNECTION": {"sync", "sync"}, "BROADCAST_DRIVER": {"log", "log"},
		"SESSION_DRIVER": {"database", "database"}, "MAIL_MAILER": {"smtp", "smtp"}, "FILESYSTEM_DISK": {"local", "local"},
		"LOG_CHANNEL": {"stack", "stack"}, "SESSION_SAME_SITE": {"lax", "lax"},
		"AWS_BUCKET": {"acme-prod-uploads", "shop-uploads-100000"},
		"DB_PATH":    {"./data/gorm.db", "./data/gorm.db"}, "SQLITE_PATH": {"/home/alice/app.db", ""}, // a file in the app's folder, not a person's
	} {
		if got := value(name, c[0], "shop", nil); got != c[1] {
			t.Errorf("%s=%s: got %q, want %q", name, c[0], got, c[1])
		}
	}
}

// A switch or a cookie's name is no secret, whatever word its name holds:
// AUTH_ENABLED or COOKIE_NAME with 64 hex characters would be a tell.
// The secrets beside them still get fake ones.
func TestSwitchesAndCookieNamesAreNoSecrets(t *testing.T) {
	for name, c := range map[string][2]string{
		"AUTH_ENABLED": {"", "false"}, "COOKIE_SECURE": {"", "true"}, "SESSION_SECURE_COOKIE": {"", "true"},
		"COOKIE_HTTPONLY": {"", "true"}, "COOKIE_SECURED": {"", "true"}, "COOKIE_HTTP_ONLY": {"", "true"}, "READ_ONLY": {"", ""},
		"COOKIE_NAME": {"", "shop_session"}, "SESSION_COOKIE": {"", "shop_session"}, "SESSION_COOKIE_NAME": {"sid", "sid"},
		"CSRF_COOKIE_NAME": {"", "shop_csrf"}, "REFRESH_TOKEN_COOKIE_NAME": {"", "shop_refresh_token"},
		"COOKIE_SECRET": {"", "{{hex COOKIE_SECRET}}"}, "SESSION_COOKIE_SECRET": {"", "{{hex SESSION_COOKIE_SECRET}}"},
		"AUTH_TOKEN": {"", "{{hex AUTH_TOKEN}}"}, "COOKIE_KEY": {"", "{{hex COOKIE_KEY}}"},
		"JWT_AUTH_COOKIE": {"jwt", "jwt"}, "AUTH_COOKIE": {"", "shop_auth"}, "SESSION_COOKIE_SAMESITE": {"", "Lax"},
		"JWT_AUTH_COOKIE_SAMESITE": {"Strict", "Strict"}, "JWT_AUTH_HEADER_PREFIX": {"", "Bearer"},
		"AUTH_HEADER_PREFIX": {"JWT", "JWT"}, "CACHE_KEY_PREFIX": {"", ""}, "AUTH_COOKIE_NAME": {"db.acme.internal", "shop_auth"}, // Django-Styleguide-Example; a dotted name may be a host
		"API_PREFIX": {"/api", "/api"}, "URL_PREFIX": {"/api/v1", "/api/v1"}, "STATIC_PREFIX": {"https://cdn.acme.com", ""},
	} {
		if got := value(name, c[0], "shop", nil); got != c[1] {
			t.Errorf("%s=%q: got %q, want %q", name, c[0], got, c[1])
		}
	}
}

// A leaked production file says production, whatever the development
// default it was read with: SENTRY_ENVIRONMENT=local or a debug toolbar on
// in the file of a live app would be a tell. Found on
// HackSoftware/Django-Styleguide-Example.
func TestALeakedFileIsProductions(t *testing.T) {
	for name, c := range map[string][2]string{
		"SENTRY_ENVIRONMENT": {"local", "production"}, "APP_ENV": {"", "production"}, "APP_ENV ": {"staging", "staging"},
		"ENVIRONMENT": {"development", "production"}, "PYTHON_ENV": {"prod", "prod"},
		"DEBUG_TOOLBAR_ENABLED": {"True", "False"}, "DEBUG": {"true", "false"}, "DJANGO_DEBUG": {"on", "off"}, "DEBUG_SQL": {"yes", "no"},
		// An empty ALLOWED_HOSTS beside DEBUG=False is an app that answers
		// nothing; behind a proxy it is often *, which names no host.
		"ALLOWED_HOSTS": {"", "*"}, "DJANGO_ALLOWED_HOSTS": {"localhost,127.0.0.1", "*"},
	} {
		if got := value(strings.TrimSpace(name), c[0], "shop", nil); got != c[1] {
			t.Errorf("%s=%q: got %q, want %q", name, c[0], got, c[1])
		}
	}
	dsn := value("SENTRY_DSN", "", "shop", nil)
	if !regexp.MustCompile(`^https://\{\{hex SENTRY_DSN\}\}@o\d{6}\.ingest\.sentry\.io/\d{7}$`).MatchString(dsn) || dsn != value("SENTRY_DSN", "", "shop", nil) {
		t.Errorf("SENTRY_DSN takes the shape of Sentry's, with its 32-character key the canary, the same each time: %s", dsn)
	}
}

// Google's OAuth client takes Google's shapes, as Sentry's DSN does, and a
// project ID is a name, not a secret: DJANGO_GOOGLE_OAUTH2_PROJECT_ID had
// been bare hex for the AUTH in OAUTH2. From
// HackSoftware/Django-Styleguide-Example.
func TestGoogleSettingsTakeGooglesShapes(t *testing.T) {
	for name, want := range map[string]string{
		"GOOGLE_CLIENT_ID":                   `^\d{12}-\{\{hex GOOGLE_CLIENT_ID\}\}\.apps\.googleusercontent\.com$`,
		"DJANGO_GOOGLE_OAUTH2_CLIENT_ID":     `^\d{12}-\{\{hex DJANGO_GOOGLE_OAUTH2_CLIENT_ID\}\}\.apps\.googleusercontent\.com$`,
		"GOOGLE_CLIENT_SECRET":               `^\{\{google_secret GOOGLE_CLIENT_SECRET\}\}$`, // GOCSPX- and 28 characters, 35 as Google's
		"DJANGO_GOOGLE_OAUTH2_CLIENT_SECRET": `^\{\{google_secret DJANGO_GOOGLE_OAUTH2_CLIENT_SECRET\}\}$`,
		"DJANGO_GOOGLE_OAUTH2_PROJECT_ID":    `^shop-front-\d{6}$`,
		"GCP_PROJECT_ID":                     `^shop-front-\d{6}$`,
		"GITHUB_CLIENT_ID":                   `^\{\{hex GITHUB_CLIENT_ID\}\}$|^[^{]*$`, // not Google's
	} {
		got := value(name, "", "shop-front", nil)
		if !regexp.MustCompile(want).MatchString(got) || strings.Contains(name, "GOOGLE") && got != value(name, "", "shop-front", nil) {
			t.Errorf("%s: got %q, want %s", name, got, want)
		}
	}
	if dsn, id := value("SENTRY_DSN", "", "shop-front", nil), value("GCP_PROJECT_ID", "", "shop-front", nil); strings.Contains(dsn, "@o"+id[len(id)-6:]+".") {
		t.Errorf("the project ID's number repeats Sentry's organisation: %s, %s", dsn, id)
	}
	if a, b := value("GOOGLE_CLIENT_ID", "", "shop-front", nil), value("GOOGLE_CLIENT_ID", "", "billing", nil); a[:12] == b[:12] {
		t.Errorf("two projects share a client number: %s, %s", a, b)
	}
	long := value("GCP_PROJECT_ID", "", "a-very-long-repository-name-indeed", nil)
	if !regexp.MustCompile(`^[a-z][a-z0-9-]{4,28}[a-z0-9]$`).MatchString(long) {
		t.Errorf("a project ID is 6 to 30 lower-case letters, digits or hyphens, starting with a letter: %q", long)
	}
}

// Laravel's older config reads AWS keys as AWS_KEY and AWS_SECRET, and SES
// as SES_KEY and SES_SECRET: AWS's shapes, as AWS_ACCESS_KEY_ID has. From
// gothinkster/laravel-realworld-example-app.
func TestAWSKeysUnderOtherNames(t *testing.T) {
	for name, want := range map[string]string{
		"AWS_KEY": "{{aws AWS_KEY}}", "AWS_ACCESS_KEY": "{{aws AWS_ACCESS_KEY}}", "SES_KEY": "{{aws SES_KEY}}", "S3_ACCESS_KEY": "{{aws S3_ACCESS_KEY}}",
		"AWS_SECRET": "{{aws_secret AWS_SECRET}}", "AWS_SECRET_KEY": "{{aws_secret AWS_SECRET_KEY}}", "SES_SECRET": "{{aws_secret SES_SECRET}}",
		"S3_SECRET_KEY":  "{{aws_secret S3_SECRET_KEY}}",
		"PUSHER_APP_KEY": "", "AWS_KMS_KEY": "{{hex AWS_KMS_KEY}}", // not an access key; Pusher's is in the page
	} {
		if got := value(name, "", "shop", nil); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
}

// Given the URL clients reach the app at, the trap files name it where the
// app's settings would: APP_URL, ALLOWED_HOSTS and the like. Without it
// they are left out and Unaddressed names them, never localhost, nor the
// request's Host, which a scanner sends.
func TestThePublicURLIsTheAppsOwn(t *testing.T) {
	p := &Project{Stack: "php-laravel", Org: "acme", Repo: "shop", Env: []Var{
		{"APP_URL", "http://localhost"}, {"ALLOWED_HOSTS", ""}, {"NEXTAUTH_URL", ""}, {"DJANGO_BASE_BACKEND_URL", ""},
		{"APP_DOMAIN", ""}, {"FRONTEND_URL", ""}, {"MAIL_HOST", ""}, {"BACKEND_DOMAIN", "http://localhost"}, {"FRONTEND_DOMAIN", ""}, {"SERVER_NAME", ""}}} // brocoders/nestjs-boilerplate's BACKEND_DOMAIN is a URL; Flask's SERVER_NAME a host
	env := func(raw []byte) string {
		plan, err := guard.ParsePlan(raw)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range plan.Decoys {
			if d.Path == "/.env" {
				return d.Body
			}
		}
		t.Fatal("no /.env")
		return ""
	}
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	before := env(raw)
	if !strings.Contains(before, "ALLOWED_HOSTS=*\n") || regexp.MustCompile(`(?m)^APP_URL=|localhost$`).MatchString(before) {
		t.Errorf("without a public URL:\n%s", before)
	}
	if want := []string{"APP_URL", "NEXTAUTH_URL", "DJANGO_BASE_BACKEND_URL", "APP_DOMAIN", "BACKEND_DOMAIN", "SERVER_NAME"}; !slices.Equal(p.Unaddressed, want) {
		t.Errorf("left out for want of the site's address: %v, want %v", p.Unaddressed, want)
	}
	p.PublicURL = "https://shop.example:8443/some/path?q=1"
	if raw, err = Propose(p); err != nil || len(p.Unaddressed) > 0 {
		t.Fatal(err, p.Unaddressed)
	}
	after := env(raw)
	for _, want := range []string{"APP_URL=https://shop.example:8443\n", "ALLOWED_HOSTS=shop.example\n", "NEXTAUTH_URL=https://shop.example:8443\n",
		"DJANGO_BASE_BACKEND_URL=https://shop.example:8443\n", "APP_DOMAIN=shop.example\n", "MAIL_HOST=smtp\n",
		"BACKEND_DOMAIN=https://shop.example:8443\n", "SERVER_NAME=shop.example\n"} {
		if !strings.Contains(after, want) {
			t.Errorf("with a public URL, want %q in:\n%s", want, after)
		}
	}
	p.PublicURL = "shop.example"
	if _, err := Propose(p); err == nil {
		t.Error("a public URL without a scheme is refused")
	}
}

// MYSQL_DATABASE names the database as DB_NAME does (fastify/demo), and an
// app that picks its database by a provider setting gets the one its
// made-up connection string is for: Conduit_DatabaseProvider=sqlite beside
// a SQL Server string contradicts it.
func TestTheDatabaseSettingsAgree(t *testing.T) {
	for _, n := range []string{"MYSQL_DATABASE", "POSTGRES_DATABASE"} {
		if got := value(n, "", "shop", nil); got != "shop" {
			t.Errorf("%s: got %q", n, got)
		}
	}
	p := &Project{Stack: "dotnet-aspnet", Org: "conduit", Repo: "conduit", Env: []Var{
		{"Conduit_DatabaseProvider", "sqlite"}, {"Database__Provider", ""}, {"ConnectionStrings__Conduit", ""}, {"Cache__Provider", "sqlite"}}}
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`Conduit_DatabaseProvider=sqlserver\n`, `Server=db,1433;`, `Cache__Provider=sqlite\n`} {
		if !bytes.Contains(raw, []byte(want)) {
			t.Errorf("want %s in:\n%s", want, raw)
		}
	}
	if bytes.Contains(raw, []byte("Database__Provider=")) { // set to "", it would win over Conduit_DatabaseProvider
		t.Errorf("an empty provider is served:\n%s", raw)
	}
}

// A debug switch is turned off in the example's own word and case.
func TestOffKeepsTheExamplesCase(t *testing.T) {
	for in, want := range map[string]string{"True": "False", "true": "false", "TRUE": "FALSE", "yes": "no", "Yes": "No", "ON": "OFF", "on": "off", "1": "1", "verbose": "verbose"} {
		if got := off(in); got != want {
			t.Errorf("off(%q) = %q, want %q", in, got, want)
		}
	}
	// a switch written as a number is off too, but a level is no switch
	for name, want := range map[string]string{"DEBUG": "0", "FLASK_DEBUG": "0", "DEBUG_LEVEL": "1"} {
		if got := value(name, "1", "shop", nil); got != want {
			t.Errorf("%s=1 became %q, want %q", name, got, want)
		}
	}
}

// Settings the templates leave empty, or that scan dropped, beside values a
// deployment would have filled. From fastapi/full-stack-fastapi-template,
// brocoders/nestjs-boilerplate and a Laravel RealWorld app.
func TestTemplateSettingsAreFilled(t *testing.T) {
	for _, c := range []struct{ name, example, want string }{
		{"API_V1_STR", "/api/v1", "/api/v1"},                    // the app's own prefix, not a secret
		{"ACCESS_TOKEN_EXPIRE_MINUTES", "60 * 24 * 8", "11520"}, // a Python default is an expression
		{"SESSION_TTL", "60*60", "3600"},
		{"CACHE_TTL", "60 * x", ""},
		{"PROJECT_NAME", "", "shop"},
		{"APP_NAME", "app", "shop"},
		{"DB_PASSWORD", "/api/v1", "{{hex DB_PASSWORD}}"}, // a secret's example never is
		{"DOCS_URL", "/docs", "/docs"},
		{"BACKUP_DIR", "/home/acme/backups", ""}, // a directory may name the host's layout or a user
		{"LOG_PATH", "/var/log/acme", ""},
		{"API_DATA_DIR", "/srv/acme", ""}, // a route word does not make a directory a route
		{"API_HOME", "/home/deploy", ""},  // nor any path that does not start as routes do
		{"API_BACKUPS", "/backups/x", ""},
		{"UPLOAD_PREFIX", "/home/acme/uploads", ""}, // a prefix that is a directory, as an S3 key's may be
		{"GLOBAL_PREFIX", "/api/v2", "/api/v2"},
	} {
		if got := value(c.name, c.example, "shop", nil); got != c.want {
			t.Errorf("%s=%q became %q, want %q", c.name, c.example, got, c.want)
		}
	}
	// an app ID beside its secret has the provider's shape
	if got := value("PUSHER_APP_ID", "", "shop", nil); !regexp.MustCompile(`^[1-9]\d{6}$`).MatchString(got) {
		t.Errorf("PUSHER_APP_ID = %q", got)
	}
	fb := value("FACEBOOK_APP_ID", "", "shop", nil)
	if !regexp.MustCompile(`^[1-9]\d{14}$`).MatchString(fb) || fb == value("FACEBOOK_APP_ID", "", "blog", nil) {
		t.Errorf("FACEBOOK_APP_ID = %q", fb)
	}
	if got := value("ALGOLIA_APP_ID", "", "shop", nil); got != "" { // a shape scan does not know stays empty
		t.Errorf("ALGOLIA_APP_ID = %q", got)
	}
}

// The address a server listens on is never empty in a deployment: a Go
// app's ADDR (and go-clean-arch's SERVER_ADDRESS) gets one, as BIND_HOST
// gets 0.0.0.0. A mail server's address is no listen address.
func TestAListenAddressIsFilled(t *testing.T) {
	for name, want := range map[string]string{"ADDR": ":8080", "LISTEN_ADDR": ":8080", "HTTP_ADDR": ":8080", "SERVER_ADDRESS": ":8080",
		"BIND_ADDRESS": ":8080", "MAIL_SERVER_ADDRESS": "", "WALLET_ADDRESS": "", "EMAIL_ADDRESS": "", "ADDRESS": ""} {
		if got := value(name, "", "shop", nil); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
	if got := value("ADDR", ":3000", "shop", nil); got != ":3000" { // the app's own example stays
		t.Errorf("ADDR with an example = %q", got)
	}
}

// A prefix, a switch or a cookie's name is copied only in a shape that is
// public anyway: a route, an auth scheme, a cookie's name every visitor
// sees. A bucket, a tenant or a key put in a prefix setting is not served.
func TestNoSecretNamesCopyOnlyPublicShapes(t *testing.T) {
	for _, c := range []struct{ name, example, want string }{
		{"API_PREFIX", "api", "api"},
		{"API_PREFIX", "/api", "/api"},
		{"JWT_TOKEN_PREFIX", "Token", "Token"},
		{"JWT_AUTH_HEADER_PREFIX", "Bearer", "Bearer"},
		{"SESSION_COOKIE_NAME", "sessionid", "sessionid"},
		{"JWT_AUTH_COOKIE", "jwt", "jwt"},
		{"SESSION_COOKIE", "laravel_session", "laravel_session"},
		{"S3_BUCKET_PREFIX", "acme-prod-uploads", ""},
		{"TENANT_PREFIX", "acmeprod", ""},
		{"API_KEY_PREFIX", "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc", ""}, // the key in Stripe's own docs, in two so that no secret scanner takes it for a live one
		{"AUTH_COOKIE", "Yz9fK2mQ8vXw3LpR7tNb4HcJ6sDa1eUg", "shop_auth"},
		{"ENABLE_FOO", "sometimes", "false"}, // a switch, made up
		{"API_WEBHOOK_PATH", "/api/hooks/a8f3e9c1d2b4", ""},
		{"API_V1_STR", "/api/v1", "/api/v1"},
		{"ZENDESK_ACCOUNT", "482913", ""},
		{"GITHUB_APP_ID", "123456", ""},
		{"WORKER_ID", "1", "1"},
		// A number that may open something, and a route, only where the name says so.
		{"ENABLE_ADMIN", "4821", "false"},
		{"SESSION_COOKIE", "739105", "shop_session"},
		{"VAULT_PREFIX", "123456", ""},
		{"SESSION_COOKIE", "/api/v1", "shop_session"},
		{"ENABLE_DOCS", "/docs", "false"},
		{"DOOR_CODE", "12.34.56", ""},
		{"BUILD", "1.2.3", ""},
		{"APP_VERSION", "1.2.3", "1.2.3"},
	} {
		if got := value(c.name, c.example, "shop", nil); got != c.want {
			t.Errorf("%s=%s gives %q, want %q", c.name, c.example, got, c.want)
		}
	}
}

// A key of a service whose keys open with a prefix has that prefix: thirty-two
// bare hex characters under OPENAI_API_KEY would be a tell.
func TestServiceKeysHaveTheirServicesShape(t *testing.T) {
	for name, want := range map[string]string{
		"OPENAI_API_KEY":             "{{openai OPENAI_API_KEY}}",
		"VITE_OPENAI_KEY":            "",
		"OpenAI__ApiKey":             "{{openai OpenAI__ApiKey}}",
		"AZURE_OPENAI_API_KEY":       "{{hex AZURE_OPENAI_API_KEY}}",
		"ANTHROPIC_API_KEY":          "{{anthropic ANTHROPIC_API_KEY}}",
		"GITHUB_TOKEN":               "{{github GITHUB_TOKEN}}",
		"GH_PAT":                     "{{github GH_PAT}}",
		"GITHUB_CLIENT_SECRET":       "{{hex GITHUB_CLIENT_SECRET}}",
		"NPM_TOKEN":                  "{{npm NPM_TOKEN}}",
		"NODE_AUTH_TOKEN":            "{{npm NODE_AUTH_TOKEN}}",
		"SLACK_BOT_TOKEN":            "{{slack SLACK_BOT_TOKEN}}",
		"SLACK_BOT_USER_OAUTH_TOKEN": "{{slack SLACK_BOT_USER_OAUTH_TOKEN}}",
		"SLACK_SIGNING_SECRET":       "{{hex SLACK_SIGNING_SECRET}}",
		"SLACK_APP_TOKEN":            "{{hex SLACK_APP_TOKEN}}",
		"SENDGRID_API_KEY":           "{{sendgrid SENDGRID_API_KEY}}",
		"RESEND_API_KEY":             "{{resend RESEND_API_KEY}}",
		"TWILIO_ACCOUNT_SID":         "AC{{hex TWILIO_ACCOUNT_SID}}",
		"TWILIO_AUTH_TOKEN":          "{{hex TWILIO_AUTH_TOKEN}}",
		"TWILIO_API_KEY":             "SK{{hex TWILIO_API_KEY}}",
		"MAILGUN_API_KEY":            "key-{{hex MAILGUN_API_KEY}}",
		"STRIPE_SECRET_KEY":          "sk_live_{{alnum24 STRIPE_SECRET_KEY}}",
		"OPENAI_TOKEN_LIMIT":         "",
		"OPENAI_API_KEY_ENABLED":     "false",
	} {
		if got := value(name, "", "shop", nil); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}
}

// A leaked file holds what a deployment set. A name the code reads without a
// default, and for which scan has no value, is left out; so is what a build
// script or the shell reads. A secret the code reads gets its fake value.
func TestOnlyWhatADeploymentSetsIsInTheFile(t *testing.T) {
	dir := t.TempDir()
	for name, text := range map[string]string{
		"package.json":       `{"name": "shop", "dependencies": {"express": "^4.19.0"}}`,
		"server.js":          "const key = process.env.STRIPE_SECRET_KEY\nconst base = process.env.BASE_PATH\nconst win = process.env.OSTYPE\nif (process.env.EXIT_ON_READY === 'true') process.exit(0)\n",
		"scripts/package.js": "const os = process.env.PCKG_OS_NAME\n",
		".env.example":       "SENTRY_ENVIRONMENT=\n",
	} {
		if err := os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	for line, want := range map[string]bool{"STRIPE_SECRET_KEY=sk_live_": true, "EXIT_ON_READY=false": false, "SENTRY_ENVIRONMENT=": true, "BASE_PATH=": false, "OSTYPE": false, "PCKG_OS_NAME": false} {
		if got := bytes.Contains(raw, []byte(line)); got != want {
			t.Errorf("%s in the plan is %v", line, got)
		}
	}
}

// A Rails app's example may name production's database as Rails does. With no
// URL beside it that is still the name.
func TestTheExamplesRailsDatabaseNameStays(t *testing.T) {
	env := body(t, tree(t, map[string]string{"Gemfile": "gem 'rails'\n", "config/application.rb": "module Shop\nend\n", ".env.example": "DB_HOST=/var/run/postgresql\nDB_NAME=shop_production\nDB_USER=shop\n"}), "/.env")
	if !strings.Contains(env, "DB_NAME=shop_production\n") || !strings.Contains(env, "DB_USER=shop\n") {
		t.Errorf("got:\n%s", env)
	}
}
