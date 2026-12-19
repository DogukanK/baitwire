package scan

import (
	"cmp"
	"fmt"
	"hash/fnv"
	"net"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/DogukanK/baitwire/internal/guard"
)

var (
	reSecretName = regexp.MustCompile(`(?i)(SECRET|TOKEN|PASS|PWD|_PW$|API_?KEY|PRIVATE|CREDENTIAL|SALT|SIGNING|AUTH|DSN|COOKIE|_KEY$|^KEY$)`)
	reScheme     = regexp.MustCompile(`^([a-z][a-z0-9+.-]*)://`)
	reSafe       = regexp.MustCompile(`(?i)^(\d{1,6}(?:ms|[smhdw])?|0\.\d{1,4}|true|false|yes|no|on|off|localhost|127\.0\.0\.1|0\.0\.0\.0|` +
		`production|development|staging|test|debug|info|warn|warning|error|json|text|utf-?8|utc|` +
		`file|sync|log|array|database|redis|memcached|smtp|sendmail|ses|mailgun|postmark|mysql|pgsql|postgres|postgresql|sqlite|mariadb|mongodb|` + // a framework's drivers, the same in every deployment
		`local|s3|public|cookie|stack|single|daily|stderr|syslog|errorlog|null|none|lax|strict|` +
		`[a-z]{2}(-gov)?-(north|south|east|west|central)(east|west)?-\d|(HS|RS|ES|PS)(256|384|512)|EdDSA|s3v4)$`) // an AWS region, a JWT algorithm: public names
	reSemver    = regexp.MustCompile(`^v?\d{1,4}\.\d{1,4}\.\d{1,4}$`) // a version, served only under a name that says so: 12.34.56 may be a door's code
	reSwitch    = regexp.MustCompile(`(?i)^(true|false|yes|no|on|off)$`)
	reTitle     = regexp.MustCompile(`(?i)^((APP|API|PROJECT|DOCS|OPENAPI|SWAGGER|SERVICE)_)?TITLE$`)    // the API docs' title, not a report's or a mail's
	reTitleText = regexp.MustCompile(`^[A-Za-z][A-Za-z'&-]*(?: (?:[A-Za-z][A-Za-z'&-]*|\d{1,4})){0,9}$`) // words: no host's dots, no token's mix of letters and digits
	reURLName   = regexp.MustCompile(`(?i)(_URL|_URI|DB_?DSN|DATABASE_?DSN)$`)
	reVersion   = regexp.MustCompile(`^v\d+$`)
	reRoute     = regexp.MustCompile(`(?i)(^|_)(API|DOCS|REDOC|OPENAPI|SWAGGER|ROUTE|PREFIX)(_|$|V\d)`)
	// a route that starts as routes do; any other path may be a directory
	reRoutePath = regexp.MustCompile(`^/(api|v\d{1,3}|docs|redoc|openapi|swagger|graphql|rest|rpc)(/(?:[A-Za-z][A-Za-z_-]{0,31}|v\d{1,3})){0,2}(\.(json|ya?ml))?$`) // no digits past a version: /api/hooks/a8f3e9 holds a token; /openapi.json
	reListen    = regexp.MustCompile(`^(?:0\.0\.0\.0|127\.0\.0\.1|localhost|\[::\])?:\d{1,5}$`)                                                                     // ADDR=:3000, a port and nothing of the host's
	reRatio     = regexp.MustCompile(`^0\.\d{1,4}$`)                                                                                                                // a number in Python and YAML, as 0.2
	reSpan      = regexp.MustCompile(`^\d{1,10}$`)                                                                                                                  // a size or a span in a count's name, 10485760 bytes or 1209600 seconds, names no account
	reProduct   = regexp.MustCompile(`^\d{1,6}(?:\s*\*\s*\d{1,6}){1,3}$`)
	// A duration, size or count, even when its name says TOKEN or COOKIE: a fake secret there would be a tell.
	reCount = regexp.MustCompile(`(?i)_(MINUTES|SECONDS|SECS|HOURS|DAYS|MS|TTL|AGE|EXPIRY|EXPIRES|EXPIRES_IN|EXPIRE|LIFETIME|LENGTH|SIZE|COUNT|LIMIT|RETRIES|TIMEOUT)$`)
	// Names whose number is a size, a span or a port. Under any other name a
	// long number may be a PIN, a door's code or an account's.
	reNumber = regexp.MustCompile(`(?i)(^|_)(PORTS?|MAX|MIN|MAXIMUM|MINIMUM|SIZE|BYTES|KB|MB|GB|WIDTH|HEIGHT|LENGTH|LIMIT|COUNT|TOTAL|INTERVAL|TIMEOUT|DELAY|DURATION|LIFETIME|EXPIRES|EXPIRE|EXPIRY|EXPIRATION|TTL|AGE|` +
		`UID|GID|PUID|PGID|MS|MILLIS|MILLISECONDS|SECS?|SECONDS|MINUTES|HOURS|DAYS|POOL|WORKERS|THREADS|CONCURRENCY|CONNECTIONS|RATE|WINDOW|PERIOD|ITERATIONS|ROUNDS|BATCH|PAGE|RETENTION|CAPACITY|QUOTA|THRESHOLD|MEMORY|BUFFER|CACHE|REQUESTS|RETRIES|ITEMS)(_|$)`)
	reCode   = regexp.MustCompile(`(?i)(^|_)(PINS?|PIN_?CODE|OTP|TOTP|CODES?|PASSCODE|COMBINATION)(_|$)`)
	reDigits = regexp.MustCompile(`^\d+$`)
	reDBURL  = regexp.MustCompile(`(?i)(DATABASE|DB)_?(URL|URI|DSN)$`)
	// A switch or a cookie's name, even when its name says AUTH or COOKIE.
	reNoSecret   = regexp.MustCompile(`(?i)(^ENABLE_|_(ENABLED|DISABLED|SECURE|SECURED|HTTPONLY|HTTP_ONLY|SAMESITE|SAME_SITE|PREFIX)$|(^|_)COOKIE(_NAME)?$)`)
	reCookieName = regexp.MustCompile(`^[A-Za-z][A-Za-z_-]{0,31}$`) // sessionid; a value with a digit or a dot may be a token or a host
	reAuthScheme = regexp.MustCompile(`(?i)^(bearer|token|jwt|basic)$`)
	reIdent      = regexp.MustCompile(`(?i)((^|_)(ID|NUMBER|NUM|NO|PROJECT|ORG|ORGANI[SZ]ATION|WORKSPACE|CUSTOMER|MERCHANT|INSTALLATION|TEAM|CHANNEL|CHAT|GUILD)|ACCOUNT|TENANT)$`) // with a number of 4 digits or more, an account's
	// The environment an app runs in: a leaked production file says so.
	reEnvName = regexp.MustCompile(`(?i)(^|_)(ENV|ENVIRONMENT)$`)
	reLive    = regexp.MustCompile(`(?i)^(prod|production|live|staging|stage)$`)
	reGoogle  = regexp.MustCompile(`(?i)(^|_)(GOOGLE|GCP|GCLOUD|FIREBASE)(_|$)`)
	reNotID   = regexp.MustCompile(`[^a-z0-9-]+`)
	reProject = regexp.MustCompile(`(?i)PROJECT(_ID)?$`)
	// Settings that hold the app's own address, filled from --public-url.
	reOwnURL    = regexp.MustCompile(`(?i)^((APP|SITE|PUBLIC|BASE|ROOT)_URL|NEXTAUTH_URL|.+_(BASE|SITE|PUBLIC|BACKEND)_URL)$`)
	reProvider  = regexp.MustCompile(`(?i)(DATABASE|DB)_*PROVIDER$`)                                                    // Conduit_DatabaseProvider, Database__Provider
	reMailName  = regexp.MustCompile(`(?i)((^|_)EMAIL|_FROM_ADDRESS|(^|_)(E?MAIL|SMTP)_(FROM|SENDER)|(^|_)SUPERUSER)$`) // an address mail is sent from, or an admin signs in with; not EMAIL_HOST_USER
	reMailFrom  = regexp.MustCompile(`(?i)(^|_)E?MAILS?_(FROM|DEFAULT|SENDER)_NAME$`)                                   // the name mail is sent under
	reOwnDomain = regexp.MustCompile(`(?i)^((APP|SITE|BACKEND)_)?DOMAIN$|(^|_)ALLOWED_HOSTS$|^SERVER_NAME$`)            // SERVER_NAME: Flask's own host
	// AWS keys under other names: Laravel's AWS_KEY and SES_SECRET.
	reAWSKey    = regexp.MustCompile(`^(AWS|SES|S3)_(ACCESS_)?KEY$`)
	reAWSSecret = regexp.MustCompile(`^(AWS|SES|S3)_SECRET(_KEY)?$`)
	reMadeDB    = regexp.MustCompile(`(?:[/@]|Host=|Server=)(db|mongo)[:,;]`) // a connection URL or string value() made, as postgresql://…@db:5432
	reDBHost    = regexp.MustCompile(`(?i)^(DATABASE|DB|MYSQL|MARIADB|POSTGRES|POSTGRESQL|PG)_?(HOST|HOSTNAME|SERVER)$|^(DATABASE|DB|SQLITE)_?(PATH|FILE)$`)
	// A SQLite file in the app's folder, as ./data/app.db: no host or person's name in it.
	reDBFile = regexp.MustCompile(`^\./(?:[\w-]+/)*[\w-]+\.(?:db|sqlite3?)$`)
	// Services whose keys open with a prefix; a bare one would be a tell.
	services = []struct {
		name  *regexp.Regexp
		value string
	}{
		{regexp.MustCompile(`(?i)STRIPE.*WEBHOOK`), "whsec_{{hex %s}}"},
		{regexp.MustCompile(`(?i)STRIPE.*(SECRET|PRIVATE|API_KEY)`), "sk_live_{{hex %s}}"}, // stripe.api_key is the secret key
		{regexp.MustCompile(`(?i)STRIPE.*(PUBLISHABLE|PUBLIC|_KEY$)`), "pk_live_{{hex %s}}"},
		{regexp.MustCompile(`(?i)AZURE_?OPEN_?AI.*KEY$`), "{{hex %s}}"},
		{regexp.MustCompile(`(?i)OPEN_?AI(_API)?_?(KEY|TOKEN|SECRET|SECRET_KEY)$`), "{{openai %s}}"},
		{regexp.MustCompile(`(?i)(ANTHROPIC|CLAUDE)(_API)?_?(KEY|TOKEN|SECRET)$`), "{{anthropic %s}}"},
		{regexp.MustCompile(`(?i)(^|_)(GITHUB|GH)_((API|ACCESS|AUTH|PERSONAL|PERSONAL_ACCESS)_)?(TOKEN|PAT)$`), "{{github %s}}"},
		{regexp.MustCompile(`(?i)(^|_)(NPM|NODE_AUTH)_(AUTH_)?TOKEN$`), "{{npm %s}}"},
		{regexp.MustCompile(`(?i)SLACK_((BOT|API|ACCESS|OAUTH|USER_OAUTH|BOT_USER_OAUTH)_)*TOKEN$`), "{{slack %s}}"}, // an app token is another shape
		{regexp.MustCompile(`(?i)SEND_?GRID(_API)?_(KEY|TOKEN|PASSWORD)$`), "{{sendgrid %s}}"},                       // its SMTP password is the key
		{regexp.MustCompile(`(?i)RESEND(_API)?_(KEY|TOKEN)$`), "{{resend %s}}"},
		{regexp.MustCompile(`(?i)TWILIO_(ACCOUNT_)?SID$`), "AC{{hex %s}}"},
		{regexp.MustCompile(`(?i)TWILIO_API_(KEY|SID|KEY_SID)$`), "SK{{hex %s}}"},
		{regexp.MustCompile(`(?i)MAILGUN(_API)?_KEY$`), "key-{{hex %s}}"},
	}
	// The services a connection URL may name, each with the address a container
	// setup would give it. Only the scheme is taken from an example.
	hosts = map[string]string{
		"postgres": "db:5432", "postgresql": "db:5432", "mysql": "db:3306", "mariadb": "db:3306", "mysql2": "db:3306", "trilogy": "db:3306", // Rails names its MySQL adapters
		"mongodb": "mongo:27017", "redis": "redis:6379", "rediss": "redis:6379", "amqp": "rabbitmq:5672", "amqps": "rabbitmq:5671",
	}
)

var reHostPort = regexp.MustCompile(`^[\w.-]+:(\d+)(?:,|$)`) // localhost:6379, as StackExchange.Redis takes it

// kinds are the services a setting's name may name by one of its words,
// first match first: MONGO_DB_HOST is Mongo's, MAILHOG_HOST none of them.
var kinds = []struct{ words, host, port string }{
	{"|MONGO|MONGODB|", "mongo", "27017"}, {"|REDIS|CACHE|", "redis", "6379"}, {"|RABBIT|RABBITMQ|AMQP|", "rabbitmq", "5672"},
	{"|MYSQL|MARIADB|", "db", "3306"}, {"|POSTGRES|POSTGRESQL|PG|DB|DATABASE|", "db", "5432"}, {"|SMTP|MAIL|EMAIL|", "smtp", "587"},
}

// fillEnv gives every setting of the app, and those the profile adds, the
// value a leaked production file would have.
func (w *proposal) fillEnv() error {
	var err error
	for k, v := range w.prof.EnvDefaults {
		if k, err = w.render(k); err == nil {
			w.defaults[k], err = w.render(v)
		}
		if err != nil {
			return fmt.Errorf("profile %s, default %s: %w", w.p.Stack, k, err)
		}
	}
	w.defaults[w.d.Export] = w.d.ExportURL
	seen := map[string]bool{}
	vars := append([]Var{}, w.p.Env...)
	ownDB := slices.ContainsFunc(w.p.Env, func(v Var) bool { return reDBHost.MatchString(v.Name) })
	for _, n := range w.prof.ExtraEnv {
		if n, err = w.render(n); err != nil {
			return fmt.Errorf("profile %s, setting %s: %w", w.p.Stack, n, err)
		}
		if ownDB && reDBURL.MatchString(n) { // the app names its database by host: a second, made-up URL would contradict it
			continue
		}
		if w.p.KeyPair && n == "JWT_SECRET" { // a shared key that signs none of the app's tokens is a tell
			continue
		}
		vars = append(vars, Var{Name: n})
	}
	conn := "" // one app's connection strings share the form of the one it gives an example of
	for _, v := range vars {
		if strings.HasPrefix(v.Name, "ConnectionStrings__") && conn == "" && strings.Contains(v.Example, "=") && !reHostPort.MatchString(v.Example) {
			conn = v.Example // a database's, not a cache's
		}
	}
	for _, v := range vars {
		if strings.HasPrefix(v.Name, "ConnectionStrings__") && v.Example == "" {
			v.Example = conn
		}
		if !seen[v.Name] {
			seen[v.Name] = true
			w.d.Env = append(w.d.Env, setting{v.Name, value(v.Name, v.Example, w.p.Repo, w.defaults)})
		}
	}
	for _, v := range vars {
		w.examples[v.Name] = cmp.Or(w.examples[v.Name], v.Example)
	}
	// The export's token and path stand together, at a place of the
	// deployment's own: always last, they would be a signature.
	if i := slices.IndexFunc(w.d.Env, func(s setting) bool { return s.Value == w.d.ExportURL }); i > 0 {
		pair := slices.Clone(w.d.Env[i-1 : i+1])
		w.d.Env = slices.Insert(slices.Delete(w.d.Env, i-1, i+1), i-1-w.d.Place%i, pair...)
	}
	w.agreeOnDatabase()
	domain, err := w.ownAddress()
	if err != nil {
		return err
	}
	// An address with none: an app sends mail from one, and an admin's beside
	// a fake password (FIRST_SUPERUSER and its _PASSWORD) is a sign-in to try.
	for i, s := range w.d.Env {
		switch {
		case s.Value != "":
		case reMailName.MatchString(s.Name):
			w.d.Env[i].Value = mailbox(s.Name) + "@" + domain
		case reMailFrom.MatchString(s.Name):
			w.d.Env[i].Value = w.p.Repo
		}
	}
	// A deployed file sets what the deployment needs. A name only the code
	// reads, with no default there and no value here, would stand empty in
	// it, a list of the code's reads and not a file someone wrote.
	w.d.Env = slices.DeleteFunc(w.d.Env, func(s setting) bool { return s.Value == "" && w.p.bare[s.Name] })
	return nil
}

// agreeOnDatabase makes the settings name one database, whichever of them
// the app gave an example of.
func (w *proposal) agreeOnDatabase() {
	// An app that picks its database by a provider setting gets a made-up
	// connection string and URL for that database, and a provider for the
	// made-up one: postgres or sqlite beside SQL Server's would contradict it.
	provider := ""
	for _, s := range w.d.Env {
		if reProvider.MatchString(s.Name) {
			provider = cmp.Or(provider, strings.ToLower(s.Value))
		}
	}
	if form, ok := map[string][2]string{"postgres": {"Host=", "postgresql://"}, "postgresql": {"Host=", "postgresql://"}, "pgsql": {"Host=", "postgresql://"},
		"mysql": {"Port=3306", "mysql://"}, "mariadb": {"Port=3306", "mysql://"}}[provider]; ok {
		for i, s := range w.d.Env {
			switch {
			case strings.HasPrefix(s.Value, "Server=db,1433;"):
				w.d.Env[i].Value = connString(s.Name, form[0], w.p.Repo)
			case reDBURL.MatchString(s.Name) && w.examples[s.Name] == "" && strings.HasPrefix(s.Value, "postgresql://"):
				w.d.Env[i].Value = value(s.Name, form[1], w.p.Repo, w.defaults)
			}
		}
	}
	if slices.ContainsFunc(w.d.Env, func(s setting) bool { return strings.HasPrefix(s.Value, "Server=db,1433;") }) {
		for i, s := range w.d.Env {
			if reProvider.MatchString(s.Name) && strings.EqualFold(s.Value, "sqlite") {
				w.d.Env[i].Value = "sqlserver"
			}
		}
	}
	// A database host beside a made-up connection URL names the URL's host:
	// DB_HOST=localhost beside postgresql://…@db:5432 would contradict it,
	// and DATABASE_HOST=db beside a DATABASE_URL of mongodb://…@mongo:27017.
	dbHost := ""
	for _, s := range w.d.Env {
		if m := reMadeDB.FindStringSubmatch(s.Value); m != nil && (m[1] == "db" && dbHost == "" || reDBURL.MatchString(s.Name)) { // MONGO_URL is a service beside the database
			dbHost = m[1]
		}
	}
	for i, s := range w.d.Env {
		if dbHost != "" && reDBHost.MatchString(s.Name) && (s.Value == "localhost" || s.Value == "127.0.0.1" || s.Value == "db") {
			w.d.Env[i].Value = dbHost
		}
	}
}

// ownAddress puts the address clients reach the app at, where it is given,
// into the settings that hold it. domain is the one the app's mail is under.
func (w *proposal) ownAddress() (domain string, err error) {
	domain = w.d.Mail
	if w.p.PublicURL != "" {
		u, err := url.Parse(w.p.PublicURL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
			return "", fmt.Errorf("the public URL must be one such as https://shop.example, got %q", w.p.PublicURL)
		}
		if h := u.Hostname(); net.ParseIP(h) == nil && strings.Contains(h, ".") { // the operator's own domain, not an address
			domain = strings.TrimPrefix(h, "www.")
			prefix, _, _ := strings.Cut(w.d.GitHost, ".")
			w.d.Mail, w.d.GitHost = domain, prefix+"."+domain
		}
		for i, s := range w.d.Env {
			switch {
			case reOwnURL.MatchString(s.Name) || reOwnDomain.MatchString(s.Name) && strings.Contains(w.examples[s.Name], "://"): // a domain the app gives as a URL
				w.d.Env[i].Value = u.Scheme + "://" + u.Host
			case reOwnDomain.MatchString(s.Name):
				w.d.Env[i].Value = u.Hostname()
			}
		}
	}
	// The trace names the module where .git/config says the code is, never
	// its own host, which may be private, nor a namespace someone else owns.
	main := cmp.Or(w.p.GoMain, "main.go")
	if guard.HasTell(main) {
		main = "main.go"
	}
	w.d.Main = w.d.GitHost + "/" + w.p.Org + "/" + w.p.Repo + "/" + main
	return domain, nil
}

// OwnAddress reports whether a setting holds the app's own address: scan
// fills it from --public-url.
func OwnAddress(name string) bool { return reOwnURL.MatchString(name) || reOwnDomain.MatchString(name) }

// value is what a setting holds in the trap files. It fails closed: a name
// that may be a secret gets a fake one, a connection URL gets made-up
// credentials and host, and an example value is served only when it is a
// number under a name that holds one, a switch, localhost or a common word, never a name of something
// real such as a host, a bucket or an account. The profile's own default
// comes first: it knows the stack's production values and key shapes.
func value(name, example, repo string, defaults map[string]string) string {
	key := upperSnake(name)
	for _, s := range services {
		if s.name.MatchString(key) && defaults[name] == "" && !reCount.MatchString(key) {
			return fmt.Sprintf(s.value, name)
		}
	}
	switch {
	case strings.HasSuffix(key, "ACCESS_KEY_ID") || reAWSKey.MatchString(key):
		return "{{aws " + name + "}}"
	case strings.HasSuffix(key, "SECRET_ACCESS_KEY") || reAWSSecret.MatchString(key):
		return "{{aws_secret " + name + "}}"
	case defaults[name] != "":
		return defaults[name]
	case reEnvName.MatchString(key) && reLive.MatchString(example):
		return example
	case reEnvName.MatchString(key): // SENTRY_ENVIRONMENT=local is the development default it was read with
		return "production"
	case strings.HasSuffix(key, "ALLOWED_HOSTS"): // the live app answers; * names no real host
		return "*"
	case strings.HasSuffix(key, "DEBUG") && example == "1": // FLASK_DEBUG=1; not DEBUG_LEVEL
		return "0"
	case strings.Contains(key, "DEBUG") && reSwitch.MatchString(example): // a live app's debug toolbar is off
		return off(example)
	case strings.HasSuffix(key, "SENTRY_DSN"):
		return sentryDSN(name, repo)
	case reGoogle.MatchString(key) && strings.HasSuffix(key, "CLIENT_ID"):
		return fmt.Sprintf("%d-{{hex %s}}.apps.googleusercontent.com", 100000000000+number(repo)%900000000000, name)
	case reGoogle.MatchString(key) && strings.HasSuffix(key, "CLIENT_SECRET"):
		return "{{google_secret " + name + "}}"
	case reGoogle.MatchString(key) && reProject.MatchString(key): // a name, though OAUTH2 says AUTH
		id := strings.Trim(reNotID.ReplaceAllString(strings.ToLower(repo), "-"), "-")
		if id == "" || id[0] < 'a' {
			id = "app-" + id
		}
		return fmt.Sprintf("%s-%d", strings.TrimRight(id[:min(len(id), 23)], "-"), 100000+(number(repo)>>32)%900000) // not Sentry's organisation number
	case strings.HasPrefix(name, "ConnectionStrings__") && !strings.Contains(example, "://"): // a URL is made below
		return connString(name, example, repo)
	case reCount.MatchString(key) && (reSafe.MatchString(example) || reSpan.MatchString(example)):
		return example
	case reCount.MatchString(key) && reProduct.MatchString(example): // Python's 60 * 24 * 8
		return product(example)
	case reCount.MatchString(key):
		return ""
	case reSwitch.MatchString(example): // ENABLE_AUTH=true: a fake secret in a switch would be a tell
		return example
	case reNoSecret.MatchString(key) && !opens(key, example) && (reSafe.MatchString(example) || strings.HasSuffix(key, "_PREFIX") && (reRoutePath.MatchString(example) || reRoutePath.MatchString("/"+example)) ||
		reAuthScheme.MatchString(example) || strings.Contains(key, "COOKIE") && reCookieName.MatchString(example)):
		return example // only what is public anyway: a prefix's route (API_PREFIX=api), an auth scheme, a cookie's name every visitor sees
	case reNoSecret.MatchString(key):
		return plain(key, repo)
	case reSecretName.MatchString(key) && !reURLName.MatchString(key): // NEXTAUTH_URL and DATABASE_DSN are addresses, made below
		return "{{hex " + name + "}}"
	case reIdent.MatchString(key) && len(example) >= 4 && strings.Trim(example, "0123456789") == "":
		return plain(key, repo) // GITHUB_APP_ID=123456 names an account; WORKER_ID=1 does not
	case opens(key, example):
		return plain(key, repo) // ADMIN_PIN=4821 is a secret, though a number
	case reSafe.MatchString(example) || reDBFile.MatchString(example) || reListen.MatchString(example) || reRoute.MatchString(key) && reRoutePath.MatchString(example) ||
		strings.HasSuffix(key, "VERSION") && reSemver.MatchString(example):
		return example // API_V1_STR=/api/v1; a directory such as API_HOME=/home/acme may name a host's layout
	case reTitle.MatchString(key) && reTitleText.MatchString(example):
		return example // the title the app's own API docs show anyone
	}
	scheme, jdbc := "", strings.HasPrefix(example, "jdbc:")
	if m := reScheme.FindStringSubmatch(strings.TrimPrefix(example, "jdbc:")); m != nil {
		scheme = m[1]
	} else if example == "" && reDBURL.MatchString(key) {
		scheme = "postgresql"
	}
	host, ok := hosts[scheme]
	if !ok {
		return plain(key, repo)
	}
	db := "/" + repo
	if strings.HasPrefix(scheme, "redis") {
		db = "/0"
	}
	if jdbc { // a JDBC URL takes its user and password in settings of their own
		return "jdbc:" + scheme + "://" + host + db
	}
	return scheme + "://" + repo + ":{{hex " + name + "}}@" + host + db
}

// opens tells a number that may open something or name someone: any under
// a name such as ADMIN_PIN, and one of four digits or more unless its name
// says it is a port, a size, a span or the like.
func opens(key, example string) bool {
	return reDigits.MatchString(example) && (reCode.MatchString(key) || len(example) >= 4 && !reNumber.MatchString(key))
}

// plain is the value a deployed app's plain setting has where scan saw no
// example: an empty DB_HOST in a leaked file would be a tell. Its name says
// what it is; one it does not place stays empty.
func plain(name, repo string) string {
	words := strings.Split(strings.ToUpper(name), "_")
	if n := len(words); n > 2 && words[n-2] == "HOST" && words[n-1] == "NAME" { // DB_HOST_NAME
		words = words[:n-1]
	}
	last := words[len(words)-1]
	host, port, db, only := "", "", false, true // only: every word before the last names the service
	for _, w := range words[:len(words)-1] {
		named := false
		for _, k := range kinds {
			if strings.Contains(k.words, "|"+w+"|") {
				named = true
				if host == "" {
					host, port, db = k.host, k.port, k.host != "smtp" // a mail account is a person's
				}
			}
		}
		only = only && named
	}
	aws := slices.Contains(words, "AWS") || slices.Contains(words, "S3")
	switch {
	case len(words) == 2 && last == "NAME" && (words[0] == "APP" || words[0] == "PROJECT"):
		return repo
	case aws && (last == "REGION" || last == "NAME" && words[len(words)-2] == "REGION"): // AWS_S3_REGION_NAME, beside its fake keys
		return "us-east-1"
	case aws && last == "VERSION" && slices.Contains(words, "SIGNATURE"):
		return "s3v4"
	case (last == "ALGO" || last == "ALGORITHM") && (len(words) == 1 || slices.Contains(words, "JWT")): // beside a fake JWT secret, a shared-key one
		return "HS256"
	case len(words) == 3 && words[1] == "APP" && last == "ID" && words[0] == "PUSHER": // beside its key and secret
		return strconv.FormatUint(1000000+number(name+repo)%9000000, 10)
	case len(words) == 3 && words[1] == "APP" && last == "ID" && (words[0] == "FACEBOOK" || words[0] == "FB"):
		return strconv.FormatUint(100000000000000+number(name+repo)%900000000000000, 10)
	case db && only && (last == "USER" || last == "USERNAME" || last == "NAME" || last == "DATABASE"): // DB_NAME, MONGO_DB_USER, MYSQL_DATABASE; not DB_DRIVER_NAME
		return repo
	case words[0] == "ENABLE" || last == "ENABLED" || last == "DISABLED":
		return "false"
	case last == "SECURE" || last == "SECURED" || last == "HTTPONLY" || last == "ONLY" && slices.Contains(words, "HTTP") || last == "COOKIE" && slices.Contains(words, "SECURE"):
		return "true" // a production cookie's flags
	case last == "SAMESITE" || last == "SITE" && slices.Contains(words, "SAME"):
		return "Lax"
	case last == "PREFIX" && slices.Contains(words, "HEADER"): // JWT_AUTH_HEADER_PREFIX
		return "Bearer"
	case last == "COOKIE" || last == "NAME" && slices.Contains(words, "COOKIE"): // SESSION_COOKIE, CSRF_COOKIE_NAME: shop_session, shop_csrf
		before := strings.ToLower(strings.Join(words[:slices.Index(words, "COOKIE")], "_"))
		return strings.ReplaceAll(repo, "-", "_") + "_" + cmp.Or(before, "session")
	case last == "STARTTLS" || last == "SSL":
		return "true"
	case last == "PORT":
		return port
	case len(words) == 1 && last == "ADDR" || (last == "ADDR" || last == "ADDRESS") && len(words) == 2 && slices.Contains([]string{"BIND", "LISTEN", "SERVER", "HTTP"}, words[0]):
		return ":8080" // the address a Go server listens on
	case (last == "HOST" || last == "HOSTNAME") && host == "" && slices.Contains([]string{"BIND", "LISTEN", "SERVER", "HTTP"}, words[0]):
		return "0.0.0.0" // the address the app listens on
	case (last == "HOST" || last == "HOSTNAME") && host == "" && len(words) > 1: // MAILHOG_HOST: a container named for what it runs
		return strings.ToLower(words[0])
	case last == "HOST" || last == "HOSTNAME" || last == "SERVER" && len(words) > 1: // MAIL_SERVER, as Flask-Mail names its host
		return host
	}
	return ""
}

// mailbox is the local part of a made-up address for a mail setting.
func mailbox(name string) string {
	switch n := strings.ToUpper(name); {
	case strings.Contains(n, "ADMIN") || strings.Contains(n, "SUPERUSER"):
		return "admin"
	case strings.Contains(n, "SUPPORT"):
		return "support"
	}
	return "noreply"
}

// connString is a .NET connection string in the form of the app's example:
// Npgsql's, MySQL's, a host and port, or by default SQL Server's.
func connString(name, example, repo string) string {
	ex, pw := strings.ToLower(example), "{{hex "+name+"}}"
	switch {
	case strings.Contains(ex, "host=") || strings.Contains(ex, "port=5432"):
		return "Host=db;Port=5432;Database=" + repo + ";Username=" + repo + ";Password=" + pw
	case strings.Contains(ex, "port=3306"):
		return "Server=db;Port=3306;Database=" + repo + ";Uid=" + repo + ";Pwd=" + pw
	case reHostPort.MatchString(ex):
		addr := ""
		for _, a := range hosts {
			if strings.HasSuffix(a, ":"+reHostPort.FindStringSubmatch(ex)[1]) {
				addr = a
			}
		}
		if addr != "" && strings.Contains(ex, "password=") {
			addr += ",password=" + pw
		}
		return addr
	}
	return "Server=db,1433;Database=" + repo + ";User Id=" + repo + ";Password=" + pw + ";TrustServerCertificate=True"
}

// upperSnake is a setting's name as the rules read it, in capitals with
// an underscore between words: .NET's JWT__TokenValidityInMinutes is
// JWT_TOKEN_VALIDITY_IN_MINUTES, so its last word says it is a duration.
func upperSnake(name string) string {
	if !strings.ContainsFunc(name, unicode.IsLower) {
		return name
	}
	w := reCamel.ReplaceAllString(reAcronym.ReplaceAllString(name, "${1}_$2"), "${1}_$2")
	for strings.Contains(w, "__") {
		w = strings.ReplaceAll(w, "__", "_")
	}
	return strings.ToUpper(w)
}

// sentryDSN is a Sentry DSN whose 32-character public key is the canary,
// under an organisation and project numbered from the project's name.
func sentryDSN(name, repo string) string {
	n := number(repo)
	return fmt.Sprintf("https://{{hex %s}}@o%d.ingest.sentry.io/%d", name, 100000+n%900000, 1000000+n/900000%9000000)
}

// off turns a debug switch off in the example's own words and case: True
// becomes False, yes no, ON OFF.
func off(s string) string {
	for on, o := range map[string]string{"true": "false", "yes": "no", "on": "off"} {
		switch {
		case !strings.EqualFold(s, on):
		case s == strings.ToUpper(s):
			return strings.ToUpper(o)
		case s[:1] == strings.ToUpper(s[:1]):
			return strings.ToUpper(o[:1]) + o[1:]
		default:
			return o
		}
	}
	return s
}

// product works out a duration a Python default gives as one, 60 * 24 * 8;
// one too long for any duration is left out.
func product(s string) string {
	p := uint64(1)
	for _, f := range strings.Split(s, "*") {
		n, _ := strconv.ParseUint(strings.TrimSpace(f), 10, 64)
		if n != 0 && p > (1<<32)/n {
			return ""
		}
		p *= n
	}
	return strconv.FormatUint(p, 10)
}

// number is the same for a project each time, and differs between projects.
func number(repo string) uint64 {
	h := fnv.New64a()
	h.Write([]byte(repo))
	return h.Sum64()
}
