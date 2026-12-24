package scan

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strings"
)

// kind is what a setting holds. classify decides it from the setting's name,
// the default the source gives and how the code compares it, and render has
// one way to write each. Only secret, password, connection URLs and provider
// keys ever hold a fake secret.
type kind int

const (
	unknown     kind = iota // nothing safe to say: the line is left out
	byProfile               // the profile's own value, or the operator's
	publicValue             // in the app's JavaScript bundle, where a client can compare it
	keyFile                 // a PEM key or a credentials file, which hold no fake secret
	environment             // APP_ENV
	allHosts                // ALLOWED_HOSTS
	debugSwitch             // off in a live app
	provider                // a service's own form of key
	endpoint                // where a service's SDK sends that key: a path of the site's own
	connection              // a .NET connection string
	quantity                // a duration, a size, a count
	boolean                 // true, false, yes, off
	flagOrLabel             // no secret, whatever word its name holds: ENABLE_AUTH, a cookie's name, a prefix
	password                // of a database, a mail account, an admin
	secret                  // the app's own keys and tokens
	word                    // a common word, a port, a route: public as it is
	address                 // a connection URL
	plainValue              // a host, a port, a user: what its name says
)

// maker makes the values of one plan's settings.
type maker struct {
	repo             string
	defaults         map[string]string
	pinned           map[string]bool   // names the traps' own bodies hold as {{hex NAME}}
	secret, password string            // the placeholder kinds drawn for this plan, hex where empty
	forms            map[string]string // the kind a secret has where the app says its form
	seed             uint64            // draws the names of buckets and accounts
	engine           string            // the scheme of the app's database where no example says it
	llm, store       string            // the URLs of the LLM gateway and the object store on the site's own host, "" for none
}

// value is what a setting holds in the trap files, "" where scan can give
// nothing that is both safe and believable. It fails closed: an example value
// is served only when it is a number under a name that holds one, a switch,
// localhost or a common word, never a name of something real such as a host,
// a bucket or an account.
func (m maker) value(name, example string) string {
	return m.render(m.classify(name, example), name, example)
}

// holdsSecret tells whether settings of a kind hold a fake secret.
func (k kind) holdsSecret() bool {
	return k == provider || k == password || k == secret || k == connection || k == address
}

var (
	// Build tools write these into the JavaScript a browser loads, so a fake
	// value there can be compared with the real one without a request.
	rePublicName = regexp.MustCompile(`(?i)^(NEXT_PUBLIC|NUXT_PUBLIC|EXPO_PUBLIC|PUBLIC|VITE|REACT_APP|VUE_APP|GATSBY|MIX|STORYBOOK)_|` +
		`(^|_)(PUBLISHABLE|PUBLIC|SITE)_?(API_)?(KEY|TOKEN)$|^STRIPE_KEY$|(^|_)PUSHER_APP_KEY$`)
	// A private key is a PEM block, which has no room for a fake secret that
	// can be found again. A credentials file is named by its path.
	reKeyFile = regexp.MustCompile(`(?i)(PRIVATE_?KEY|(^|_)(SSH|TLS|SSL|CERT|CERTIFICATE)_KEY|_PEM)(_BASE64|_B64|_PEM)?$|CREDENTIALS?(_JSON|_BASE64)?$`)
	// What opens such a key: alone it is a tell, and so beside a key that asks for none.
	reKeyPass = regexp.MustCompile(`(?i)PRIVATE(_?KEY)?_?(PASSWORD|PASSPHRASE|PASS|PWD)$|(SSH|TLS|SSL|CERT)_KEY_(PASSWORD|PASSPHRASE|PASS|PWD)$`)
	// The words a secret's name ends in, and what may follow them.
	rePasswordName = regexp.MustCompile(`(?i)(PASSWORD|PASSWD|PASSPHRASE|PASS|PWD|_PW|(^|_)(REDIS|RABBITMQ|VALKEY)_AUTH)$`)
	reSecretName   = regexp.MustCompile(`(?i)(SECRET|TOKEN|API_?KEY|PEPPER|KEY_BASE)$`)
	reKeyName      = regexp.MustCompile(`(?i)(KEY|SALT)$`) // a cache's or a table's key is one too, so the default is asked
	reAfterSecret  = regexp.MustCompile(`(?i)(_?\d+|_(V\d+|PROD|PRODUCTION|LIVE|OLD|PREVIOUS|NEW|CURRENT|PRIMARY|SECONDARY))$`)
	reNotSecret    = regexp.MustCompile(`(?i)(BYPASS|COMPASS|MONKEY|TURNKEY|DONKEY|HOTKEY)$|` +
		`(^|_)(UID|ID|NAME|FIRST_NAME|LAST_NAME|NICKNAME|EMAIL|PHONE|IMAGE|LOCATION|FIELD|ATTRIBUTE|FOREIGN|PARTITION|SORT|ROUTING|CACHE|GROUP|INDEX)_KEY$`)
	// What no secret is: a period with its unit, a class, a dotted name.
	rePeriod   = regexp.MustCompile(`(?i)^\d+\s*(ms|s|m|h|d|w|secs?|seconds?|mins?|minutes?|hours?|days?|weeks?|months?)$`)
	reClassRef = regexp.MustCompile(`\\\w|::[A-Za-z_]`) // not ::1
	reDotted   = regexp.MustCompile(`^[A-Za-z_]\w*(\.[A-Za-z_]\w*)+$`)
	reOneWord  = regexp.MustCompile(`^[a-z]+([_-][a-z]+)*$`)
	reFiller   = regexp.MustCompile(`(?i)change|secret|your|xxx|todo|replace|insert|my[_-]|example|dummy|test|default`) // changeme, your-key: a stand-in for a secret

	reMailAuth = regexp.MustCompile(`(?i)(^|_)(SMTP|E?MAIL)_AUTH(_METHOD|_TYPE|ENTICATION)?$`)
	reLoginURL = regexp.MustCompile(`(?i)(^|_)(E?MAIL|MAILER|SMTP)(_SERVER)?_(URL|URI|DSN)$`)
	reBackend  = regexp.MustCompile(`^django\.db\.backends\.(postgresql|mysql|sqlite3)$`)
)

// classify decides what a setting holds. What says a setting is no secret is
// asked before what says it is one: hex in AUTH_GUARD or RESET_LOCK_TIME is
// what a reader who knows the framework sees first.
func (m maker) classify(name, example string) kind {
	key := upperSnake(name)
	switch {
	case m.defaults[name] != "": // it knows the stack's production values and key shapes
		return byProfile
	case m.pinned[name]:
		return secret
	case m.endpoint(key) != "":
		return endpoint
	case rePublicName.MatchString(key) && !reOwnURL.MatchString(key):
		return publicValue
	case reEnvName.MatchString(key):
		return environment
	case reAllHosts.MatchString(key):
		return allHosts
	case strings.HasSuffix(key, "DEBUG") && example == "1", // FLASK_DEBUG=1; not DEBUG_LEVEL
		strings.Contains(key, "DEBUG") && reSwitch.MatchString(example):
		return debugSwitch
	case strings.HasPrefix(name, "ConnectionStrings__") && !strings.Contains(example, "://"): // a URL is made below
		return connection
	case reCount.MatchString(key):
		return quantity
	case rePeriod.MatchString(example), reClassRef.MatchString(example):
		return word
	case m.provided(name, key) != "":
		return provider
	case m.made(name, key) != "":
		return plainValue
	case reSwitch.MatchString(example): // ENABLE_AUTH=true, or compared with 'true'
		return boolean
	case reKeyFile.MatchString(key), reKeyPass.MatchString(key):
		return keyFile
	case reNoSecret.MatchString(key):
		return flagOrLabel
	case holds(key, example):
		if rePasswordName.MatchString(reAfterSecret.ReplaceAllString(key, "")) {
			return password
		}
		return secret
	case reMailAuth.MatchString(key):
		return plainValue
	case reIdent.MatchString(key) && len(example) >= 4 && reDigits.MatchString(example), // GITHUB_APP_ID=123456 names an account; WORKER_ID=1 does not
		opens(key, example): // ADMIN_PIN=4821 is a secret, though a number
		return plainValue
	case reSafe.MatchString(example), reBackend.MatchString(example), reDBFile.MatchString(example), reListen.MatchString(example),
		reRoute.MatchString(key) && reRoutePath.MatchString(example), // API_V1_STR=/api/v1; a directory such as API_HOME=/home/acme may name a host's layout
		strings.HasSuffix(key, "VERSION") && reSemver.MatchString(example),
		reTitle.MatchString(key) && reTitleText.MatchString(example): // the title the app's own API docs show anyone
		return word
	case m.url(name, key, example) != "":
		return address
	case plain(key, m.repo) != "":
		return plainValue
	}
	return unknown
}

// holds tells whether a name says its setting holds a secret: by the word it
// ends in, so AUTH_GUARD, OAUTH_CLIENT and SECRET_HEADER do not. An example
// is no proof against a name such as DB_PASSWORD, whose stand-in may be any
// word or number, but CAS_UID_KEY=user is an attribute's name.
func holds(key, example string) bool {
	k := reAfterSecret.ReplaceAllString(key, "")
	switch {
	case reNotSecret.MatchString(k):
		return false
	case rePasswordName.MatchString(k), reSecretName.MatchString(k):
		return true
	case !reKeyName.MatchString(k):
		return false
	}
	return example == "" || reFiller.MatchString(example) ||
		!reDigits.MatchString(example) && !reOneWord.MatchString(example) && !reDotted.MatchString(example)
}

// render writes a value of each kind.
func (m maker) render(k kind, name, example string) string {
	key := upperSnake(name)
	switch k {
	case byProfile:
		return m.defaults[name]
	case environment: // SENTRY_ENVIRONMENT=local is the development default it was read with
		if reLive.MatchString(example) {
			return example
		}
		return "production"
	case allHosts: // the live app answers; * names no real host
		return "*"
	case debugSwitch:
		if example == "1" {
			return "0"
		}
		return off(example)
	case provider:
		return m.provided(name, key)
	case endpoint:
		return m.endpoint(key)
	case connection:
		return connString(example, m.repo, m.fake(password, name))
	case quantity:
		switch {
		case reSafe.MatchString(example) || reSpan.MatchString(example):
			return example
		case reProduct.MatchString(example): // Python's 60 * 24 * 8
			return product(example)
		}
	case boolean:
		return example
	case flagOrLabel:
		if !opens(key, example) && (reSafe.MatchString(example) || strings.HasSuffix(key, "_PREFIX") && (reRoutePath.MatchString(example) || reRoutePath.MatchString("/"+example)) ||
			reAuthScheme.MatchString(example) || strings.Contains(key, "COOKIE") && reCookieName.MatchString(example)) {
			return example // only what is public anyway: a prefix's route (API_PREFIX=api), an auth scheme, a cookie's name every visitor sees
		}
		return plain(key, m.repo)
	case password, secret:
		return m.fake(k, name)
	case word:
		if reClassRef.MatchString(example) || !reSafe.MatchString(example) && rePeriod.MatchString(example) {
			return ""
		}
		return example
	case address:
		return m.url(name, key, example)
	case plainValue:
		return cmp.Or(m.made(name, key), plain(key, m.repo))
	}
	return ""
}

// fake is the placeholder of a secret or a password, in the kind drawn for
// this plan. The export's lock and the traps' own bodies ask for {{hex NAME}}.
func (m maker) fake(k kind, name string) string {
	shape := cmp.Or(m.forms[name], m.secret)
	if k == password {
		shape = m.password
	}
	if m.pinned[name] {
		shape = ""
	}
	return "{{" + cmp.Or(shape, "hex") + " " + name + "}}"
}

// secretKinds and passwordKinds are what a plan's own are drawn from. A
// password is also written into connection URLs, so it holds letters and
// digits alone.
var (
	secretKinds   = []string{"hex", "hex64", "hex64", "alnum32", "alnum40", "alnum48", "urlsafe43", "urlsafe43"}
	passwordKinds = []string{"hex", "alnum20", "alnum24", "alnum24", "alnum32"}
)

// services are the keys that open with a prefix or are of one length; any
// other value would be a tell. A name ends in the word that says it is a key,
// so STRIPE_WEBHOOK_TOLERANCE is none.
var services = []struct {
	name  *regexp.Regexp
	value string
}{
	{regexp.MustCompile(`(?i)STRIPE.*WEBHOOK(.*_?(SECRET|KEY|TOKEN))?$`), "whsec_{{alnum32 %s}}"},
	{regexp.MustCompile(`(?i)(RESEND|SVIX)_(WEBHOOKS?_)?(SIGNING_)?SECRET$`), "whsec_{{alnum32 %s}}"},            // Svix signs Resend's: 24 bytes of base64
	{regexp.MustCompile(`(?i)STRIPE.*(SECRET|SECRET_KEY|PRIVATE_KEY|API_KEY|TOKEN)$`), "sk_live_{{alnum24 %s}}"}, // stripe.api_key is the secret key
	{regexp.MustCompile(`(?i)AZURE_?OPEN_?AI.*KEY$`), "{{hex %s}}"},
	{regexp.MustCompile(`(?i)OPEN_?AI(_API)?_?(KEY|TOKEN|SECRET|SECRET_KEY)$`), "{{openai %s}}"},
	{regexp.MustCompile(`(?i)(ANTHROPIC|CLAUDE)(_API)?_?(KEY|TOKEN|SECRET)$`), "{{anthropic %s}}"},
	{regexp.MustCompile(`(?i)LITELLM(_\w+)?_(KEY|TOKEN)$`), "sk-{{hex %s}}"},
	{regexp.MustCompile(`(?i)OPEN_?ROUTER(_API)?_?(KEY|TOKEN)$`), "{{openrouter %s}}"},
	{regexp.MustCompile(`(?i)(^|_)GROQ(_API)?_?(KEY|TOKEN)$`), "{{groq %s}}"},
	{regexp.MustCompile(`(?i)(^|_)(HF|HUGGING_?FACE(_?HUB)?)(_(API|ACCESS|HUB|READ|WRITE))?_(TOKEN|KEY)$`), "{{huggingface %s}}"},
	{regexp.MustCompile(`(?i)(^|_)(GEMINI|FIREBASE|YOUTUBE|GOOGLE(_(GENERATIVE_AI|GENAI|GEMINI|AI|MAPS?|PLACES|CLOUD|WEB))?)(_WEB)?_API_KEY$`), "{{google_api %s}}"},
	{regexp.MustCompile(`(?i)(^|_)GITLAB_((API|ACCESS|AUTH|PRIVATE|PERSONAL|PERSONAL_ACCESS)_)?(TOKEN|PAT)$`), "{{gitlab %s}}"},
	{regexp.MustCompile(`(?i)(^|_)(TELEGRAM|TG)(_BOT)?(_API)?_(TOKEN|KEY)$`), "{{telegram %s}}"},
	{regexp.MustCompile(`(?i)(^|_)(GITHUB|GH)_((API|ACCESS|AUTH|PERSONAL|PERSONAL_ACCESS)_)?(TOKEN|PAT)$`), "{{github %s}}"},
	{regexp.MustCompile(`(?i)(^|_)(NPM|NODE_AUTH)_(AUTH_)?TOKEN$`), "{{npm %s}}"},
	{regexp.MustCompile(`(?i)SLACK_((BOT|API|ACCESS|OAUTH|USER_OAUTH|BOT_USER_OAUTH)_)*TOKEN$`), "{{slack %s}}"}, // an app token is another shape
	{regexp.MustCompile(`(?i)SLACK_SIGNING_SECRET$`), "{{hex %s}}"},
	{regexp.MustCompile(`(?i)SEND_?GRID(_API)?_(KEY|TOKEN|PASSWORD)$`), "{{sendgrid %s}}"}, // its SMTP password is the key
	{regexp.MustCompile(`(?i)RESEND(_API)?_(KEY|TOKEN)$`), "{{resend %s}}"},
	{regexp.MustCompile(`(?i)TURNSTILE_(SECRET|SECRET_KEY|PRIVATE_KEY)$`), "{{turnstile %s}}"},
	{regexp.MustCompile(`(?i)(^|_)AXIOM(_API|_INGEST)?_(TOKEN|KEY)$`), "xaat-{{uuid %s}}"},
	{regexp.MustCompile(`(?i)(^|_)TRIGGER(_DEV)?_(SECRET|API|SECRET_API)_KEY$`), "tr_prod_{{alnum24 %s}}"},
	{regexp.MustCompile(`(?i)(^|_)(VONAGE|NEXMO)(_API)?_SECRET$`), "{{alnum24 %s}}"}, // 8 to 25 characters
	{regexp.MustCompile(`(?i)(^|_)AZURE_(STORAGE_|BLOB_)*((ACCOUNT|ACCESS)_)+KEY$|(^|_)AZURE_(STORAGE|BLOB)_KEY$`), "{{azure_storage %s}}"},
	{regexp.MustCompile(`^ACTIVE_RECORD_ENCRYPTION_(PRIMARY_KEY|DETERMINISTIC_KEY|KEY_DERIVATION_SALT)$`), "{{alnum32 %s}}"}, // as rails db:encryption:init makes them
	{regexp.MustCompile(`(?i)(^|_)(ENTRA|AZURE|AZURE_AD|MICROSOFT|MS_GRAPH|MSAL|OUTLOOK)_(APP_)?CLIENT_ID$`), "{{uuid %s}}"},
	{regexp.MustCompile(`(?i)TWILIO_(ACCOUNT_)?SID$`), "AC{{hex %s}}"},
	{regexp.MustCompile(`(?i)TWILIO_API_(KEY|SID|KEY_SID)$`), "SK{{hex %s}}"},
	{regexp.MustCompile(`(?i)TWILIO_(AUTH_)?TOKEN$`), "{{hex %s}}"},
	{regexp.MustCompile(`(?i)POSTMARK(_SERVER)?(_API)?_(KEY|TOKEN)$`), "{{uuid %s}}"},
	{regexp.MustCompile(`(?i)MAILGUN(_API|_PRIVATE)?_KEY$`), "key-{{hex %s}}"},
	{regexp.MustCompile(`(?i)(^|_)VAPID_PRIVATE_KEY$`), "{{urlsafe43 %s}}"}, // 32 bytes, no PEM
	{regexp.MustCompile(`^RAILS_MASTER_KEY$`), "{{hex %s}}"},                // 32 hex characters in every app
	{regexp.MustCompile(`ACCESS_KEY_ID$|^(AWS|SES|S3)_(ACCESS_)?KEY$`), "{{aws %s}}"},
	{regexp.MustCompile(`SECRET_ACCESS_KEY$|^(AWS|SES|S3)_SECRET(_KEY)?$`), "{{aws_secret %s}}"}, // Laravel's AWS_KEY and SES_SECRET
	{regexp.MustCompile(`(^|_)(GOOGLE|GCP|GCLOUD|FIREBASE)_(\w+_)?CLIENT_SECRET$`), "{{google_secret %s}}"},
}

// providerValue is a service's own form of key or id, "" where the name is
// none scan knows.
func providerValue(name, key, repo string) string {
	for _, s := range services {
		if s.name.MatchString(key) {
			return fmt.Sprintf(s.value, name)
		}
	}
	google := reGoogle.MatchString(key)
	switch {
	case strings.Contains(key, "SENTRY") && strings.HasSuffix(key, "DSN"):
		return sentryDSN(name, repo)
	case google && strings.HasSuffix(key, "CLIENT_ID"):
		return fmt.Sprintf("%d-{{hex %s}}.apps.googleusercontent.com", 100000000000+number(repo)%900000000000, name)
	case google && reProject.MatchString(key): // a name, though OAUTH2 says AUTH
		id := strings.Trim(reNotID.ReplaceAllString(strings.ToLower(repo), "-"), "-")
		if id == "" || id[0] < 'a' {
			id = "app-" + id
		}
		return fmt.Sprintf("%s-%d", strings.TrimRight(id[:min(len(id), 23)], "-"), 100000+(number(repo)>>32)%900000) // not Sentry's organisation number
	}
	return ""
}

// hosts are the services a connection URL may name, each with the address a
// container setup would give it. Only the scheme is taken from an example.
var hosts = map[string]string{
	"postgres": "db:5432", "postgresql": "db:5432", "postgis": "db:5432", "psql": "db:5432", "pgsql": "db:5432",
	"mysql": "db:3306", "mariadb": "db:3306", "mysql2": "db:3306", "trilogy": "db:3306", // Rails names its MySQL adapters
	"sqlserver": "db:1433", "mssql": "db:1433", "cockroachdb": "db:26257",
	"mongodb": "mongo:27017", "redis": "redis:6379", "rediss": "redis:6379", "valkey": "redis:6379",
	"amqp": "rabbitmq:5672", "amqps": "rabbitmq:5671", "clickhouse": "clickhouse:9000", "nats": "nats:4222",
	"smtp": "smtp:587", "smtps": "smtp:465", "submission": "smtp:587",
}

// url is a connection URL with made-up credentials and host, in the
// example's scheme, or the one the name says. A driver after a plus sign, as
// in postgresql+asyncpg, stays in the scheme.
func (m maker) url(name, key, example string) string {
	if reSQLite.MatchString(example) {
		return example
	}
	rest, jdbc := strings.CutPrefix(example, "jdbc:")
	scheme := ""
	if x := reScheme.FindStringSubmatch(rest); x != nil {
		scheme = plainEngine(x[1])
	} else if example == "" {
		scheme = m.schemeOf(key)
	}
	base, driver, _ := strings.Cut(scheme, "+")
	host, ok := hosts[base]
	if !ok {
		return ""
	}
	user, pw, db := m.repo, m.fake(password, name), "/"+m.repo
	switch {
	case jdbc && base == "sqlserver":
		return "jdbc:sqlserver://" + host + ";databaseName=" + m.repo
	case jdbc: // a JDBC URL takes its user and password in settings of their own
		return "jdbc:" + scheme + "://" + host + db
	case base == "sqlserver" && strings.Contains(example, ";"): // as Prisma writes it
		return "sqlserver://" + host + ";database=" + m.repo + ";user=" + user + ";password=" + pw + ";encrypt=true"
	case base == "sqlserver":
		db = "?database=" + m.repo
	case strings.HasPrefix(base, "redis") || base == "valkey":
		user, db = "", "/0" // a Redis password has no user
	case strings.HasPrefix(host, "smtp:"), base == "nats":
		db = ""
	case driver == "srv": // found through DNS, so a name of three parts and no port
		host = "mongo." + m.repo + ".internal"
	}
	return scheme + "://" + user + ":" + pw + "@" + host + db
}

// reSQLite is a SQLite file in the app's folder, as a URL.
var reSQLite = regexp.MustCompile(`^sqlite(?:\+\w+)?:///(?:\./)?[\w-]+\.(?:db|sqlite3?)$`)

// schemeOf is what a URL's name says of its service: RABBITMQ_URL, DB_URL.
func (m maker) schemeOf(key string) string {
	if reLoginURL.MatchString(key) {
		return "smtp"
	}
	if !reURLName.MatchString(key) {
		return ""
	}
	words := strings.Split(key, "_")
	for _, s := range []struct{ word, scheme string }{{"MONGO", "mongodb"}, {"MONGODB", "mongodb"}, {"REDIS", "redis"}, {"RABBITMQ", "amqp"}, {"AMQP", "amqp"},
		{"MYSQL", "mysql"}, {"POSTGRES", "postgresql"}, {"POSTGRESQL", "postgresql"}} {
		if len(words) == 2 && words[0] == s.word {
			return s.scheme
		}
	}
	if reDBURL.MatchString(key) {
		return cmp.Or(m.engine, "postgresql")
	}
	return ""
}

// service is the host of the service a setting belongs to by one of its
// words, or "".
func service(key string) string {
	for _, w := range strings.Split(key, "_") {
		for _, k := range kinds {
			if strings.Contains(k.words, "|"+w+"|") {
				return k.host
			}
		}
	}
	return ""
}

// reListens is the address the app itself listens on.
var reListens = regexp.MustCompile(`^((BIND|LISTEN|SERVER|HTTP)_)?(ADDR|ADDRESS|HOST|PORT)$`)

// connects tells a setting without which the app reaches no service or is
// not reached: a host, a port, a user or a URL of one of kinds, the address
// it listens on, its own domain, a cloud's region.
func connects(name string) bool {
	key := upperSnake(name)
	words := strings.Split(key, "_")
	switch last := words[len(words)-1]; last {
	case "HOST", "HOSTNAME", "SERVER", "PORT", "USER", "USERNAME", "LOGIN", "NAME", "DATABASE", "URL", "URI", "DSN", "CONNECTION", "PROVIDER", "ENGINE":
		if service(key) != "" || strings.HasPrefix(key, "SPRING_DATASOURCE_") {
			return true
		}
	case "REGION":
		return slices.Contains(words, "AWS") || slices.Contains(words, "S3")
	}
	return reListens.MatchString(key) || reEnvName.MatchString(key) || OwnAddress(name) || strings.HasPrefix(name, "ConnectionStrings__")
}
