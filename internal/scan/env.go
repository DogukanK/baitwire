package scan

import (
	"cmp"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"hash/fnv"
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode"

	"github.com/DogukanK/baitwire/internal/guard"
)

var (
	reScheme = regexp.MustCompile(`^([a-z][a-z0-9+.-]*)://`)
	reSafe   = regexp.MustCompile(`(?i)^(\d{1,6}(?:ms|[smhdw])?|0\.\d{1,4}|true|false|yes|no|on|off|localhost|127\.0\.0\.1|0\.0\.0\.0|` +
		`production|development|staging|test|debug|info|warn|warning|error|json|text|utf-?8|utc|` +
		`file|sync|log|array|database|redis|memcached|smtp|sendmail|ses|mailgun|postmark|mysql|pgsql|postgres|postgresql|sqlite|mariadb|mongodb|` + // a framework's drivers, the same in every deployment
		`local|s3|public|cookie|stack|single|daily|stderr|syslog|errorlog|null|none|lax|strict|` +
		`web|users|plain|login|cram_md5|tls|ssl|starttls|bcrypt|argon2(?:i|id)?|sqlserver|sqlsrv|` + // a guard, a mail login's method, a hash
		`[a-z]{2}(-gov)?-(north|south|east|west|central)(east|west)?-\d|(HS|RS|ES|PS)(256|384|512)|EdDSA|s3v4)$`) // an AWS region, a JWT algorithm: public names
	reSemver    = regexp.MustCompile(`^v?\d{1,4}\.\d{1,4}\.\d{1,4}$`) // a version, served only under a name that says so: 12.34.56 may be a door's code
	reSwitch    = regexp.MustCompile(`(?i)^(true|false|yes|no|on|off)$`)
	reTitle     = regexp.MustCompile(`(?i)^((APP|API|PROJECT|DOCS|OPENAPI|SWAGGER|SERVICE)_)?TITLE$`)    // the API docs' title, not a report's or a mail's
	reTitleText = regexp.MustCompile(`^[A-Za-z][A-Za-z'&-]*(?: (?:[A-Za-z][A-Za-z'&-]*|\d{1,4})){0,9}$`) // words: no host's dots, no token's mix of letters and digits
	reURLName   = regexp.MustCompile(`(?i)(_URL|_URI|DB_?DSN|DATABASE_?DSN)$`)
	reVersion   = regexp.MustCompile(`^v\d+$`)
	reRoute     = regexp.MustCompile(`(?i)(^|_)(API|DOCS|REDOC|OPENAPI|SWAGGER|ROUTE|PREFIX)(_|$|V\d)`)
	// a route that starts as routes do; any other path may be a directory
	reRoutePath = regexp.MustCompile(`^/(_?api|v\d{1,3}|docs|redoc|openapi|swagger|graphql|rest|rpc)(/(?:[A-Za-z][A-Za-z_-]{0,31}|v\d{1,3})){0,2}(\.(json|ya?ml))?$`) // no digits past a version: /api/hooks/a8f3e9 holds a token; /openapi.json; /_api, as Wiki.js has it
	reListen    = regexp.MustCompile(`^(?:0\.0\.0\.0|127\.0\.0\.1|localhost|\[::\])?:\d{1,5}$`)                                                                       // ADDR=:3000, a port and nothing of the host's
	reRatio     = regexp.MustCompile(`^0\.\d{1,4}$`)                                                                                                                  // a number in Python and YAML, as 0.2
	reSpan      = regexp.MustCompile(`^\d{1,10}$`)                                                                                                                    // a size or a span in a count's name, 10485760 bytes or 1209600 seconds, names no account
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
	reOwnURL     = regexp.MustCompile(`(?i)^((APP|SITE|PUBLIC|BASE|ROOT)_URL|NEXTAUTH_URL|.+_(BASE|SITE|PUBLIC|BACKEND)_URL)$`)
	reMailName   = regexp.MustCompile(`(?i)((^|_)EMAIL|_FROM_ADDRESS|(^|_)(E?MAIL|SMTP)_(FROM|SENDER)|(^|_)SUPERUSER)$`)                     // an address mail is sent from, or an admin signs in with; not EMAIL_HOST_USER
	reMailFrom   = regexp.MustCompile(`(?i)(^|_)E?MAILS?_(FROM|DEFAULT|SENDER)_NAME$`)                                                       // the name mail is sent under
	reOwnDomain  = regexp.MustCompile(`(?i)^((APP|SITE|BACKEND)_)?DOMAIN$|^(LOCAL|WEB)_DOMAIN$|(^|_)ALLOWED_(CLIENT_)?HOSTS$|^SERVER_NAME$`) // SERVER_NAME: Flask's own host
	reAllHosts   = regexp.MustCompile(`(?i)(^|_)ALLOWED_(CLIENT_)?HOSTS$`)
	reMailSender = regexp.MustCompile(`_FROM(_EMAIL|_ADDRESS)?$|_SENDER$`) // of reMailName's: what mail is sent from
	reLoopback   = regexp.MustCompile(`(?i)^(https?://)?(localhost|127\.0\.0\.1|0\.0\.0\.0|\[::1?\])(:\d+)?/?$`)
	reMadeDB     = regexp.MustCompile(`(?:[/@]|Host=|Server=)(db|mongo)[:,;]`) // a connection URL or string value() made, as postgresql://…@db:5432
	reDBHost     = regexp.MustCompile(`(?i)^(DATABASE|DB|MYSQL|MARIADB|POSTGRES|POSTGRESQL|PG)_?(HOST|HOSTNAME|SERVER)$|^(DATABASE|DB|SQLITE)_?(PATH|FILE)$`)
	// A SQLite file in the app's folder, as ./data/app.db: no host or person's name in it.
	reDBFile = regexp.MustCompile(`^\./(?:[\w-]+/)*[\w-]+\.(?:db|sqlite3?)$`)
)

var reHostPort = regexp.MustCompile(`^[\w.-]+:(\d+)(?:,|$)`) // localhost:6379, as StackExchange.Redis takes it

// kinds are the services a setting's name may name by one of its words,
// first match first: MONGO_DB_HOST is Mongo's, MAILHOG_HOST none of them.
var kinds = []struct{ words, host, port string }{
	{"|MONGO|MONGODB|", "mongo", "27017"}, {"|REDIS|VALKEY|CACHE|", "redis", "6379"}, {"|RABBIT|RABBITMQ|AMQP|", "rabbitmq", "5672"},
	{"|MYSQL|MARIADB|", "db", "3306"}, {"|POSTGRES|POSTGRESQL|PG|DB|DATABASE|DATASOURCE|", "db", "5432"}, {"|SMTP|MAIL|EMAIL|MAILER|", "smtp", "587"},
}

// What Inspect notes in Project.bare beside setting names, which hold no space.
const (
	notesJWT      = "uses jwt"            // a JWT library or the word is in the dependencies or the source
	notesSession  = "uses sessions"       // so is one that signs a session or a cookie
	notesRailsDB  = "database.yml's env"  // config/database.yml reads the password from ENV
	notesRailsKey = "credentials.yml.enc" // the app keeps credentials that the master key opens
)

var (
	// Names no deployed file holds: a test run's, a build's and a seed's, a
	// mail catcher's, and what a shell, a container or a platform sets itself.
	reNotDeployed = regexp.MustCompile(`(^|_)(E2E|TEST|TESTS|TESTING|PLAYWRIGHT|CYPRESS|VITEST|JEST|MAILHOG|MAILPIT|MAILTRAP|MAILCATCHER|DUMMY)(_|$)|^CI_|(^|_)SEED_|` +
		`^(KUBERNETES|XDG|LC|NPM_CONFIG|NPM_PACKAGE|NPM_LIFECYCLE|SYSTEMD)_|^(PATHEXT|SSH_AUTH_SOCK|SSH_AGENT_PID|SSH_CLIENT|SSH_CONNECTION|SSH_TTY|DISPLAY|EDITOR|VISUAL|PAGER|SHLVL|COLUMNS|LINES|` +
		`TMP|TEMP|UID|EUID|HOST_?NAME|COMPUTERNAME|USERNAME|USERDOMAIN|SYSTEMROOT|PROGRAMFILES|PROGRAMDATA|LOCALAPPDATA|NO_COLOR|FORCE_COLOR|COLORTERM|TERM_PROGRAM|` +
		`JAVA_HOME|GOPATH|GOROOT|VIRTUAL_ENV|PYTHONPATH|INVOCATION_ID|NOTIFY_SOCKET|LISTEN_FDS|LISTEN_PID|DYNO|VERCEL|VERCEL_(URL|ENV|REGION|GIT_\w+)|NETLIFY|GITHUB_(SHA|REF|REF_NAME|RUN_ID|REPOSITORY|ACTOR|EVENT_NAME))$`)
	reFakeOnly = regexp.MustCompile(`^\{\{\w+ \w+\}\}$`)
	rePinned   = regexp.MustCompile(`\{\{hex ((?:\[\[.*?\]\]|\w)+)\}\}`) // in a profile's body, before it is rendered
)

// leastLines and moreLines bound the length of the trap's settings: a person
// deploys an app with some of what its example lists, and the length is drawn
// per scan so that it names no tool.
const leastLines, moreLines = 42, 14

// fillEnv gives the app's settings, and those the profile adds, the values a
// leaked production file would have. One with no value that is both safe and
// believable is left out: a deployed file holds what someone set.
func (w *proposal) fillEnv() error {
	var err error
	w.chosen = map[string]bool{}
	for _, own := range []bool{false, true} { // the operator's last: a template may name what the stack's profile does
		for _, k := range slices.Sorted(maps.Keys(w.prof.EnvDefaults)) {
			v := w.prof.EnvDefaults[k]
			if _, given := w.prof.given[k]; given != own {
				continue
			}
			name, err := w.render(k)
			if err == nil {
				w.defaults[name], err = w.render(v)
			}
			if err != nil {
				return fmt.Errorf("profile %s, default %s: %w", w.p.Stack, k, err)
			}
			w.chosen[name] = own
		}
	}
	w.defaults[w.d.Export] = w.d.ExportURL
	if w.d.Forge != "" && w.defaults[w.d.GitToken] == "" { // a setting of that name holds the remote's token
		w.defaults[w.d.GitToken] = "{{" + w.d.GitKind + " " + w.d.GitToken + "}}"
	}
	on := func(path string) string { // a service on the site
		if path != "" {
			path = w.d.Site + path
		}
		return path
	}
	w.d.make = maker{llm: on(w.d.LLM), store: on(w.d.Store), repo: w.p.Repo, defaults: w.defaults, secret: w.d.Secret, password: w.d.Password, engine: w.engine(),
		forms: w.p.forms, seed: uint64(w.d.Place)<<30 | uint64(w.d.Spot)}
	if w.d.make.pinned, err = w.pinned(); err != nil {
		return err
	}
	if err = w.ownConfig(); err != nil {
		return err
	}
	vars, added, err := w.settings()
	if err != nil {
		return err
	}
	mine := map[string]bool{}
	for _, v := range vars {
		mine[v.Name] = true
	}
	vars = w.serviceSettings(vars, added)
	w.layout = maps.Clone(w.p.layout)
	for i, v := range vars { // a service's address goes with the key before it
		if at, ok := w.layout[vars[max(i-1, 0)].Name]; ok && !mine[v.Name] {
			at.first = false
			w.layout[v.Name] = at
		}
	}
	held, line := map[string]kind{}, map[string]int{}
	for _, v := range vars {
		if held[v.Name] == unknown {
			held[v.Name] = w.d.make.classify(v.Name, v.Example)
			value := w.d.make.render(held[v.Name], v.Name, v.Example)
			if i, again := line[v.Name]; !again {
				line[v.Name] = len(w.d.Env)
				w.d.Env = append(w.d.Env, setting{Name: v.Name, Value: value})
			} else if w.d.Env[i].Value == "" { // named again, by the operator
				w.d.Env[i].Value = value
			}
		}
		w.examples[v.Name] = cmp.Or(w.examples[v.Name], v.Example)
	}
	w.agree(held)
	domain, err := w.ownAddress()
	if err != nil {
		return err
	}
	w.fillAccounts(held, domain)
	if err := w.honour(held); err != nil {
		return err
	}
	must := func(name string) bool { return added[name] || w.p.required[name] }
	asSet := func(name string) bool { return must(name) || w.given(name) || w.d.make.pinned[name] } // pinned: a trap shows it too
	w.mailAPI(held, asSet)
	w.unpicked(held, asSet)
	w.d.Env = slices.DeleteFunc(w.d.Env, func(s setting) bool { return s.Value == "" })
	w.whole(held, must)
	w.trim(held, must)
	w.relay(domain)
	w.p.Thin = w.thinEnv(held, added)
	w.railsDatabase(held)
	w.lay()
	return nil
}

// settings are the names the trap files may hold: the app's own, less what no
// deployed file has, and then the profile's, which added names. A name only
// the code reads is taken where it holds a secret or reaches a service.
func (w *proposal) settings() (vars []Var, added map[string]bool, err error) {
	// The services the example file reaches, by a host or a URL, and those
	// whose host only the code names.
	listed, byHost, session := map[string]bool{}, map[string]bool{}, false
	account := map[string]bool{} // the names an account beside a password goes by
	families := map[string]bool{}
	for _, v := range w.p.Env {
		key := upperSnake(v.Name)
		if base := rePasswordName.ReplaceAllString(key, ""); base != key {
			for _, n := range []string{"", "_USER", "_USERNAME", "_LOGIN", "_EMAIL"} {
				account[strings.TrimSuffix(base, "_")+n] = true
			}
		}
		if first, _, more := strings.Cut(key, "_"); more && family(first) != "" {
			families[family(first)] = true
		}
		session = session || reSessionKey.MatchString(key)
		if host := service(key); host != "" && !reNotDeployed.MatchString(key) {
			_, code := w.p.bare[v.Name]
			listed[host] = listed[host] || !code && (reHostName.MatchString(key) || reURLName.MatchString(key))
			byHost[host] = byHost[host] || reHostName.MatchString(key)
		}
	}
	partners := w.partners()
	conn := "" // one app's connection strings share the form of the one it gives an example of
	for _, v := range w.p.Env {
		if strings.HasPrefix(v.Name, "ConnectionStrings__") && conn == "" && strings.Contains(v.Example, "=") && !reHostPort.MatchString(v.Example) {
			conn = v.Example // a database's, not a cache's
		}
	}
	if w.own != nil { // what the app's own config file says, by the names it reads from the environment
		vars = append(vars, w.own.vars...)
	}
	for _, v := range w.p.Env {
		if strings.HasPrefix(v.Name, "ConnectionStrings__") && v.Example == "" {
			v.Example = conn
		}
		key := upperSnake(v.Name)
		if w.defaults[v.Name] == "" {
			if reNotDeployed.MatchString(key) {
				continue
			}
			// An app that runs on MySQL or PostgreSQL is deployed with one.
			first, _, _ := strings.Cut(key, "_")
			if f := family(first); families["mysql"] && families["postgresql"] && (f == "mysql" || f == "postgresql") && f != family(w.d.make.engine) {
				continue
			}
			if _, code := w.p.bare[v.Name]; code && !w.p.required[v.Name] {
				if w.own != nil && w.own.db && service(key) == "db" { // the app's config file says where its database is
					continue
				}
				if k := w.d.make.classify(v.Name, v.Example); !k.holdsSecret() && k != endpoint && !connects(v.Name) && !account[key] &&
					!(partners[groupOf(key)] && (reSwitchOn.MatchString(key) || w.d.make.made(v.Name, key) != "")) &&
					!(byHost["smtp"] && reMailName.MatchString(key) && reMailSender.MatchString(key)) { // whom the mail is from: many an app sends none without it
					continue
				}
				// A service is named once: by the example file's settings, or by its
				// parts rather than by a URL beside them.
				if host := service(key); host != "" && connects(v.Name) && (listed[host] || byHost[host] && reURLName.MatchString(key)) {
					continue
				}
			}
		}
		vars = append(vars, v)
	}
	added = map[string]bool{}
	ownURL := slices.ContainsFunc(w.p.Env, func(v Var) bool { return reURLName.MatchString(v.Name) && service(upperSnake(v.Name)) == "db" })
	ownDB := w.own != nil && w.own.db || slices.ContainsFunc(w.p.Env, func(v Var) bool { return reDBHost.MatchString(v.Name) })
	usual := map[string]bool{}
	for _, n := range w.prof.UsualEnv {
		usual[n] = true
	}
	for i, n := range slices.Concat(w.prof.UsualEnv, w.prof.ExtraEnv) {
		if i >= len(w.prof.UsualEnv) && w.prof.asked[n] { // the operator's word goes over what scan would infer
			if n, err = w.render(n); err != nil {
				return nil, nil, fmt.Errorf("added setting %s: %w", n, err)
			}
			added[n] = true
			vars = append(vars, Var{Name: n})
			continue
		}
		own := slices.ContainsFunc(w.p.Env, func(v Var) bool { return v.Name == n })
		// A setting the app never reads is a tell to whoever has its source.
		if usual[n] && !own && len(w.p.Env) > 0 || n == "RAILS_MASTER_KEY" && !own && !w.p.bare[notesRailsKey] {
			continue
		}
		if n, err = w.render(n); err != nil {
			return nil, nil, fmt.Errorf("profile %s, setting %s: %w", w.p.Stack, n, err)
		}
		// The app names its database itself: a second, made-up one would contradict it.
		if ownDB && reDBURL.MatchString(n) || ownURL && strings.HasPrefix(n, "SPRING_DATASOURCE_") {
			continue
		}
		if n == "JWT_SECRET" || n == "Jwt__Key" {
			switch {
			case w.p.KeyPair: // a shared key that signs none of the app's tokens is a tell
				continue
			case w.p.bare[notesJWT]:
			case w.p.bare[notesSession] && !session:
				n = "SESSION_SECRET" // what the app's session library signs with
			default: // a key for tokens the app does not have is one too
				continue
			}
		}
		added[n] = true
		vars = append(vars, Var{Name: n})
	}
	return vars, added, nil
}

var (
	reHostName   = regexp.MustCompile(`_(HOST|HOSTNAME|SERVER)$`)
	reSessionKey = regexp.MustCompile(`(SESSION|COOKIE|AUTH|APP)_?(SECRET|KEYS?)|^SECRET(_KEY)?$`)
)

// pinned are the names whose fake secret is {{hex NAME}} whatever this plan's
// secrets look like: those a lock asks for, and those a trap's own body holds.
func (w *proposal) pinned() (map[string]bool, error) {
	out, seen := map[string]bool{}, map[string]bool{"": true}
	for _, x := range w.prof.Decoys {
		names := []string{x.Requires}
		for _, m := range rePinned.FindAllStringSubmatch(x.Body+x.LockedBody, -1) {
			names = append(names, m[1])
		}
		for _, n := range names {
			if seen[n] {
				continue
			}
			seen[n] = true
			n, err := w.render(n)
			if err != nil {
				return nil, fmt.Errorf("profile %s, trap %s: %w", w.p.Stack, x.ID, err)
			}
			out[n] = true
		}
	}
	return out, nil
}

// fillAccounts names the account beside each password, and the addresses mail
// is sent from: an admin's beside a fake password (FIRST_SUPERUSER and its
// _PASSWORD) is a sign-in to try.
func (w *proposal) fillAccounts(held map[string]kind, domain string) {
	at := map[string]int{}
	for i, s := range w.d.Env {
		at[upperSnake(s.Name)] = i
	}
	for i, s := range w.d.Env {
		switch {
		case s.Value != "":
		case reMailName.MatchString(s.Name):
			w.d.Env[i].Value = mailbox(s.Name) + "@" + domain
		case reMailFrom.MatchString(s.Name):
			w.d.Env[i].Value = w.p.Repo
		}
	}
	for _, s := range w.d.Env {
		key := upperSnake(s.Name)
		if held[s.Name] != password && !(w.d.make.pinned[s.Name] && rePasswordName.MatchString(key)) || s.Value == "" {
			continue
		}
		for _, user := range []string{"USER", "USERNAME", "LOGIN", "USER_NAME"} {
			i, ok := at[rePasswordName.ReplaceAllString(key, "")+user]
			if !ok || w.d.Env[i].Value != "" {
				continue
			}
			switch {
			case service(key) == "smtp":
				w.d.Env[i].Value = mailbox(key) + "@" + domain
			case strings.Contains(key, "ADMIN"):
				w.d.Env[i].Value = "admin"
			default:
				w.d.Env[i].Value = w.p.Repo
			}
		}
	}
}

// ownAddress puts the address clients reach the app at, where it is given,
// into the settings that hold it. domain is the one the app's mail is under.
func (w *proposal) ownAddress() (domain string, err error) {
	domain = w.d.Mail
	host := "" // the git remote's as a module's path has it, with no port
	if u, err := siteOf(w.p); err != nil {
		return "", err
	} else if u == nil {
		// localhost in a live app's file is a tell, and so is a made-up domain
		// to a client that has just asked the real one: the line is left out,
		// and Unaddressed tells the operator.
		for i, s := range w.d.Env {
			if key := upperSnake(s.Name); OwnAddress(s.Name) && !reOpenAIBase.MatchString(key) && !reClaudeBase.MatchString(key) && !reStoreBase.MatchString(key) && (s.Value == "" || reLoopback.MatchString(s.Value)) {
				w.d.Env[i].Value = ""
				if _, code := w.p.bare[s.Name]; !code && (w.examples[s.Name] != "" || !strings.HasSuffix(key, "_BASE_URL")) { // one the example lists; not OIDC_BASE_URL= with no address, which may be another service's
					w.unaddressed = append(w.unaddressed, s.Name)
				}
			}
		}
	} else {
		if h := u.Hostname(); net.ParseIP(h) == nil && strings.Contains(h, ".") { // the operator's own domain, not an address
			domain = strings.TrimPrefix(h, "www.")
			prefix, _, _ := strings.Cut(w.d.GitHost, ".")
			w.d.Mail, w.d.GitHost = domain, prefix+"."+domain
		}
		if w.d.Forge != "" {
			w.d.GitHost, host = u.Host+w.d.Forge, u.Hostname()+w.d.Forge
		}
		for i, s := range w.d.Env {
			switch {
			case w.d.make.endpoint(upperSnake(s.Name)) != "": // of a service there, not of the app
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
	w.d.Main = cmp.Or(host, w.d.GitHost) + "/" + w.p.Org + "/" + w.p.Repo + "/" + main
	return domain, nil
}

// honour has the settings hold what the app's code takes: one of a Literal's
// values, and a private key where it does not run without one.
func (w *proposal) honour(held map[string]kind) error {
	for i, s := range w.d.Env {
		key, needs := upperSnake(s.Name), w.p.required[s.Name]
		if needs && held[s.Name] == keyFile && reRSAKey.MatchString(key) {
			if w.p.madeKey == "" {
				var err error
				if w.p.madeKey, err = rsaKey(); err != nil {
					return err
				}
			}
			s.Value = w.p.madeKey
		}
		refused := false
		if takes := w.p.allowed[s.Name]; len(takes) > 0 && (needs || s.Value != "") && !held[s.Name].holdsSecret() {
			example := w.examples[s.Name]
			if example == "" && reEngine.MatchString(key) { // the database the connection URL is of
				example = w.d.make.engine
			}
			v := oneOf(takes, s.Value, example, reEnvName.MatchString(key), needs)
			// The source's own word may be a host, a tenant or a key: it is
			// served only where any other example would be.
			serves := func(v string) bool {
				return (reSafe.MatchString(v) || reLive.MatchString(v) || family(v) != "" && plainEngine(v) == v) && !opens(key, v)
			}
			if refused = v != "" && v != s.Value && !serves(v); refused {
				v = ""
				if i := slices.IndexFunc(takes, serves); i >= 0 && needs {
					v, refused = takes[i], false
				}
			}
			s.Value = v
		}
		if w.d.Env[i].Value = s.Value; (needs || refused) && s.Value == "" && !slices.Contains(w.unaddressed, s.Name) {
			w.unfilled = append(w.unfilled, s.Name)
		}
	}
	return nil
}

// oneOf is the one of the values a setting takes that says what value does,
// else the source's own default, or "" where the setting may be left out. An
// environment is a live one, or not named.
func oneOf(takes []string, value, example string, environment, needs bool) string {
	like := func(v string) string {
		for _, t := range takes {
			if v != "" && (strings.EqualFold(t, v) || family(v) != "" && family(t) == family(v)) {
				return t
			}
		}
		return ""
	}
	switch {
	case slices.Contains(takes, value):
		return value
	case like(value) != "":
		return like(value)
	case environment:
		for _, live := range []string{"prod", "production", "live", "staging", "stage"} {
			if t := like(live); t != "" {
				return t
			}
		}
	case like(example) != "":
		return like(example)
	}
	if needs {
		return takes[0]
	}
	return ""
}

// reRSAKey is the name of an RSA key written out, not of its file.
var reRSAKey = regexp.MustCompile(`(^|_)RSA_(PRIVATE_)?KEY(_PEM)?$`)

// rsaKey is a new private key as openssl genrsa writes it. It is the plan's,
// the same for every client: a fake secret of a client's own has no room in
// it, so it tells nobody apart.
func rsaKey() (string, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return "", err
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))), nil
}

// OwnAddress reports whether a setting holds the app's own address: scan
// fills it from --public-url.
func OwnAddress(name string) bool { return reOwnURL.MatchString(name) || reOwnDomain.MatchString(name) }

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
	case reMailAuth.MatchString(name):
		return "plain" // how a mail server takes the user and password beside it
	case last == "ENCRYPTION" && host == "smtp":
		return "tls"
	case last == "STARTTLS" || last == "SSL":
		return "true"
	case last == "PORT":
		return port
	case len(words) == 1 && last == "ADDR" || (last == "ADDR" || last == "ADDRESS") && len(words) == 2 && slices.Contains([]string{"BIND", "LISTEN", "SERVER", "HTTP"}, words[0]):
		return ":8080" // the address a Go server listens on
	case (last == "HOST" || last == "HOSTNAME") && host == "" && slices.Contains([]string{"BIND", "LISTEN", "SERVER", "HTTP"}, words[0]):
		return "0.0.0.0" // the address the app listens on
	case (last == "HOST" || last == "HOSTNAME") && (slices.Contains(words, "ALIAS") || slices.Contains(words, "CDN") || slices.Contains(words, "CLOUDFRONT")): // a public address of the site's files
		return ""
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
func connString(example, repo, pw string) string {
	ex := strings.ToLower(example)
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
