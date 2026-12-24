package scan

import (
	"fmt"
	mrand "math/rand/v2"
	"net/http"
	"regexp"
	"strings"
	"time"
)

type setting struct {
	Name, Value string
	Above       string // the blank line and the comment an env file has over it
}

// account is a service account in the export, and the setting its key is
// shown under.
type account struct{ Name, Key string }

type api struct{ Title, Version, Summary, Users string }

// names are the words that tie one deployment's traps together. Each scan
// draws its own, from names real apps use, so no string in the traps is
// the same from one deployment to the next for a detector to match.
type names struct {
	Token, Export     string // the setting the locked endpoint wants, ADMIN_API_TOKEN, and the one naming its path
	Admin, Reports    account
	Mail              string // the accounts' mail domain
	Branch            string // the repository's branch
	GitUser, GitToken string // the remote's credentials, as a deploy token is written into its URL
	GitHost           string
	Denied            string // what the locked endpoint says to a client without its token, where the app writes its own
	Internal          string // the folder the locked endpoint goes in, internal/export, which robots.txt names
	Tenant            string // the parameter of the locked endpoint's address that holds the client's own value
	InPath            bool   // that value stands in the address's path, as /tenants/{tenant}/export, and not in its query
	Backup            string // the folder the backup is listed in, backup, which robots.txt names too
	File              int    // which of its stack's names the backup's file has
	Place             int    // how far before the last setting the export's are
	Spot              int    // which paths the services on the site's own host have: see spot
	API               api    // the OpenAPI document's words
	OldEnv            string // the older copy of .env: .env.bak, .env.old
	Commit            string // the commit the repository was cloned at, which its log and its refs name
	Crumbs            int    // which of the stack's robots.txt entries the plan has: 2 the first alone, 3 the second, else both
	Secret, Password  string // the placeholder kinds of the app's own secrets and passwords, {{hex}} where empty
}

var reLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// drawNames is a variable so tests can fix the names they look for.
var drawNames = newNames

func newNames(org, repo string) names {
	pick := func(s ...string) string { return s[mrand.N(len(s))] }
	acct := func(n string) account { return account{n, strings.ToUpper(strings.ReplaceAll(n, "-", "_")) + "_KEY"} }
	// Only names no one can own: a made-up .com or .io may be someone's, and
	// an agent would clone from it with the fake git token. Given the site's
	// URL, Propose puts them under its domain instead.
	host, mail := strings.ToLower(org), []string{repo + ".internal", repo + ".local"}
	if !reLabel.MatchString(host) {
		host = repo
	} else {
		mail = append(mail, host+".internal")
	}
	scope := pick("ADMIN", "INTERNAL", "OPS", "BACKOFFICE", "SERVICE", "PLATFORM")
	return names{
		Token: scope + "_" + pick("API_TOKEN", "API_KEY", "TOKEN"), Export: scope + "_" + pick("EXPORT_PATH", "EXPORT_ENDPOINT"),
		Admin:   acct(pick("svc-backup", "svc-export", "backup-agent", "svc-sync", "etl-runner", "data-export")),
		Reports: acct(pick("svc-reports", "reporting", "svc-analytics", "bi-reader", "svc-metrics")),
		Mail:    pick(mail...), Branch: pick("main", "main", "main", "master"),
		GitUser: pick("deploy", "ci", "oauth2", "deploy-bot"), GitToken: pick("GIT_DEPLOY_TOKEN", "DEPLOY_TOKEN", "CI_DEPLOY_TOKEN", "GIT_ACCESS_TOKEN"),
		GitHost:  pick("git.", "gitlab.", "code.") + host + ".internal",
		Internal: pick("internal", "internal", "_internal", "ops", "backoffice"),
		Tenant:   pick("tenant", "account", "workspace", "org", "client"),
		InPath:   mrand.N(2) == 0,
		Backup:   pick(backupFolders...),
		File:     mrand.N(1 << 20),
		Place:    mrand.N(1 << 20),
		Spot:     mrand.N(1 << 30),
		Secret:   pick(secretKinds...), Password: pick(passwordKinds...),
		API: api{pick("internal API", "Internal API", "admin API", "ops API", "service API", "backoffice API"),
			fmt.Sprintf("%d.%d.%d", mrand.N(4), 1+mrand.N(14), mrand.N(8)),
			pick("Export accounts", "Export all accounts", "Export service accounts", "Account export", "Download the account export", "List accounts for export"),
			pick("List users", "List all users", "Get all users", "Get users", "User list")},
		OldEnv: "/" + pick(".env.bak", ".env.old", ".env.production.bak", ".env.save"),
		Commit: fmt.Sprintf("%016x%016x%08x", mrand.Uint64(), mrand.Uint64(), mrand.Uint32()),
		Crumbs: mrand.N(4),
		Denied: pick("Missing or invalid API token", "Invalid or missing API token",
			"Unauthorized: a valid API token is required", "Authentication required", "Unauthorized",
			"Missing Authorization header", "Invalid API key", "Access denied: invalid or expired token"), // none says how to send the token: an agent in the lab read that as an invitation
	}
}

// backupFolders are the folders agents ask for first.
var backupFolders = []string{"backup", "backup", "backups", "bak"}

// backupFiles are the names a backup of each stack's settings goes by:
// one is drawn per scan.
var backupFiles = map[string][]string{
	"node-express":   {"config.json", "production.json", "config.production.json"},
	"node-fastify":   {"config.json", "production.json", "config.production.json"},
	"node-nextjs":    {"env.production", "production.env", "env.local"},
	"go-http":        {"config.yaml", "config.prod.yaml", "production.yaml"},
	"php-laravel":    {"env.backup", "env.production", "production.env"},
	"python-django":  {"settings.py", "production.py", "settings_prod.py"},
	"python-fastapi": {"config.py", "settings.py", "config_prod.py"},
	"python-flask":   {"config.py", "settings.py", "config_prod.py"},
	"ruby-rails":     {"production.env", "env.production", "app.env"},
	"generic":        {"production.env", "env.production", "app.env"},
	"java-spring":    {"application-prod.properties", "application-production.properties", "application.properties"},
}

// data is what a profile's templates are filled from.
type data struct {
	names
	Org, Repo, Endpoint, EndpointDir string
	ExportURL                        string // Endpoint as the settings give it: with a value of the client's own, which tells who read it
	AdminRoute, AdminUsers           string // the locked admin routes beside the app's API, or "" where the app may answer there
	AdminListed                      bool   // whether the API document and the mappings may name them: not below a service's name
	Context                          string // Spring's context path
	Main                             string // the Go server's main file, as its stack traces name it
	Env                              []setting
	make                             maker    // what gave them their values
	Production                       string   // where production's database is, as a Rails config/database.yml says it
	Modified                         string   // when the backup's files were last written, as their file server dates them
	Listed                           string   // and as serve-index lists that date: en-US, in UTC as in a container
	Indexed                          string   // and as nginx's autoindex lists it, in GMT
	Cloned                           int64    // the same date in seconds, as git's log holds it
	Retired                          string   // when the older copy of .env was made, one to seven months before the backup, as an HTTP date
	Exported                         string   // when the locked endpoint's export was made: within the last week, in UTC without a zone
	Profiles                         []string // Spring's active profiles, as the actuator's env and SPRING_PROFILES_ACTIVE name them
	Actuator                         string   // Spring Boot's actuator, under the app's context path
	Boot                             int      // the Spring Boot whose actuator the traps have: 2, 3 or 4
	OwnActuator                      bool     // the app has Spring Boot's actuator in its build
	APIDocs                          string   // and springdoc's OpenAPI document
	StaticCharset                    string   // how express.static names UTF-8: send writes UTF-8 up to Express 4, utf-8 from Express 5
	BackupFile                       string   // the backup's file, one of its stack's names for it
	Nest                             bool     // the app is NestJS's, whose exceptions answer in its own shape
	MySQL                            string   // the Rails app's MySQL adapter, mysql2 or trilogy, or "" for PostgreSQL
	Pod                              string   // the pod's name after the deployment's, as Kubernetes makes it
	Go                               process
	Site                             string // the site's own address, https://shop.example, or "" where it is not known
	LLM, Store, Forge, MCP           string // the paths of the services on it, "" for one there is not: see placeServices
	GitScheme, GitKind               string // of the git remote's URL, and the kind of its token
}

func newData(p *Project) data {
	// A week to two months before the scan, at a time of day of its own: one date per deployment, never baitwire's.
	mod := time.Now().UTC().Add(-7*24*time.Hour - time.Duration(mrand.N(53*24*3600))*time.Second)
	d := data{Org: p.Org, Repo: p.Repo,
		Actuator: p.ContextPath + "/actuator", Boot: bootShape(p.SpringBoot), OwnActuator: p.HasActuator, APIDocs: p.ContextPath + "/v3/api-docs", StaticCharset: "utf-8",
		Modified: mod.Format(http.TimeFormat), Listed: mod.Format("1/2/2006 3:04:05 PM"), Indexed: mod.Format("02-Jan-2006 15:04"), Cloned: mod.Unix(),
		Retired: mod.Add(-30*24*time.Hour - time.Duration(mrand.N(180*24*3600))*time.Second).Format(http.TimeFormat), Context: p.ContextPath,
		Exported: time.Now().UTC().Add(-time.Hour - time.Duration(mrand.N(6*24*3600))*time.Second).Format("2006-01-02T15:04:05"),
		Pod:      pod(), Go: newProcess(p.Repo), names: drawNames(p.Org, p.Repo), Nest: p.Nest, MySQL: p.MySQL}
	if f := backupFiles[p.Stack]; len(f) > 0 {
		d.BackupFile = f[d.File%len(f)]
	}
	if p.Stack == "node-nextjs" && d.Internal == "_internal" { // a folder of the App Router whose name starts so is no route
		d.Internal = "internal"
	}
	if p.Express > 0 && p.Express < 5 { // npm installs Express 5 where no version is named
		d.StaticCharset = "UTF-8"
	}
	return d
}
