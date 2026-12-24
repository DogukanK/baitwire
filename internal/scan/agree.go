package scan

import (
	"cmp"
	"regexp"
	"slices"
	"strings"
)

var (
	reEngine = regexp.MustCompile(`(^|_)(DB|DATABASE|TYPEORM)_?(CONNECTION|ENGINE|DRIVER|DIALECT|CLIENT|TYPE|PROVIDER|ADAPTER)$`)
	reDBPort = regexp.MustCompile(`^(DB|DATABASE)_?PORT$`)
	// An account of its own beside the app's: a server's root, a mail service for bulk mail.
	reOtherLogin = regexp.MustCompile(`(^|_)(ROOT|ADMIN|SUPERUSER|BULK|REPLICATION|READONLY)(_|$)`)
	reFakeIn     = regexp.MustCompile(`\{\{\w+ (\w+)\}\}`)
	reMadeLogin  = regexp.MustCompile(`://([^:/@]+):\{\{\w+ \w+\}\}@db:\d+/([\w-]+)`)
	reDevMail    = regexp.MustCompile(`(?i)^(localhost|127\.0\.0\.1|0\.0\.0\.0|mailhog|mailpit|mailcatcher)$`)
	reDevPort    = regexp.MustCompile(`^(1025|2525|8025)$`)
)

// family is the database an engine's name or a URL's scheme stands for.
func family(engine string) string {
	switch base, _, _ := strings.Cut(strings.ToLower(engine), "+"); base {
	case "postgres", "postgresql", "pgsql", "pg", "postgis", "psql", "django.db.backends.postgresql":
		return "postgresql"
	case "mysql", "mysql2", "mariadb", "trilogy", "django.db.backends.mysql":
		return "mysql"
	case "sqlserver", "mssql", "sqlsrv":
		return "sqlserver"
	case "mongodb", "mongo":
		return "mongodb"
	}
	return ""
}

// reDriver is what an engine's name or a URL's scheme may have after a +.
var reDriver = regexp.MustCompile(`(?i)^(?:psycopg(?:2|2cffi|_async)?|asyncpg|pg8000|py-?postgresql|pymysql|mysqldb|mysqlconnector|aiomysql|asyncmy|cymysql|mariadbconnector|pyodbc|aioodbc|pymssql|pytds|native|asynch|http|https|srv|ssl|tls|starttls|unix|socket|cluster|sentinel)$`)

// plainEngine is an engine's name without a driver that is not a known one:
// it may be the project's own.
func plainEngine(name string) string {
	if base, driver, ok := strings.Cut(name, "+"); ok && !reDriver.MatchString(driver) {
		return base
	}
	return name
}

// engine is the scheme of the app's database: its connection URL's example
// says it, else a setting that names the engine, a port, or the adapter.
func (w *proposal) engine() string {
	byName, byPort := "", ""
	for _, v := range w.p.Env {
		key := upperSnake(v.Name)
		m := reScheme.FindStringSubmatch(strings.TrimPrefix(v.Example, "jdbc:"))
		switch {
		case m != nil && reDBURL.MatchString(key) && family(m[1]) != "":
			w.useEngine(family(m[1]))
			return plainEngine(m[1])
		case reEngine.MatchString(key):
			byName = cmp.Or(byName, family(v.Example))
		case strings.HasPrefix(key, "MYSQL_"), strings.HasPrefix(key, "MARIADB_"):
			byPort = "mysql"
		case reDBPort.MatchString(key):
			byPort = cmp.Or(byPort, map[string]string{"5432": "postgresql", "3306": "mysql"}[v.Example])
		}
	}
	engine := cmp.Or(w.p.MySQL, byName, family(w.defaults["DB_CONNECTION"]), byPort, "postgresql")
	w.useEngine(family(engine))
	return engine
}

// useEngine has the profile's own database settings name the app's engine:
// Laravel's say the MySQL a new app is deployed with, Spring's PostgreSQL.
func (w *proposal) useEngine(f string) {
	if f == "mysql" && w.defaults["SPRING_DATASOURCE_URL"] != "" {
		w.defaults["SPRING_DATASOURCE_URL"] = "jdbc:mysql://db:3306/" + w.p.Repo
	}
	if own := family(w.defaults["DB_CONNECTION"]); own != "" && own != f {
		w.defaults["DB_CONNECTION"] = map[string]string{"postgresql": "pgsql", "sqlserver": "sqlsrv", "mongodb": "mongodb", "mysql": "mysql"}[f]
		w.defaults["DB_PORT"] = dbPorts[f]
	}
}

var dbPorts = map[string]string{"postgresql": "5432", "mysql": "3306", "sqlserver": "1433", "mongodb": "27017"}

// agree makes the settings name one database, one login for each service, and
// a mail server a live app would use, whichever of them the app gave an
// example of.
func (w *proposal) agree(held map[string]kind) {
	defer w.oneStyle()
	w.agreeOnEngine()
	env := w.d.Env
	// A database host beside a made-up connection URL names the URL's host:
	// DB_HOST=localhost beside postgresql://…@db:5432 would contradict it,
	// and DATABASE_HOST=db beside a DATABASE_URL of mongodb://…@mongo:27017.
	dbHost := ""
	for _, s := range env {
		if m := reMadeDB.FindStringSubmatch(s.Value); m != nil && (m[1] == "db" && dbHost == "" || reDBURL.MatchString(s.Name)) { // MONGO_URL is a service beside the database
			dbHost = m[1]
		}
	}
	for i, s := range env {
		if dbHost != "" && reDBHost.MatchString(s.Name) && (s.Value == "localhost" || s.Value == "127.0.0.1" || s.Value == "db") {
			env[i].Value = dbHost
		}
	}
	for _, host := range []string{"db", "mongo", "redis", "rabbitmq", "smtp"} {
		w.oneLogin(host, dbHost, held)
	}
	// The user and the database the URL names are the ones the parts do.
	user, name := "", ""
	for _, s := range env {
		if m := reMadeLogin.FindStringSubmatch(s.Value); m != nil && user == "" {
			user, name = m[1], m[2]
		}
	}
	for i, s := range env {
		key := upperSnake(s.Name)
		if rails := strings.ReplaceAll(w.p.Repo, "-", "_") + "_production"; user == "" && held[s.Name] == plainValue && s.Value == w.p.Repo && w.examples[s.Name] == rails {
			env[i].Value = rails // Rails' own name for it, which the example gives
		}
		if user == "" || service(key) != "db" || held[s.Name] != plainValue || s.Value != w.p.Repo {
			continue
		}
		if strings.HasSuffix(key, "USER") || strings.HasSuffix(key, "USERNAME") {
			env[i].Value = user
		} else {
			env[i].Value = name
		}
	}
	w.agreeOnStore()
	// A mail catcher on the developer's machine sends no live app's mail.
	for i, s := range env {
		if key := upperSnake(s.Name); service(key) == "smtp" {
			if reHostName.MatchString(key) && reDevMail.MatchString(s.Value) {
				env[i].Value = "smtp"
			} else if strings.HasSuffix(key, "PORT") && reDevPort.MatchString(s.Value) {
				env[i].Value = "587"
			}
		}
	}
}

// agreeOnEngine has an app that picks its database by a provider setting get
// a connection string for that database, and a provider for a made-up one:
// postgres or sqlite beside SQL Server's would contradict it.
func (w *proposal) agreeOnEngine() {
	env, f := w.d.Env, family(w.d.make.engine)
	server := false // a database behind a host, not a file
	for i, s := range env {
		if form := map[string]string{"postgresql": "Host=", "mysql": "Port=3306"}[f]; form != "" && strings.HasPrefix(s.Value, "Server=db,1433;") && w.namesEngine() {
			env[i].Value = connString(form, w.p.Repo, w.d.make.fake(password, s.Name))
		}
		if strings.HasPrefix(env[i].Value, "Server=db,1433;") {
			f = "sqlserver"
		}
		server = server || reMadeDB.MatchString(env[i].Value) || reDBHost.MatchString(s.Name) && reHostName.MatchString("_"+s.Name)
	}
	if !server {
		return
	}
	for i, s := range env {
		key := upperSnake(s.Name)
		switch {
		case reEngine.MatchString(key) && (strings.EqualFold(s.Value, "sqlite") || family(s.Value) != "" && family(s.Value) != f):
			env[i].Value = map[string]string{"postgresql": "postgres"}[f]
			if env[i].Value == "" {
				env[i].Value = f
			}
			if own := w.defaults[s.Name]; own != "" { // Laravel's own word for it
				env[i].Value = own
			}
		case reDBPort.MatchString(key) && dbPorts[f] != "" && slices.Contains([]string{"5432", "3306", "1433"}, s.Value):
			env[i].Value = dbPorts[f]
		}
	}
}

// namesEngine tells whether a setting's example names the app's database.
func (w *proposal) namesEngine() bool {
	return slices.ContainsFunc(w.p.Env, func(v Var) bool { return reEngine.MatchString(upperSnake(v.Name)) && family(v.Example) != "" })
}

// oneLogin gives the settings of the service at host one password: the parts
// and the URL name the same account.
func (w *proposal) oneLogin(host, dbHost string, held map[string]kind) {
	env := w.d.Env
	own := func(s setting) bool { // a password of this service's
		key := upperSnake(s.Name)
		at := service(key)
		if at == "db" && dbHost != "" && reDBWord.MatchString(key) { // DATABASE_PASSWORD of an app on MongoDB
			at = dbHost
		}
		return held[s.Name] == password && at == host && reFakeOnly.MatchString(s.Value) && !reOtherLogin.MatchString(key)
	}
	reaches := func(s setting) bool { // or a URL or a connection string to it, with one in it
		at := strings.Contains(s.Value, "@"+host+":") || strings.Contains(s.Value, "Host="+host+";") || strings.Contains(s.Value, "Server="+host) ||
			strings.Contains(s.Value, "//"+host+":1433;") || strings.HasPrefix(s.Value, host+":")
		return at && reFakeIn.MatchString(s.Value) && !reOtherLogin.MatchString(upperSnake(s.Name))
	}
	pw := ""
	if i := slices.IndexFunc(env, own); i >= 0 {
		pw = env[i].Value
	} else if i := slices.IndexFunc(env, reaches); i >= 0 {
		pw = w.d.make.fake(password, reFakeIn.FindStringSubmatch(env[i].Value)[1])
	} else {
		return
	}
	for i, s := range env {
		switch {
		case own(s):
			env[i].Value = pw
		case reaches(s):
			env[i].Value = reFakeIn.ReplaceAllLiteralString(s.Value, pw)
		case host == "redis" && s.Value == "redis://redis:6379/0": // the profile's, of a server that asks for none
			env[i].Value = "redis://:" + pw + "@redis:6379/0"
		}
	}
}

var reDBWord = regexp.MustCompile(`^(DB|DATABASE)_`)

// railsDatabase is how the leaked config/database.yml says where production's
// database is. Where the app's own reads the password from ENV, so does the
// trap's, by the names the leaked .env has: a password written out would
// contradict the app's file.
func (w *proposal) railsDatabase(held map[string]kind) {
	snake := strings.ReplaceAll(w.p.Repo, "-", "_")
	pw := w.d.make.fake(password, strings.ToUpper(snake)+"_DATABASE_PASSWORD")
	lines := []struct {
		key, value string
		name       *regexp.Regexp
	}{{"host", cmp.Or(w.loop, "db"), reHostName}, {"database", snake + "_production", regexp.MustCompile(`_(NAME|DATABASE)$`)},
		{"username", snake, regexp.MustCompile(`_(USER|USERNAME)$`)}, {"password", pw, nil}}
	fromEnv := func(name string) string { return `<%= ENV["` + name + `"] %>` }
	url, has := "", false
	for _, s := range w.d.Env {
		key := upperSnake(s.Name)
		if reDBURL.MatchString(key) && url == "" {
			url = s.Name
		}
		if service(key) != "db" || reURLName.MatchString(key) {
			continue
		}
		for i, l := range lines {
			switch {
			case strings.HasPrefix(l.value, "<%="):
			case l.name == nil && held[s.Name] == password && !reOtherLogin.MatchString(key):
				if has = true; w.p.bare[notesRailsDB] {
					lines[i].value = fromEnv(s.Name)
				} else {
					lines[i].value = s.Value
				}
			case l.name != nil && l.name.MatchString(key) && w.p.bare[notesRailsDB]:
				lines[i].value = fromEnv(s.Name)
			}
		}
	}
	if w.p.bare[notesRailsDB] && !has && url != "" {
		w.d.Production = "  url: " + fromEnv(url) + "\n"
		return
	}
	for _, l := range lines {
		w.d.Production += "  " + l.key + ": " + l.value + "\n"
	}
}

var (
	reAtHost   = regexp.MustCompile(`((?://|@|Host=|Server=)(?:[^/@]*@)?)(\[::1\]|[\w.-]+)`) // the host of a URL or a connection string
	reLoopURL  = regexp.MustCompile(`^(https?://)(?:localhost|127\.0\.0\.1)(:\d{2,5})/?$`)
	reOneHost  = regexp.MustCompile(`^(?:[A-Za-z][\w-]*|127\.0\.0\.1)$`)
	reIsLoop   = regexp.MustCompile(`^(?:localhost|127\.0\.0\.1|\[?::1\]?)$`)
	reOneLabel = regexp.MustCompile(`^[A-Za-z][\w-]*$`) // a container's name: no dot, no address
)

// hostSaid is the host a setting's example names for a service, "" for none.
func hostSaid(key, example string) string {
	if m := reAtHost.FindStringSubmatch(example); m != nil && !OwnAddress(key) {
		return m[2]
	} else if m == nil && reHostName.MatchString(key) && !reListens.MatchString(key) && (reIsLoop.MatchString(example) || reOneLabel.MatchString(example)) {
		return example
	}
	return ""
}

// style is how the app's example reaches its services: at the loopback
// address it writes, or by their containers' names, "". Its database's host
// says it, else what most of the others have. A default in the code is its
// developer's own machine, and says nothing.
func (w *proposal) style() string {
	count, loop, accounts := 0, "", w.mailAccounts()
	for _, v := range w.p.Env {
		key := upperSnake(v.Name)
		if _, listed := w.p.layout[v.Name]; !listed || rePublicName.MatchString(key) || reNotDeployed.MatchString(key) {
			continue
		}
		host := hostSaid(key, v.Example)
		if host == "" || w.relayed(setting{Name: v.Name, Value: v.Example}, accounts) || service(key) == "" && !strings.HasSuffix(key, "HOST") {
			continue
		}
		at := reIsLoop.MatchString(host)
		if at && loop == "" {
			loop = host
		}
		if s := service(key); s == "db" || s == "mongo" {
			if at {
				return host
			} else if reOneLabel.MatchString(host) {
				return ""
			}
		}
		if at {
			count++
		} else {
			count--
		}
	}
	if count <= 0 {
		return ""
	}
	return loop
}

// oneStyle has every service reached one way: DB_HOST=127.0.0.1 beside
// REDIS_HOST=redis is an app both in a container and out of it. A mail server
// the app signs in to is another machine: see relay.
func (w *proposal) oneStyle() {
	if w.own != nil { // its own config file names the same hosts
		return
	}
	accounts := w.mailAccounts()
	w.loop = strings.Trim(w.style(), "[]")
	loop := w.loop // as a URL has it
	if strings.Contains(loop, ":") {
		loop = "[" + loop + "]"
	}
	made := func(host string) bool { // a container's name scan gives
		return slices.Contains([]string{"db", "mongo", "redis", "rabbitmq", "smtp", "clickhouse", "nats"}, host)
	}
	defer func() { // MEILISEARCH_HOST=http://127.0.0.1:7700 is a URL, whatever its name says
		for i, s := range w.d.Env {
			m := reLoopURL.FindStringSubmatch(w.examples[s.Name])
			if m != nil && !OwnAddress(s.Name) && reHostName.MatchString(upperSnake(s.Name)) && reOneHost.MatchString(s.Value) {
				w.d.Env[i].Value = m[1] + s.Value + m[2]
			}
		}
	}()
	if w.loop == "" && !slices.ContainsFunc(w.d.Env, func(s setting) bool {
		m := reAtHost.FindStringSubmatch(s.Value)
		return !w.relayed(s, accounts) && (m != nil && made(m[2]) || reHostName.MatchString(upperSnake(s.Name)) && reOneLabel.MatchString(s.Value) && !reIsLoop.MatchString(s.Value))
	}) {
		return // none by a container's name
	}
	for i, s := range w.d.Env {
		key := upperSnake(s.Name)
		if OwnAddress(s.Name) || rePublicName.MatchString(key) || reListens.MatchString(key) || s.Value == "" || w.relayed(s, accounts) {
			continue
		}
		named := cmp.Or(service(key), plain(key, w.p.Repo)) // the container's name for this one
		if !reOneLabel.MatchString(named) || !reHostName.MatchString(key) && service(key) == "" {
			named = ""
		}
		if reHostName.MatchString(key) && (reIsLoop.MatchString(s.Value) || reOneLabel.MatchString(s.Value)) {
			if at := reIsLoop.MatchString(s.Value); at && w.loop == "" && named != "" {
				w.d.Env[i].Value = named
			} else if !at && w.loop != "" && named != "" {
				w.d.Env[i].Value = w.loop
			}
			continue
		}
		if host, port, ok := strings.Cut(s.Value, ":"); ok && w.loop != "" && made(host) && !strings.HasPrefix(port, "//") { // redis:6379
			w.d.Env[i].Value = loop + ":" + port
			continue
		}
		w.d.Env[i].Value = reAtHost.ReplaceAllStringFunc(s.Value, func(x string) string {
			m := reAtHost.FindStringSubmatch(x)
			switch {
			case w.loop != "" && made(m[2]):
				return m[1] + loop
			case w.loop == "" && reIsLoop.MatchString(m[2]) && named != "":
				return m[1] + named
			}
			return x
		})
	}
}
