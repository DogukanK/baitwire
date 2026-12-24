package scan

import (
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Some settings mean something only together: a key and its secret, a store's
// keys and its bucket, a mail server's password and the setting that turns
// mail on. A person sets all of them or none.

var (
	// What a setting is to the service the words before name.
	reRole = regexp.MustCompile(`_(?:(?:SECRET_)?ACCESS_KEY(?:_ID|_SECRET)?|ACCESS_TOKEN(?:_SECRET)?|ACCOUNT_(?:SID|ID|NAME|KEY)|AUTH_TOKEN|API_(?:KEY|SECRET|TOKEN|USER)|APP_(?:ID|KEY|SECRET|CLUSTER)|` +
		`CLIENT_(?:ID|SECRET|KEY)|(?:SITE|SECRET|PRIVATE|PUBLIC|PUBLISHABLE)_KEY|KEY(?:_ID|_SECRET)?|(?:WEBHOOK_|SIGNING_)?SECRET|TOKEN|PASSWORD|PASSWD|PASS|PWD|USER|USERNAME|LOGIN|HOST|HOSTNAME|SERVER|PORT|ENABLED?)$`)
	reSwitchOn = regexp.MustCompile(`^(?:ENABLE|USE)_\w+$|_ENABLED?$`)
	reMailPart = regexp.MustCompile(`^(?:SMTP|E?MAILS?|MAILER)(?:_(?:SMTP|SERVER|HOST|SERVICE|DEFAULT|FROM))*_(?:HOST|HOSTNAME|SERVER|PORT|USER|USERNAME|USER_NAME|LOGIN|PASS|PASSWORD|PWD|MAILER|DRIVER|TRANSPORT|BACKEND|ENCRYPTION|SCHEME|` +
		`SECURE|TLS|SSL|USE_TLS|USE_SSL|STARTTLS|AUTH|AUTH_METHOD|AUTH_TYPE|FROM|FROM_ADDRESS|FROM_NAME|FROM_EMAIL|SENDER|ADDRESS|NAME|ENABLED)$`)
	reMailer    = regexp.MustCompile(`^(?:E?MAIL|MAILER)_(?:MAILER|DRIVER|TRANSPORT)$`)
	reNoMailer  = regexp.MustCompile(`(?i)^(?:log|array|null|none|console|file)$`)
	reLaravelFS = regexp.MustCompile(`^FILESYSTEM_(?:DISK|DRIVER)$`)

	// The object stores an app may keep its files in, the most used first.
	stores = []struct {
		name string
		part *regexp.Regexp // a setting of it
		sure *regexp.Regexp // one that says the app's files are there: AWS_ACCESS_KEY_ID may be another service's
	}{
		{"s3", regexp.MustCompile(`(?:^|_)(?:S3|MINIO|SPACES|R2)(?:_|$)|^AWS_(?:ACCESS_KEY|SECRET|KEY$|REGION$|DEFAULT_REGION$|ENDPOINT|USE_PATH_STYLE|URL$|STORAGE|(?:\w+_)?BUCKET)`),
			regexp.MustCompile(`(?:^|_)(?:S3|MINIO|SPACES|R2)(?:_|$)|BUCKET`)},
		{"gcs", regexp.MustCompile(`^(?:GS|GCS|GOOGLE_CLOUD_STORAGE|GCLOUD_STORAGE|GCP_STORAGE)_`), nil},
		{"azure", regexp.MustCompile(`^AZURE_(?:STORAGE|BLOB|CONTAINER|ACCOUNT_(?:NAME|KEY)$|SSL$|ENABLED$|ALIAS_HOST$)`), nil},
		{"swift", regexp.MustCompile(`^SWIFT_`), nil},
	}
	reBucket    = regexp.MustCompile(`(?:^|_)BUCKET(?:_NAME)?$`)
	reContainer = regexp.MustCompile(`_CONTAINER(?:_NAME|_PRIVATE)?$`)
	reAccount   = regexp.MustCompile(`^AZURE_(?:STORAGE_)?ACCOUNT(?:_NAME)?$`)

	// Which of an app's ids go with a secret, and what that secret is called.
	reOtherServer = regexp.MustCompile(`(^|_)(BULK|REPLICA|REPLICATION|READONLY|SECONDARY)(_|$)`)
	reIDOf        = regexp.MustCompile(`^(\w+?)_(CLIENT|APP)_ID$`)
)

// storeOf is the object store a setting is of, or "".
func storeOf(key string) string {
	for _, s := range stores {
		if s.part.MatchString(key) {
			return s.name
		}
	}
	return ""
}

// groupOf names what a setting is set together with: its object store, the
// app's mail, or else what its name starts with. One that goes with no other
// is a group of its own.
func groupOf(key string) string {
	if s := storeOf(key); s != "" {
		return "store " + s
	}
	if reMailPart.MatchString(key) {
		return "mail"
	}
	if on := strings.TrimPrefix(strings.TrimPrefix(key, "ENABLE_"), "USE_"); on != key {
		return "of " + on
	}
	if at := reRole.FindStringIndex(key); at != nil {
		return "of " + key[:at[0]]
	}
	return key
}

// groupsOf puts each setting's name to its group. A switch goes with what it
// turns on also where that has a longer name: TELEGRAM_ENABLED and
// TELEGRAM_BOT_TOKEN.
func groupsOf(names []string) map[string]string {
	out, secret := map[string]string{}, []string{}
	for _, n := range names {
		key := upperSnake(n)
		if out[n] = groupOf(key); !reSwitchOn.MatchString(key) {
			secret = append(secret, out[n])
		}
	}
	for _, n := range names {
		if g := out[n]; reSwitchOn.MatchString(upperSnake(n)) && !slices.Contains(secret, g) {
			if i := slices.IndexFunc(secret, func(s string) bool { return strings.HasPrefix(s, g+"_") }); i >= 0 {
				out[n] = secret[i]
			}
		}
	}
	return out
}

// partners are the groups of the app's that hold a secret: a bucket, an id or
// a switch that only the code names is served beside one.
func (w *proposal) partners() map[string]bool {
	out := map[string]bool{}
	for _, v := range w.p.Env {
		if key := upperSnake(v.Name); !reNotDeployed.MatchString(key) && w.d.make.classify(v.Name, v.Example).holdsSecret() {
			out[groupOf(key)] = true
		}
	}
	return out
}

// whole leaves out what is of no use without a setting that has no value, and
// every object store but one, and turns on what the settings are for. must
// are the settings that stay whatever they are with.
func (w *proposal) whole(held map[string]kind, must func(name string) bool) {
	drop := func(of func(key string) bool) {
		w.d.Env = slices.DeleteFunc(w.d.Env, func(s setting) bool { return !must(s.Name) && of(upperSnake(s.Name)) })
	}
	if keep := w.store(held); keep != "" {
		drop(func(key string) bool { s := storeOf(key); return s != "" && s != keep })
	}
	has := map[string]bool{}
	for _, s := range w.d.Env {
		has[upperSnake(s.Name)] = true
	}
	for _, v := range w.p.Env { // CLOSECOM_CLIENT_SECRET with no CLOSECOM_CLIENT_ID opens nothing
		key := upperSnake(v.Name)
		m := reIDOf.FindStringSubmatch(key)
		if m == nil || has[key] || reNotDeployed.MatchString(key) {
			continue
		}
		of := []string{m[1] + "_" + m[2] + "_SECRET", m[1] + "_" + m[2] + "_KEY"}
		if m[2] != "CLIENT" {
			of = append(of, m[1]+"_SECRET", m[1]+"_API_KEY", m[1]+"_ADMIN_KEY", m[1]+"_ADMIN_API_KEY")
		}
		drop(func(key string) bool { return slices.Contains(of, key) })
	}
	for _, v := range w.p.Env { // nor does a second server's password with no server: BULK_SMTP_PASSWORD
		key := upperSnake(v.Name)
		base := reHostName.ReplaceAllString(key, "")
		if base == key || has[key] || !reOtherServer.MatchString(key) {
			continue
		}
		drop(func(key string) bool {
			return strings.HasPrefix(key, base+"_") && rePasswordName.MatchString(key)
		})
	}
	names := make([]string, len(w.d.Env))
	for i, s := range w.d.Env {
		names[i] = s.Name
	}
	groups, filled := groupsOf(names), map[string]bool{}
	for _, s := range w.d.Env {
		filled[groups[s.Name]] = filled[groups[s.Name]] || held[s.Name].holdsSecret() && strings.Contains(s.Value, "{{")
	}
	bucket := slices.ContainsFunc(w.d.Env, func(s setting) bool { k := upperSnake(s.Name); return reBucket.MatchString(k) && storeOf(k) == "s3" })
	for i, s := range w.d.Env {
		switch key := upperSnake(s.Name); {
		case filled[groups[s.Name]] && reSwitchOn.MatchString(key):
			w.set(i, on(s.Value))
		case filled["mail"] && reMailer.MatchString(key) && reNoMailer.MatchString(s.Value):
			w.set(i, "smtp")
		case bucket && filled["store s3"] && w.p.Stack == "php-laravel" && reLaravelFS.MatchString(key) && s.Value == "local":
			w.set(i, "s3")
		}
	}
}

// given tells a setting whose value the operator chose.
func (w *proposal) given(name string) bool {
	_, ok := w.prof.given[name]
	return ok
}

// set gives a setting a value that fits those it stands with, but where the
// operator chose its value or its type does not take this one.
func (w *proposal) set(i int, value string) {
	name := w.d.Env[i].Name
	if takes := w.p.allowed[name]; !w.given(name) && (len(takes) == 0 || slices.Contains(takes, value)) {
		w.d.Env[i].Value = value
	}
}

// store is the one object store the settings are to name, "" where they name
// one at most: the site's own, else one an example lists, else the most used.
func (w *proposal) store(held map[string]kind) string {
	best, least := "", 0
	for i, st := range stores {
		rank := 0
		for _, s := range w.d.Env {
			key := upperSnake(s.Name)
			if _, code := w.p.bare[s.Name]; storeOf(key) == st.name && held[s.Name].holdsSecret() {
				if r := 1 + i; code {
					r += len(stores)
					if rank == 0 || r < rank {
						rank = r
					}
				} else {
					rank = r
				}
			}
		}
		sure := st.sure == nil || slices.ContainsFunc(w.p.Env, func(v Var) bool { return st.sure.MatchString(upperSnake(v.Name)) })
		if st.name == "s3" && w.d.Store != "" {
			rank, sure = 1, true
		}
		if rank > 0 && sure && (best == "" || rank < least) {
			best, least = st.name, rank
		}
	}
	return best
}

// trim cuts the settings to what a person would deploy, a group at a time.
// What the profile adds, what the code requires and what reaches the app's
// services stay. Then come the example file's: its secrets first, but not so
// many that nothing else is set, and the rest in its order. What only the
// code names comes last.
func (w *proposal) trim(held map[string]kind, must func(name string) bool) {
	most := leastLines + w.d.Place%(moreLines+1)
	type group struct {
		rank, size int
		must       bool
	}
	names := make([]string, len(w.d.Env))
	for i, s := range w.d.Env {
		names[i] = s.Name
	}
	of, groups := groupsOf(names), map[string]*group{}
	var order []string
	for _, s := range w.d.Env {
		_, code := w.p.bare[s.Name]
		reaches := connects(s.Name) || held[s.Name] == password && service(upperSnake(s.Name)) != ""
		r := 2
		switch {
		case must(s.Name), reaches && !code:
			r = 0
		case held[s.Name].holdsSecret() && !code:
			r = 1
		case reaches:
			r = 3
		case code:
			r = 4
		}
		g := groups[of[s.Name]]
		if g == nil {
			g = &group{rank: r}
			groups[of[s.Name]] = g
			order = append(order, of[s.Name])
		}
		g.rank, g.must = min(g.rank, r), g.must || must(s.Name)
		g.size++
	}
	keep, kept := map[string]bool{}, 0
	take := func(name string) { keep[name], kept = true, kept+groups[name].size }
	for _, name := range order {
		if groups[name].must {
			take(name)
		}
	}
	for rank := range 5 {
		room := most
		if rank == 1 {
			room = most * 3 / 4
		}
		for _, name := range order {
			// The last round of the example's takes the secrets left over too.
			if g := groups[name]; !keep[name] && (g.rank == rank || g.rank == 1 && rank == 2) && kept+g.size <= room {
				take(name)
			}
		}
	}
	w.d.Env = slices.DeleteFunc(w.d.Env, func(s setting) bool { return !keep[of[s.Name]] })
}

// on turns a switch on in the words and the case it is off in.
func on(s string) string {
	if s == "0" {
		return "1"
	}
	for _, w := range []string{"true", "yes", "on"} {
		for _, x := range []string{w, strings.ToUpper(w), strings.ToUpper(w[:1]) + w[1:]} {
			if off(x) == s {
				return x
			}
		}
	}
	return s
}

// made is the made-up name of what stands beside a fake key: a bucket, an
// Azure account, an OAuth client. A bucket's and an account's name is the
// world's, so it has a number that makes it nobody's.
func (m maker) made(name, key string) string {
	digits := strconv.FormatUint(100000+m.seed%900000, 10)
	id := strings.Trim(reNotID.ReplaceAllString(strings.ToLower(m.repo), "-"), "-")
	store := storeOf(key)
	switch {
	case store != "" && reBucket.MatchString(key):
		return id[:min(len(id), 36)] + "-" + m.shelf(key) + "-" + digits
	case store != "" && reContainer.MatchString(key):
		return m.shelf(key)
	case reAccount.MatchString(key):
		id = strings.ReplaceAll(id, "-", "")
		return id[:min(len(id), 14)] + digits
	case reVonageKey.MatchString(key):
		return strconv.FormatUint(1<<31+(number(name)^m.seed)%(1<<31), 16) // eight characters have no room for a fake secret: the one beside it has one
	}
	x := reIDOf.FindStringSubmatch(key)
	switch {
	case x == nil:
	case reOwnClient.MatchString(x[1]) && x[2] == "CLIENT": // a name its admin gave the app
		return m.repo
	case reFacebook.MatchString(x[1]):
		return strconv.FormatUint(100000000000000+number(name+m.repo)%900000000000000, 10)
	}
	return ""
}

var (
	reVonageKey = regexp.MustCompile(`(^|_)(VONAGE|NEXMO)(_API)?_KEY$`)
	reOwnClient = regexp.MustCompile(`(^|_)(KEYCLOAK|OIDC|OPENID|OPENID_CONNECT|SSO)$`)
	reFacebook  = regexp.MustCompile(`(^|_)(FACEBOOK|FB)$`)
	// The words of a bucket setting's name that say what is in it.
	reShelf = regexp.MustCompile(`^(?:MEDIA|PRIVATE|STATIC|ASSETS?|UPLOADS?|BACKUPS?|FILES?|IMAGES?|AVATARS?|DOCUMENTS?|LOGS?|EXPORTS?|VIDEOS?)$`)
)

// shelf says what a bucket holds: what its setting's name says, else a word
// drawn for the plan.
func (m maker) shelf(key string) string {
	var words []string
	for _, w := range strings.Split(key, "_") {
		if reShelf.MatchString(w) {
			words = append(words, strings.ToLower(w))
		}
	}
	if len(words) == 0 {
		return []string{"uploads", "media", "files", "assets"}[m.seed/900000%4]
	}
	return strings.Join(words, "-")
}
