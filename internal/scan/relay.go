package scan

import (
	"cmp"
	"net"
	"regexp"
	"slices"
	"strings"
)

var (
	reMailUser  = regexp.MustCompile(`_(USER|USERNAME|USER_NAME|LOGIN)$`)
	reMailVia   = regexp.MustCompile(`^(?:E?MAIL|MAILER)_(?:MAILER|DRIVER|TRANSPORT|PROVIDER)$`)
	reMailAPI   = regexp.MustCompile(`(?i)^(?:postmark|mailgun|ses|ses-v2|resend|sendgrid|mailersend|brevo|mailjet|mandrill|sparkpost)$`) // drivers that send through a provider's API
	reMailStays = regexp.MustCompile(`_(FROM|FROM_ADDRESS|FROM_NAME|FROM_EMAIL|SENDER|ADDRESS|NAME|ENABLED)$`)                            // of a mail setting, whatever sends it
	reMailURL   = regexp.MustCompile(`^(\w+)://[^@]*@smtp:(\d+)`)                                                                         // one url made
	reRegion    = regexp.MustCompile(`^[a-z]{2}(?:-gov)?-[a-z]+-\d$`)

	// The services an app's mail may go through, by their key in the file or
	// their server in the example. Each has the server and the user its SMTP
	// documentation gives. The password is the key itself, of the kind given,
	// or one of its own where there is none.
	relays = []struct {
		key              *regexp.Regexp
		host, user, kind string
	}{
		{regexp.MustCompile(`(^|_)POSTMARK(_SERVER)?(_API)?_(KEY|TOKEN)$`), "smtp.postmarkapp.com", "", "uuid"}, // the server's token is the user too
		{regexp.MustCompile(`(^|_)MAILGUN(_API|_PRIVATE)?_KEY$`), "smtp.mailgun.org", "postmaster@mg.", ""},
		{regexp.MustCompile(`(^|_)SEND_?GRID(_API)?_(KEY|TOKEN|PASSWORD)$`), "smtp.sendgrid.net", "apikey", "sendgrid"},
		{regexp.MustCompile(`(^|_)RESEND(_API)?_(KEY|TOKEN)$`), "smtp.resend.com", "resend", "resend"},
	}
	reAWSMail = regexp.MustCompile(`(^|_)SES_|^AWS_(ACCESS_)?KEY(_ID)?$`)
	reSESHost = regexp.MustCompile(`\bemail-smtp\.([a-z0-9-]+)\.amazonaws\.com\b`)
	reNoValue = regexp.MustCompile(`(?i)^(null|none)$`)
)

// mailSet tells which account a mail setting is of: "" for the app's own,
// BULK_ for BULK_SMTP_PASSWORD's.
func mailSet(key string) (set string, ok bool) {
	rest, more := key, true
	for more {
		if reMailPart.MatchString(rest) {
			return strings.TrimSuffix(key, rest), true
		}
		_, rest, more = strings.Cut(rest, "_")
	}
	return "", false
}

// mailAPI keeps the driver of an app whose example sends mail through a
// provider's own API. No mail server is used then, so its settings stay as the
// example has them.
func (w *proposal) mailAPI(held map[string]kind, must func(name string) bool) {
	at := slices.IndexFunc(w.d.Env, func(s setting) bool {
		return reMailVia.MatchString(upperSnake(s.Name)) && !w.prof.operators[s.Name] && reMailAPI.MatchString(w.examples[s.Name])
	})
	if at < 0 {
		return
	}
	w.viaAPI = true
	w.set(at, w.examples[w.d.Env[at].Name])
	for i, s := range w.d.Env {
		key := upperSnake(s.Name)
		if i != at && reMailPart.MatchString(key) && !reMailStays.MatchString(key) && !must(s.Name) {
			w.asExample(i, held)
		}
	}
}

// asExample gives a setting nothing uses the value its example has, where
// that is a common word, and else none. Of a password it keeps only a word
// that says there is none, such as null: REDIS_PASSWORD=redis may be in use.
func (w *proposal) asExample(i int, held map[string]kind) {
	s := &w.d.Env[i]
	s.Value = w.examples[s.Name]
	if held[s.Name].holdsSecret() || rePasswordName.MatchString(upperSnake(s.Name)) {
		if !reNoValue.MatchString(s.Value) {
			s.Value = ""
		}
	} else if !reSafe.MatchString(s.Value) && !reDevMail.MatchString(s.Value) || opens(upperSnake(s.Name), s.Value) {
		s.Value = ""
	}
	held[s.Name] = word
}

// mailAccounts are the mail accounts the app signs in to, by their set, and
// the fake password of each.
func (w *proposal) mailAccounts() map[string]string {
	out := map[string]string{}
	for _, s := range w.d.Env {
		key := upperSnake(s.Name)
		if set, ok := mailSet(key); ok && out[set] == "" && rePasswordName.MatchString(key) && reFakeOnly.MatchString(s.Value) {
			out[set] = s.Value
		}
	}
	return out
}

// relayed tells a setting of a mail server that the app signs in to.
func relayed(s setting, accounts map[string]string) bool {
	set, ok := mailSet(upperSnake(s.Name))
	return ok && accounts[set] != "" || strings.Contains(s.Value, "@smtp:")
}

// through is the mail server that a live app would use, and how its users sign
// in there: that of the mail service whose key is in the file or whose server
// is in the example, else the one at the site's domain, else Amazon SES.
// secret is the service's key where that is the password, and kind its form.
func (w *proposal) through(domain string) (host, user, secret, kind string) {
	said := func(host string) bool { // by a mail setting's example
		return slices.ContainsFunc(w.d.Env, func(s setting) bool {
			return service(upperSnake(s.Name)) == "smtp" && strings.Contains(w.examples[s.Name], host)
		})
	}
	for _, byKey := range []bool{true, false} {
		for _, r := range relays {
			i := slices.IndexFunc(w.d.Env, func(s setting) bool { return r.key.MatchString(upperSnake(s.Name)) && reFakeIn.MatchString(s.Value) })
			if byKey && i < 0 || !byKey && !said(r.host) {
				continue
			}
			if user = r.user; strings.HasSuffix(user, ".") {
				user += domain
			}
			if i >= 0 && r.kind != "" {
				secret = w.d.Env[i].Value
			}
			return r.host, user, secret, r.kind
		}
	}
	region := ""
	for _, s := range w.d.Env {
		key := upperSnake(s.Name)
		if m := reSESHost.FindStringSubmatch(w.examples[s.Name]); m != nil && service(key) == "smtp" && reRegion.MatchString(m[1]) {
			region = m[1]
			break
		}
		if strings.HasSuffix(key, "REGION") && storeOf(key+"_S3") == "s3" && reRegion.MatchString(s.Value) {
			region = s.Value
		}
	}
	aws := said("email-smtp.") || slices.ContainsFunc(w.d.Env, func(s setting) bool { return reAWSMail.MatchString(upperSnake(s.Name)) })
	if u, err := siteOf(w.p); !aws && err == nil && u != nil && net.ParseIP(u.Hostname()) == nil && strings.Contains(u.Hostname(), ".") {
		return "smtp." + domain, "noreply@" + domain, "", ""
	}
	return "email-smtp." + cmp.Or(region, "us-east-1") + ".amazonaws.com", "", "", "ses_smtp"
}

// relay has mail that the app signs in to send go through a server a live app
// would use, and gives the account there the form that service's have.
func (w *proposal) relay(domain string) {
	if w.own != nil || w.viaAPI { // the app's own config file names the server too
		return
	}
	host, user, secret, kind := w.through(domain)
	accounts, hosted := w.mailAccounts(), map[string]bool{}
	for _, s := range w.d.Env {
		key := upperSnake(s.Name)
		if set, ok := mailSet(key); ok && reHostName.MatchString(key) && !w.prof.operators[s.Name] { // the operator's own server has their account
			hosted[set] = true
		}
	}
	for i, s := range w.d.Env {
		if !relayed(s, accounts) {
			continue
		}
		key := upperSnake(s.Name)
		set, _ := mailSet(key)
		// The parts and the URL of one account share its fake password.
		pw := cmp.Or(accounts[set], reFakeIn.FindString(s.Value))
		m := reFakeIn.FindStringSubmatch(pw)
		if m == nil {
			continue
		}
		u, p := user, cmp.Or(secret, pw)
		if name := m[1]; secret == "" && kind != "" && !w.d.make.pinned[name] {
			p = "{{" + kind + " " + name + "}}"
			if kind == "ses_smtp" {
				u = "{{aws " + name + "}}"
			}
		}
		u = cmp.Or(u, p)
		if x := reMailURL.FindStringSubmatch(s.Value); x != nil {
			w.set(i, x[1]+"://"+strings.ReplaceAll(u, "@", "%40")+":"+p+"@"+host+":"+x[2]+s.Value[len(x[0]):])
			continue
		}
		switch {
		case !hosted[set]:
		case reHostName.MatchString(key):
			_, port, ok := strings.Cut(s.Value, ":")
			if ok {
				port = ":" + port
			}
			w.set(i, host+port)
		case reMailUser.MatchString(key):
			w.set(i, u)
		case rePasswordName.MatchString(key) && reFakeOnly.MatchString(s.Value):
			w.set(i, p)
		}
	}
}

var (
	reCacheBy  = regexp.MustCompile(`^(CACHE_(STORE|DRIVER|BACKEND)|SESSION_(DRIVER|STORE|BACKEND))$`)
	reQueueBy  = regexp.MustCompile(`^QUEUE_(CONNECTION|DRIVER)$`)
	reCastBy   = regexp.MustCompile(`^BROADCAST_(CONNECTION|DRIVER)$`)
	reFilesBy  = regexp.MustCompile(`^FILESYSTEM_(DISK|DRIVER|CLOUD)$`)
	reSearchBy = regexp.MustCompile(`^SCOUT_DRIVER$`)

	// The services that a driver setting picks, by what their settings start
	// with, and the settings that may pick each.
	drivers = []struct {
		of     *regexp.Regexp
		name   string // as the driver setting says it
		picked []*regexp.Regexp
	}{
		{regexp.MustCompile(`(^|_)MEMCACHED?_`), "memcached", []*regexp.Regexp{reCacheBy}},
		{regexp.MustCompile(`(^|_)REDIS_`), "redis", []*regexp.Regexp{reCacheBy, reQueueBy, reCastBy}},
		{regexp.MustCompile(`^DYNAMODB_`), "dynamodb", []*regexp.Regexp{reCacheBy}},
		{regexp.MustCompile(`^BEANSTALKD_`), "beanstalkd", []*regexp.Regexp{reQueueBy}},
		{regexp.MustCompile(`^SQS_`), "sqs", []*regexp.Regexp{reQueueBy}},
		{regexp.MustCompile(`^PUSHER_`), "pusher", []*regexp.Regexp{reCastBy}},
		{regexp.MustCompile(`^REVERB_`), "reverb", []*regexp.Regexp{reCastBy}},
		{regexp.MustCompile(`^ABLY_`), "ably", []*regexp.Regexp{reCastBy}},
		{regexp.MustCompile(`^SFTP_`), "sftp", []*regexp.Regexp{reFilesBy}},
		{regexp.MustCompile(`^FTP_`), "ftp", []*regexp.Regexp{reFilesBy}},
		{stores[0].part, "s3", []*regexp.Regexp{reFilesBy}},
		{regexp.MustCompile(`^MEILI(SEARCH)?_`), "meilisearch", []*regexp.Regexp{reSearchBy}},
		{regexp.MustCompile(`^TYPESENSE_`), "typesense", []*regexp.Regexp{reSearchBy}},
		{regexp.MustCompile(`^ALGOLIA_`), "algolia", []*regexp.Regexp{reSearchBy}},
	}
)

// unpicked takes the credentials of the services that no driver setting in
// the file picks: with CACHE_STORE=database nobody set MEMCACHED_PASSWORD.
// One the example lists stays as it is there, as REDIS_PASSWORD=null. A file
// with no such driver setting, or with the service's URL, says nothing of it.
func (w *proposal) unpicked(held map[string]kind, must func(name string) bool) {
	for _, d := range drivers {
		chosen, asked := false, false
		for _, s := range w.d.Env {
			key := upperSnake(s.Name)
			if s.Value != "" && slices.ContainsFunc(d.picked, func(re *regexp.Regexp) bool { return re.MatchString(key) }) {
				asked = true
				chosen = chosen || strings.EqualFold(s.Value, d.name)
			}
			chosen = chosen || strings.Contains(s.Value, d.name+"://") || strings.Contains(s.Value, d.name+"s://") ||
				d.of.MatchString(key) && reURLName.MatchString(key) && s.Value != "" && !OwnAddress(s.Name)
			if d.name == "s3" && d.of.MatchString(key) && held[s.Name].holdsSecret() { // whole turns its disk on
				_, code := w.p.bare[s.Name]
				chosen = chosen || !code || must(s.Name)
			}
		}
		if chosen || !asked {
			continue
		}
		for i, s := range w.d.Env {
			key := upperSnake(s.Name)
			if !d.of.MatchString(key) || must(s.Name) || !held[s.Name].holdsSecret() && !reMailUser.MatchString(key) && !reBucket.MatchString(key) {
				continue
			}
			if _, code := w.p.bare[s.Name]; code {
				w.d.Env[i].Value = ""
			} else {
				w.asExample(i, held)
			}
		}
	}
}
