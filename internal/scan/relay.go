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
	reMailURL   = regexp.MustCompile(`^([\w+.-]+)://[^@]*@smtp:(\d+)`)                                                                    // one url made
	reRegion    = regexp.MustCompile(`^[a-z]{2}(?:-gov)?-(?:north|south|east|west|central)(?:east|west)?-\d$`)
	reMailTLS   = regexp.MustCompile(`_(?:TLS|USE_TLS|STARTTLS)$`)
	reMailSSL   = regexp.MustCompile(`_(?:SSL|USE_SSL)$`)
	reMailCrypt = regexp.MustCompile(`_ENCRYPTION$`)
	reMailAddr  = regexp.MustCompile(`^((?:\w+_)*?)(?:SMTP|E?MAIL|MAILER)(?:_\w+)?$`)  // a URL's name, with what is before the mail in it
	reMailMid   = regexp.MustCompile(`_(?:SMTP|E?MAIL|MAILER)_(\w+)_(?:URL|URI|DSN)$`) // SMTP_BULK_URL, an account of its own
	reMailEnd   = regexp.MustCompile(`^(?:SERVER|SERVICE|HOST|TRANSPORT|CONNECTION|CONNECTION_STRING|BACKEND|RELAY|SMTP)$`)
	reMailTo    = regexp.MustCompile(`^smtps?(?:\+\w+)?://(?:([^:/@]*)(?::.*)?@)?([^/?@]+)`) // a server's URL, as the operator gives it
	reMailPorts = regexp.MustCompile(`^(?:25|465|587|1025|1587|2465|2525|2587|8025)$`)
	rePort      = regexp.MustCompile(`^([^:]*|\[.*\]):(\d{1,5})$`) // of a host, and none in ::1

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

// longestName is the longest name of a setting that is looked into for more
// than one account.
const longestName = 128

// mailSet tells which account a mail setting is of: "" for the app's own,
// BULK_ for BULK_SMTP_PASSWORD's.
func mailSet(key string) (set string, ok bool) {
	if len(key) > longestName {
		return "", false
	}
	rest, more := key, true
	for more {
		if reMailPart.MatchString(rest) {
			return strings.TrimSuffix(key, rest), true
		}
		_, rest, more = strings.Cut(rest, "_")
	}
	return "", false
}

// accountOf is mailSet, also for a setting that holds the account's URL.
func accountOf(s setting) (set string, ok bool) {
	key := upperSnake(s.Name)
	if set, ok = mailSet(key); len(key) <= longestName && strings.Contains(s.Value, "@smtp:") {
		if m := reMailMid.FindStringSubmatch("_" + key); m != nil && !reMailEnd.MatchString(m[1]) {
			return key, true
		} else if ok {
			return set, ok
		}
		if m := reMailAddr.FindStringSubmatch(key); m != nil {
			return m[1], true
		}
	}
	return set, ok
}

// mailAPI keeps the driver of an app whose example sends mail through a
// provider's own API. No mail server is used then, so its settings stay as the
// example has them, but in an app that does not start without them.
func (w *proposal) mailAPI(held map[string]kind, must func(name string) bool) {
	at := slices.IndexFunc(w.d.Env, func(s setting) bool {
		return reMailVia.MatchString(upperSnake(s.Name)) && !w.given(s.Name) && reMailAPI.MatchString(w.examples[s.Name])
	})
	if at < 0 {
		return
	}
	name := w.d.Env[at].Name
	if w.set(at, w.examples[name]); !strings.EqualFold(w.d.Env[at].Value, w.examples[name]) { // the code takes no such driver
		return
	}
	w.unfilled = slices.DeleteFunc(w.unfilled, func(n string) bool { return n == name })
	var own []int
	for i, s := range w.d.Env {
		if set, ok := accountOf(s); i != at && ok && set == "" && !reMailStays.MatchString(upperSnake(s.Name)) {
			if must(s.Name) {
				return
			}
			own = append(own, i)
		}
	}
	w.viaAPI = true
	for _, i := range own {
		w.asExample(i, held)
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
func (w *proposal) relayed(s setting, accounts map[string]string) bool {
	set, ok := mailSet(upperSnake(s.Name))
	return ok && accounts[set] != "" && !w.linkHost(s.Name) || strings.Contains(s.Value, "@smtp:")
}

// linkHost tells a setting whose example is the app's own address, where the
// links in a mail lead, as Rails' MAILER_HOST=localhost:3000.
func (w *proposal) linkHost(name string) bool {
	m := rePort.FindStringSubmatch(w.examples[name])
	return strings.HasPrefix(w.examples[name], "http") || m != nil && !reMailPorts.MatchString(m[2])
}

// through is the mail server that a live app would use, and how its users sign
// in there: that of the mail service whose server or driver is in the example
// or whose key is in the file, else the one at the site's domain, else Amazon SES.
// What the account's own settings say goes before another's. secret is the
// service's key where that is the password, and kind its form.
func (w *proposal) through(domain, set string) (host, user, secret, kind string) {
	others := func(s setting) bool { // it is of another account
		of, ok := accountOf(s)
		return ok && of != set
	}
	said := func(host string, all bool) bool { // by a mail setting's example
		return slices.ContainsFunc(w.d.Env, func(s setting) bool {
			return service(upperSnake(s.Name)) == "smtp" && strings.Contains(w.examples[s.Name], host) && (all || !others(s))
		})
	}
	driven := func(host string) bool { // by the driver's
		return slices.ContainsFunc(w.d.Env, func(s setting) bool {
			example := w.examples[s.Name]
			return reMailVia.MatchString(upperSnake(s.Name)) && reMailAPI.MatchString(example) && strings.Contains(host, strings.ToLower(example))
		})
	}
	ses := slices.ContainsFunc(w.d.Env, func(s setting) bool {
		return reMailVia.MatchString(upperSnake(s.Name)) && reAWSBy.MatchString(w.examples[s.Name])
	})
	for _, by := range []string{"server", "another's server", "driver", "key"} { // the surest first
		if (by == "server" || by == "another's server") && said("email-smtp.", by != "server") {
			ses = true
			break
		}
		for _, r := range relays {
			i := slices.IndexFunc(w.d.Env, func(s setting) bool { return r.key.MatchString(upperSnake(s.Name)) && reFakeIn.MatchString(s.Value) })
			if by == "server" && !said(r.host, false) || by == "another's server" && !said(r.host, true) || by == "driver" && !driven(r.host) || by == "key" && (i < 0 || ses) {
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
			if region = m[1]; !others(s) {
				break
			}
			continue
		}
		if region == "" && strings.HasSuffix(key, "REGION") && storeOf(key+"_S3") == "s3" && reRegion.MatchString(s.Value) {
			region = s.Value
		}
	}
	aws := ses || slices.ContainsFunc(w.d.Env, func(s setting) bool { return reAWSMail.MatchString(upperSnake(s.Name)) })
	if u, err := siteOf(w.p); !aws && err == nil && u != nil && net.ParseIP(u.Hostname()) == nil && strings.Contains(u.Hostname(), ".") {
		return "smtp." + domain, "noreply@" + domain, "", ""
	}
	return "email-smtp." + cmp.Or(region, "us-east-1") + ".amazonaws.com", "", "", "ses_smtp"
}

// relay has mail that the app signs in to send go through a server a live app
// would use, and gives the account there the form that service's have. An
// account the operator gave the server or the user of is at a server of the
// site's own, and so is one whose password a trap shows in a form of its own.
func (w *proposal) relay(domain string) {
	if w.own != nil { // the app's own config file names the server too
		return
	}
	type account struct {
		host, user, port string // the first two as the operator gave them
		hosted, ssl      bool   // hosted: a setting of ours names its server. ssl: a switch for TLS from the start is on, and none for STARTTLS goes with it
		fixed            bool   // its password is as the operator gave it
	}
	accounts, of := w.mailAccounts(), map[string]*account{}
	for _, s := range w.d.Env {
		key := upperSnake(s.Name)
		set, ok := accountOf(s)
		if !ok {
			continue
		}
		if of[set] == nil {
			of[set] = &account{}
		}
		switch at := of[set]; {
		case strings.Contains(s.Value, "@smtp:") && !w.given(s.Name): // the parts beside a URL say what it says
			at.hosted = true
		case rePasswordName.MatchString(key) && w.given(s.Name):
			at.fixed = true
		case strings.HasSuffix(key, "_PORT"):
			at.port = s.Value
		case reMailSSL.MatchString(key):
			at.ssl = at.ssl || s.Value != "" && !reNoValue.MatchString(s.Value) && on(s.Value) == s.Value
		case reHostName.MatchString(key) && !w.linkHost(s.Name):
			at.hosted = true
			if !w.given(s.Name) {
				break
			}
			at.host = s.Value
			if m := reMailTo.FindStringSubmatch(at.host); m != nil {
				at.user, at.host = cmp.Or(at.user, strings.ReplaceAll(m[1], "%40", "@")), m[2]
			}
			if m := rePort.FindStringSubmatch(at.host); m != nil {
				at.host = m[1]
			}
		case reMailUser.MatchString(key) && w.given(s.Name):
			at.user = s.Value
		}
	}
	type relay struct{ host, user, secret, kind string }
	by := map[string]relay{}            // by the account, before any is written
	of[""] = cmp.Or(of[""], &account{}) // a URL of no account by its name goes with the app's own
	for set := range of {
		host, user, secret, kind := w.through(domain, set)
		by[set] = relay{host, user, secret, kind}
	}
	for i, s := range w.d.Env {
		set, ok := accountOf(s)
		if !w.relayed(s, accounts) || ok && set == "" && w.viaAPI {
			continue
		}
		key, at, pw := upperSnake(s.Name), account{}, reFakeIn.FindString(s.Value)
		if ok { // the parts and the URL of one account share its fake password
			pw = cmp.Or(accounts[set], pw)
			if of[set] != nil {
				at = *of[set]
			}
		}
		m := reFakeIn.FindStringSubmatch(pw)
		if m == nil {
			continue
		}
		to := by[set]
		h, u, p := to.host, to.user, cmp.Or(to.secret, pw)
		switch name := m[1]; {
		case at.host != "" || at.user != "" || to.kind != "" && (at.fixed || w.d.make.pinned[name]):
			h, u, p = cmp.Or(at.host, "smtp."+domain), cmp.Or(at.user, "noreply@"+domain), pw
		case to.kind == "ses_smtp":
			u, p = "{{aws "+name+"}}", "{{ses_smtp "+name+"}}"
		case to.secret == "" && to.kind != "":
			p = "{{" + to.kind + " " + name + "}}"
		}
		u = cmp.Or(u, p)
		if x := reMailURL.FindStringSubmatch(s.Value); x != nil {
			if strings.Count(h, ":") > 1 && h[0] != '[' {
				h = "[" + h + "]"
			}
			w.set(i, x[1]+"://"+strings.ReplaceAll(u, "@", "%40")+":"+p+"@"+h+":"+x[2]+s.Value[len(x[0]):])
			continue
		}
		switch {
		case !at.hosted:
		case reHostName.MatchString(key):
			if x := rePort.FindStringSubmatch(s.Value); x != nil && reDevPort.MatchString(x[2]) {
				h += ":587"
			} else if x != nil {
				h += ":" + x[2]
			}
			w.set(i, h)
		case reMailUser.MatchString(key):
			w.set(i, u)
		case rePasswordName.MatchString(key) && reFakeOnly.MatchString(s.Value):
			w.set(i, p)
		case at.port == "465" || at.ssl: // TLS from the start, by a setting of its own
		case reMailTLS.MatchString(key) && reSwitch.MatchString(s.Value): // a server on another machine takes no password without it
			w.set(i, on(s.Value))
		case reMailCrypt.MatchString(key) && reNoValue.MatchString(s.Value):
			w.set(i, "tls")
		}
	}
}

var (
	reCacheBy  = regexp.MustCompile(`^(CACHE_(STORE|DRIVER|BACKEND)|SESSION_(DRIVER|STORE|BACKEND))$`)
	reQueueBy  = regexp.MustCompile(`^QUEUE_(CONNECTION|DRIVER)$`)
	reCastBy   = regexp.MustCompile(`^BROADCAST_(CONNECTION|DRIVER)$`)
	reFilesBy  = regexp.MustCompile(`^FILESYSTEM_(DISK|DRIVER|CLOUD)$`)
	reSearchBy = regexp.MustCompile(`^SCOUT_DRIVER$`)
	// The words of a driver setting that pick none of the services below.
	reNoService = regexp.MustCompile(`(?i)^(?:database|db|file|filesystem|files|array|cookie|null|none|log|sync|async|local|public|memory|in-?memory|simple|apcu?|collection|dummy|locmem|inline)$`)
	reMadeID    = regexp.MustCompile(`_(?:APP|CLIENT|ACCOUNT|KEY)_ID$`)
	// What else than S3 an app's AWS keys are for.
	reAWSOther = regexp.MustCompile(`(?:^|_)(?:SES|SQS|SNS|DYNAMODB|BEDROCK|CLOUDFRONT|LAMBDA|KINESIS|COGNITO|TEXTRACT|REKOGNITION|CLOUDWATCH)(?:_|$)`)
	reAWSBy    = regexp.MustCompile(`(?i)^(?:ses|ses-v2|sqs|sns|dynamodb)$`)

	// The services that a driver setting picks, by what their settings start
	// with, and the settings that may pick each.
	drivers = []driver{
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
// One the example lists stays as it is there, as REDIS_PASSWORD=null. An app
// with no such driver setting, with one of a word not known here, or with the
// service's URL, says nothing of it.
func (w *proposal) unpicked(held map[string]kind, must func(name string) bool) {
	said, aws := map[string]string{}, false // what each driver setting says, in the file or else in the source
	for _, v := range w.p.Env {
		said[upperSnake(v.Name)] = v.Example
	}
	for _, s := range w.d.Env {
		if key := upperSnake(s.Name); s.Value != "" {
			said[key] = s.Value
		}
	}
	for key, word := range said {
		if word == "" || !slices.ContainsFunc([]*regexp.Regexp{reCacheBy, reQueueBy, reCastBy, reFilesBy, reSearchBy, reMailVia}, func(re *regexp.Regexp) bool { return re.MatchString(key) }) {
			aws = aws || reAWSOther.MatchString(key)
			continue
		}
		aws = aws || reAWSBy.MatchString(word)
	}
	known := func(word string) bool {
		return reNoService.MatchString(word) || slices.ContainsFunc(drivers, func(d driver) bool { return strings.EqualFold(word, d.name) })
	}
	for _, d := range drivers {
		chosen, asked := false, false
		for key, word := range said {
			if word != "" && slices.ContainsFunc(d.picked, func(re *regexp.Regexp) bool { return re.MatchString(key) }) {
				asked = true
				chosen = chosen || strings.EqualFold(word, d.name) || !known(word)
			}
		}
		for _, s := range w.d.Env {
			key := upperSnake(s.Name)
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
			if !d.of.MatchString(key) || must(s.Name) || !held[s.Name].holdsSecret() && !reMailUser.MatchString(key) && !reBucket.MatchString(key) && !reMadeID.MatchString(key) {
				continue
			}
			if d.name == "s3" && aws && !stores[0].sure.MatchString(key) { // another service of Amazon's may need the keys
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

type driver struct {
	of     *regexp.Regexp
	name   string // as the driver setting says it
	picked []*regexp.Regexp
}
