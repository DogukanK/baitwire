package scan

import (
	"strings"
	"testing"
	"time"
)

// Mail goes through the service whose key is in the file, signed in to as its
// SMTP documentation says, and the parts and the URL name one account.
func TestMailGoesThroughARelay(t *testing.T) {
	const own, sent = "{{hex MAIL_PASSWORD}}", "MAIL_HOST MAIL_PORT MAIL_USERNAME MAIL_PASSWORD"
	for _, c := range []struct{ name, example, url, want string }{
		{"Postmark", "POSTMARK_API_KEY=\n", "", "smtp.postmarkapp.com 587 {{uuid POSTMARK_API_KEY}} {{uuid POSTMARK_API_KEY}}"},
		{"Mailgun", "MAILGUN_API_KEY=\n", "https://www.shop.example", "smtp.mailgun.org 587 postmaster@mg.shop.example " + own},
		{"SendGrid", "SENDGRID_API_KEY=\nAWS_ACCESS_KEY_ID=\n", "", "smtp.sendgrid.net 587 apikey {{sendgrid SENDGRID_API_KEY}}"},
		{"Resend", "RESEND_API_KEY=\nRESEND_WEBHOOK_SECRET=\n", "https://shop.example", "smtp.resend.com 587 resend {{resend RESEND_API_KEY}}"},
		{"SES", "AWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\nAWS_DEFAULT_REGION=eu-west-1\n", "https://shop.example", "email-smtp.eu-west-1.amazonaws.com 587 {{aws MAIL_PASSWORD}} {{ses_smtp MAIL_PASSWORD}}"},
		{"the site's", "", "https://shop.example", "smtp.shop.example 587 noreply@shop.example " + own},
		{"a webhook's token", "POSTMARK_WEBHOOK_TOKEN=\n", "https://shop.example", "smtp.shop.example 587 noreply@shop.example " + own},
		{"none, and no address", "", "", "email-smtp.us-east-1.amazonaws.com 587 {{aws MAIL_PASSWORD}} {{ses_smtp MAIL_PASSWORD}}"},
		{"none, and an address with no name", "", "http://203.0.113.9:8080", "email-smtp.us-east-1.amazonaws.com 587 {{aws MAIL_PASSWORD}} {{ses_smtp MAIL_PASSWORD}}"},
	} {
		p, err := Inspect(tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`,
			".env.example": "DB_HOST=127.0.0.1\nDB_PASSWORD=\nMAIL_HOST=127.0.0.1\nMAIL_PORT=2525\nMAIL_USERNAME=\nMAIL_PASSWORD=\nEMAIL_URL=smtp://localhost:1025\n" + c.example}), "")
		if err != nil {
			t.Fatal(err)
		}
		p.PublicURL = c.url
		body := decoy(must(t, p), "/.env").Body
		got, w := lines(body), strings.Split(strings.ReplaceAll(c.want, "}} ", "}}\x00"), "\x00")
		var want []string
		for _, x := range w {
			for !strings.HasPrefix(x, "{{") && strings.Contains(x, " ") {
				var first string
				first, x, _ = strings.Cut(x, " ")
				want = append(want, first)
			}
			want = append(want, x)
		}
		for i, n := range strings.Fields(sent) {
			if got[n] != want[i] {
				t.Errorf("%s: %s=%s, want %s", c.name, n, got[n], want[i])
			}
		}
		if u := "smtp://" + strings.ReplaceAll(want[2], "@", "%40") + ":" + want[3] + "@" + want[0] + ":587"; got["EMAIL_URL"] != u {
			t.Errorf("%s: EMAIL_URL=%s, want %s", c.name, got["EMAIL_URL"], u)
		}
		if got["DB_HOST"] != "127.0.0.1" {
			t.Errorf("%s: DB_HOST=%s", c.name, got["DB_HOST"])
		}
	}
}

// With no key in the file, the example's own server says which service it is.
func TestTheExamplesMailServiceIsKept(t *testing.T) {
	for example, want := range map[string][3]string{
		"smtp.mailgun.org":                        {"smtp.mailgun.org", "postmaster@mg.shop.example", "{{hex MAIL_PASSWORD}}"},
		"smtp.sendgrid.net":                       {"smtp.sendgrid.net", "apikey", "{{sendgrid MAIL_PASSWORD}}"},
		"smtp.postmarkapp.com":                    {"smtp.postmarkapp.com", "{{uuid MAIL_PASSWORD}}", "{{uuid MAIL_PASSWORD}}"},
		"email-smtp.eu-west-1.amazonaws.com":      {"email-smtp.eu-west-1.amazonaws.com", "{{aws MAIL_PASSWORD}}", "{{ses_smtp MAIL_PASSWORD}}"},
		"email-smtp.globex.amazonaws.com":         {"email-smtp.us-east-1.amazonaws.com", "{{aws MAIL_PASSWORD}}", "{{ses_smtp MAIL_PASSWORD}}"},
		"mail.globex.example":                     {"smtp.shop.example", "noreply@shop.example", "{{hex MAIL_PASSWORD}}"},
		"smtp.shop.example\nMAILGUN_SIGNING_KEY=": {"smtp.shop.example", "noreply@shop.example", "{{hex MAIL_PASSWORD}}"},
	} {
		p, err := Inspect(tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`,
			".env.example": "MAIL_USERNAME=\nMAIL_PASSWORD=\nMAIL_HOST=" + example + "\n"}), "")
		if err != nil {
			t.Fatal(err)
		}
		p.PublicURL = "https://shop.example"
		got := lines(decoy(must(t, p), "/.env").Body)
		if at := [3]string{got["MAIL_HOST"], got["MAIL_USERNAME"], got["MAIL_PASSWORD"]}; at != want {
			t.Errorf("%s: %q, want %q", example, at, want)
		}
	}
}

// An app with no password for its mail server signs in to none: that is one of
// its own, reached as its other services are.
func TestAMailServerWithNoPasswordIsTheAppsOwn(t *testing.T) {
	for example, want := range map[string]string{
		"DB_HOST=127.0.0.1\nDB_PASSWORD=\nMAIL_HOST=mailpit\nMAIL_PORT=1025\n": "127.0.0.1",
		"DB_HOST=postgres\nDB_PASSWORD=\nMAIL_HOST=mailpit\nMAIL_PORT=1025\n":  "smtp",
	} {
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": example}), "")
		if got := lines(body); got["MAIL_HOST"] != want || got["MAIL_PORT"] != "587" {
			t.Errorf("%q: MAIL_HOST=%s MAIL_PORT=%s, want %s", example, got["MAIL_HOST"], got["MAIL_PORT"], want)
		}
	}
}

// A second account signs in with a password of its own.
func TestTwoMailAccountsAreTwo(t *testing.T) {
	got := lines(decoy(must(t, &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: []Var{{"SMTP_HOST", ""}, {"SMTP_LOGIN", ""}, {"SMTP_PASSWORD", ""},
		{"BULK_SMTP_HOST", ""}, {"BULK_SMTP_LOGIN", ""}, {"BULK_SMTP_PASSWORD", ""}, {"ADMIN_EMAIL_PASSWORD", ""}}}), "/.env").Body)
	for n, want := range map[string]string{"SMTP_LOGIN": "{{aws SMTP_PASSWORD}}", "SMTP_PASSWORD": "{{ses_smtp SMTP_PASSWORD}}", "BULK_SMTP_HOST": "email-smtp.us-east-1.amazonaws.com",
		"BULK_SMTP_LOGIN": "{{aws BULK_SMTP_PASSWORD}}", "BULK_SMTP_PASSWORD": "{{ses_smtp BULK_SMTP_PASSWORD}}"} {
		if got[n] != want {
			t.Errorf("%s=%s, want %s", n, got[n], want)
		}
	}
	if v := got["ADMIN_EMAIL_PASSWORD"]; strings.Contains(v, "ses_smtp") { // no server beside it: an account to sign in to
		t.Errorf("ADMIN_EMAIL_PASSWORD=%s", v)
	}
}

// Where the example sends through a provider's API, no mail server is made up.
func TestAProvidersOwnDriverIsKept(t *testing.T) {
	_, body := envOf(t, tree(t, map[string]string{"composer.json": `{"name":"acme/shop","require":{"laravel/framework":"12"}}`, "artisan": "",
		".env.example": "MAIL_MAILER=postmark\nMAIL_HOST=127.0.0.1\nMAIL_PORT=2525\nMAIL_USERNAME=null\nMAIL_PASSWORD=null\nMAIL_FROM_ADDRESS=a@b.example\nPOSTMARK_TOKEN=\n"}), "")
	holdsLines(t, body, map[string]string{"MAIL_MAILER": "postmark", "MAIL_HOST": "127.0.0.1", "MAIL_PORT": "2525", "MAIL_USERNAME": "null", "MAIL_PASSWORD": "null",
		"MAIL_FROM_ADDRESS": "noreply@shop.internal", "POSTMARK_TOKEN": "{{uuid POSTMARK_TOKEN}}"})
	_, body = envOf(t, tree(t, map[string]string{"composer.json": `{"name":"acme/shop","require":{"laravel/framework":"12"}}`, "artisan": "",
		".env.example": "MAIL_MAILER=ses-v2\nMAIL_HOST=mail.globex.example\nMAIL_USERNAME=maria\nMAIL_PASSWORD=hunter22\n"}), "")
	holdsLines(t, body, map[string]string{"MAIL_MAILER": "ses-v2"}, "MAIL_HOST", "MAIL_USERNAME", "MAIL_PASSWORD")
}

// A service that no driver setting picks has the credentials its example
// has, and none that only the code names.
func TestAnUnpickedServiceHasNoCredentials(t *testing.T) {
	env := func(example, code string) map[string]string {
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": example, "a.js": code}), "")
		return lines(body)
	}
	const memcached = "process.env.MEMCACHED_USERNAME; process.env.MEMCACHED_PASSWORD"
	for _, c := range []struct {
		example, code string
		want          map[string]string // "" for left out
	}{
		{"CACHE_STORE=database\nSESSION_DRIVER=file\nREDIS_HOST=127.0.0.1\nREDIS_PASSWORD=null\nMEMCACHED_HOST=127.0.0.1\n", memcached,
			map[string]string{"REDIS_PASSWORD": "null", "MEMCACHED_USERNAME": "", "MEMCACHED_PASSWORD": "", "MEMCACHED_HOST": "127.0.0.1"}},
		{"CACHE_STORE=memcached\nREDIS_PASSWORD=\n", memcached, map[string]string{"REDIS_PASSWORD": "", "MEMCACHED_USERNAME": "shop", "MEMCACHED_PASSWORD": "{{hex MEMCACHED_PASSWORD}}"}},
		{"CACHE_STORE=file\nQUEUE_CONNECTION=redis\nREDIS_PASSWORD=null\n", "", map[string]string{"REDIS_PASSWORD": "{{hex REDIS_PASSWORD}}"}},
		{"CACHE_STORE=file\nREDIS_URL=redis://localhost\nREDIS_PASSWORD=null\n", "", map[string]string{"REDIS_PASSWORD": "{{hex REDIS_PASSWORD}}", "REDIS_URL": "redis://:{{hex REDIS_PASSWORD}}@localhost:6379/0"}},
		{"REDIS_PASSWORD=null\n", memcached, map[string]string{"REDIS_PASSWORD": "{{hex REDIS_PASSWORD}}", "MEMCACHED_PASSWORD": "{{hex MEMCACHED_PASSWORD}}"}},
		{"CACHE_STORE=file\nREDIS_PASSWORD=hunter22\n", "", map[string]string{"REDIS_PASSWORD": ""}}, // a password is never copied
		{"CACHE_STORE=file\nREDIS_PASSWORD=redis\n", "", map[string]string{"REDIS_PASSWORD": ""}},    // nor one that is a common word
		{"SCOUT_DRIVER=database\nALGOLIA_SECRET=\nFILESYSTEM_DISK=local\n", "process.env.AWS_SECRET_ACCESS_KEY; process.env.AWS_BUCKET", map[string]string{"ALGOLIA_SECRET": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_BUCKET": ""}},
		{"FILESYSTEM_DISK=local\nAWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\nAWS_BUCKET=\n", "", map[string]string{"AWS_SECRET_ACCESS_KEY": "{{aws_secret AWS_SECRET_ACCESS_KEY}}", "AWS_BUCKET": "shop-uploads-100000"}},
	} {
		got := env(c.example, c.code)
		for n, want := range c.want {
			if got[n] != want {
				t.Errorf("%q: %s=%s, want %q", c.example, n, got[n], want)
			}
		}
	}
	p := &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: []Var{{"CACHE_STORE", "database"}, {"MEMCACHED_PASSWORD", ""}},
		bare: map[string]bool{"MEMCACHED_PASSWORD": true}, required: map[string]bool{"MEMCACHED_PASSWORD": true}}
	if got := lines(decoy(must(t, p), "/.env").Body); got["MEMCACHED_PASSWORD"] == "" {
		t.Error("a required password is left out")
	}
}

// Each case is an example file, what only the code names, the operator's own
// file, and lines of the .env; "" stands for a setting left out.
func TestMailSettingsAgree(t *testing.T) {
	const ses, own = "email-smtp.us-east-1.amazonaws.com", "MAIL_HOST=localhost\nMAIL_USERNAME=\nMAIL_PASSWORD=\n"
	for name, c := range map[string]struct {
		example, code, add string
		want               map[string]string
	}{
		"a port beside the host": {"SMTP_HOST=localhost:1025\nSMTP_PASSWORD=\n", "", "", map[string]string{"SMTP_HOST": ses + ":587"}},
		"where a mail's links lead": {"DB_HOST=127.0.0.1\nMAILER_HOST=http://localhost:3000\nSMTP_SERVER=localhost\nSMTP_PASSWORD=\n", "", "",
			map[string]string{"MAILER_HOST": "http://127.0.0.1:3000", "SMTP_SERVER": ses}},
		"a URL that says TLS": {"DB_HOST=127.0.0.1\nEMAIL_URL=smtp+tls://user:pw@localhost:587\nEMAIL_HOST=\nEMAIL_HOST_USER=\nEMAIL_HOST_PASSWORD=\n", "", "",
			map[string]string{"EMAIL_URL": "smtp+tls://{{aws EMAIL_HOST_PASSWORD}}:{{ses_smtp EMAIL_HOST_PASSWORD}}@" + ses + ":587", "EMAIL_HOST": ses, "EMAIL_HOST_PASSWORD": "{{ses_smtp EMAIL_HOST_PASSWORD}}"}},
		"a key only the code names": {"MAIL_HOST=smtp.sendgrid.net\nMAIL_USERNAME=apikey\nMAIL_PASSWORD=\n", "process.env.POSTMARK_API_KEY", "",
			map[string]string{"MAIL_HOST": "smtp.sendgrid.net", "MAIL_USERNAME": "apikey", "MAIL_PASSWORD": "{{sendgrid MAIL_PASSWORD}}"}},
		"SES in the example": {"MAIL_HOST=email-smtp.eu-west-1.amazonaws.com\nMAIL_USERNAME=\nMAIL_PASSWORD=\n", "process.env.RESEND_API_KEY", "",
			map[string]string{"MAIL_HOST": "email-smtp.eu-west-1.amazonaws.com", "MAIL_PASSWORD": "{{ses_smtp MAIL_PASSWORD}}"}},
		"a region that is none": {"MAIL_HOST=email-smtp.eu-globex-1.amazonaws.com\nMAIL_PASSWORD=\n", "", "", map[string]string{"MAIL_HOST": ses}},
		"a second account's URL": {"SMTP_HOST=\nSMTP_USER=\nSMTP_PASSWORD=\nBULK_SMTP_URL=smtp://localhost:1025\n", "", "",
			map[string]string{"SMTP_PASSWORD": "{{ses_smtp SMTP_PASSWORD}}", "BULK_SMTP_URL": "smtp://{{aws BULK_SMTP_URL}}:{{ses_smtp BULK_SMTP_URL}}@" + ses + ":587"}},
		"beside a provider's API": {"DB_HOST=127.0.0.1\nMAIL_DRIVER=ses\nMAIL_HOST=\nMAIL_PASSWORD=\nBULK_SMTP_HOST=\nBULK_SMTP_PASSWORD=\nEMAIL_URL=smtp://localhost:1025\n", "", "",
			map[string]string{"MAIL_DRIVER": "ses", "MAIL_PASSWORD": "", "BULK_SMTP_HOST": ses, "BULK_SMTP_PASSWORD": "{{ses_smtp BULK_SMTP_PASSWORD}}", "EMAIL_URL": ""}},
		"a password a trap shows": {own + "EMAIL_URL=smtp://localhost:1025\n", "", `{"decoys":[{"id":"own","path":"/mail.txt","content_type":"text/plain","body":"{{hex MAIL_PASSWORD}}"}]}`,
			map[string]string{"MAIL_HOST": "smtp.shop.internal", "MAIL_USERNAME": "noreply@shop.internal", "MAIL_PASSWORD": "{{hex MAIL_PASSWORD}}", "EMAIL_URL": "smtp://noreply%40shop.internal:{{hex MAIL_PASSWORD}}@smtp.shop.internal:587"}},
		"the operator's server": {own + "EMAIL_URL=smtp://localhost:1025\n", "", `{"env_defaults":{"MAIL_HOST":"relay.shop.internal"}}`,
			map[string]string{"MAIL_HOST": "relay.shop.internal", "MAIL_USERNAME": "noreply@shop.internal", "MAIL_PASSWORD": "{{hex MAIL_PASSWORD}}", "EMAIL_URL": "smtp://noreply%40shop.internal:{{hex MAIL_PASSWORD}}@relay.shop.internal:587"}},
		"the operator's user": {own, "", `{"env_defaults":{"MAIL_USERNAME":"mailer"}}`,
			map[string]string{"MAIL_HOST": "smtp.shop.internal", "MAIL_USERNAME": "mailer", "MAIL_PASSWORD": "{{hex MAIL_PASSWORD}}"}},
		"TLS turned off":        {"EMAIL_HOST=\nEMAIL_PORT=587\nEMAIL_USE_TLS=False\nEMAIL_HOST_PASSWORD=\nMAIL_ENCRYPTION=null\n", "", "", map[string]string{"EMAIL_USE_TLS": "True", "MAIL_ENCRYPTION": "tls"}},
		"TLS from the start":    {"EMAIL_HOST=\nEMAIL_PORT=465\nEMAIL_USE_TLS=False\nEMAIL_HOST_PASSWORD=\n", "", "", map[string]string{"EMAIL_USE_TLS": "False"}},
		"SSL is on":             {"EMAIL_HOST=\nEMAIL_PORT=1025\nEMAIL_USE_TLS=False\nEMAIL_USE_SSL=True\nEMAIL_HOST_PASSWORD=\n", "", "", map[string]string{"EMAIL_USE_TLS": "False", "EMAIL_USE_SSL": "True"}},
		"SSL is off":            {"EMAIL_HOST=\nEMAIL_USE_TLS=False\nEMAIL_USE_SSL=False\nEMAIL_HOST_PASSWORD=\n", "", "", map[string]string{"EMAIL_USE_TLS": "True", "EMAIL_USE_SSL": "False"}},
		"links, with no scheme": {"DB_HOST=127.0.0.1\nMAILER_HOST=localhost:3000\nSMTP_SERVER=localhost\nSMTP_PASSWORD=\n", "", "", map[string]string{"MAILER_HOST": "localhost:3000", "SMTP_SERVER": ses}},
		"a second URL by its middle": {"SMTP_HOST=\nSMTP_PASSWORD=\nSMTP_BULK_URL=smtp://localhost:1025\n", "", "",
			map[string]string{"SMTP_BULK_URL": "smtp://{{aws SMTP_BULK_URL}}:{{ses_smtp SMTP_BULK_URL}}@" + ses + ":587"}},
		"the operator's server as a URL": {"SMTP_HOST=\nSMTP_USER=\nSMTP_PASSWORD=\nEMAIL_SERVER=smtp://localhost:1025\n", "", `{"env_defaults":{"EMAIL_SERVER":"smtp://news%40shop.example:{{alnum24 SMTP_PASSWORD}}@relay.shop.internal:587"}}`,
			map[string]string{"SMTP_HOST": "relay.shop.internal", "SMTP_USER": "news@shop.example", "EMAIL_SERVER": "smtp://news%40shop.example:{{hex SMTP_PASSWORD}}@relay.shop.internal:587"}},
		"the operator's server by IPv6": {own + "EMAIL_URL=smtp://localhost:1025\n", "", `{"env_defaults":{"MAIL_HOST":"::1"}}`,
			map[string]string{"MAIL_HOST": "::1", "EMAIL_URL": "smtp://noreply%40shop.internal:{{hex MAIL_PASSWORD}}@[::1]:587"}},
		"two accounts at two services": {"MAIL_HOST=smtp.sendgrid.net\nMAIL_USERNAME=\nMAIL_PASSWORD=\nBULK_SMTP_HOST=smtp.postmarkapp.com\nBULK_SMTP_PASSWORD=\n", "", "",
			map[string]string{"MAIL_HOST": "smtp.sendgrid.net", "MAIL_USERNAME": "apikey", "MAIL_PASSWORD": "{{sendgrid MAIL_PASSWORD}}", "BULK_SMTP_HOST": "smtp.postmarkapp.com", "BULK_SMTP_PASSWORD": "{{uuid BULK_SMTP_PASSWORD}}"}},
		"two accounts, one at SES": {"MAIL_HOST=email-smtp.eu-west-1.amazonaws.com\nMAIL_PASSWORD=\nBULK_SMTP_HOST=smtp.sendgrid.net\nBULK_SMTP_PASSWORD=\n", "", "",
			map[string]string{"MAIL_HOST": "email-smtp.eu-west-1.amazonaws.com", "MAIL_PASSWORD": "{{ses_smtp MAIL_PASSWORD}}", "BULK_SMTP_HOST": "smtp.sendgrid.net", "BULK_SMTP_PASSWORD": "{{sendgrid BULK_SMTP_PASSWORD}}"}},
		"a second account that names no service": {"MAIL_HOST=smtp.sendgrid.net\nMAIL_PASSWORD=\nBULK_SMTP_HOST=\nBULK_SMTP_PASSWORD=\n", "", "",
			map[string]string{"BULK_SMTP_HOST": "smtp.sendgrid.net", "BULK_SMTP_PASSWORD": "{{sendgrid BULK_SMTP_PASSWORD}}"}},
		"a URL and a password, and no host": {"DB_HOST=127.0.0.1\nEMAIL_URL=smtp://localhost:1025\nMAIL_USERNAME=\nMAIL_PASSWORD=\n", "", "",
			map[string]string{"EMAIL_URL": "smtp://{{aws MAIL_PASSWORD}}:{{ses_smtp MAIL_PASSWORD}}@" + ses + ":587", "MAIL_USERNAME": "{{aws MAIL_PASSWORD}}", "MAIL_PASSWORD": "{{ses_smtp MAIL_PASSWORD}}"}},
		"the operator's password": {"DB_HOST=127.0.0.1\nEMAIL_URL=smtp://localhost:1025\nMAIL_PASSWORD=\n", "", `{"env_defaults":{"MAIL_PASSWORD":"{{alnum24 MAIL_PASSWORD}}"}}`,
			map[string]string{"EMAIL_URL": "smtp://noreply%40shop.internal:{{alnum24 MAIL_PASSWORD}}@smtp.shop.internal:587", "MAIL_PASSWORD": "{{alnum24 MAIL_PASSWORD}}"}},
		"TLS, and no password": {"EMAIL_HOST=localhost\nEMAIL_USE_TLS=False\n", "", "", map[string]string{"EMAIL_USE_TLS": "False", "EMAIL_HOST": "localhost"}},
	} {
		p, err := Inspect(tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": c.example, "a.js": c.code}), "")
		if err != nil {
			t.Fatal(err)
		}
		var added [][]byte
		if c.add != "" {
			added = append(added, []byte(c.add))
		}
		body := decoy(must(t, p, added...), "/.env").Body
		got := lines(body)
		for n, want := range c.want {
			if got[n] != want {
				t.Errorf("%s: %s=%s, want %q in\n%s", name, n, got[n], want, body)
			}
		}
	}
}

// Credentials stay where scan cannot tell that nothing picks their service.
func TestAServiceThatMayBeInUseKeepsItsCredentials(t *testing.T) {
	const aws = "process.env.AWS_ACCESS_KEY_ID; process.env.AWS_SECRET_ACCESS_KEY"
	for example, c := range map[string]struct {
		code string
		have map[string]bool
	}{
		"CACHE_DRIVER=ioredis\nSESSION_DRIVER=file\nREDIS_HOST=localhost\nREDIS_PASSWORD=\n":                        {"", map[string]bool{"REDIS_PASSWORD": true}},
		"CACHE_BACKEND=django_redis.cache.RedisCache\nSESSION_DRIVER=file\nREDIS_HOST=localhost\nREDIS_PASSWORD=\n": {"", map[string]bool{"REDIS_PASSWORD": true}},
		"SESSION_DRIVER=file\nREDIS_HOST=localhost\nREDIS_PASSWORD=\n":                                              {"process.env.CACHE_DRIVER || 'redis'", map[string]bool{"REDIS_PASSWORD": true}},
		"CACHE_DRIVER=array\nSESSION_DRIVER=file\nREDIS_HOST=localhost\nREDIS_PASSWORD=\n":                          {"", map[string]bool{"REDIS_PASSWORD": false}},
		"FILESYSTEM_DISK=sftp\nFILESYSTEM_CLOUD=s3\nSFTP_HOST=\nSFTP_USERNAME=\nSFTP_PASSWORD=\n":                   {"", map[string]bool{"SFTP_PASSWORD": true}},
		"FILESYSTEM_DISK=local\nMAIL_MAILER=ses\nPORT=1\n":                                                          {aws, map[string]bool{"AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true}},
		"FILESYSTEM_DISK=local\nPORT=1\n":                                                                           {aws, map[string]bool{"AWS_ACCESS_KEY_ID": false, "AWS_SECRET_ACCESS_KEY": false}},
		"BROADCAST_DRIVER=log\nPUSHER_APP_ID=\nPUSHER_APP_KEY=\nPUSHER_APP_SECRET=\n":                               {"", map[string]bool{"PUSHER_APP_ID": false, "PUSHER_APP_SECRET": false}},
		"BROADCAST_DRIVER=pusher\nPUSHER_APP_ID=\nPUSHER_APP_KEY=\nPUSHER_APP_SECRET=\n":                            {"", map[string]bool{"PUSHER_APP_ID": true, "PUSHER_APP_SECRET": true}},
	} {
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": example, "a.js": c.code}), "")
		got := lines(body)
		for n, want := range c.have {
			if (got[n] != "") != want {
				t.Errorf("%q: %s=%q, want one: %v", example, n, got[n], want)
			}
		}
	}
}

// A name of many parts is not read again from each.
func TestALongMailNameIsReadOnce(t *testing.T) {
	at := time.Now()
	envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`,
		".env.example": "MAIL_HOST=localhost\nMAIL_PASSWORD=\n" + strings.Repeat("SMTP_", 2_000) + "PASSWORX=true\n"}), "")
	if took := time.Since(at); took > 30*time.Second {
		t.Error(took)
	}
}

// An app that does not start without its mail server's settings has them
// beside a provider's API too, at that provider.
func TestRequiredMailSettingsBesideAnAPI(t *testing.T) {
	_, body := envOf(t, tree(t, map[string]string{"requirements.txt": "fastapi\npydantic-settings\n", ".env.example": "DB_HOST=127.0.0.1\nMAIL_PROVIDER=resend\nSMTP_HOST=localhost\n",
		"app/config.py": "class Settings(BaseSettings):\n    SMTP_HOST: str\n    SMTP_USER: str\n    SMTP_PASSWORD: str\n"}), "")
	got := lines(body)
	if got["MAIL_PROVIDER"] != "resend" || got["SMTP_HOST"] != "smtp.resend.com" || got["SMTP_USER"] != "resend" || !strings.HasPrefix(got["SMTP_PASSWORD"], "{{resend ") {
		t.Errorf("%s", body)
	}
}

// A setting that a trap shows too stays, whatever the drivers pick.
func TestASettingATrapShowsIsKept(t *testing.T) {
	const example = "DB_HOST=127.0.0.1\nDB_PASSWORD=\nCACHE_STORE=file\nREDIS_HOST=127.0.0.1\nREDIS_PASSWORD=\nMAIL_MAILER=postmark\nMAIL_HOST=127.0.0.1\nMAIL_PASSWORD=\n"
	for _, n := range []string{"REDIS_PASSWORD", "MAIL_PASSWORD"} {
		p, err := Inspect(tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": example}), "")
		if err != nil {
			t.Fatal(err)
		}
		plan := must(t, p, []byte(`{"decoys":[{"id":"my-notes","path":"/notes.txt","content_type":"text/plain","body":"`+n+`={{hex `+n+`}}\n"}]}`))
		for _, x := range []string{"REDIS_PASSWORD", "MAIL_PASSWORD"} {
			want := ""
			if x == n {
				want = "{{hex " + x + "}}"
			}
			if got := lines(decoy(plan, "/.env").Body)[x]; got != want {
				t.Errorf("with %s in a trap: %s=%s, want %q", n, x, got, want)
			}
		}
	}
}

// The operator's setting is known by the name its template makes.
func TestTheOperatorsNameMayBeATemplate(t *testing.T) {
	p, err := Inspect(tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": "MAIL_HOST=127.0.0.1\nMAIL_USERNAME=\nMAIL_PASSWORD=\n"}), "")
	if err != nil {
		t.Fatal(err)
	}
	for range 10 { // the same every time, also beside the plain name
		if got := lines(decoy(must(t, p, []byte(`{"env_defaults":{"MAIL_HOST":"other.shop.internal","[[ \"MAIL_HOST\" ]]":"relay.shop.internal"}}`)), "/.env").Body); got["MAIL_HOST"] != "relay.shop.internal" {
			t.Fatalf("MAIL_HOST=%s", got["MAIL_HOST"])
		}
	}
}

// A driver the code does not take leaves the app with its mail server, and one
// that is put back is not said to be missing.
func TestAMailDriverIsWhatTheCodeTakes(t *testing.T) {
	for _, c := range []struct{ field, server, driver, host string }{
		{"Literal['smtp']", "smtp.sendgrid.net", "smtp", "smtp.sendgrid.net"},
		{"Literal['smtp']", "email-smtp.eu-west-1.amazonaws.com", "smtp", "email-smtp.eu-west-1.amazonaws.com"},
		{"Literal['smtp', 'postmark']", "smtp.sendgrid.net", "postmark", ""},
		{"Literal['smtp', 'Postmark']", "smtp.sendgrid.net", "Postmark", ""},
		{"str", "smtp.sendgrid.net", "postmark", ""},
	} {
		example := "DB_HOST=127.0.0.1\nMAIL_DRIVER=postmark\nMAIL_HOST=" + c.server + "\nMAIL_USERNAME=\nMAIL_PASSWORD=\n"
		p, err := Inspect(tree(t, map[string]string{"requirements.txt": "fastapi\npydantic-settings\n", ".env.example": example,
			"app/config.py": "class Settings(BaseSettings):\n    MAIL_DRIVER: " + c.field + "\n"}), "")
		if err != nil {
			t.Fatal(err)
		}
		got := lines(decoy(must(t, p), "/.env").Body)
		if got["MAIL_DRIVER"] != c.driver || got["MAIL_HOST"] != c.host || (got["MAIL_PASSWORD"] != "") != (c.host != "") || len(p.Unfilled) > 0 {
			t.Errorf("%s: MAIL_DRIVER=%s MAIL_HOST=%s MAIL_PASSWORD=%s, left out: %v", c.field, got["MAIL_DRIVER"], got["MAIL_HOST"], got["MAIL_PASSWORD"], p.Unfilled)
		}
	}
}
