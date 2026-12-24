package scan

import (
	"strings"
	"testing"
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
