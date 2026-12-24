package scan

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

// Whatever the length drawn for a plan, what is of use only together is all
// there or not at all.
func TestTheEnvFileIsCutBetweenGroups(t *testing.T) {
	var b strings.Builder
	b.WriteString("DB_HOST=\nDB_PASSWORD=\n")
	for i := range 14 {
		c := string(rune('A' + i))
		fmt.Fprintf(&b, "%s_USERNAME=\n%s_PASSWORD=\n%s_ENABLED=false\nPAGE_%s=1\n", c, c, c, c)
	}
	b.WriteString("MAIL_MAILER=log\nMAIL_HOST=\nMAIL_PORT=2525\nMAIL_USERNAME=\nMAIL_PASSWORD=\nMAIL_FROM_ADDRESS=\nAWS_ACCESS_KEY_ID=\nAWS_SECRET_ACCESS_KEY=\nAWS_BUCKET=\nTELEGRAM_ENABLED=false\nTELEGRAM_BOT_TOKEN=\n")
	dir := tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": b.String()})
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	cut := false
	for range 30 {
		_, body := envOf(t, dir, "")
		got := lines(body)
		groups := [][]string{{"MAIL_MAILER", "MAIL_HOST", "MAIL_PORT", "MAIL_USERNAME", "MAIL_PASSWORD", "MAIL_FROM_ADDRESS"},
			{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_BUCKET"}, {"TELEGRAM_ENABLED", "TELEGRAM_BOT_TOKEN"}}
		for i := range 14 {
			c := string(rune('A' + i))
			groups = append(groups, []string{c + "_USERNAME", c + "_PASSWORD", c + "_ENABLED"})
		}
		for _, g := range groups {
			n := 0
			for _, name := range g {
				if _, ok := got[name]; ok {
					n++
				}
			}
			if cut = cut || n == 0; n != 0 && n != len(g) {
				t.Fatalf("%d of %v in\n%s", n, g, body)
			}
			if on := g[len(g)-1]; n > 0 && strings.HasSuffix(on, "_ENABLED") && got[on] != "true" {
				t.Fatalf("%s=%s beside its password", on, got[on])
			}
		}
		if got["MAIL_MAILER"] != "smtp" {
			t.Fatalf("MAIL_MAILER=%s beside a mail server", got["MAIL_MAILER"])
		}
	}
	if !cut {
		t.Error("nothing was left out: the file is too short to try this")
	}
}

// What the code requires stays, over the length too.
func TestWhatTheCodeRequiresIsNeverCut(t *testing.T) {
	p := &Project{Stack: "generic", Org: "acme", Repo: "shop", required: map[string]bool{}}
	for i := range 80 {
		n := fmt.Sprintf("N%d_SECRET", i)
		p.Env, p.required[n] = append(p.Env, Var{n, ""}), true
	}
	if got := lines(decoy(must(t, p), "/.env").Body); len(got) < 80 {
		t.Errorf("%d settings", len(got))
	}
}

func TestOneObjectStoreIsNamed(t *testing.T) {
	all := []Var{{"SWIFT_USERNAME", ""}, {"SWIFT_PASSWORD", ""}, {"AZURE_STORAGE_ACCOUNT", ""}, {"AZURE_STORAGE_ACCESS_KEY", ""}, {"AZURE_CONTAINER_NAME", ""},
		{"S3_ENABLED", "false"}, {"S3_BUCKET", "files.acme.example"}, {"S3_ALIAS_HOST", "files.acme.example"}, {"AWS_ACCESS_KEY_ID", ""}, {"AWS_SECRET_ACCESS_KEY", ""}}
	env := func(p *Project, vars ...Var) (string, map[string]string) {
		p.Stack, p.Org, p.Repo, p.Env = "generic", "acme", "shop-web", vars
		b := decoy(must(t, p), "/.env").Body
		return b, lines(b)
	}
	body, got := env(&Project{}, all...)
	if strings.Contains(body, "SWIFT") || strings.Contains(body, "AZURE") || strings.Contains(body, "ALIAS") || got["S3_ENABLED"] != "true" || got["S3_BUCKET"] != "shop-web-uploads-100000" || got["AWS_ACCESS_KEY_ID"] == "" {
		t.Errorf("S3 and others:\n%s", body)
	}
	// One the example lists is before one only the code names.
	body, got = env(&Project{bare: map[string]bool{"S3_ENABLED": false, "S3_BUCKET": true, "S3_ALIAS_HOST": true, "AWS_ACCESS_KEY_ID": true, "AWS_SECRET_ACCESS_KEY": true, "SWIFT_USERNAME": true, "SWIFT_PASSWORD": true}}, all...)
	if strings.Contains(body, "SWIFT") || strings.Contains(body, "S3_") || strings.Contains(body, "AWS") || got["AZURE_STORAGE_ACCOUNT"] != "shopweb100000" || got["AZURE_CONTAINER_NAME"] != "uploads" ||
		got["AZURE_STORAGE_ACCESS_KEY"] != "{{azure_storage AZURE_STORAGE_ACCESS_KEY}}" {
		t.Errorf("the example's Azure:\n%s", body)
	}
	// AWS keys for something else are no store's.
	if body, got = env(&Project{}, all[2], all[3], all[4], all[8], all[9]); got["AWS_ACCESS_KEY_ID"] != "" && got["AZURE_STORAGE_ACCOUNT"] == "" {
		t.Errorf("AWS without a bucket:\n%s", body)
	}
}

// A secret whose id the app names, and scan has no value for, goes with it.
func TestAClientSecretComesWithItsID(t *testing.T) {
	got := lines(decoy(must(t, &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: []Var{{"CLOSECOM_CLIENT_ID", ""}, {"CLOSECOM_CLIENT_SECRET", ""}, {"ALGOLIA_APP_ID", ""}, {"ALGOLIA_SECRET", ""},
		{"OIDC_CLIENT_ID", ""}, {"OIDC_CLIENT_SECRET", ""}, {"ENTRA_CLIENT_ID", ""}, {"ENTRA_CLIENT_SECRET", ""}, {"ZOOM_CLIENT_SECRET", ""}}}), "/.env").Body)
	for n, want := range map[string]bool{"CLOSECOM_CLIENT_SECRET": false, "ALGOLIA_SECRET": false, "OIDC_CLIENT_ID": true, "OIDC_CLIENT_SECRET": true, "ENTRA_CLIENT_ID": true, "ENTRA_CLIENT_SECRET": true, "ZOOM_CLIENT_SECRET": true} {
		if (got[n] != "") != want {
			t.Errorf("%s=%s, want it there: %v", n, got[n], want)
		}
	}
	if got["OIDC_CLIENT_ID"] != "shop" || got["ENTRA_CLIENT_ID"] != "{{uuid ENTRA_CLIENT_ID}}" {
		t.Errorf("ids: %v", got)
	}
}

// Keys in the form their service, or the app's own code, takes them.
func TestSecretsInTheFormTheirUserTakes(t *testing.T) {
	m := maker{repo: "shop", secret: "urlsafe43", seed: 7 << 40}
	for name, want := range map[string]string{
		"TURNSTILE_SECRET_KEY": "{{turnstile TURNSTILE_SECRET_KEY}}", "CLOUDFLARE_TURNSTILE_SECRET": "{{turnstile CLOUDFLARE_TURNSTILE_SECRET}}",
		"RESEND_WEBHOOK_SECRET": "whsec_{{alnum32 RESEND_WEBHOOK_SECRET}}", "AXIOM_TOKEN": "xaat-{{uuid AXIOM_TOKEN}}",
		"TRIGGER_SECRET_KEY": "tr_prod_{{alnum24 TRIGGER_SECRET_KEY}}", "TRIGGER_API_KEY": "tr_prod_{{alnum24 TRIGGER_API_KEY}}",
		"VONAGE_SECRET": "{{alnum24 VONAGE_SECRET}}", "AZURE_ACCOUNT_KEY": "{{azure_storage AZURE_ACCOUNT_KEY}}", "AZURE_STORAGE_KEY": "{{azure_storage AZURE_STORAGE_KEY}}",
		"ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY": "{{alnum32 ACTIVE_RECORD_ENCRYPTION_PRIMARY_KEY}}", "AZURE_OPENAI_API_KEY": "{{hex AZURE_OPENAI_API_KEY}}",
	} {
		if got := m.value(name, ""); got != want {
			t.Errorf("%s: got %q, want %q", name, got, want)
		}
	}
	if got := m.value("VONAGE_KEY", ""); !regexp.MustCompile(`^[0-9a-f]{8}$`).MatchString(got) {
		t.Errorf("VONAGE_KEY=%s", got)
	}

	for src, want := range map[string]string{
		"const c = createCipheriv('aes-256-gcm', process.env.APP_ENCRYPTION_KEY, iv)":                       "alnum32",
		"const c = createCipheriv('aes-256-gcm', Buffer.from(process.env.APP_ENCRYPTION_KEY!, 'hex'), iv)":  "hex64",
		"const c = createCipheriv('aes-256-gcm', Buffer.from(process.env.APP_ENCRYPTION_KEY, 'base64'), i)": "base64",
		"const k = scryptSync(process.env.APP_ENCRYPTION_KEY, 's', 32); createCipheriv('aes-256-gcm', k)":   "alnum48",
		"sign(process.env.APP_ENCRYPTION_KEY)":                                                              "alnum48",
	} {
		draw(t, "alnum48", "")
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, "a.js": src}), "")
		if !strings.Contains(body, "APP_ENCRYPTION_KEY={{"+want+" APP_ENCRYPTION_KEY}}\n") {
			t.Errorf("%s: no %s in\n%s", src, want, body)
		}
	}
	_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`,
		".env.example": "# must be 32 bytes for AES256\nA_KEY=\n\n# openssl rand -hex 32\nB_SECRET=\n# `openssl rand -base64 24` makes one\nC_SECRET=\nD_SECRET=\n\nE_SECRET=\n# openssl rand -base64 32\nF_SECRET=\n"}), "")
	for _, want := range []string{"A_KEY={{alnum32 ", "B_SECRET={{hex64 ", "C_SECRET={{alnum32 ", "D_SECRET={{alnum32 ", "E_SECRET={{alnum48 ", "F_SECRET={{alnum48 "} {
		if !strings.Contains(body, want) {
			t.Errorf("no %s in\n%s", want, body)
		}
	}
}

// What only the code names goes with its group, once.
func TestWhatTheCodeNamesStandsWithItsGroup(t *testing.T) {
	_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`,
		".env.example": "ES_HOST=localhost\nES_PASS=\n\nHOOK_SECRET=\n", "a.js": "process.env.LDAP_PASSWORD; process.env.ZOOM_TOKEN; process.env.LDAP_HOST; process.env.LDAP_USER; process.env.ES_API_KEY"}), "")
	const want = `# shop production
ES_HOST=localhost
ES_PASS={{hex ES_PASS}}
ES_API_KEY={{hex ES_API_KEY}}

HOOK_SECRET={{hex HOOK_SECRET}}

LDAP_PASSWORD={{hex LDAP_PASSWORD}}
LDAP_USER=shop
ZOOM_TOKEN={{hex ZOOM_TOKEN}}
NODE_ENV=production

ADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}
ADMIN_EXPORT_PATH=/api/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}
`
	if body != want {
		t.Errorf("got\n%s\nwant\n%s", body, want)
	}
}

const laidOut = `# Read me before you start

# Server
PORT=3000

# Queue
# -----
# How long a job may take
JOB_TIMEOUT=30

# The mail server of Globex, ask Maria
SMTP_HOST=10.1.2.3
# password=hunter22
SMTP_PASSWORD=

# See https://acme.example/keys
STRIPE_SECRET_KEY=
# Stripe
STRIPE_API_VERSION=x
STRIPE_TIMEOUT=20
`

// The file is the example filled in: its order, its blank lines, and of its
// comments what may be served.
func TestTheEnvFileIsLaidOutAsTheExample(t *testing.T) {
	files := map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": laidOut, "a.js": "process.env.EXTRA_TOKEN"}
	const private = `# shop production
# Server
PORT=3000

# Queue
JOB_TIMEOUT=30

SMTP_HOST=email-smtp.us-east-1.amazonaws.com
SMTP_PASSWORD={{ses_smtp SMTP_PASSWORD}}

STRIPE_SECRET_KEY=sk_live_{{alnum24 STRIPE_SECRET_KEY}}
# Stripe
STRIPE_TIMEOUT=20

EXTRA_TOKEN={{hex EXTRA_TOKEN}}
NODE_ENV=production

ADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}
ADMIN_EXPORT_PATH=/api/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}
`
	dir := tree(t, files)
	if _, got := envOf(t, dir, ""); got != private {
		t.Errorf("of a private project: got\n%s\nwant\n%s", got, private)
	}
	// What a public one says is public already.
	if err := os.WriteFile(filepath.Join(dir, "LICENSE"), []byte("Permission is hereby granted, free of charge, to any person"), 0o600); err != nil {
		t.Fatal(err)
	}
	public := strings.Replace(private, "# Queue\n", "# Queue\n# -----\n# How long a job may take\n", 1)
	public = strings.Replace(public, "\nSMTP_HOST", "\n# The mail server of Globex, ask Maria\nSMTP_HOST", 1)
	if _, got := envOf(t, dir, ""); got != public {
		t.Errorf("of a public one: got\n%s\nwant\n%s", got, public)
	}
}

func TestWhichCommentsAreServed(t *testing.T) {
	long := strings.Repeat("words and ", 12)
	for _, c := range []struct {
		lines        []string
		public       bool
		whole, title bool
	}{
		{[]string{"Mailing"}, false, true, false}, {[]string{"Database and cache"}, false, true, false}, {[]string{"Secrets"}, true, true, false},
		{[]string{"Globex"}, false, false, false}, {[]string{"GlobexCo mail"}, false, true, false}, {[]string{"The name of the site."}, true, true, false},
		{[]string{"Mail", "Set MAIL_MAILER=smtp to send"}, false, false, true}, {[]string{"Mail", "Set it to smtp"}, true, true, false},
		{[]string{"The name of your application and", "its MAIN_URL"}, true, false, false}, {[]string{"It is where the", "it is a URL_X"}, true, false, false},
		{[]string{long}, true, false, false}, {[]string{"A=b"}, true, false, false}, {[]string{"see db.acme.com"}, true, false, false}, {[]string{"write to a@b.co"}, true, false, false},
		{[]string{"the token is long"}, true, false, false}, {[]string{"abcDEFghiJKLmnoPQRstu"}, true, false, false}, {[]string{"This is an example"}, true, false, false}, {nil, true, false, false},
	} {
		if whole, title := servedComment(c.lines, "MAIL_GLOBEXCO_TOKEN", c.public); whole != c.whole || title != c.title {
			t.Errorf("%q, public %v: got %v %v, want %v %v", c.lines, c.public, whole, title, c.whole, c.title)
		}
	}
}

// A line drawn across is no title, whatever it is drawn with and however long.
func TestALineDrawnAcrossIsNoText(t *testing.T) {
	for over, want := range map[string]string{
		"# =====\n":                            "",
		"#\n":                                  "",
		"# - -- ---\n":                         "",
		"# " + strings.Repeat("-", 100) + "\n": "# " + strings.Repeat("-", 100) + "\n",
		"# " + strings.Repeat("-", 300) + "\n# Database\n":    "# " + strings.Repeat("-", 100) + "\n# Database\n",
		"# ======\n# Database\n# ======\n":                    "# Database\n",
		"# ==== Database ====\n":                              "# Database\n",
		"# " + strings.Repeat("=", 200) + "\n#\n# Database\n": "# Database\n",
	} {
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": over + "DB_PASSWORD=\n"}), "")
		if strings.HasPrefix(want, "# -") && !strings.Contains(want, "Database") {
			want = "" // with no words around it there is nothing to draw it for
		}
		if !strings.HasPrefix(body, "# shop production\n"+want+"DB_PASSWORD=") {
			t.Errorf("%q: got\n%s", over, body)
		}
		if whole, title := servedComment([]string{"Database", ""}, "DB_PASSWORD", true); whole || title {
			t.Error("an empty line passed for text")
		}
	}
}

// The export's settings are put between two runs of the example's, not in one.
func TestTheExportStandsBetweenRuns(t *testing.T) {
	dir := tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": "PORT=3000\nA_SECRET=\n\nB_SECRET=\nC_SECRET=\n\nD_SECRET=\nE_SECRET=\n"})
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	places := map[int]bool{}
	for range 60 {
		plan, body := envOf(t, dir, "")
		runs := strings.Split(strings.TrimSuffix(body, "\n"), "\n\n")
		i := slices.IndexFunc(plan.Decoys, func(d guard.Decoy) bool { return d.Requires != "" })
		at := slices.IndexFunc(runs, func(r string) bool { return strings.Contains(r, plan.Decoys[i].Requires+"=") })
		if at < 0 || strings.Count(runs[at], "\n") != 1 {
			t.Fatalf("the export's run in\n%s", body)
		}
		places[at] = true
	}
	if len(places) < 3 {
		t.Errorf("always at %v", places)
	}
}

// Every service is reached the way the example reaches the database.
func TestServicesAreReachedOneWay(t *testing.T) {
	for _, c := range []struct{ example, want string }{
		{"DB_HOST=127.0.0.1\nDB_PASSWORD=\nMAIL_HOST=mailpit\nMAIL_PASSWORD=\nREDIS_URL=redis://redis:6379\n", "DB_HOST=127.0.0.1 MAIL_HOST=email-smtp.us-east-1.amazonaws.com REDIS_URL=redis://127.0.0.1:6379/0"},
		{"DATABASE_URL=postgres://u:p@localhost:5450/x\nSMTP_HOST=\nMEMCACHED_HOST=\n", "DATABASE_URL=postgres://shop:{{hex DATABASE_URL}}@localhost:5432/shop SMTP_HOST=localhost MEMCACHED_HOST=localhost"},
		{"DB_HOST=postgres\nDB_PASSWORD=\nREDIS_HOST=localhost\nMEMCACHED_HOST=127.0.0.1\n", "DB_HOST=postgres REDIS_HOST=redis MEMCACHED_HOST=memcached"},
		{"DB_HOST=127.0.0.1\nDB_PASSWORD=\nMEILI_HOST=http://127.0.0.1:7700\n", "DB_HOST=127.0.0.1 MEILI_HOST=http://127.0.0.1:7700"},
		{"DB_HOST=postgres\nDB_PASSWORD=\nMEILI_HOST=http://localhost:7700\n", "DB_HOST=postgres MEILI_HOST=http://meili:7700"},
		{"DB_HOST=\nDB_PASSWORD=\nHTTP_HOST=0.0.0.0\n", "DB_HOST=db HTTP_HOST=0.0.0.0"},
		{"MONGO_URL=mongodb://localhost/x\nREDIS_HOST=\n", "MONGO_URL=mongodb://shop:{{hex MONGO_URL}}@localhost:27017/shop REDIS_HOST=localhost"},
		{"DB_HOST=localhost\nDB_PASSWORD=\nCACHE_DRIVER=redis\n", "DB_HOST=localhost CACHE_DRIVER=redis"},
	} {
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": c.example}), "")
		for _, w := range strings.Fields(strings.ReplaceAll(c.want, "{{hex ", "{{hex_")) {
			if w = strings.ReplaceAll(w, "{{hex_", "{{hex "); !strings.Contains(body, "\n"+w+"\n") {
				t.Errorf("%q: no %s in\n%s", c.example, w, body)
			}
		}
	}
}
