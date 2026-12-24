package scan

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// lines gives a .env's settings by name.
func lines(body string) map[string]string {
	out := map[string]string{}
	for l := range strings.Lines(body) {
		if n, v, ok := strings.Cut(strings.TrimSuffix(l, "\n"), "="); ok {
			out[n] = v
		}
	}
	return out
}

func holdsLines(t *testing.T, body string, want map[string]string, not ...string) {
	t.Helper()
	got := lines(body)
	for n, v := range want {
		if got[n] != v {
			t.Errorf("%s: got %q, want %q", n, got[n], v)
		}
	}
	for _, n := range not {
		if v, ok := got[n]; ok {
			t.Errorf("%s=%s is in the file", n, v)
		}
	}
	if t.Failed() {
		t.Log(body)
	}
}

// A part of a repository is scanned with the example env file at its top:
// the names the part's own code reads, with the values given there, and the
// repository's name in place of backend.
func TestAPartReadsTheRepositorysExample(t *testing.T) {
	root := tree(t, map[string]string{
		".git/HEAD":                "ref: refs/heads/main\n",
		"package.json":             `{"name":"parcel-monorepo","private":true}`,
		".env.example":             "MAIL_TRANSPORT=smtp\nTAX_MODE=strict\nVITE_THEME=dark\nFRONT_TOKEN=\nDATABASE_URL=mysql://u:p@localhost/x\n",
		".env.extra.example":       "TAX_MODE=\nSTRIPE_SECRET_KEY=\n",
		".env":                     "TAX_MODE=real_value_never_read\n",
		"backend/requirements.txt": "fastapi\n",
		"backend/app.py":           "import os\nT = os.getenv('TAX_MODE')\nD = os.getenv('DATABASE_URL')\nS = os.getenv('STRIPE_SECRET_KEY')\nM = os.getenv('MAIL_TRANSPORT')\n",
	})
	p, err := Inspect(filepath.Join(root, "backend"), "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []Var{{"MAIL_TRANSPORT", "smtp"}, {"TAX_MODE", "strict"}, {"DATABASE_URL", "mysql://u:p@localhost/x"}, {"STRIPE_SECRET_KEY", ""}}; !slices.Equal(p.Env, want) {
		t.Errorf("settings %v, want %v", p.Env, want)
	}
	if p.Repo != "parcel" || p.Org != "parcel" {
		t.Errorf("the project is %s/%s", p.Org, p.Repo)
	}
	holdsLines(t, decoy(must(t, p), "/.env").Body, map[string]string{"MAIL_TRANSPORT": "smtp", "DATABASE_URL": "mysql://parcel:{{hex DATABASE_URL}}@localhost:3306/parcel"}, "VITE_THEME", "FRONT_TOKEN")

	// Of a folder in no repository, what is over it is not read.
	if err := os.RemoveAll(filepath.Join(root, ".git")); err != nil {
		t.Fatal(err)
	}
	if p, err = Inspect(filepath.Join(root, "backend"), ""); err != nil || p.Repo != "backend" || slices.Contains(p.Env, Var{"TAX_MODE", "strict"}) {
		t.Errorf("%v: %s %v", err, p.Repo, p.Env)
	}
}

// A link over the app is not followed, whatever it is called.
func TestALinkedExampleOverTheAppIsNotRead(t *testing.T) {
	root := tree(t, map[string]string{".git/HEAD": "", ".env": "API_TOKEN=real_value_never_read\n", "api/requirements.txt": "flask\n", "api/app.py": "import os\nos.getenv('API_TOKEN')\n"})
	if err := os.Symlink(".env", filepath.Join(root, ".env.example")); err != nil {
		t.Skip(err)
	}
	p, err := Inspect(filepath.Join(root, "api"), "")
	if err != nil || !slices.Equal(p.Env, []Var{{"API_TOKEN", ""}}) {
		t.Errorf("%v: %v", err, p.Env)
	}
}

// The settings of a workspace's app are read by the packages it is built
// with too: a shared mailer, and not one it does not list. An app with an
// example of its own lists what it needs there.
func TestAWorkspaceAppsPackagesCount(t *testing.T) {
	files := map[string]string{
		".git/HEAD":                  "",
		"package.json":               `{"name":"parcel","workspaces":["apps/*","packages/*"]}`,
		".env.example":               "SMTP_HOST=\nSMTP_PASSWORD=\nDATABASE_URL=\nCRM_API_KEY=\n",
		"apps/web/package.json":      `{"name":"@parcel/web","dependencies":{"next":"16","@parcel/mail":"workspace:*"}}`,
		"apps/web/app/page.tsx":      "export default () => null\n",
		"packages/mail/package.json": `{"name":"@parcel/mail","dependencies":{"@parcel/db":"workspace:*"}}`,
		"packages/mail/index.ts":     "export const c = { host: process.env.SMTP_HOST, pass: process.env.SMTP_PASSWORD }\n",
		"packages/db/package.json":   `{"name":"@parcel/db"}`,
		"packages/db/schema.prisma":  "datasource db {\n  url = env(\"DATABASE_URL\")\n}\n",
		"packages/crm/package.json":  `{"name":"@parcel/crm"}`,
		"packages/crm/index.ts":      "process.env.CRM_API_KEY\n",
	}
	at := func(files map[string]string) *Project {
		p, err := Inspect(filepath.Join(tree(t, files), "apps/web"), "")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	if p := at(files); !slices.Equal(p.Env, []Var{{"SMTP_HOST", ""}, {"SMTP_PASSWORD", ""}, {"DATABASE_URL", ""}}) || p.Org != "parcel" || p.Repo != "parcel" {
		t.Errorf("%s/%s %v", p.Org, p.Repo, p.Env)
	}
	files["apps/web/.env.example"] = "PORT=3000\n"
	if p := at(files); !slices.Equal(p.Env, []Var{{"PORT", "3000"}}) {
		t.Errorf("with an example of its own: %v", p.Env)
	}
}

// A part that has a name of its own keeps it.
func TestOnlyARolesNameGivesWay(t *testing.T) {
	for name, want := range map[string]string{"api-v2": "parcel", "backend": "parcel", "web": "parcel", "billing": "billing", "billing-api": "billing-api", "parcel-backend": "parcel", "parcel-api-server": "parcel", "parcel-billing": "parcel-billing", "webhooks": "webhooks"} {
		root := tree(t, map[string]string{".git/HEAD": "", "package.json": `{"name":"parcel"}`, "x/package.json": `{"name":"@acme/` + name + `","dependencies":{"express":"5"}}`})
		p, err := Inspect(filepath.Join(root, "x"), "")
		if err != nil || p.Repo != want || p.Org != "acme" {
			t.Errorf("%s: %v %s/%s, want %s", name, err, p.Org, p.Repo, want)
		}
	}
}

func pyApp(t *testing.T, deps, file, src string) (*Project, string) {
	t.Helper()
	p, err := Inspect(tree(t, map[string]string{"requirements.txt": deps, file: src}), "")
	if err != nil {
		t.Fatal(err)
	}
	p.Org, p.Repo = "shop", "shop"
	return p, decoy(must(t, p), "/.env").Body
}

// The fields of a settings class: a Literal takes one of its values alone, an
// app does not start without a field that has no default, and mail is sent
// from somewhere.
func TestASettingsClassIsHonoured(t *testing.T) {
	p, body := pyApp(t, "fastapi\n", "app/config.py", `
from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    """The settings.

    Note: a word in here is no field.
    """
    PROJECT_NAME: str
    APP_ENV: Literal["development"] | None = None
    STAGE_ENV: Literal[
        "dev", "prod"
    ] = "dev"
    TEST_KIND: Literal["a"] = "a"
    RUN_ENVIRONMENT: Literal["development", "qa"]
    DB_ENGINE: Literal["postgresql", "sqlite"] = "postgresql"
    LOG_LEVEL: Literal["debug", "info"] = "info"
    SECRET_KEY: str = Field(..., min_length=32, description="signs the tokens")
    PAGE_SIZE: int = Field(default=20, gt=0)
    PLAN_KIND: str = Field(plans.FREE, max_length=9)
    AREA_NAME: str = Field(alias="AREA")
    REGION_CODE: str
    nested: MailSettings
    SMTP_HOST: str | None = None
    SMTP_PASSWORD: str | None = None
    EMAILS_FROM_EMAIL: EmailStr | None = None

    def url(self) -> str:
        SCHEME_NAME: str
        return ""
`)
	holdsLines(t, body, map[string]string{"PROJECT_NAME": "shop", "STAGE_ENV": "prod", "RUN_ENVIRONMENT": "development", "SECRET_KEY": "{{hex SECRET_KEY}}",
		"SMTP_HOST": "email-smtp.us-east-1.amazonaws.com", "SMTP_PASSWORD": "{{ses_smtp SMTP_PASSWORD}}", "EMAILS_FROM_EMAIL": "noreply@shop.internal"}, "APP_ENV", "ENVIRONMENT", "NOTE", "NESTED", "REGION_CODE", "SCHEME_NAME", "PLAN_KIND")
	if !slices.Equal(p.Unfilled, []string{"REGION_CODE", "AREA"}) { // AREA_NAME by its alias
		t.Errorf("required, and left out: %v", p.Unfilled)
	}
}

// A Literal's word may be something real: it is served only where any other
// example would be, and a secret stays a fake one.
func TestALiteralsOwnWordsAreNotServed(t *testing.T) {
	p, body := pyApp(t, "fastapi\n", "app/config.py", `
class Settings(BaseSettings):
    DB_HOST: Literal["db7.corp.acme.example"]
    TENANT: Literal["globex-emea"]
    APP_ENVIRONMENT: Literal["acme-eu-7"]
    ADMIN_PIN: Literal["4821"]
    SIGNING_MODE: Literal["k9f3Qz81LmPx77ab"]
    API_TOKEN: Literal["tok_live_8841aa"]
    DB_ENGINE: Literal["mysql"]
    ENVIRONMENT: Literal["local", "staging", "production"] = "local"
    FASTAPI_ENV: Literal["development"] | None = None
`)
	holdsLines(t, body, map[string]string{"API_TOKEN": "{{hex API_TOKEN}}", "DB_ENGINE": "mysql", "ENVIRONMENT": "production"},
		"DB_HOST", "TENANT", "APP_ENVIRONMENT", "ADMIN_PIN", "SIGNING_MODE", "FASTAPI_ENV")
	for _, real := range []string{"corp.acme", "globex", "acme-eu", "4821", "k9f3", "tok_live"} {
		if strings.Contains(body, real) {
			t.Errorf("%s is served", real)
		}
	}
	if want := []string{"DB_HOST", "TENANT", "APP_ENVIRONMENT", "ADMIN_PIN", "SIGNING_MODE"}; !slices.Equal(p.Unfilled, want) {
		t.Errorf("left out: %v, want %v", p.Unfilled, want)
	}
}

func TestOneOf(t *testing.T) {
	for _, c := range []struct {
		takes          []string
		value, example string
		env, needs     bool
		want           string
	}{
		{[]string{"development"}, "production", "", true, false, ""},
		{[]string{"development"}, "production", "", true, true, "development"},
		{[]string{"local", "staging", "production"}, "production", "local", true, false, "production"},
		{[]string{"local", "staging"}, "production", "local", true, false, "staging"},
		{[]string{"Dev", "Prod"}, "production", "Dev", true, false, "Prod"},
		{[]string{"mysql", "postgresql"}, "postgres", "mysql", false, false, "postgresql"},
		{[]string{"json", "console"}, "text", "console", false, false, "console"},
		{[]string{"json", "console"}, "text", "", false, false, ""},
		{[]string{"json", "console"}, "", "", false, true, "json"},
	} {
		if got := oneOf(c.takes, c.value, c.example, c.env, c.needs); got != c.want {
			t.Errorf("%+v: got %q", c, got)
		}
	}
}

// What a Django app refuses to run without when DEBUG is off is in the file:
// its client hosts, and a private key that parses. The password of a key
// written in the clear is not, nor what the settings read out of a dict.
func TestALiveDjangoAppsRequirements(t *testing.T) {
	const src = `
import os
DEBUG = os.environ.get("DEBUG", "True") == "True"
ALLOWED_CLIENT_HOSTS = os.environ.get("ALLOWED_CLIENT_HOSTS")
if not ALLOWED_CLIENT_HOSTS and not DEBUG:
    raise ImproperlyConfigured(
        "ALLOWED_CLIENT_HOSTS environment variable must be set when DEBUG=False."
    )
RSA_PRIVATE_KEY = os.environ.get("RSA_PRIVATE_KEY", None)
RSA_PRIVATE_PASSWORD = os.environ.get("RSA_PRIVATE_PASSWORD", None)
RATE_PLAN = os.environ.get("RATE_PLAN")
JOB_KIND = os.environ.get("JOB_KIND", "quick")
DATABASES = {"default": {"HOST": os.environ["DB_HOST"], "NAME": os.environ["DB_NAME"], "OPTIONS": os.environ["DB_OPTIONS"]}}
# OLD = os.environ["OLD_PLAN"]
os.environ["DJANGO_STAGE"] = "x"
EMAIL_HOST_PASSWORD = email_config.get("EMAIL_HOST_PASSWORD", "")
def key():
    if not RSA_PRIVATE_KEY:
        raise ImproperlyConfigured("RSA_PRIVATE_KEY is required when DEBUG mode is disabled.")
    raise ValueError("RATE_PLAN must be set to enable limits.")
    raise ValueError("JOB_KIND is missing")
`
	p, body := pyApp(t, "django\n", "shop/settings.py", src)
	holdsLines(t, body, map[string]string{"DEBUG": "False", "ALLOWED_CLIENT_HOSTS": "*", "DB_HOST": "db", "DB_NAME": "shop"}, "RSA_PRIVATE_PASSWORD", "EMAIL_HOST_PASSWORD", "SECRET_KEY")
	_, rest, _ := strings.Cut(body, `RSA_PRIVATE_KEY="`)
	b, _ := pem.Decode([]byte(strings.ReplaceAll(rest, `"`, "\n")))
	if b == nil {
		t.Fatalf("no key in\n%s", body)
	}
	if k, err := x509.ParsePKCS8PrivateKey(b.Bytes); err != nil {
		t.Error(err)
	} else if _, ok := k.(*rsa.PrivateKey); !ok {
		t.Errorf("a %T", k)
	}
	if !slices.Equal(p.Unfilled, []string{"DB_OPTIONS"}) {
		t.Errorf("required, and left out: %v", p.Unfilled)
	}
	settings := ""
	for _, d := range must(t, p).Decoys {
		if d.ID == "backup" || strings.HasSuffix(d.Path, ".py") {
			settings += d.Body
		}
	}
	if !strings.Contains(settings, "ALLOWED_CLIENT_HOSTS = ['*']") || !strings.Contains(settings, `RSA_PRIVATE_KEY = '-----BEGIN PRIVATE KEY-----\nMII`) {
		t.Errorf("the backup is no Python:\n%s", settings)
	}
	// Without the error that asks for it the key is left out, as any PEM is.
	if _, body = pyApp(t, "django\n", "shop/settings.py", strings.ReplaceAll(src, "is required", "helps")); strings.Contains(body, "RSA_PRIVATE") {
		t.Errorf("a key no one asks for:\n%s", body)
	}
}

// A Literal over lines is read as one on a line is: with no default its
// setting is required, and with one it is not.
func TestALiteralOverLines(t *testing.T) {
	p, body := pyApp(t, "fastapi\n", "app/config.py", `
class Settings(BaseSettings):
    REGION_CODE: Literal[
        "tenant-east"
    ]
    OUTPUT_KIND: Literal[
        "json",  # the default
        "text",
    ]
    THEME: Literal[
        "tenant-blue",
    ] = "tenant-blue"
    AREA: Literal[
        "tenant-west",
    ] | None = None
`)
	holdsLines(t, body, map[string]string{"OUTPUT_KIND": "json"}, "REGION_CODE", "THEME", "AREA")
	if !slices.Equal(p.Unfilled, []string{"REGION_CODE"}) {
		t.Errorf("required, and left out: %v", p.Unfilled)
	}
}

// Of what a required setting takes, a word any app may have is served where
// the first is not one.
func TestALiteralsSafeValueIsTaken(t *testing.T) {
	p, body := pyApp(t, "fastapi\n", "app/config.py", `
class Settings(BaseSettings):
    OUTPUT_FORMAT: Literal["tenant-specific", "json"]
    QUEUE_KIND: Literal["redis", "sync"]
    ADMIN_PIN: Literal["4821", "9034"]
    TENANT: Literal["globex-emea", "json"] | None = None
`)
	holdsLines(t, body, map[string]string{"OUTPUT_FORMAT": "json", "QUEUE_KIND": "redis"}, "ADMIN_PIN", "TENANT")
	if !slices.Equal(p.Unfilled, []string{"ADMIN_PIN"}) {
		t.Errorf("required, and left out: %v", p.Unfilled)
	}
}

// The database a Literal names is the one the connection URL is of.
func TestALiteralNamesTheDatabase(t *testing.T) {
	for provider, want := range map[string][2]string{
		`Literal["mysql"]`:                             {"mysql", "mysql://"},
		`Literal["sqlite", "mysql"]`:                   {"mysql", "mysql://"},
		`Literal["mysql", "postgresql"]`:               {"postgresql", "postgresql://"},
		`Literal["sqlite", "postgres"]`:                {"postgres", "postgresql://"},
		`Literal["mysql", "postgresql"] = "mysql"`:     {"mysql", "mysql://"},
		`Literal["postgresql", "mysql"] | None = None`: {"", "postgresql://"},
	} {
		_, body := pyApp(t, "fastapi\n", "app/config.py", "class Settings(BaseSettings):\n    DATABASE_PROVIDER: "+provider+"\n    DATABASE_URL: str\n")
		if got := lines(body); got["DATABASE_PROVIDER"] != want[0] || !strings.HasPrefix(got["DATABASE_URL"], want[1]) {
			t.Errorf("%s:\n%s", provider, body)
		}
	}
}

// Every required setting is in the file, however many there are.
func TestRequiredSettingsAreNotCut(t *testing.T) {
	src := "class Settings(BaseSettings):\n"
	for i := range 60 {
		src += "    FORMAT_" + string(rune('A'+i/26)) + string(rune('A'+i%26)) + ": Literal[\"json\"]\n"
	}
	_, body := pyApp(t, "fastapi\n", "app/config.py", src)
	if n := strings.Count(body, "=json\n"); n != 60 {
		t.Errorf("%d of 60", n)
	}
}

// A setting the operator asks for with extra_env is in the file, whatever
// scan would say of the stack's own of that name.
func TestTheOperatorsExtraSettingsStay(t *testing.T) {
	for _, c := range []struct{ stack, name, has string }{
		{"python-fastapi", "SECRET_KEY", "LOG_LEVEL"}, {"ruby-rails", "RAILS_MASTER_KEY", "LOG_LEVEL"}, {"node-express", "JWT_SECRET", "LOG_LEVEL"}, {"go-http", "DATABASE_URL", "DB_HOST"},
	} {
		p := &Project{Stack: c.stack, Org: "acme", Repo: "shop", Env: []Var{{c.has, "info"}}, bare: map[string]bool{}}
		for want, added := range map[bool][][]byte{false: nil, true: {[]byte(`{"extra_env":["` + c.name + `"]}`)}} {
			if got := lines(decoy(must(t, p, added...), "/.env").Body)[c.name] != ""; got != want {
				t.Errorf("%s, %s: %v, want %v", c.stack, c.name, got, want)
			}
		}
	}
}

// A setting that the app and the operator both name has one line.
func TestASettingNamedTwiceHasOneLine(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"requirements.txt": "fastapi\npydantic-settings\n",
		"app/config.py": "class Settings(BaseSettings):\n    log_kind: Literal[\"json\", \"text\"]\n    api_token: str\n"}))
	body := decoy(must(t, p, []byte(`{"extra_env":["LOG_KIND","API_TOKEN"]}`)), "/.env").Body
	for _, n := range []string{"\nLOG_KIND=", "\nAPI_TOKEN="} {
		if strings.Count(body, n) != 1 {
			t.Errorf("%s in\n%s", n, body)
		}
	}
}

// What many an app of a stack reads is in the file of one that reads it, and
// of one whose settings scan found none of.
func TestAnUnreadSettingOfTheProfileIsLeftOut(t *testing.T) {
	for stack, usual := range map[string][]string{"python-fastapi": {"ENVIRONMENT", "SECRET_KEY"}, "python-flask": {"FLASK_ENV", "SECRET_KEY"},
		"python-django": {"DEBUG", "SECRET_KEY"}, "go-http": {"DATABASE_URL"}, "generic": {"DATABASE_URL", "SECRET_KEY"}} {
		file := func(env ...Var) map[string]string {
			return lines(decoy(must(t, &Project{Stack: stack, Org: "acme", Repo: "shop", Env: env}), "/.env").Body)
		}
		none, other := file(), file(Var{"STRIPE_SECRET_KEY", ""})
		for _, n := range usual {
			if none[n] == "" || other[n] != "" || file(Var{n, ""})[n] == "" {
				t.Errorf("%s, %s: %q, %q", stack, n, none[n], other[n])
			}
		}
	}
	p := &Project{Stack: "ruby-rails", Org: "acme", Repo: "shop", bare: map[string]bool{}}
	if b := decoy(must(t, p), "/.env").Body; strings.Contains(b, "RAILS_MASTER_KEY") {
		t.Errorf("a master key with no credentials to open:\n%s", b)
	}
	p.bare[notesRailsKey] = true
	holdsLines(t, decoy(must(t, p), "/.env").Body, map[string]string{"RAILS_MASTER_KEY": "{{hex RAILS_MASTER_KEY}}"})
}
