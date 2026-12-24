package scan

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

// read inspects the app in dir.
func read(t *testing.T, dir string) *Project {
	t.Helper()
	p, err := Inspect(dir, "")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func planOf(t *testing.T, dir string) *guard.Plan {
	t.Helper()
	raw, err := Propose(read(t, dir))
	if err != nil {
		t.Fatal(err)
	}
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		t.Fatal(err)
	}
	return plan
}

const (
	mit = "Permission is hereby granted, free of charge, to any person obtaining a copy\n"

	sampleINI = `; Copy this file to app.ini
APP_NAME = Forge
;RUN_MODE = prod

[database]
;; mysql or postgres
DB_TYPE = postgres
HOST = 127.0.0.1:5432 ; or a socket
NAME = forge
USER = root
;PASSWD = ;quote it if it has a #
;; the second kind
;DB_TYPE = mysql
;PASSWD =

[security]
INSTALL_LOCK = false
SECRET_KEY =
;SECRET_KEY_URI = file:/etc/forge/key
MIN_PASSWORD_LENGTH = 8

;[mirror]
;TOKEN = abc
`
	sampleYAML = `# Wiki - CONFIGURATION

port: 3000

# Database
db:
  host: localhost
  port: 5432
  user: postgres
  pass: postgres
  db: postgres   # its name
  tls:
    auto: true
    # passphrase: xyz

# Where to send reports
reports:
  apiUrl: 'https://reports.acme.internal'

languages:
  - en
  - tr
dataPath: ./data
`
)

func TestReadINI(t *testing.T) {
	lines := readINI(sampleINI)
	want := func(section, key, value string, off bool) {
		t.Helper()
		if !slices.ContainsFunc(lines, func(l confLine) bool {
			return l.kind == confSetting && l.section == section && l.key == key && l.value == value && l.off == off
		}) {
			t.Errorf("no setting [%s] %s = %q, commented out: %v", section, key, value, off)
		}
	}
	want("", "APP_NAME", "Forge", false)
	want("", "RUN_MODE", "prod", true)
	want("database", "HOST", "127.0.0.1:5432", false)
	want("database", "PASSWD", "", true)
	want("security", "SECRET_KEY", "", false)
	want("mirror", "TOKEN", "abc", true)
	if got := joinLines(lines, false); got != sampleINI {
		t.Errorf("a file read and written again is another:\n%s", got)
	}
	for in, out := range map[string][3]string{
		"a ; b": {"", "a", " ; b"}, "`a;b` ;c": {"`", "a;b", " ;c"}, "": {}, "a;b": {"", "a;b", ""}, ";c": {"", "", ";c"},
	} {
		if q, v, after := splitValue(in, reINITail); [3]string{q, v, after} != out {
			t.Errorf("splitValue(%q) = %q %q %q", in, q, v, after)
		}
	}
}

func TestReadYAML(t *testing.T) {
	lines, ok := readYAML(sampleYAML)
	if !ok {
		t.Fatal("a plain YAML file was not read")
	}
	got := map[string]string{}
	for _, l := range lines {
		if l.kind == confSetting && !l.off {
			got[l.section+"/"+l.key] = l.value
		}
	}
	for k, v := range map[string]string{"/port": "3000", "db/host": "localhost", "db/db": "postgres", "db.tls/auto": "true", "reports/apiUrl": "https://reports.acme.internal", "/dataPath": "./data", "/languages": ""} {
		if x, ok := got[k]; !ok || x != v {
			t.Errorf("%s = %q, want %q", k, x, v)
		}
	}
	if s := joinLines(lines, true); s != sampleYAML {
		t.Errorf("a file read and written again is another:\n%s", s)
	}
	if lines, ok := readYAML("cert: |\n  key: x\n  y\nport: 1\n"); !ok || lines[1].kind != confOther || lines[3].key != "port" {
		t.Errorf("a block of text is not one value: %v %+v", ok, lines)
	}
	for _, odd := range []string{"a: &x 1\n", "just words\n", "- a\n- b\n", "a:\n\tb: 1\n"} {
		if _, ok := readYAML(odd); ok {
			t.Errorf("read %q, which has more to it than settings", odd)
		}
	}
}

func TestSampleNames(t *testing.T) {
	for name, want := range map[string]string{
		"app.example.ini": "app.ini", "config.sample.yml": "config.yml", "config.yml.dist": "config.yml", "example.settings.yaml": "settings.yaml", "config-example.yml": "config.yml",
		"config.yml": "", "app.ini": "", "docker-compose.example.yml": "", ".env.example": "", "values.example.yaml": "", "config.example.json": "",
	} {
		if got := sampleOf(name); got != want {
			t.Errorf("sampleOf(%q) = %q, want %q", name, got, want)
		}
	}
}

// goForge is a Go app on an INI file, which it reads from FORGE__section__KEY as well.
func goForge() map[string]string {
	return map[string]string{
		"go.mod": "module github.com/acme/forge\n", "LICENSE": mit, "conf/app.example.ini": sampleINI,
		"main.go": `package main

const prefix = "FORGE__"

func main() {
	load("conf/app.ini", os.Environ())
	http.HandleFunc("/api/v1/repos", repos)
	http.ListenAndServe(":3000", nil)
}
`}
}

func body(t *testing.T, dir, path string) string {
	t.Helper()
	plan := planOf(t, dir)
	d := decoy(plan, path)
	if d == nil {
		t.Fatalf("no trap at %s", path)
	}
	return d.Body
}

// An app on an INI file has a fake one at its own path and the root, and in
// the backup, with the .env's names and the same fake secrets.
func TestAnAppsOwnINIIsServed(t *testing.T) {
	dir := tree(t, goForge())
	plan := planOf(t, dir)
	own, env := decoy(plan, "/conf/app.ini"), decoy(plan, "/.env")
	if own == nil || env == nil {
		t.Fatal("no /conf/app.ini or no /.env")
	}
	for _, at := range []string{"/app.ini", "/conf/app.ini.bak", "/backup/app.ini"} {
		if d := decoy(plan, at); d == nil || d.Body != own.Body {
			t.Errorf("%s does not hold the app's file", at)
		}
	}
	for _, want := range []string{"APP_NAME = Forge\n", ";; mysql or postgres\n", "HOST = db:5432\n", "USER = forge\n", "PASSWD = {{hex FORGE__database__PASSWD}}\n",
		"INSTALL_LOCK = true\n", "SECRET_KEY = {{hex FORGE__security__SECRET_KEY}}\n", "MIN_PASSWORD_LENGTH = 8\n"} {
		if !strings.Contains(own.Body, want) {
			t.Errorf("no %q in:\n%s", want, own.Body)
		}
	}
	for _, want := range []string{"FORGE__database__HOST=db:5432\n", "FORGE__database__PASSWD={{hex FORGE__database__PASSWD}}\n", "FORGE__security__SECRET_KEY={{hex FORGE__security__SECRET_KEY}}\n"} {
		if !strings.Contains(env.Body, want) {
			t.Errorf("no %q in:\n%s", want, env.Body)
		}
	}
	if strings.Contains(env.Body, "DATABASE_URL") {
		t.Errorf("a second database, which the app never reads:\n%s", env.Body)
	}
}

// Its own address is left out of the file and the .env where scan was not
// given it, and named for the operator.
func TestAnOwnFilesAddressNeedsThePublicURL(t *testing.T) {
	files := goForge()
	files["conf/app.example.ini"] += "[server]\nROOT_URL = http://localhost:3000/\n"
	p := read(t, tree(t, files))
	raw, err := Propose(p)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "ROOT_URL") || !slices.Contains(p.Unaddressed, "FORGE__server__ROOT_URL") {
		t.Errorf("ROOT_URL is served, or not named: %v", p.Unaddressed)
	}
	p.PublicURL = "https://forge.example"
	if raw, err = Propose(p); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "FORGE__server__ROOT_URL=https://forge.example") || !strings.Contains(string(raw), "ROOT_URL = https://forge.example") || len(p.Unaddressed) > 0 {
		t.Errorf("the address given is not in both files; left out: %v", p.Unaddressed)
	}
}

// Of a long reference a deployed file has what the container's template
// sets, and no comments. A template with a value of its own is left alone.
func TestALongReferenceIsCutToADeployedFile(t *testing.T) {
	files := goForge()
	files["conf/app.example.ini"] = sampleINI + strings.Repeat(";; more\n;OPTION = 1\n", compactFrom)
	files["docker/templates/app.ini"] = "APP_NAME = $APP_NAME\n[server]\nROOT_URL = $ROOT_URL\nDATA = /data/forge\n[database]\nHOST = $DB_HOST\nNAME = $DB_NAME\nPASSWD = $DB_PASSWD\nTMP = $WORK/tmp\n"
	files["deploy/app.ini"] = "[database]\nPASSWD = the-real-one\n"
	dir := tree(t, files)
	got := body(t, dir, "/conf/app.ini")
	want := `APP_NAME = Forge

[server]
DATA = /data/forge

[database]
HOST = db:5432
NAME = forge
PASSWD = {{hex FORGE__database__PASSWD}}
DB_TYPE = postgres
USER = forge

[security]
INSTALL_LOCK = true
SECRET_KEY = {{hex FORGE__security__SECRET_KEY}}
MIN_PASSWORD_LENGTH = 8
`
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	if strings.Contains(got, "the-real-one") {
		t.Error("a value of a deployed file is served")
	}
}

// An app in a folder of its repository has its sample at the top of it.
func TestASampleAboveTheAppIsRead(t *testing.T) {
	files := map[string]string{
		".git/HEAD": "ref: refs/heads/main\n", "LICENSE": mit, "config.sample.yml": sampleYAML,
		"backend/package.json": `{"name":"wiki-backend","dependencies":{"fastify":"5"}}`,
		"backend/index.ts":     "const f = path.join(ROOT, 'config.yml')\napp.register(import('./api.ts'), { prefix: '/_api' })\n",
	}
	repo := tree(t, files)
	dir := filepath.Join(repo, "backend")
	got := body(t, dir, "/config.yml")
	for _, want := range []string{"# Wiki - CONFIGURATION\n", "  host: db\n", "  user: wiki\n", "  pass: '{{hex DB_PASS}}'\n", "languages:\n  - en\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	if strings.Contains(got, "acme") || strings.Contains(got, "reports") {
		t.Errorf("a host in the operator's network, or its empty section, is served:\n%s", got)
	}
	plan := planOf(t, dir)
	if !slices.ContainsFunc(plan.Decoys, func(d guard.Decoy) bool { return strings.HasPrefix(d.Path, "/_api/") && d.Requires != "" }) {
		t.Error("the locked endpoint is not under the app's /_api")
	}
	t.Chdir(dir)
	if p := read(t, "."); p.Sample != "../config.sample.yml" {
		t.Errorf("with --dir . the sample is %q", p.Sample)
	}
	// Without a repository around it nothing above --dir is read.
	if err := os.RemoveAll(filepath.Join(repo, ".git")); err != nil {
		t.Fatal(err)
	}
	if p := read(t, dir); p.Config != "" {
		t.Errorf("read %s outside a repository", p.Sample)
	}
}

// Without an open-source licence a sample's words are the operator's own:
// no comment is served, nor a value that may name something real.
func TestAPrivateSampleGivesNoWords(t *testing.T) {
	got := body(t, tree(t, map[string]string{
		"package.json": `{"name":"wiki","dependencies":{"fastify":"5"}}`, "index.js": "load('config.yml')\n",
		"config.example.yml": sampleYAML + "bucket: acme-invoices\nowner: ops@acme.com # call Bob\nlogLevel: info\n",
	}), "/config.yml")
	if want := "port: 3000\n\ndb:\n  host: db\n  port: 5432\n  user: wiki\n  pass: '{{hex DB_PASS}}'\n  db: wiki\n  tls:\n    auto: true\n\nlogLevel: info\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// A long YAML sample is cut to what it sets, and a login in a value goes.
func TestALongYAMLReferenceIsCut(t *testing.T) {
	got := body(t, tree(t, map[string]string{
		"package.json": `{"name":"wiki","dependencies":{"fastify":"5"}}`, "index.js": "load('config.yml')\n", "LICENSE": mit,
		"config.example.yml": "a:\n  b:\n    c: 1 # one\n  d: 2\n" + strings.Repeat("# more\n# option: 1\n", compactFrom) + "db:\n  host: localhost\n  pass: x\nfeed: https://u:p@feeds/x\n",
	}), "/config.yml")
	if want := "a:\n  b:\n    c: 1\n  d: 2\ndb:\n  host: db\n  pass: '{{hex DB_PASS}}'\n"; got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// sampled is the fake config.yml or app.ini of an app with that sample.
func sampled(t *testing.T, name, sample string, public bool) string {
	t.Helper()
	files := map[string]string{"package.json": `{"name":"wiki","dependencies":{"fastify":"5"}}`, "index.js": "load('config.yml'); load('app.ini')\n", name: sample}
	at := "/config.yml"
	if strings.HasSuffix(name, ".ini") {
		at = "/app.ini"
	}
	if public {
		files["LICENSE"] = mit
	}
	return body(t, tree(t, files), at)
}

func lacks(t *testing.T, got string, words ...string) {
	t.Helper()
	for _, w := range words {
		if strings.Contains(got, w) {
			t.Errorf("the sample's %q is served:\n%s", w, got)
		}
	}
}

// A section's line is served by its name alone, and one named for a host in
// the operator's network not at all.
func TestASectionLineSaysNothingPrivate(t *testing.T) {
	long := strings.Repeat("; more\n;OPTION = 1\n", compactFrom)
	ini := "[database] ; prod at 10.2.3.4\nHOST = localhost\nPASSWD = x\n[build] ; the farm\nPORT = 80\n[db.acme.internal] ; old\nPORT = 81\n"
	yml := "db: # prod at 10.2.3.4\n  host: localhost\n  pass: x\nbuild: # the farm\n  port: 80\n"
	for _, public := range []bool{true, false} {
		for name, sample := range map[string]string{"app.example.ini": ini, "config.example.yml": yml} {
			for _, more := range []string{"", strings.ReplaceAll(long, ";", "#")} {
				got := sampled(t, name, sample+more, public)
				lacks(t, got, "10.2.3.4", "prod", "acme", "81")
				if !strings.Contains(got, "80") || !strings.Contains(got, "{{hex ") {
					t.Errorf("public %v, %s: a section is gone:\n%s", public, name, got)
				}
				if kept := strings.Contains(got, "the farm"); kept != (public && more == "") {
					t.Errorf("public %v, %s: the farm's comment is served: %v", public, name, kept)
				}
			}
		}
	}
}

// Without a licence a database's kind is one scan knows, or is left out.
func TestAPrivateDriverIsLeftOut(t *testing.T) {
	sample := func(kind string) string { return "db:\n  host: localhost\n  type: " + kind + "\n  pass: x\n" }
	lacks(t, sampled(t, "config.example.yml", sample("acme-ledger"), false), "acme-ledger", "type")
	for kind, public := range map[string]bool{"acme-ledger": true, "postgres": false, "pgsql": false} {
		if got := sampled(t, "config.example.yml", sample(kind), public); !strings.Contains(got, "type: "+kind+"\n") {
			t.Errorf("public %v: no type %s in:\n%s", public, kind, got)
		}
	}
	lacks(t, sampled(t, "config.example.yml", sample("db.acme.internal"), true), "acme")
}

// A list or a block of text that may hold a secret goes with its key,
// whatever the licence. So does a key written over lines anywhere.
func TestAListOfSecretsIsLeftOut(t *testing.T) {
	const pem = "-----BEGIN PRIVATE KEY-----\n  MIIEvQIBADANBg/kqhkiG9w0BAQEFAASC\n  hunter+line==\n  -----END PRIVATE KEY-----\n"
	for what, part := range map[string]string{
		"list under a secret":  "api_tokens:\n  - hunter2\n",
		"list at its indent":   "secrets:\n- hunter2\n",
		"block under a secret": "session_secret: |\n  hunter2\n\n  hunter3\n",
		"PEM":                  "private_key: |\n  " + pem,
		"PEM, another name":    "blob: |\n  " + pem,
		"credentials":          "credentials: >\n  hunter2\n",
		"in a section":         "tokens:\n  deploy:\n    - hunter2\n  ci: hunter3\n",
		"items with a login":   "users:\n  - name: root\n    password: hunter2\n",
		"flow list":            "tokens: [hunter2, hunter3]\n",
		"flow map":             "smtp: {user: a, password: hunter2}\n",
		"drawn item":           "peers:\n  - hunter2Ab39XkQ81mNz07Yt\n",
		"base64 lines":         "blob: |\n  MIIEvQIBADANBg/kqhkiG9w0BAQEFAAShunter\n",
		"commented out":        "# token: hunter2\n# the admin password: hunter3\n",
		"commented PEM":        "# -----BEGIN PRIVATE KEY-----\n# hunter\n# -----END PRIVATE KEY-----\n",
	} {
		for _, public := range []bool{true, false} {
			got := sampled(t, "config.example.yml", "db:\n  host: localhost\n  pass: x\n"+part+"port: 3000\n", public)
			if lacks(t, got, "hunter", "MIIE", "-----"); !strings.HasSuffix(got, "port: 3000\n") {
				t.Errorf("%s, public %v: what follows it is gone:\n%s", what, public, got)
			}
			if _, ok := readYAML(got); !ok {
				t.Errorf("%s, public %v: no YAML is left:\n%s", what, public, got)
			}
		}
	}
	if got := sampled(t, "config.example.yml", "db:\n  host: localhost\n  pass: x\nlanguages:\n  - en\n  - tr\n", true); !strings.Contains(got, "languages:\n  - en\n  - tr\n") {
		t.Errorf("a list of plain words is gone:\n%s", got)
	}
	lacks(t, sampled(t, "app.example.ini", "[database]\nHOST = localhost\nPASSWD = x\nBLOB = -----BEGIN PRIVATE KEY-----\nhunter+line==\n-----END PRIVATE KEY-----\nNOTE = a\n  hunter2\nPORT = 1\n", true), "hunter", "-----")
}

// A sample's text may hold marks a template or the plan would act on. None
// is served, in any kind of line, nor filled in as the plan's own.
func TestASamplesMarksAreNotThePlans(t *testing.T) {
	const db = "HOST = localhost\nPASSWD = x\n"
	long := strings.Repeat("; more\n;OPTION = 1\n", compactFrom)
	for what, part := range map[string]string{
		"setting": "secret = {{hex64 Xmark}}\nname = {{hex Xmark}}\n", "scan's": "name = [[.Xmark]]\n", "comment": "; see <%= Xmark %>\n; or {{uuid Xmark}}\n",
		"after": "name = a ; {{hex Xmark}}\n", "off": ";name = {{hex Xmark}}\n", "section": "[{{hex Xmark}}]\nname = Xmark\n", "host": "[cache]\nHOST = {{hex Xmark}}:x\nPASSWORD = y\n",
	} {
		for _, public := range []bool{true, false} {
			for _, more := range []string{"", long} {
				got := sampled(t, "app.example.ini", "[database]\n"+db+part+"[build]\nPORT = 80\n"+more, public)
				lacks(t, got, "Xmark", "<%", "[[")
				if !strings.Contains(got, "[build]\nPORT = 80\n") {
					t.Errorf("%s: what follows is gone:\n%s", what, got)
				}
			}
		}
	}
	for what, part := range map[string]string{
		"list": "langs:\n  - en\n  - {{hex Xmark}}\n  - tr\n", "block": "motd: |\n  hi\n  <%= Xmark %>\n  langs\n", "map": "langs: {{hex Xmark}}\n", "quoted": "langs: '[[.Xmark]]'\n",
		"section": "langs: # {{hex Xmark}}\n  a: 1\n",
	} {
		got := sampled(t, "config.example.yml", "db:\n  host: localhost\n  pass: x\n"+part+"port: 80\n", true)
		lacks(t, got, "Xmark", "langs", "<%")
		if _, ok := readYAML(got); !ok || !strings.HasSuffix(got, "port: 80\n") {
			t.Errorf("%s: the file is broken:\n%s", what, got)
		}
	}
	// A container's template takes its values from the sample.
	files := goForge()
	files["conf/app.example.ini"] = sampleINI + "[server]\nTITLE = {{hex Xmark}}\n" + long
	files["docker/app.ini"] = "[server]\nTITLE = $TITLE\n[database]\nHOST = $HOST\nPASSWD = $PASSWD\n"
	lacks(t, body(t, tree(t, files), "/conf/app.ini"), "Xmark")
}

// What is commented out in a section named for secrets is left out too, but
// for a plain path or a common word.
func TestCommentedOutSecretsAreLeftOut(t *testing.T) {
	yml := "db:\n  host: localhost\n  pass: x\ntokens: # each one\n  # deploy: hunter2\n# ci: 5\n  # ours is hunter3\n  max: 5\n  # path: ./tokens/ci\n  # on: true\n# the port\nport: 80\n"
	got := sampled(t, "config.example.yml", yml, true)
	lacks(t, got, "hunter")
	for _, want := range []string{"  # path: ./tokens/ci\n", "  # on: true\n", "  max: 5\n", "# the port\nport: 80\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in:\n%s", want, got)
		}
	}
	got = sampled(t, "app.example.ini", "[database]\nHOST = localhost\nPASSWD = x\n[api_keys]\n;deploy = hunter2\n; ours is hunter3\n;path = keys/ci\nmax = 5\n[build]\n; the farm\nPORT = 80\n", true)
	if lacks(t, got, "hunter"); !strings.Contains(got, ";path = keys/ci\n") || !strings.Contains(got, "; the farm\n") {
		t.Errorf("got:\n%s", got)
	}
}

// A line of base64 that ends in = reads as a setting with no value.
func TestABase64LineIsNoSetting(t *testing.T) {
	for what, lines := range map[string]string{
		"padded": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC=\n", "twice": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC==\n", "hex": "3f9a0c77d1e24b5f8a6093bd55c1e702=\n",
		"over lines": "MIIEvQIBADANBgkqhkiG9w0+BAQEFAASC\nhunterAb=\n", "in two": "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC=\nhunterAb=\n", "short": "hunterAb==\n",
	} {
		for _, public := range []bool{true, false} {
			got := sampled(t, "app.example.ini", "[database]\nHOST = localhost\nPASSWD = x\nBLOB = a\n"+lines+"[auth]\nAUTH0_CLIENT_SECRET_PRODUCTION =\nPORT = 80\n", public)
			if lacks(t, got, "MIIE", "hunter", "3f9a"); !strings.Contains(got, "AUTH0_CLIENT_SECRET_PRODUCTION = {{hex ") || !strings.Contains(got, "PORT = 80\n") {
				t.Errorf("%s, public %v: a setting of the app's is gone:\n%s", what, public, got)
			}
		}
	}
}

// A sample no source file names, or with no secret in it, is no config of
// the app's.
func TestOtherSamplesAreLeftAlone(t *testing.T) {
	files := goForge()
	files["main.go"] = strings.ReplaceAll(files["main.go"], "app.ini", "other.toml")
	if p := read(t, tree(t, files)); p.Config != "" {
		t.Errorf("took %s, which the source never names", p.Config)
	}
	files = goForge()
	files["conf/app.example.ini"] = "[log]\nLEVEL = info\n"
	if p := read(t, tree(t, files)); p.Config != "" {
		t.Errorf("took %s, which holds no secret", p.Config)
	}
}

// Settings an ASP.NET app names by constants are read, and carry the prefix
// it reads its environment under. It gets no appsettings.json it never reads.
func TestAspNetEnvironmentPrefix(t *testing.T) {
	files := map[string]string{
		"Media.Server/Media.Server.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
		"Media.Server/Keys.cs":             "class Keys {\n public const string UrlKey = \"PublishedServerUrl\";\n public const string CacheKey = \"sqlite:cacheSize\";\n public const string Unread = \"other\";\n}\n",
		"Media.Server/Defaults.cs":         "var d = new Dictionary<string, string> { { CacheKey, \"20000\" } };\n",
		"Media.Server/Program.cs": `new ConfigurationBuilder().AddEnvironmentVariables("MEDIA_").Build();
var url = _startupConfig[UrlKey]; var n = config.GetValue<int>(Keys.CacheKey); var k = configuration["Tmdb:ApiKey"];
var dir = Environment.GetEnvironmentVariable("MEDIA_DATA_DIR");
`}
	dir := tree(t, files)
	env := body(t, dir, "/.env")
	for _, want := range []string{"MEDIA_sqlite__cacheSize=20000\n", "MEDIA_Tmdb__ApiKey={{hex MEDIA_Tmdb__ApiKey}}\n", "MEDIA_DATA_DIR=/var/lib/media\n"} {
		if !strings.Contains(env, want) {
			t.Errorf("no %q in:\n%s", want, env)
		}
	}
	plan := planOf(t, dir)
	if decoy(plan, "/appsettings.Production.json") != nil {
		t.Error("an appsettings.json the app does not read is served")
	}
	files["Media.Server/Program.cs"] += "WebApplication.CreateBuilder(args);\n"
	dir = tree(t, files)
	if env := body(t, dir, "/.env"); !strings.Contains(env, "\nTmdb__ApiKey=") && !strings.HasPrefix(env, "Tmdb__ApiKey=") {
		t.Errorf("the default host reads the names without a prefix:\n%s", env)
	}
	if plan := planOf(t, dir); decoy(plan, "/appsettings.Production.json") == nil {
		t.Error("no /appsettings.Production.json for an app that reads it")
	}
}

// A setting in commented-out code is none of the app's.
func TestCommentedOutCodeGivesNoSettings(t *testing.T) {
	for _, x := range []struct{ name, build, manifest, file, text string }{
		{"go", "go.mod", "module github.com/acme/shop\n", "main.go", "package main\n\n//\ttoken := os.Getenv(\"OFF_TOKEN\")\n/*\nos.Getenv(\"OFF_KEY\")\n*/\nvar u = \"https://x\" + os.Getenv(\"ON_TOKEN\") // os.Getenv(\"OFF_SECRET\")\nvar raw = `\n// ` + os.Getenv(\"ON_KEY\")\n"},
		{"node", "package.json", `{"dependencies":{"express":"5"}}`, "app.js", "// process.env.OFF_TOKEN\n/* process.env.OFF_KEY */\nconst u = 'https://x' + process.env.ON_TOKEN // process.env.OFF_SECRET\nconst k = `// ${process.env.ON_KEY}`\n"},
		{"python", "requirements.txt", "flask\n", "app.py", "# os.environ['OFF_TOKEN']\n    # os.getenv('OFF_KEY')\nt = os.environ['ON_TOKEN']\nk = '#' + os.getenv('ON_KEY')\n"},
		{"php", "composer.json", `{"require":{"laravel/framework":"^13"}}`, "config/app.php", "<?php\nreturn [\n// env('OFF_TOKEN'),\n# env('OFF_KEY'),\n/* 'a' => env('OFF_SECRET'), */\n'b' => env('ON_TOKEN'), 'c' => env('ON_KEY'),\n];\n"},
		{"rails", "Gemfile", "gem 'rails'\n", "config/app.rb", "# ENV['OFF_TOKEN']\nx = ENV['ON_TOKEN'] + \"#{ENV['ON_KEY']}\"\n"},
		{"dotnet", "Shop.csproj", `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`, "Program.cs", "// Environment.GetEnvironmentVariable(\"OFF_TOKEN\");\nvar t = Environment.GetEnvironmentVariable(\"ON_TOKEN\"); /* Environment.GetEnvironmentVariable(\"OFF_KEY\") */ var k = Environment.GetEnvironmentVariable(\"ON_KEY\");\n"},
		{"spring", "pom.xml", "<dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency>", "src/App.java", "class App {\n// System.getenv(\"OFF_TOKEN\");\nString t = System.getenv(\"ON_TOKEN\"), k = System.getenv(\"ON_KEY\");\n}\n"},
	} {
		p := read(t, tree(t, map[string]string{x.build: x.manifest, x.file: x.text}))
		var names []string
		for _, v := range p.Env {
			names = append(names, v.Name)
		}
		if slices.ContainsFunc(names, func(n string) bool { return strings.HasPrefix(n, "OFF_") }) || !slices.Contains(names, "ON_TOKEN") || !slices.Contains(names, "ON_KEY") {
			t.Errorf("%s: %v", x.name, names)
		}
	}
}

// scan says so where the fake .env holds next to nothing of the app's.
func TestAThinEnvIsSaid(t *testing.T) {
	thin := func(files map[string]string) string {
		p := read(t, tree(t, files))
		if _, err := Propose(p); err != nil {
			t.Fatal(err)
		}
		return p.Thin
	}
	files := map[string]string{"go.mod": "module github.com/acme/shop\n", "main.go": "package main\nvar p = os.Getenv(\"LISTEN_ADDR\")\n"}
	if got := thin(files); !strings.Contains(got, "1 of the app's own settings (LISTEN_ADDR)") || !strings.Contains(got, "no database, key or token") {
		t.Errorf("thin: %q", got)
	}
	files[".env.example"] = "PORT=8080\nDB_HOST=localhost\nDB_PASSWORD=\nSTRIPE_SECRET_KEY=\n"
	if got := thin(files); got != "" {
		t.Errorf("an example file with secrets in it is called thin: %q", got)
	}
	if got := thin(goForge()); got != "" {
		t.Errorf("an app with its own config file is called thin: %q", got)
	}
}
