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
	for in, out := range map[string]string{"a ; b": "a", "`a;b` ;c": "a;b", "": "", "a;b": "a;b", ";c": ""} {
		if v, quoted := splitValue(in, reINITail); v != out || quoted != strings.HasPrefix(in, "`") {
			t.Errorf("splitValue(%q) = %q, quoted %v", in, v, quoted)
		}
	}
	// A setting after a section that is commented out is in the one before.
	lines = readINI("[a]\n;[b]\n;x = 1\ny = 2\n")
	if lines[2].section != "b" || lines[3].section != "a" {
		t.Errorf("got %+v", lines)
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
	if i := slices.IndexFunc(lines, func(l confLine) bool { return l.key == "languages" }); !slices.Equal(lines[i].items, []string{"en", "tr"}) {
		t.Errorf("the list is %+v", lines[i])
	}
	if lines, ok := readYAML("cert: |\n  # x\n  key: x\n  - y\nport: 1\n"); !ok || len(lines) != 2 || lines[0].items != nil || lines[1].key != "port" {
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
	for _, want := range []string{"APP_NAME = forge\n", "; mysql or postgres\n", "HOST = db:5432\n", "USER = forge\n", "PASSWD = {{hex FORGE__database__PASSWD}}\n",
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
	want := `APP_NAME = forge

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
	for _, want := range []string{"# Database\n", "  host: db\n", "  user: wiki\n", "  pass: '{{hex DB_PASS}}'\n"} {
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
	if want := "port: 3000\n\ndb:\n  host: db\n  port: 5432\n  user: wiki\n  pass: '{{hex DB_PASS}}'\n  db: wiki\n  tls:\n    auto: true\n\ndataPath: ./data\nlogLevel: info\n"; got != want {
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

const (
	dbINI  = "[database]\nHOST = localhost\nPASSWD = x\n"
	dbYAML = "db:\n  host: localhost\n  pass: x\n"
)

// Nothing of a sample is served but what has the form of a plain name, a
// plain value or plain words. Each case hides "hunter", or a mark, in some
// kind of line, followed by a setting that must still be there.
func TestNothingOfASampleSlipsThrough(t *testing.T) {
	const (
		b64 = "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC"
		pem = "-----BEGIN PRIVATE KEY-----\n" + b64 + "\nhunterAb==\n-----END PRIVATE KEY-----\n"
	)
	in := func(pad, text string) string {
		return pad + strings.ReplaceAll(strings.TrimSuffix(text, "\n"), "\n", "\n"+pad) + "\n"
	}
	ini := map[string]string{
		"section comment":        "[build] ; hunter at 10.2.3.4\nA = 1\n",
		"private section":        "[db.hunter.internal]\nA = 1\n",
		"drawn section":          "[" + b64 + "hunter]\nA = 1\n",
		"private driver":         "TYPE = hunter-ledger\n",
		"value":                  "A = hunter\nB = the hunter\nC = hunter.acme.com\nD = https://u:hunter@x/y\nE = /srv/hunter/x\n",
		"value's comment":        "A = 1 ; hunter\n",
		"mark in a secret":       "secret = {{hex64 hunter}}\n",
		"marks in values":        "A = {{hex hunter}}\nB = [[.hunter]]\nC = <%= hunter %>\n",
		"mark in a section":      "[{{hex hunter}}]\nA = hunter\n",
		"mark in a host":         "[cache]\nHOST = {{hex hunter}}:x\nPASSWORD = y\n",
		"marks in comments":      "; see <%= hunter %>\n; or {{uuid hunter}}\n",
		"PEM":                    "KEY = " + pem,
		"PEM under a plain name": "BLOB = " + pem,
		"PEM after a mark":       "A = {{x}} -----BEGIN PRIVATE KEY-----\n" + b64 + "\nhunterAb=\n-----END PRIVATE KEY-----\n",
		"mark in a PEM":          "BLOB = -----BEGIN PRIVATE KEY-----\n{{hunter}}\nhunterAb=\n-----END PRIVATE KEY-----\n",
		"PEM in comments":        in("; ", pem),
		"PEM commented setting":  ";KEY = " + strings.ReplaceAll(strings.TrimSpace(pem), "\n", "\n;") + "\n",
		"base64":                 "BLOB = a\n" + b64 + "=\nhunterAb=\n",
		"base64 with marks":      "BLOB = a\nMIIE+vQ/IBADA\nhunterAb=\nhunterAb==\n",
		"wrapped base64":         "BLOB = " + b64 + "\nhunterAb=\n",
		"hex":                    "3f9a0c77d1e24b5f8a6093bd55c1e702=\nBLOB = hunter\n",
		"value over lines":       "NOTE = a\n  hunter\n  A hunter = b\n",
		"commented secret":       ";PASSWORD = hunter\n;TOKENS = hunter\n;A = hunter\n",
		"commented header":       ";[tokens]\n;ci = hunter\n; the hunter\nA = 1\n",
		"in a secrets section":   "[api_keys]\n;deploy = hunter\n; ours is hunter\nci = hunter\nmax = 5\n; the last is hunter\n",
		"login in a comment":     "; password is hunter\nA = 1\n",
		"drawn in a comment":     "; it was " + b64 + " hunter\nB = 1\n",
	}
	yml := map[string]string{
		"section comment":        "build: # hunter at 10.2.3.4\n  a: 1\n",
		"drawn section":          b64 + "hunter9:\n  a: 1\n",
		"private driver":         "database:\n  host: x\n  type: hunter-ledger\n",
		"value":                  "a: hunter\nb: 'the hunter'\nc: hunter.acme.com\nd: https://u:hunter@x/y\ne: /srv/hunter/x\n",
		"marks":                  "a: {{hex hunter}}\nb: '[[.hunter]]'\nc: # {{hex hunter}}\n  a: 1\n",
		"mark in a list":         "a:\n  - 1\n  - {{hex hunter}}\n  - 2\n",
		"mark in a block":        "a: |\n  hi\n  <%= hunter %>\n  hunter\n",
		"list under a secret":    "api_tokens:\n  - 12\n  - hunter\n",
		"numbers under a secret": "secrets:\n- true\n",
		"list of words":          "peers:\n  - 1\n  - hunter\n",
		"list of settings":       "users:\n  - name: hunter\n    password: hunter\n",
		"list with a comment":    "a:\n  - 1 # hunter\n  # hunter\n  - 2\n",
		"block under a secret":   "session_secret: |\n  hunter\n\n  hunter\n",
		"PEM":                    "private_key: |\n" + in("  ", pem),
		"PEM under a plain name": "blob: >-\n" + in("  ", pem),
		"PEM in comments":        in("# ", pem),
		"credentials":            "credentials: >\n  hunter\n",
		"flow":                   "tokens: [hunter, x]\nsmtp: {user: a, password: hunter}\n",
		"in a secrets section":   "tokens: # each hunter\n  # deploy: hunter\n  # ours is hunter\n  ci: hunter\n  deploy:\n    - hunter\n  max: 5\n  # the last is hunter\n",
		"comment at its end":     "tokens:\n  max: 5\n    # deeper is hunter\n  # deploy: hunter\n",
		"comment at the edge":    "tokens:\n  max: 5\n# deploy: hunter\n# ours is hunter\n",
		"commented header":       "# tokens:\n#   ci: hunter\n#   the hunter\n",
		"secret with no value":   "tokens:\n  # hunter\nnext: 1\n",
		"commented secret":       "# token: hunter\n# the admin password: hunter\n",
	}
	long := strings.Repeat("# more\n# option: 1\n", compactFrom)
	for _, public := range []bool{true, false} {
		for _, more := range []string{"", long} {
			for what, part := range ini {
				got := sampled(t, "app.example.ini", dbINI+part+"[last]\nPORT = 80\n"+strings.ReplaceAll(more, ":", " ="), public)
				if lacks(t, got, "hunter", "MIIE", "3f9a", "-----", "<%", "[[", "10.2"); !strings.HasSuffix(got, "\n[last]\nPORT = 80\n") || !strings.Contains(got, "PASSWD = {{hex DATABASE_PASSWD}}\n") {
					t.Errorf("%s, public %v: a plain setting is gone:\n%s", what, public, got)
				}
			}
			for what, part := range yml {
				got := sampled(t, "config.example.yml", dbYAML+part+"port: 80\n"+more, public)
				if lacks(t, got, "hunter", "MIIE", "-----", "<%", "[[", "10.2"); !strings.HasSuffix(got, "port: 80\n") || !strings.Contains(got, "  pass: '{{hex DB_PASS}}'\n") {
					t.Errorf("%s, public %v: a plain setting is gone:\n%s", what, public, got)
				}
				if _, ok := readYAML(got); !ok {
					t.Errorf("%s, public %v: no YAML is left:\n%s", what, public, got)
				}
			}
		}
	}
	// A container's template takes its values from the sample.
	files := goForge()
	files["conf/app.example.ini"] = sampleINI + "[server]\nTITLE = {{hex hunter}}\nNOTE = hunter\n" + strings.ReplaceAll(long, ":", " =")
	files["docker/app.ini"] = "[server]\nTITLE = $TITLE\nNOTE = $NOTE\nHOME = /srv/hunter\n[database]\nHOST = $HOST\nPASSWD = $PASSWD ; hunter\n"
	lacks(t, body(t, tree(t, files), "/conf/app.ini"), "hunter")
}

// What does have a plain form stays, so that the file still reads as the
// app's own.
func TestPlainPartsOfASampleStay(t *testing.T) {
	yml := "#######################\n# THE OPTIONS         #\n#######################\n# Do not change them.\n\n# -------\n# Database\n# -------\n# Version 17 or later\n\n" + dbYAML +
		"  ssl: false\n\n  # Optional\n  tls:\n    auto: true\n\n# Where files go\npath: ./data\nempty: ''\nttl: 30s\nports:\n  - 80\n  - 443\nAUTH0_CLIENT_SECRET_PRODUCTION:\n"
	want := "#######################\n# THE OPTIONS         #\n#######################\n# Do not change them.\n\n# -------\n# Database\n# -------\n\ndb:\n  host: db\n  pass: '{{hex DB_PASS}}'\n" +
		"  ssl: false\n\n  # Optional\n  tls:\n    auto: true\n\n# Where files go\npath: ./data\nempty: ''\nttl: 30s\nports:\n  - 80\n  - 443\n"
	if got := sampled(t, "config.example.yml", yml, true); got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
	got := sampled(t, "app.example.ini", dbINI+"SSL = off\n; the farm\n[build]\nDB_TYPE = pgsql\nCERT = https/cert.pem\n[auth]\nAUTH0_CLIENT_SECRET_PRODUCTION =\n", true)
	want = "[database]\nHOST = db\nPASSWD = {{hex DATABASE_PASSWD}}\nSSL = off\n; the farm\n[build]\nDB_TYPE = pgsql\nCERT = https/cert.pem\n[auth]\nAUTH0_CLIENT_SECRET_PRODUCTION = {{hex AUTH_AUTH0_CLIENT_SECRET_PRODUCTION}}\n"
	if got != want {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// A path of the sample's is served where the project is public, and else only
// one that any app may have. Under a name for secrets none is, nor a number.
func TestASamplesPaths(t *testing.T) {
	for path, want := range map[string]string{ // for which samples
		"./data": "both", "./logs": "both", "./uploads": "both", "data/": "both", "log/": "both", "/data": "both", "/var/lib/wiki": "both",
		"acme-billing/keys": "public", "https/cert.pem": "public", "./storage/files": "public",
		"/srv/acme-billing/keys": "none", "/var/lib/acme": "none", "keys/aGhKqLmZpQ": "none", "./MIIEvQbADaNgKqh/x": "none",
	} {
		for _, public := range []bool{true, false} {
			serve := want == "both" || want == "public" && public
			if got := sampled(t, "config.example.yml", dbYAML+"dir: "+path+"\nport: 80\n", public); strings.Contains(got, "dir: "+path+"\n") != serve || strings.Contains(got, "dir:") != serve {
				t.Errorf("%s, public %v: served %v:\n%s", path, public, !serve, got)
			}
			if got := sampled(t, "app.example.ini", dbINI+"DIR = "+path+"\n", public); strings.Contains(got, "DIR = "+path+"\n") != serve || strings.Contains(got, "DIR") != serve {
				t.Errorf("%s, public %v: served %v:\n%s", path, public, !serve, got)
			}
			got := sampled(t, "config.example.yml", dbYAML+"tokens:\n  dir: "+path+"\n  max: 48213\n  few: 12\n  on: true\n  mode: strict\n  dirs:\n    - "+path+"\nport: 80\n", public)
			if lacks(t, got, "dir", path, "48213", "12"); !strings.Contains(got, "tokens:\n  on: true\n  mode: strict\nport: 80\n") {
				t.Errorf("%s, public %v: a switch or a word is gone:\n%s", path, public, got)
			}
		}
	}
}

// A database's name is served, and no URL or driver that only starts with one:
// of a URL scan writes one of its own.
func TestASamplesEngineIsANameAlone(t *testing.T) {
	for v, serve := range map[string]bool{"postgresql": true, "postgresql+asyncpg": true, "mysql+pymysql": true, "django.db.backends.postgresql": true,
		"postgresql://user:hunter@10.0.0.5/billing": false, "postgresql+asyncpg://user:hunter@db/billing": false, "postgresql+hunter": false, "mysql+hunter://db": false, "pg+x hunter": false} {
		for _, public := range []bool{true, false} {
			for _, what := range []string{"backend: " + v, "backend: '" + v + "'", "backends:\n  - " + v, "backends:\n  - mysql\n  - " + v} {
				got := sampled(t, "config.example.yml", dbYAML+what+"\nport: 80\n", public)
				if lacks(t, got, "hunter", "10.0.0.5", "billing"); strings.Contains(got, v) != serve || !serve && strings.Contains(got, "backends") || !strings.HasSuffix(got, "port: 80\n") {
					t.Errorf("%q, public %v: served %v:\n%s", what, public, !serve, got)
				}
			}
			if got := sampled(t, "app.example.ini", dbINI+"TYPE = "+v+"\nBACKEND = "+v+"\n", public); strings.Contains(got, "BACKEND = "+v+"\n") != serve || strings.Contains(got, "TYPE = "+v+"\n") != serve {
				t.Errorf("%q, public %v: served %v:\n%s", v, public, !serve, got)
			}
		}
	}
}

// A number that may be a PIN or an account's is left out, however it is written.
func TestASamplesNumbers(t *testing.T) {
	for line, serve := range map[string]bool{
		"door_pin: -123456": false, "door_pin: 123456.0": false, "door_pin: 12": false, "door_pin: -12": false, "door_pin: 1234s": false, "door: -123456": false, "door: 123456.0": false,
		"door: 48213": false, "door: 482135s": false, "door: +4821": false, "account_id: -12345678": false, "tenant: 123456789012": false,
		"door: 12": true, "door: -1": true, "ratio: 0.25": true, "port: 8443": true, "body_limit: 5242880": true, "max_size: 536870912": true, "cache_ttl: 86400": true, "timeout: -1": true, "idle_timeout: 300000ms": true, "upload_max: 200M": true,
	} {
		for _, public := range []bool{true, false} {
			if got := sampled(t, "config.example.yml", dbYAML+line+"\nlast: 1\n", public); strings.Contains(got, "\n"+line+"\n") != serve || !strings.HasSuffix(got, "last: 1\n") {
				t.Errorf("%q, public %v: served %v:\n%s", line, public, !serve, got)
			}
		}
	}
}

func TestServedNames(t *testing.T) {
	for name, want := range map[string]bool{"database": true, "SSH_AUTHORIZED_KEYS_BACKUP": true, "repository.upload": true, "rejectUnauthorized": true, "AUTH0_CLIENT_SECRET_PRODUCTION": true, "hmrClientPort": true,
		"db.acme.internal": false, "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC": false, "3abc": false, "": false, "a b": false, "a[[b": false, "x" + strings.Repeat("y", 64): false, "aGhKqLmZpQ": false} {
		if got := servedName(name); got != want {
			t.Errorf("servedName(%q) = %v", name, got)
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

// A note beside a section's name, and a secret written as a block or a list,
// are the sample's own, also where its project is public.
func TestASectionsNoteAndASecretsBlockAreNotServed(t *testing.T) {
	for _, public := range []bool{true, false} {
		got := sampled(t, "app.example.ini", "[database] ; db.acme.internal\nHOST = localhost\nPASSWD = x\n", public)
		if lacks(t, got, "acme"); !strings.Contains(got, "[database]\n") {
			t.Errorf("public %v:\n%s", public, got)
		}
		for _, secret := range []string{"apiToken: |\n  SyntheticCredential123456789\n", "apiToken:\n  - SyntheticCredential123456789\n"} {
			lacks(t, sampled(t, "config.example.yml", dbYAML+secret+"port: 80\n", public), "Synthetic")
		}
	}
}
