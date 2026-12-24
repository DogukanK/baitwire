package scan

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// A long comment over many settings costs no copy of it for each.
func TestALongCommentIsKeptOnce(t *testing.T) {
	in := &inspection{Project: &Project{layout: map[string]place{}, forms: map[string]string{}}, dir: tree(t, map[string]string{"LICENSE": "Permission is hereby granted, free of charge"})}
	var b strings.Builder
	b.WriteString("# Database\n# The first of many\n# The second of them\nA=\nB=\n\n" + strings.Repeat("# Database\n", 3_000))
	for i := range 3_000 {
		fmt.Fprintf(&b, "C_%d=\n", i)
	}
	in.layOut(b.String())
	if x, y := in.layout["A"].comment, in.layout["B"].comment; len(x) != 3 || &x[0] != &y[0] {
		t.Errorf("a comment for each setting: %q %q", x, y)
	}
	for _, n := range []string{"C_0", "C_2999"} {
		if at := in.layout[n]; at.comment != nil || len(at.heading) != 1 {
			t.Errorf("%s has %d lines and a title of %d", n, len(at.comment), len(at.heading))
		}
	}
}

func TestAnIPv6LoopbackIsBracketedInAURL(t *testing.T) {
	for _, host := range []string{"::1", "[::1]"} {
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`,
			".env.example": "DB_HOST=" + host + "\nDB_PASSWORD=\nREDIS_URL=redis://localhost:6379/0\nMEMCACHED_HOST=\n"}), "")
		if got := lines(body); !strings.HasSuffix(got["REDIS_URL"], "//[::1]:6379/0") && !strings.HasSuffix(got["REDIS_URL"], "@[::1]:6379/0") || got["MEMCACHED_HOST"] != "::1" {
			t.Errorf("%s:\n%s", host, body)
		}
	}
}

// The loopback address is no class's name.
func TestAnIPv6DatabaseHostIsKept(t *testing.T) {
	_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, ".env.example": "DB_HOST=::1\nDB_PASSWORD=\n"}), "")
	if got := lines(body)["DB_HOST"]; got != "::1" {
		t.Errorf("DB_HOST=%s", got)
	}
}

// What a type takes, and what the operator set, is not turned on.
func TestAGroupTurnsOnOnlyWhatMayBe(t *testing.T) {
	env := []Var{{"TELEGRAM_ENABLED", "false"}, {"TELEGRAM_BOT_TOKEN", ""}, {"MAIL_MAILER", "log"}, {"MAIL_HOST", ""}, {"MAIL_PASSWORD", ""}, {"ZOOM_ENABLED", "false"}, {"ZOOM_TOKEN", ""},
		{"FILESYSTEM_DISK", "local"}, {"AWS_ACCESS_KEY_ID", ""}, {"AWS_SECRET_ACCESS_KEY", ""}, {"AWS_BUCKET", ""}}
	p := &Project{Stack: "generic", Org: "acme", Repo: "shop", Env: env, allowed: map[string][]string{"TELEGRAM_ENABLED": {"false"}, "MAIL_MAILER": {"log"}, "ZOOM_ENABLED": {"true", "false"}}}
	got := lines(decoy(must(t, p), "/.env").Body)
	for n, want := range map[string]string{"TELEGRAM_ENABLED": "false", "MAIL_MAILER": "log", "ZOOM_ENABLED": "true"} {
		if got[n] != want {
			t.Errorf("a Literal's %s=%s, want %s", n, got[n], want)
		}
	}
	p = &Project{Stack: "php-laravel", Org: "acme", Repo: "shop", Env: env}
	raw, err := Propose(p, []byte(`{"env_defaults":{"TELEGRAM_ENABLED":"false","MAIL_MAILER":"log","FILESYSTEM_DISK":"local","MAIL_HOST":"relay.shop.internal"}}`))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`TELEGRAM_ENABLED=false\n`, `MAIL_MAILER=log\n`, `FILESYSTEM_DISK=local\n`, `MAIL_HOST=relay.shop.internal\n`, `ZOOM_ENABLED=true\n`} {
		if !strings.Contains(string(raw), want) {
			t.Errorf("the operator's: no %s", want)
		}
	}
	if s := lines(decoy(must(t, p), "/.env").Body)["FILESYSTEM_DISK"]; s != "s3" { // the stack's own default is not the operator's
		t.Errorf("FILESYSTEM_DISK=%s", s)
	}
}

func TestAKeysFormIsOfTheSettingTheCodeNames(t *testing.T) {
	const raw = "createCipheriv('aes-256-gcm', process.env.APP_ENCRYPTION_KEY, iv)\n"
	for _, c := range []struct {
		a, b string
		want map[string]string
	}{
		{raw, "createCipheriv('aes-256-gcm', Buffer.from(process.env.BACKUP_ENCRYPTION_KEY, 'hex'), iv)", map[string]string{"APP_ENCRYPTION_KEY": "alnum32", "BACKUP_ENCRYPTION_KEY": "hex64"}},
		{raw + "createCipheriv('aes-256-gcm', Buffer.from(process.env.BACKUP_ENCRYPTION_KEY, 'hex'), iv)", "", map[string]string{"APP_ENCRYPTION_KEY": "alnum32", "BACKUP_ENCRYPTION_KEY": "hex64"}},
		{"createCipheriv('aes-256-gcm',\n  Buffer.from(process.env.APP_ENCRYPTION_KEY as string, 'hex'), iv)", "", map[string]string{"APP_ENCRYPTION_KEY": "hex64"}},
		{"createCipheriv('aes-256-gcm', Buffer.from(process.env['APP_ENCRYPTION_KEY'] as string, 'base64'), iv)", "", map[string]string{"APP_ENCRYPTION_KEY": "base64"}},
		{"const KEY = process.env.APP_ENCRYPTION_KEY\ncreateCipheriv('aes-256-gcm', Buffer.from(KEY, 'hex'), iv)", "", map[string]string{"APP_ENCRYPTION_KEY": "hex64"}},
		{"export const e = (key: string) => createCipheriv('aes-256-gcm', Buffer.from(key as string, 'hex'), iv)", "e(process.env.APP_ENCRYPTION_KEY)", map[string]string{"APP_ENCRYPTION_KEY": "hex64"}},
		{"export const e = (key: string) => createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", "e(process.env.OLD_ENCRYPTION_KEY); " + "\n// \n", map[string]string{"OLD_ENCRYPTION_KEY": "hex64"}},
		// A file that only names the cipher beside the setting says less than the helper that decodes the key.
		{"createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", "module.exports = { algorithm: 'aes-256-gcm', key: process.env.APP_ENCRYPTION_KEY }", map[string]string{"APP_ENCRYPTION_KEY": "hex64"}},
		{"module.exports = { algorithm: 'aes-256-gcm', key: process.env.APP_ENCRYPTION_KEY }", "createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", map[string]string{"APP_ENCRYPTION_KEY": "hex64"}},
		{"const KEY = process.env.APP_ENCRYPTION_KEY; Buffer.from(process.env.OLD_ENCRYPTION_KEY,'hex'); createCipheriv('aes-256-gcm', Buffer.from(KEY,'hex'), iv)", "", map[string]string{"APP_ENCRYPTION_KEY": "hex64", "OLD_ENCRYPTION_KEY": "hex64"}},
		{"const secret = process.env.ENCRYPTION_KEY; const c = createCipheriv('aes-256-gcm', Buffer.from(secret, 'hex'), iv)", "", map[string]string{"ENCRYPTION_KEY": "hex64"}},
		{"const raw = process.env.ENCRYPTION_KEY; const alg = 'aes-256-gcm'\nconst b = b64decode(raw)", "", map[string]string{"ENCRYPTION_KEY": "base64"}},
		{"const keyBytes = hex.DecodeString(k); const alg = 'aes-256-gcm'", "f(process.env.ENCRYPTION_KEY)", map[string]string{"ENCRYPTION_KEY": "hex64"}},
		{"AESGCM(base64.b64decode(secret)) # aes-256", "f(process.env.ENCRYPTION_KEY)", map[string]string{"ENCRYPTION_KEY": "base64"}},
		{"const k = process.env.APP_ENCRYPTION_KEY; const sent = b64decode(body); createCipheriv('aes-256-gcm', k, iv)", "", map[string]string{"APP_ENCRYPTION_KEY": "alnum32"}},
		{"c = 'aes-256-gcm'; c.key = process.env.APP_ENCRYPTION_KEY", "", map[string]string{"APP_ENCRYPTION_KEY": "alnum32"}},
		{"AES.new(bytes.fromhex(os.environ['APP_ENCRYPTION_KEY']), x=os.environ['BACKUP_ENCRYPTION_KEY']) # aes-256", "", map[string]string{"APP_ENCRYPTION_KEY": "hex64", "BACKUP_ENCRYPTION_KEY": "alnum32"}},
		// One variable's name in two functions is two settings.
		{"function a() {\n  const key = process.env.APP_ENCRYPTION_KEY\n  return createCipheriv('aes-256-gcm', key, iv)\n}\nfunction b() {\n  const key = process.env.OLD_ENCRYPTION_KEY\n  return createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)\n}", "", map[string]string{"APP_ENCRYPTION_KEY": "alnum32", "OLD_ENCRYPTION_KEY": "hex64"}},
		{"const key = process.env.APP_ENCRYPTION_KEY\nfunction b() {\n  const key = process.env.OLD_ENCRYPTION_KEY\n  return createCipheriv('aes-256-gcm', key, iv)\n}\nfunction c() {\n  return createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)\n}", "", map[string]string{"APP_ENCRYPTION_KEY": "hex64", "OLD_ENCRYPTION_KEY": "alnum32"}},
		{"class C {\n  constructor() {\n    this.key = process.env.APP_ENCRYPTION_KEY\n  }\n  seal() {\n    return createCipheriv('aes-256-gcm', Buffer.from(this.key, 'hex'), iv)\n  }\n}", "", map[string]string{"APP_ENCRYPTION_KEY": "hex64"}},
		// A padded default is no assignment.
		{"const key = Buffer.from(process.env.APP_ENCRYPTION_KEY || 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=', 'base64')\ncreateCipheriv('aes-256-gcm', key, iv)", "", map[string]string{"APP_ENCRYPTION_KEY": "base64"}},
		// One with a fallback may hold either.
		{"const key = process.env.DATA_ENCRYPTION_KEY || process.env.ENCRYPTION_KEY\ncreateDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", "", map[string]string{"DATA_ENCRYPTION_KEY": "hex64", "ENCRYPTION_KEY": "hex64"}},
		{"let key = process.env.DATA_ENCRYPTION_KEY\nif (!key) key = process.env.ENCRYPTION_KEY\ncreateDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", "", map[string]string{"DATA_ENCRYPTION_KEY": "hex64", "ENCRYPTION_KEY": "hex64"}},
		{"let key = process.env.DATA_ENCRYPTION_KEY\nif (!key) {\n  key = process.env.ENCRYPTION_KEY\n}\ncreateDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", "", map[string]string{"DATA_ENCRYPTION_KEY": "hex64", "ENCRYPTION_KEY": "hex64"}},
		{"let key = process.env.DATA_ENCRYPTION_KEY\nkey ||= process.env.ENCRYPTION_KEY\ncreateDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", "", map[string]string{"DATA_ENCRYPTION_KEY": "hex64", "ENCRYPTION_KEY": "hex64"}},
		{"key = os.environ.get('DATA_ENCRYPTION_KEY', os.environ.get('ENCRYPTION_KEY'))\nAESGCM(base64.b64decode(key)) # aes-256", "", map[string]string{"DATA_ENCRYPTION_KEY": "base64", "ENCRYPTION_KEY": "base64"}},
		{"const key = process.env.DATA_ENCRYPTION_KEY\nif (old) {\n  const key = process.env.ENCRYPTION_KEY\n  createDecipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)\n}\ncreateDecipheriv('aes-256-gcm', key, iv)", "", map[string]string{"DATA_ENCRYPTION_KEY": "alnum32", "ENCRYPTION_KEY": "hex64"}},
		// A variable of the same name elsewhere says less than the key's own use.
		{"function a() {\n  const key = process.env.APP_ENCRYPTION_KEY\n  return createCipheriv('aes-256-gcm', key, iv)\n}\nfunction b(raw) {\n  const key = Buffer.from(raw, 'hex')\n  return createCipheriv('aes-256-gcm', key, iv)\n}\nfunction c(key) {\n  return createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)\n}", "", map[string]string{"APP_ENCRYPTION_KEY": "alnum32"}},
		// A call's arguments may start on a line of their own.
		{"algorithm = 'aes-256-gcm'\ncipher = AESGCM(\n    base64.b64decode(\n        os.environ['APP_ENCRYPTION_KEY']\n    )\n)", "", map[string]string{"APP_ENCRYPTION_KEY": "base64"}},
		{"createCipheriv(\n  'aes-256-gcm',\n  process.env.APP_ENCRYPTION_KEY,\n  iv,\n)", "createCipheriv('aes-256-gcm', Buffer.from(key, 'hex'), iv)", map[string]string{"APP_ENCRYPTION_KEY": "alnum32"}},
	} {
		draw(t, "alnum48", "")
		_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`, "a.ts": c.a, "b.ts": c.b}), "")
		for n, form := range c.want {
			if got := lines(body)[n]; got != "{{"+form+" "+n+"}}" {
				t.Errorf("%s\n%s: %s=%s, want %s", c.a, c.b, n, got, form)
			}
		}
	}
}

// Names by the thousand cost one reading of the file, not one each.
func TestManyKeysAreReadOnce(t *testing.T) {
	var b strings.Builder
	b.WriteString("aes-256-gcm\n")
	for i := range 4_000 {
		fmt.Fprintf(&b, "f(env.K%d_ENCRYPTION_KEY, 'hex')\n", i)
	}
	in, at := &inspection{cipherForms: map[string]string{}, cipherSure: map[string]bool{}}, time.Now()
	in.ciphers(b.String())
	if took := time.Since(at); in.cipherForms["K3999_ENCRYPTION_KEY"] != "hex64" || took > 30*time.Second {
		t.Errorf("%d keys in %v", len(in.cipherForms), took)
	}
}

// Nor does a variable that thousands of functions use cost more.
func TestAVariableOfManyFunctionsIsReadOnce(t *testing.T) {
	var b strings.Builder
	b.WriteString("aes-256-gcm\n")
	for i := range 4_000 {
		fmt.Fprintf(&b, "function f%d() {\n  const key = env.K%d_ENCRYPTION_KEY\n  f(key, 'hex')\n}\n", i, i)
	}
	b.WriteString("function g() {\n" + strings.Repeat("  f(key, 'hex')\n", 4_000) + "}\n")
	in, at := &inspection{cipherForms: map[string]string{}, cipherSure: map[string]bool{}}, time.Now()
	in.ciphers(b.String())
	if took := time.Since(at); in.cipherForms["K3999_ENCRYPTION_KEY"] != "hex64" || took > 30*time.Second {
		t.Errorf("%d keys in %v", len(in.cipherForms), took)
	}
}

// What makes a key may be said below more lines than a comment is served with.
func TestALongCommentSaysAKeysForm(t *testing.T) {
	draw(t, "alnum48", "")
	_, body := envOf(t, tree(t, map[string]string{"package.json": `{"name":"shop","dependencies":{"express":"5"}}`,
		".env.example": strings.Repeat("# Database\n", 25) + "# openssl rand -hex 32\nB_SECRET=\nC_SECRET=\n\nD_SECRET=\n"}), "")
	if got := lines(body); got["B_SECRET"] != "{{hex64 B_SECRET}}" || got["C_SECRET"] != "{{hex64 C_SECRET}}" || got["D_SECRET"] != "{{alnum48 D_SECRET}}" {
		t.Errorf("%s", body)
	}
}
