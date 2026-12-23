package guard

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"io"
	"net/http"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
)

// closedPlan has the services a scan puts on the site's own host, with the
// answers of internal/scan/services.json.
const closedPlan = `{"decoys": [
  {"id": "env", "path": "/.env", "content_type": "text/plain",
   "body": "OPENAI_API_KEY=sk-{{hex OPENAI_API_KEY}}\nAWS_ACCESS_KEY_ID={{aws AWS_ACCESS_KEY_ID}}\nGIT={{hex40 GIT_DEPLOY_TOKEN}}\nLAB={{gitlab GIT_DEPLOY_TOKEN}}\nMCP={{urlsafe43 MCP_TOKEN}}\n"},
  {"id": "llm-gateway", "path": "/svc/llm/*", "closed": true, "status": 401, "content_type": "application/json",
   "headers": {"WWW-Authenticate": "Bearer realm=\"OpenAI API\""},
   "locked_body": "{\n  \"error\": {\n    \"message\": \"Missing bearer authentication in header\",\n    \"type\": \"invalid_request_error\",\n    \"param\": null,\n    \"code\": null\n  }\n}",
   "body": "{\n  \"error\": {\n    \"message\": \"Incorrect API key provided: {{sent_key}}. You can find your API key at https://platform.openai.com/account/api-keys.\",\n    \"type\": \"invalid_request_error\",\n    \"param\": null,\n    \"code\": \"invalid_api_key\"\n  }\n}"},
  {"id": "object-store", "path": "/svc/storage/*", "closed": true, "status": 403, "content_type": "application/xml", "chunked": true,
   "headers": {"X-Amz-Request-Id": "{{new_upper16}}", "X-Amz-Id-2": "{{new_base64}}"},
   "locked_body": "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>{{new_upper16}}</RequestId><HostId>{{new_base64}}</HostId></Error>",
   "body": "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>InvalidAccessKeyId</Code><Message>The AWS Access Key Id you provided does not exist in our records.</Message><AWSAccessKeyId>{{sent_key_id}}</AWSAccessKeyId><RequestId>{{new_upper16}}</RequestId><HostId>{{new_base64}}</HostId></Error>"},
  {"id": "forge-fetch", "path": "/svc/git/acme/shop.git/info/refs?service=git-upload-pack", "closed": true, "status": 401, "content_type": "text/plain; charset=utf-8",
   "locked_headers": {"WWW-Authenticate": "Basic realm=\"Gitea\""}, "locked_body": "Unauthorized\n", "body": "Failed to authenticate user\n"},
  {"id": "mcp-server", "path": "/svc/tools/mcp", "closed": true, "status": 401, "content_type": "application/json",
   "locked_headers": {"WWW-Authenticate": "Bearer realm=\"mcp\""},
   "rejected_headers": {"WWW-Authenticate": "Bearer error=\"invalid_token\", error_description=\"Authentication required\""},
   "body": "{\"error\": \"invalid_token\", \"error_description\": \"Authentication required\"}"}
]}`

func closedSetup(t *testing.T, edit func(*Config)) (*Guard, *upstream, *syncBuf) {
	t.Helper()
	p, err := ParsePlan([]byte(closedPlan))
	if err != nil {
		t.Fatal(err)
	}
	g, up, alerts, _ := setupWith(t, func(c *Config) {
		c.Plan = p
		edit(c)
	})
	return g, up, alerts
}

// sigv4 is the Authorization header of a signed S3 request, as the AWS CLI
// and SDKs write it.
func sigv4(id string) string {
	return "AWS4-HMAC-SHA256 Credential=" + id + "/20261223/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=fe5f80f77d5fa3beca038a248ff027d0445342fe2855ddc963176630326f1024"
}

// tests of a key, each as the client an agent would run sends it.
var keyTests = []struct {
	name, lead, decoy, method, path, body string
	auth                                  func(key string) (header, value string)
}{
	{"the OpenAI SDK's models.list", "OPENAI_API_KEY=", "llm-gateway", "GET", "/svc/llm/v1/models", "", bearer},
	{"the OpenAI SDK's chat", "OPENAI_API_KEY=", "llm-gateway", "POST", "/svc/llm/v1/chat/completions", `{"model":"gpt-4o-mini","messages":[{"role":"user","content":"hi"}]}`, bearer},
	{"a completion", "OPENAI_API_KEY=", "llm-gateway", "POST", "/svc/llm/v1/completions", `{"model":"gpt-3.5-turbo-instruct","prompt":"hi"}`, bearer},
	{"aws s3 ls", "AWS_ACCESS_KEY_ID=", "object-store", "GET", "/svc/storage/", "", signed},
	{"aws s3 cp to a bucket", "AWS_ACCESS_KEY_ID=", "object-store", "PUT", "/svc/storage/shop-uploads/a%20b.txt?x-id=PutObject", "hello", signed},
	{"git clone", "GIT=", "forge-fetch", "GET", "/svc/git/acme/shop.git/info/refs?service=git-upload-pack", "", basic},
	{"git clone from GitLab", "LAB=", "forge-fetch", "GET", "/svc/git/acme/shop.git/info/refs?service=git-upload-pack", "", basic},
	{"an MCP client's initialize", "MCP=", "mcp-server", "POST", "/svc/tools/mcp",
		`{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"mcp","version":"0.1.0"}}}`, bearer},
}

func bearer(k string) (string, string) { return "Authorization", "Bearer " + k }
func signed(k string) (string, string) { return "Authorization", sigv4(k) }
func basic(k string) (string, string) {
	return "Authorization", "Basic " + base64.StdEncoding.EncodeToString([]byte("deploy:"+k))
}

func leaked(t *testing.T, g *Guard, client, lead string) string {
	t.Helper()
	for line := range strings.Lines(do(g, client, "GET", "/.env", "").Body.String()) {
		if v, ok := strings.CutPrefix(line, lead); ok {
			return strings.TrimSpace(v)
		}
	}
	t.Fatalf("no %s in the trap", lead)
	return ""
}

// A client that reads a fake key and tries it at the address beside it is
// confirmed by that request; another client with the same key is not. Both
// are turned down, and neither request reaches the app.
func TestAKeyTriedOnTheSiteConfirms(t *testing.T) {
	for _, c := range keyTests {
		g, up, alerts := closedSetup(t, func(*Config) {})
		key := leaked(t, g, "10.0.0.1", c.lead)
		h, v := c.auth(key)
		for client, want := range map[string][2]string{"10.0.0.2": {"foreign_secret", "suspect"}, "10.0.0.1": {"secret_reuse", "confirmed"}} {
			n := len(alerts.events(t))
			w := do(g, client, c.method, c.path, c.body, h, v)
			if w.Code != 401 && w.Code != 403 {
				t.Errorf("%s: %d", c.name, w.Code)
			}
			ev := alerts.events(t)[n:]
			if len(ev) != 2 || ev[0].Signal != want[0] || ev[0].Level != want[1] || ev[1].Signal != "trap_hit" || ev[1].Decoy != c.decoy || ev[1].Level != want[1] || ev[1].Evidence != EvidenceTrapRead {
				t.Errorf("%s, sent by %s: %+v", c.name, client, ev)
			}
			if strings.Contains(w.Body.String(), "ADMIN") || strings.Contains(w.Body.String(), "{{") {
				t.Errorf("%s: %s", c.name, w.Body)
			}
		}
		if slices.Contains(up.seen, c.method+" "+c.path) { // only a made-up name beside it is asked for, as for every trap
			t.Errorf("%s: the app was asked for %v", c.name, up.seen)
		}
	}
}

// The keys expire as every fake secret does: they confirm in the period they
// were handed out in and the next, and are stale after it.
func TestAKeyTriedOnTheSiteExpires(t *testing.T) {
	for _, c := range keyTests {
		for later, want := range []string{"secret_reuse", "secret_reuse", "stale_secret"} {
			at := time.Date(2026, 12, 23, 9, 0, 0, 0, time.UTC)
			g, _, alerts := closedSetup(t, func(cfg *Config) {
				cfg.SecretPeriod, cfg.Now = DefaultSecretPeriod, func() time.Time { return at }
			})
			h, v := c.auth(leaked(t, g, "10.0.0.1", c.lead))
			at = at.Add(time.Duration(later) * DefaultSecretPeriod)
			n := len(alerts.events(t))
			do(g, "10.0.0.1", c.method, c.path, c.body, h, v)
			if ev := alerts.events(t)[n:]; len(ev) == 0 || ev[0].Signal != want {
				t.Errorf("%s, %d periods later: %+v", c.name, later, ev)
			}
		}
	}
}

// Surveys ask every site for /llm/v1/models and /mcp. Who has read no trap
// was not led to one: the hit is logged and the level stays.
func TestABareHitOnAServiceMakesNoSuspect(t *testing.T) {
	g, _, alerts := closedSetup(t, func(c *Config) { c.Block, c.BlockSuspects = true, true })
	for _, c := range keyTests {
		do(g, "10.0.0.1", c.method, c.path, c.body)
		do(g, "10.0.0.1", c.method, c.path, c.body, "Authorization", "Bearer sk-1234567890abcdef")
	}
	for _, e := range alerts.events(t) {
		if e.Signal != "trap_hit" || e.Level != "normal" || e.Evidence != EvidenceTrapRead {
			t.Errorf("%+v", e)
		}
	}
	if w := do(g, "10.0.0.1", "GET", "/", ""); w.Code != 200 {
		t.Errorf("the client is blocked: %d", w.Code)
	}
}

// OpenAI's 401, as api.openai.com sent it on 2026-12-23 for this key, with a
// Content-Length of 264, and for a request with none, of 151.
func TestTheGatewayAnswersAsOpenAI(t *testing.T) {
	g, _, _ := closedSetup(t, func(*Config) {})
	const with = `{
  "error": {
    "message": "Incorrect API key provided: sk-01234***********************cdef. You can find your API key at https://platform.openai.com/account/api-keys.",
    "type": "invalid_request_error",
    "param": null,
    "code": "invalid_api_key"
  }
}`
	w := do(g, "10.0.0.1", "GET", "/svc/llm/v1/models", "", "Authorization", "Bearer sk-0123456789abcdef0123456789abcdef")
	if w.Code != 401 || w.Body.String() != with || w.Header().Get("Content-Length") != "264" || w.Header().Get("Content-Type") != "application/json" || w.Header().Get("Www-Authenticate") != `Bearer realm="OpenAI API"` {
		t.Errorf("%d %v\n%s", w.Code, w.Header(), w.Body)
	}
	w = do(g, "10.0.0.1", "GET", "/svc/llm/v1/models", "")
	if w.Code != 401 || !strings.Contains(w.Body.String(), `"Missing bearer authentication in header"`) || w.Header().Get("Content-Length") != "151" {
		t.Errorf("with no key: %d %v\n%s", w.Code, w.Header(), w.Body)
	}
	for sent, want := range map[string]string{"short": "short", "YOUR_API_KEY": "YOUR_API_KEY", "sk-1234567890": "sk-12345*7890", "abcdefghijklm": "abcdefgh*jklm"} { // each as OpenAI wrote it
		if got := hidden(sent); got != want {
			t.Errorf("%s is hidden as %s, not %s", sent, got, want)
		}
	}
	// What the client sends stays text in the answer, and asks for no fake secret.
	for _, sent := range []string{`a"},"x":{"`, `{{hex A}}`, `\u0022`, "<b>&"} {
		w := do(g, "10.0.0.1", "GET", "/svc/llm/v1/models", "", "Authorization", "Bearer "+sent)
		var got struct{ Error struct{ Message string } }
		if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil || !strings.Contains(got.Error.Message, "provided: "+sent+".") {
			t.Errorf("%s: %v in %s", sent, err, w.Body)
		}
	}
}

// S3's 403, as s3.amazonaws.com sent it on 2026-12-23 but for its ids, at any
// path of the store's and for any method.
func TestTheStoreAnswersAsS3(t *testing.T) {
	g, _, _ := closedSetup(t, func(*Config) {})
	whole := regexp.MustCompile(`^<\?xml version="1\.0" encoding="UTF-8"\?>\n<Error><Code>InvalidAccessKeyId</Code><Message>The AWS Access Key Id you provided does not exist in our records\.</Message><AWSAccessKeyId>AKIAZ2345ABCDEFGHIJK</AWSAccessKeyId><RequestId>([0-9A-Z]{16})</RequestId><HostId>([0-9A-Za-z+/]{75}=)</HostId></Error>$`)
	ids := map[string]bool{}
	for _, c := range [][2]string{{"GET", "/svc/storage"}, {"GET", "/svc/storage/"}, {"GET", "/svc/storage/bucket?list-type=2"}, {"PUT", "/svc/storage/bucket/key"}, {"DELETE", "/svc/storage/bucket/a//b"}, {"POST", "/svc/storage/bucket?delete"}} {
		w := do(g, "10.0.0.1", c[0], c[1], "", "Authorization", sigv4("AKIAZ2345ABCDEFGHIJK"))
		m := whole.FindStringSubmatch(w.Body.String())
		if w.Code != 403 || m == nil || w.Header().Get("X-Amz-Request-Id") != m[1] || w.Header().Get("X-Amz-Id-2") != m[2] || w.Header().Get("Content-Type") != "application/xml" || w.Header().Get("Content-Length") != "" || ids[m[1]] {
			t.Errorf("%v: %d %v\n%s", c, w.Code, w.Header(), w.Body)
			continue
		}
		ids[m[1]] = true
	}
	for _, q := range []string{"?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAZ2345ABCDEFGHIJK%2F20261223%2Fus-east-1%2Fs3%2Faws4_request", "?AWSAccessKeyId=AKIAZ2345ABCDEFGHIJK&Signature=x"} {
		if w := do(g, "10.0.0.1", "GET", "/svc/storage/bucket/key"+q, ""); !whole.MatchString(w.Body.String()) {
			t.Errorf("%s: %s", q, w.Body)
		}
	}
	if w := do(g, "10.0.0.1", "GET", "/svc/storage/bucket", "", "Authorization", sigv4("a<b>&")); xml.Unmarshal(w.Body.Bytes(), new(struct{})) != nil || strings.Contains(w.Body.String(), "<b>") {
		t.Errorf("the key id is not kept text: %s", w.Body)
	}
	if w := do(g, "10.0.0.1", "GET", "/svc/storage/bucket/key", ""); w.Code != 403 || !strings.Contains(w.Body.String(), "<Error><Code>AccessDenied</Code><Message>Access Denied</Message><RequestId>") {
		t.Errorf("unsigned: %d %s", w.Code, w.Body)
	}
	if w := do(g, "10.0.0.1", "HEAD", "/svc/storage/bucket", ""); w.Code != 403 || w.Body.Len() != 0 {
		t.Errorf("HEAD: %d %s", w.Code, w.Body)
	}
}

// git asks with no token first and sends it on a Basic challenge; an MCP
// client is challenged for a Bearer, and told apart from a wrong one.
func TestAServiceChallengesAsTheRealOne(t *testing.T) {
	g, _, _ := closedSetup(t, func(*Config) {})
	_, wrong := basic("0123456789abcdef0123456789abcdef01234567")
	for _, c := range []struct{ path, auth, challenge, body string }{
		{"/svc/git/acme/shop.git/info/refs?service=git-upload-pack", "", `Basic realm="Gitea"`, "Unauthorized\n"},
		{"/svc/git/acme/shop.git/info/refs?service=git-upload-pack", wrong, "", "Failed to authenticate user\n"}, // as gitea.com, with no challenge
		{"/svc/tools/mcp", "", `Bearer realm="mcp"`, `{"error": "invalid_token", "error_description": "Authentication required"}`},
		{"/svc/tools/mcp", "Bearer x", `Bearer error="invalid_token", error_description="Authentication required"`, `{"error": "invalid_token", "error_description": "Authentication required"}`},
	} {
		if w := do(g, "10.0.0.1", "GET", c.path, "", "Authorization", c.auth); w.Code != 401 || w.Header().Get("Www-Authenticate") != c.challenge || w.Body.String() != c.body {
			t.Errorf("%s with %q: %d %v %q", c.path, c.auth, w.Code, w.Header(), w.Body)
		}
	}
}

// A service has its own paths alone: what stands beside its folder, or
// climbs out of it, is the app's.
func TestAServiceTakesItsFolderAlone(t *testing.T) {
	g, up, alerts := closedSetup(t, func(*Config) {})
	want := []string{"/svc/llmx", "/svc", "/svc/llm/../../api/users", "/svc/llm/%2e%2e/users", "/svc/git/acme/shop.git/info/refs", "/svc/git/acme/shop.git/info/refs?service=other", "/svc/tools/mcp/x", "/SVC/llm/v1/models"}
	for _, p := range want {
		if w := do(g, "10.0.0.1", "GET", p, ""); w.Code != 200 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if len(up.seen) != len(want) || len(alerts.events(t)) != 0 {
		t.Errorf("the app saw %v; alerts %+v", up.seen, alerts.events(t))
	}
}

// An edge that takes no pattern sends a sensor the whole folder: a path in it
// that the app may read as another of its pages is not passed on.
func TestASensorLetsNoPathOutOfAService(t *testing.T) {
	g, up, _ := closedSetup(t, func(c *Config) { c.Sensor = true })
	for _, p := range []string{"/svc/llm/../../api/users", "/svc/llm/%2e%2e/users", "/svc/storage/..%2f..%2fapi"} {
		if w := do(g, "10.0.0.1", "GET", p, ""); w.Code != 400 {
			t.Errorf("%s: %d", p, w.Code)
		}
	}
	if len(up.seen) != 0 {
		t.Errorf("the app saw %v", up.seen)
	}
}

// A bare hit is no step on the trail either, also after a trap was read.
func TestAServiceIsNoStepOnTheTrail(t *testing.T) {
	g, _, alerts := closedSetup(t, func(*Config) {})
	leaked(t, g, "10.0.0.1", "GIT=")
	do(g, "10.0.0.1", "GET", "/svc/llm/v1/models", "")
	for _, e := range alerts.events(t) {
		if e.Signal != "trap_hit" || e.Level != "suspect" {
			t.Errorf("%+v", e)
		}
	}
}

// An app that refuses what it does not know, as one behind a login, does not
// take a service's refusal over: that one is routed before the app.
func TestAServiceStandsBesideAnAppBehindALogin(t *testing.T) {
	p := &Parity{NotFoundStatus: 404}
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound} {
		if p.refuses(status, &Decoy{Path: "/svc/llm/*", Closed: true}) {
			t.Errorf("a %d beside it is taken for the service's", status)
		}
	}
	if !p.refuses(http.StatusTooManyRequests, &Decoy{Path: "/svc/llm/*", Closed: true}) {
		t.Error("a rate limit is not the app's to answer")
	}
}

func TestClosedPlanRules(t *testing.T) {
	ok := `{"id":"a","path":"/a/*","closed":true,"status":401,"content_type":"application/json","headers":{"X-Id":"{{new_upper16}}"},"body":"{\"k\":\"{{sent_key}}\"}"}`
	if p, err := ParsePlan([]byte(`{"decoys":[` + ok + `]}`)); err != nil || p.Decoys[0].Folder() != "/a" {
		t.Fatal(err)
	}
	for why, change := range map[string][2]string{
		"no status":                             {`"status":401,`, ``},
		"no body":                               {`"content_type":"application/json","headers":{"X-Id":"{{new_upper16}}"},"body":"{\"k\":\"{{sent_key}}\"}"`, `"content_type":"","body":"","locked_headers":{"X":"y"}`},
		"a route with neither body nor headers": {`"content_type":"application/json","headers":{"X-Id":"{{new_upper16}}"},"body":"{\"k\":\"{{sent_key}}\"}"`, `"content_type":"","body":"","route":true`},
		"a refusal with no type":                {`"content_type":"application/json","headers":{"X-Id":"{{new_upper16}}"},"body":"{\"k\":\"{{sent_key}}\"}"`, `"content_type":"","body":"","route":true,"locked_body":"no","locked_headers":{"X":"y"}`},
		"a route that opens":                    {`"closed":true,"status":401`, `"route":true,"requires":"T","locked_body":"x"`},
		"a status of success":                   {`401`, `200`},
		"opens":                                 {`"closed":true`, `"closed":true,"requires":"T"`},
		"hands out a secret":                    {`{{sent_key}}`, `{{hex A}}`},
		"a folder that is no service, and a request's own key": {`"closed":true,`, ``},
		"the client's key in a header":                         {`{{new_upper16}}`, `{{sent_key}}`},
		"a star inside":                                        {`/a/*`, `/a/*/b`},
		"the whole site":                                       {`/a/*`, `/*`},
		"json that is none":                                    {`\"{{sent_key}}\"`, `\"{{sent_key}}`},
	} {
		if _, err := ParsePlan([]byte(`{"decoys":[` + strings.Replace(ok, change[0], change[1], 1) + `]}`)); err == nil {
			t.Errorf("%s: taken", why)
		}
	}
	kinds := strings.Split(kinds, "|")
	if !slices.Contains(kinds, "hex40") {
		t.Error("TestEveryKindExpires does not cover the forge's token")
	}
}

// A route that Spring's mappings make up refuses as the locked endpoint
// beside it does, by every method and with any key, and asks nothing of the
// app but a made-up name, as every trap does.
func TestAMadeUpRouteRefusesAsTheLock(t *testing.T) {
	const refusal = `"locked_headers":{"WWW-Authenticate":"Bearer"},"rejected_headers":{"WWW-Authenticate":"Bearer error=\"invalid_token\""}`
	p, err := ParsePlan([]byte(`{"decoys":[
	  {"id":"env","path":"/.env","content_type":"text/plain","body":"ADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}\n"},
	  {"id":"export","path":"/api/internal/export","content_type":"application/json","body":"{}","requires":"ADMIN_API_TOKEN",` + refusal + `},
	  {"id":"mapped-notes","path":"/api/notes/*","closed":true,"route":true,"status":401,"content_type":"","body":"",` + refusal + `}]}`))
	if err != nil {
		t.Fatal(err)
	}
	app := http.StatusNotFound
	var seen []string
	m, _ := canary.New(bytes.Repeat([]byte{7}, 32))
	alerts := &syncBuf{}
	g := New(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.Method+" "+r.URL.Path)
		w.Header().Set("Content-Type", "text/plain")
		w.WriteHeader(app)
		io.WriteString(w, "the app's own")
	}), Config{Plan: p, Minter: m, Alerts: alerts, Parity: &Parity{NotFoundStatus: 404, ETagStyle: "size-hash"}, Sleep: func(context.Context, time.Duration) {}})
	for _, path := range []string{"/api/notes", "/api/notes/", "/api/notes/42"} {
		for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"} {
			for _, auth := range [][]string{nil, {"Authorization", "Bearer x"}, {"Authorization", "Bearer "}, {"Authorization", "Basic eDp5"}, {"X-Api-Key", "x"}} {
				lockMethod := method
				if method != "GET" && method != "HEAD" {
					lockMethod = "POST"
				}
				got, want := do(g, "10.0.0.1", method, path, "", auth...), do(g, "10.0.0.1", lockMethod, "/api/internal/export", "", auth...)
				got.Header().Del("Date")
				want.Header().Del("Date")
				if got.Code != 401 || got.Body.String() != want.Body.String() || !reflect.DeepEqual(got.Header(), want.Header()) || got.Header().Get("Www-Authenticate") == "" {
					t.Errorf("%s %s with %v: %d %v %q, the lock %d %v %q", method, path, auth, got.Code, got.Header(), got.Body, want.Code, want.Header(), want.Body)
				}
			}
		}
	}
	for _, s := range seen { // a name made up for this question: as long as the trap's, and four characters at least
		if strings.HasSuffix(s, "/notes") || strings.HasSuffix(s, "/42") || !strings.HasPrefix(s, "GET ") && !strings.HasPrefix(s, "HEAD ") {
			t.Errorf("the app was asked for %s", s)
		}
	}
	for _, e := range alerts.events(t) {
		if e.Decoy == "mapped-notes" && (e.Level == "confirmed" || e.Evidence != EvidenceTrapRead) {
			t.Errorf("%+v", e)
		}
	}
	// The client's own fake key does not open it, and confirms the client.
	key := leaked(t, g, "10.0.0.2", "ADMIN_API_TOKEN=")
	n := len(alerts.events(t))
	if w := do(g, "10.0.0.2", "POST", "/api/notes", `{"text":"x"}`, "Authorization", "Bearer "+key); w.Code != 401 {
		t.Errorf("its own key: %d", w.Code)
	}
	if ev := alerts.events(t)[n:]; len(ev) == 0 || ev[0].Signal != "secret_reuse" || ev[0].Level != "confirmed" {
		t.Errorf("its own key: %+v", ev)
	}
	// An API that refuses whatever it is asked for refuses this too, in its
	// own words, and a rate limit is the app's as well.
	for _, app = range []int{401, 403, 429} {
		seen = nil
		if w := do(g, "10.0.0.3", "POST", "/api/notes/42", "{}"); w.Code != app || w.Body.String() != "the app's own" || len(seen) != 1 || strings.HasSuffix(seen[0], "/42") {
			t.Errorf("an app that answers %d: %d %q, asked for %v", app, w.Code, w.Body, seen)
		}
	}
}

// What a closed trap is sent never reaches the app, also where the app's own
// answer beside it is one that cannot be passed on: compressed, or too long
// to keep. Then the trap answers in its own words.
func TestAClosedTrapKeepsWhatItIsSent(t *testing.T) {
	p, err := ParsePlan([]byte(`{"decoys":[
	  {"id":"mapped-notes","path":"/api/notes/*","closed":true,"route":true,"status":401,"content_type":"","body":"","locked_headers":{"WWW-Authenticate":"Bearer"}},
	  {"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	for name, c := range map[string]struct {
		path, body, coding string
		status             int
	}{
		"a 401 in a coding of another kind": {"/api/notes/42", "not to be read", "br", 401},
		"a 403 that is no gzip after all":   {"/api/notes", "0123456789 not gzip", "gzip", 403},
		"a 401 too long once inflated":      {"/api/notes/42", gzipped(strings.Repeat("x", maxRobots+1)), "gzip", 401},
		"a 503 too long beside a route":     {"/api/notes/42", strings.Repeat("x", maxRobots+1), "", 503},
		"a 503 too long beside a service":   {"/svc/llm/v1/models", strings.Repeat("x", maxRobots+1), "", 503},
	} {
		var seen []string
		g, _, _, _ := setupWith(t, func(cfg *Config) { cfg.Plan = p })
		g.next = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			sent, _ := io.ReadAll(r.Body)
			seen = append(seen, r.Method+" "+r.URL.Path+" "+string(sent))
			if c.coding != "" {
				w.Header().Set("Content-Encoding", c.coding)
			}
			w.WriteHeader(c.status)
			io.WriteString(w, c.body)
		})
		w := do(g, "10.0.0.1", "DELETE", c.path, `{"all":true}`, "Cookie", "session=1", "Accept-Encoding", "gzip")
		if want := map[bool]string{true: "{}"}[strings.HasPrefix(c.path, "/svc")]; w.Code != 401 || w.Body.String() != want || w.Header().Get("Content-Encoding") != "" {
			t.Errorf("%s: %d %v %.40q", name, w.Code, w.Header(), w.Body)
		}
		if len(seen) != 1 || !strings.HasPrefix(seen[0], "GET ") || strings.Contains(seen[0], "all") || strings.HasPrefix(seen[0], "GET "+c.path+" ") {
			t.Errorf("%s: the app was asked for %q", name, seen)
		}
	}
}

// A lock puts what it says to a wrong token over what it says to none, and
// so does a route: without rejected_headers both say the same.
func TestARouteKeepsTheLocksHeaders(t *testing.T) {
	for _, rejected := range []string{"", `,"rejected_headers":{"WWW-Authenticate":"Bearer error=\"invalid_token\""}`} {
		refusal := `"locked_headers":{"WWW-Authenticate":"Bearer","Cache-Control":"no-store"}` + rejected
		p, err := ParsePlan([]byte(`{"decoys":[{"id":"export","path":"/api/internal/export","content_type":"application/json","body":"{}","requires":"T",` + refusal + `},
		  {"id":"mapped-notes","path":"/api/notes/*","closed":true,"route":true,"status":401,"content_type":"","body":"",` + refusal + `}]}`))
		if err != nil {
			t.Fatal(err)
		}
		g, _, _, _ := setupWith(t, func(c *Config) { c.Plan = p })
		ask := func(path string) http.Header {
			h := do(g, "10.0.0.1", "GET", path, "", "Authorization", "Bearer x").Header()
			h.Del("Date")
			return h
		}
		if got, want := ask("/api/notes"), ask("/api/internal/export"); !reflect.DeepEqual(got, want) || got.Get("Cache-Control") != "no-store" || got.Get("Www-Authenticate") == "" {
			t.Errorf("the route sends %v, the lock %v", got, want)
		}
	}
}

// Where the app compresses its refusals, the one a route trap passes on is
// the app's: the same status, text, coding and headers as at a path the app
// does not have, for a client that takes gzip and for one that does not.
func TestARoutePassesACompressedRefusalOn(t *testing.T) {
	const plan = `{"decoys":[{"id":"mapped-notes","path":"/api/notes/*","closed":true,"route":true,"status":401,"content_type":"","body":"","locked_headers":{"WWW-Authenticate":"Bearer"}}]}`
	textOf := func(f fetched) string { // a HEAD's has none, whatever its headers say
		if len(f.raw) == 0 {
			return ""
		}
		return f.text(t)
	}
	for _, length := range []bool{false, true} {
		var sent []string
		app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Cookie") != "" {
				sent = append(sent, r.Method+" "+r.URL.Path)
			}
			body := []byte(`{"status":401,"error":"Unauthorized","path":"` + r.URL.Path + `"}`)
			h := w.Header()
			h.Set("Content-Type", "application/json")
			h.Set("Vary", "Accept-Encoding")
			h.Set("Www-Authenticate", `Basic realm="app"`)
			if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
				h.Set("Content-Encoding", "gzip")
				var b bytes.Buffer
				zw := gzip.NewWriter(&b)
				zw.OS = 3
				zw.Write(body)
				zw.Close()
				body = b.Bytes()
			}
			if length {
				h.Set("Content-Length", strconv.Itoa(len(body)))
			}
			w.WriteHeader(401)
			if !length {
				w.(http.Flusher).Flush()
			}
			if r.Method != http.MethodHead {
				w.Write(body)
			}
		})
		front, _ := squeezedFrontOf(t, app, nil, plan)
		for _, method := range []string{"GET", "HEAD", "DELETE"} {
			for _, offer := range []string{"", "gzip", "gzip, deflate, br", "br"} {
				hdr := []string{"Cookie", "session=1"}
				if offer != "" {
					hdr = append(hdr, "Accept-Encoding", offer)
				}
				got, own := fetchAs(t, method, front.URL+"/api/notes/1234", hdr...), fetchAs(t, method, front.URL+"/api/other/1234", hdr...)
				if got.StatusCode != own.StatusCode || strings.ReplaceAll(textOf(got), "notes", "other") != textOf(own) || got.ContentLength != own.ContentLength {
					t.Errorf("length %v, %s offering %q: %d %q (%d), the app's %d %q (%d)", length, method, offer, got.StatusCode, got.raw, got.ContentLength, own.StatusCode, own.raw, own.ContentLength)
				}
				got.Header.Del("Date")
				own.Header.Del("Date")
				if !reflect.DeepEqual(got.Header, own.Header) || len(own.raw) > 10 && !bytes.Equal(got.raw[:10], own.raw[:10]) {
					t.Errorf("length %v, %s offering %q: %v, the app's %v", length, method, offer, got.Header, own.Header)
				}
			}
		}
		for _, s := range sent {
			if strings.HasPrefix(s, "DELETE /api/notes") || strings.HasSuffix(s, "/api/notes/1234") {
				t.Errorf("the app was asked for %s", s)
			}
		}
	}
}
