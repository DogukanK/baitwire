package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const (
	edgeKey    = "9f3c1b7a5e2d8046c1f0b39d7a6e5528b4d1f7093ac68e2d5b70914fe3a8c6d2"
	oldEdgeKey = "1b7e4c9035ad68f2e07c5b1948d3fa6627c0e98b5f14a3d7806be2c59f7d3a41"
)

// sensorArgs is a serve in sensor mode whose files are in dir, but for how
// it knows its edge.
func sensorArgs(t *testing.T, dir, upstream string, more ...string) []string {
	t.Helper()
	for name, text := range map[string]string{"plan.json": edgePlan, "secret": testSecret, "edge": edgeKey + "\n", "old": oldEdgeKey} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return append([]string{"serve", "--upstream", upstream, "--sensor", "--plan", filepath.Join(dir, "plan.json"), "--secret-file", filepath.Join(dir, "secret"),
		"--alert-log", filepath.Join(dir, "alerts.jsonl"), "--access-log", filepath.Join(dir, "access.jsonl")}, more...)
}

func TestServeTakesASensorsEdgeByItsSecret(t *testing.T) {
	dir := t.TempDir()
	var sent locked
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r.Write(&sent)
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	opened := make(chan net.Listener, 2)
	listen = func(network, _ string) (net.Listener, error) {
		l, err := net.Listen(network, "127.0.0.1:0")
		opened <- l
		return l, err
	}
	t.Cleanup(func() { listen = net.Listen })
	said := &locked{}
	log.SetOutput(said)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	done := make(chan error, 1)
	args := sensorArgs(t, dir, app.URL, "--edge-secret", filepath.Join(dir, "edge"), "--previous-edge-secret", filepath.Join(dir, "old"), "--admin", "127.0.0.1:9091")
	go func() { done <- run(args, os.Stderr) }()
	admin, l := <-opened, <-opened
	ask := func(path, secret, client, bearer string) string {
		t.Helper()
		req, _ := http.NewRequest("GET", "http://"+l.Addr().String()+path, nil)
		req.Header.Set("X-Forwarded-For", client)
		req.Header.Set("X-Forwarded-Host", "shop.example")
		if secret != "" {
			req.Header.Set("X-Baitwire-Edge", secret)
		}
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	key := strings.TrimSpace(strings.TrimPrefix(ask("/.env", edgeKey, "203.0.113.24", ""), "KEY="))
	ask("/api/internal/export", edgeKey, "203.0.113.24", key)
	ask("/.env", oldEdgeKey, "203.0.113.25", "") // an edge that has not got the new one yet
	ask("/.env", "", "192.0.2.66", "")
	ask("/.env", edgeKey[:63]+"3", "192.0.2.67", "")
	ask("/robots.txt", edgeKey, "203.0.113.24", "")
	for _, path := range []string{"/clients", "/metrics", "/health"} {
		res, err := http.Get("http://" + admin.Addr().String() + path)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		res.Body.Close()
		if strings.Contains(string(b), edgeKey) || strings.Contains(string(b), oldEdgeKey) {
			t.Errorf("the admin listener's %s has the secret:\n%s", path, b)
		}
	}
	l.Close()
	<-done
	alerts, _ := os.ReadFile(filepath.Join(dir, "alerts.jsonl"))
	access, _ := os.ReadFile(filepath.Join(dir, "access.jsonl"))
	levels := map[string]string{}
	for line := range strings.Lines(string(alerts)) {
		var e guard.Event
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatal(err)
		}
		levels[e.Client] = e.Level
		if (e.Host == "shop.example") != (e.Client != "127.0.0.1") {
			t.Errorf("%s asked for %q", e.Client, e.Host)
		}
	}
	if len(levels) != 3 || levels["203.0.113.24"] != "confirmed" || levels["203.0.113.25"] != "suspect" || levels["127.0.0.1"] != "suspect" {
		t.Errorf("the clients are %v:\n%s", levels, alerts)
	}
	var reports strings.Builder
	base := []string{"report", "--alert-log", filepath.Join(dir, "alerts.jsonl"), "--access-log", filepath.Join(dir, "access.jsonl"), "--plan", filepath.Join(dir, "plan.json")}
	for _, more := range [][]string{nil, {"--client", "203.0.113.24", "--export", "json", "--show-address"}, {"--html", filepath.Join(dir, "report.html")}} {
		if err := run(append(slices.Clone(base), more...), &reports); err != nil {
			t.Fatal(err)
		}
	}
	html, _ := os.ReadFile(filepath.Join(dir, "report.html"))
	if !strings.Contains(sent.String(), "GET /robots.txt") {
		t.Errorf("the app was not asked for robots.txt:\n%s", sent.String())
	}
	for name, text := range map[string]string{"serve's own log": said.String(), "the alert log": string(alerts), "the access log": string(access), "the reports": reports.String() + string(html), "what the app got": sent.String()} {
		if text == "" {
			t.Errorf("%s is empty", name)
		}
		if strings.Contains(text, edgeKey) || strings.Contains(text, edgeKey[:63]) || strings.Contains(text, oldEdgeKey) || strings.Contains(strings.ToLower(text), "x-baitwire-edge:") {
			t.Errorf("%s has the secret:\n%s", name, text)
		}
	}
}

func TestServeRefusesAnEdgeSecretThatIsNone(t *testing.T) {
	dir := t.TempDir()
	app := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(app.Close)
	listen = func(string, string) (net.Listener, error) { return nil, errors.New("serve got as far as listening") }
	t.Cleanup(func() { listen = net.Listen })
	log.SetOutput(io.Discard)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	base := sensorArgs(t, dir, app.URL)
	file := func(name, text string, mode os.FileMode) string {
		at := filepath.Join(dir, name)
		if err := os.WriteFile(at, []byte(text), mode); err != nil {
			t.Fatal(err)
		}
		os.Chmod(at, mode) // whatever the umask
		return at
	}
	raw := make([]byte, 48)
	for i := range raw {
		raw[i] = byte(i*37 + 129)
	}
	wrapped := base64.StdEncoding.EncodeToString(raw)
	edge, old := filepath.Join(dir, "edge"), filepath.Join(dir, "old")
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--edge-secret", edge}, "as far as listening"},
		{[]string{"--edge-secret", edge, "--previous-edge-secret", old}, "as far as listening"},
		{[]string{"--edge-secret", edge, "--trusted-proxies", "127.0.0.1"}, "as far as listening"},
		{[]string{"--edge-secret", file("b64", wrapped, 0o600)}, "as far as listening"},
		{[]string{"--previous-edge-secret", old}, "needs --edge-secret"},
		{[]string{"--edge-secret", edge, "--previous-edge-secret", edge}, "holds the same secret as --edge-secret"},
		{[]string{"--edge-secret", filepath.Join(dir, "secret")}, "holds the same secret as --secret-file"},
		{[]string{"--edge-secret", file("open", edgeKey, 0o644)}, "is open to others"},
		{[]string{"--edge-secret", file("short", edgeKey[:31], 0o600)}, "at least 32 bytes"},
		{[]string{"--edge-secret", file("weak", strings.Repeat("deadbeef", 8), 0o600)}, "could be guessed: it repeats"},
		{[]string{"--edge-secret", file("phrase", "correct horse battery staple correct horse", 0o600)}, "could be guessed"},
		{[]string{"--edge-secret", file("raw", string(raw), 0o600)}, "one line of hex or base64"},
		{[]string{"--edge-secret", file("lines", wrapped[:40]+"\n"+wrapped[40:], 0o600)}, "one line of hex or base64"},
		{[]string{"--edge-secret", edge, "--tap", "127.0.0.1:8091"}, "in --trusted-proxies alone"},
		{[]string{"--edge-secret", filepath.Join(dir, "none")}, "--edge-secret: stat"},
	} {
		if err := run(append(slices.Clone(base), c.args...), os.Stderr); err == nil || !strings.Contains(err.Error(), c.want) || strings.Contains(err.Error(), edgeKey) {
			t.Errorf("%v: got %v, want an error about %q", c.args, err, c.want)
		}
	}
}

// nginx and Caddy hold the secret, and say so; it goes to serve alone.
func TestEdgeWritesTheSecretIntoAPiece(t *testing.T) {
	file := filepath.Join(t.TempDir(), "edge-secret")
	if err := os.WriteFile(file, []byte(edgeKey+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err := edge(t, edgePlan, "--for", "nginx", "--app", "127.0.0.1:3000", "--edge-secret", file)
	if err != nil {
		t.Fatal(err)
	}
	line := `    proxy_set_header X-Baitwire-Edge "` + edgeKey + `";`
	for _, block := range regexp.MustCompile(`(?s)location [^\n]* \{.*?\n\}`).FindAllString(out, -1) {
		if strings.Contains(block, line) != strings.Contains(block, `    proxy_set_header X-Baitwire-Defer "";`) {
			t.Errorf("a client's X-Baitwire-Defer goes on with the secret:\n%s", block)
		}
		if strings.Contains(block, line) != strings.Contains(block, "http://127.0.0.1:8080;") {
			t.Errorf("the secret is not with the requests for serve alone:\n%s", block)
		}
	}
	if strings.Count(out, line) != 5 || strings.Count(out, edgeKey) != 5 || !strings.Contains(out, "THIS FILE HOLDS A SECRET") || !strings.Contains(out, "0600") || !strings.Contains(out, " --edge-secret "+file+"\n") {
		t.Errorf("nginx:\n%s", out)
	}
	out, err = edge(t, edgePlan, "--for", "caddy", "--edge-secret", file)
	if err != nil || !strings.Contains(out, "\treverse_proxy 127.0.0.1:8080 {\n\t\theader_up X-Baitwire-Edge \""+edgeKey+"\"\n\t\theader_up -X-Baitwire-Defer\n\t}\n}\n") || !strings.Contains(out, "THIS FILE HOLDS A SECRET") {
		t.Errorf("caddy: %v\n%s", err, out)
	}
	for _, c := range [][]string{
		{"so the app would be sent the secret", "--for", "caddy", "--app", "127.0.0.1:3000"},
		{"wrangler secret put", "--for", "worker", "--to", "https://t.example"},
		{"environment variable BAITWIRE_EDGE_SECRET", "--for", "nextjs", "--to", "https://t.example"},
		{"for --trusted-proxies", "--for", "ingress", "--host", "shop.example"},
		{"for --trusted-proxies", "--for", "httproute", "--host", "shop.example", "--gateway", "web"},
		{"for --trusted-proxies", "--for", "helm"},
		{"only lists", "--for", "paths"},
	} {
		if out, err := edge(t, edgePlan, append(c[1:], "--edge-secret", file)...); err == nil || !strings.Contains(err.Error(), c[0]) || out != "" {
			t.Errorf("%v: %v", c, err)
		}
	}
	// Without the flag nothing speaks of one.
	for _, kind := range []string{"nginx", "caddy"} {
		if out, _ := edge(t, edgePlan, "--for", kind); strings.Contains(out, "HOLDS A SECRET") || strings.Contains(out, "X-Baitwire-Edge") {
			t.Errorf("%s without --edge-secret:\n%s", kind, out)
		}
	}
}

// Next.js reads the matcher where it builds the app, so it is plain text,
// and its own syntax is escaped in it.
func TestEdgeWritesTheMatcherOfNextjs(t *testing.T) {
	plan := `{"robots_disallow":["/backup/"],"decoys":[
{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"},
{"id":"odd","path":"/a:b+c%20d","content_type":"text/plain","body":"x"},
{"id":"git","path":"/.git/","content_type":"text/html","body":"x"},
{"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"},
{"id":"export","path":"/api/tenants/{tenant}/export","content_type":"application/json","body":"{}","requires":"KEY","locked_body":"{}"}]}`
	out, err := edge(t, plan, "--for", "nextjs", "--to", "https://traps.shop.example", "--client-ip", "vercel")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?s)\nexport const config = \{\n  matcher: (\[.*?\n  \]),\n\};\n$`).FindStringSubmatch(out)
	var got []string
	if m == nil || json.Unmarshal([]byte(m[1]), &got) != nil {
		t.Fatalf("no matcher of plain strings in\n%s", out)
	}
	const one = `[A-Za-z0-9_~-][A-Za-z0-9_.~-]*`
	want := []string{"/.env", "/.git/", `/a\:b\+c%20d`, "/api/tenants/(" + one + ")/export", "/robots.txt", "/svc/llm((?:/" + one + ")*/?)"}
	if !slices.Equal(got, want) {
		t.Errorf("matcher %q, want %q", got, want)
	}
	for _, want := range []string{
		"\nexport async function proxy(request: NextRequest) {", // the name Next.js 16 asks for
		"skipTrailingSlashRedirect: true,",
		`source: "/:path((?!(?:\\.git)/$)(?!%2[fF]|%5[cC])[^/\\\\]+(?:/(?!%2[fF]|%5[cC])[^/\\\\]+)*)/"`,
		"process.env.BAITWIRE_EDGE_SECRET",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if out, err = edge(t, strings.Replace(plan, `"/.git/"`, `"/.git/HEAD"`, 1), "--for", "nextjs", "--to", "https://t.example", "--client-ip", "vercel"); err != nil || strings.Contains(out, "skipTrailingSlashRedirect") {
		t.Errorf("no trap ends in a slash: %v\n%s", err, out)
	}
	if _, err = edge(t, plan, "--for", "nextjs", "--to", "127.0.0.1:8080"); err == nil || !strings.Contains(err.Error(), "the Next.js app reaches serve, as https://HOST") {
		t.Errorf("an address that is no https one: %v", err)
	}
}

// nextHarness runs proxy.ts as it was written, with stand-ins for Next.js
// and for the way to serve.
const nextHarness = `import { proxy as byDefault } from "./proxy.ts";
import { proxy as last } from "./last.ts";
import { proxy as header } from "./header.ts";
import { proxy as none } from "./none.ts";
let proxy = byDefault;
process.env.VERCEL = "1";
process.env.VERCEL_ENV = "production";
const calls = [];
let mode = "ok";
globalThis.fetch = async (url, init) => {
  const h = init.headers;
  calls.push({ method: init.method, url, redirect: init.redirect, body: init.body ? new TextDecoder().decode(init.body) : "",
    xff: h.get("x-forwarded-for"), xfh: h.get("x-forwarded-host"), xfp: h.get("x-forwarded-proto"), edge: h.get("x-baitwire-edge"),
    coding: h.get("accept-encoding"), defer: h.get("x-baitwire-defer"), left: ["connection", "upgrade", "expect", "x-vercel-oidc-token", "host", "forwarded", "x-real-ip"].filter((k) => h.has(k)).join() });
  if (mode === "refused") throw new TypeError("fetch failed: " + h.get("x-baitwire-edge"), { cause: { code: "ECONNREFUSED" } });
  if (mode === "throw") throw new TypeError("fetch failed", { cause: { code: "UND_ERR_SOCKET" } });
  if (mode === "silent") return new Promise((_, no) => init.signal.addEventListener("abort", () => no(init.signal.reason)));
  if (mode === "defer") return new Response(null, { status: 204, headers: { "x-baitwire-defer": "1" } });
  if (mode === "redirect") return new Response("MOVED", { status: 301, headers: { location: "/.git/" } });
  return new Response(mode === 204 ? null : "TRAP", { status: mode === "ok" ? 200 : mode, headers: { etag: "W/1" } });
};
const said = [];
for (const k of ["log", "error", "warn"]) { const to = console[k]; console[k] = (...a) => { said.push(a.join(" ")); }; if (k === "log") globalThis.print = to; }
const out = {};
async function run(name, answers, path, init = {}, more = {}) {
  calls.length = 0;
  mode = answers;
  const url = "https://shop.example" + path;
  const req = new Request(url, { ...init, headers: { Host: "shop.example", "X-Forwarded-For": "203.0.113.9", "X-Forwarded-Proto": "gopher", "Accept-Encoding": "gzip",
    "X-Baitwire-Edge": "the client's", "X-Vercel-Oidc-Token": "t", Forwarded: "for=198.51.100.66", "X-Real-Ip": "198.51.100.66", ...more } });
  const u = new URL(url);
  Object.defineProperty(req, "nextUrl", { value: { basePath: "", pathname: u.pathname, search: u.search, protocol: u.protocol } });
  const res = await proxy(req);
  if (res === "NEXT" && req.bodyUsed) said.push(name + ": the app's body was read");
  out[name] = { got: res === "NEXT" ? res : res.status + " " + (await res.text()) + " " + (res.headers.get("location") ?? res.headers.get("etag")), calls: [...calls] };
}
const { BAITWIRE_EDGE_SECRET: secret, MARKS } = process.env;
const [mine, both, other, elsewhere, posted, old, ahead, headed] = MARKS.split(";");
await run("trap", "ok", "/.env?a=b");
await run("page", "ok", "/cart");
await run("json", "ok", "/.env.json");
await run("in a folder", "ok", "/svc/llm/v1/models");
await run("beside a folder", "ok", "/svc/llmx");
await run("post", "ok", "/api/internal/export", { method: "POST", body: "key=abc" });
await run("redirect", "redirect", "/backup/");
await run("odd headers", "ok", "/.env", {}, { Upgrade: "h2c", Connection: "x" });
await run("away", "refused", "/.env");
await run("away, a POST", "refused", "/api/internal/export", { method: "POST", body: "key=abc" });
await run("cut", "throw", "/.env");
await run("cut, a POST", "throw", "/api/internal/export", { method: "POST", body: "key=abc" });
await run("a front's 502, a POST", 502, "/api/internal/export", { method: "POST", body: "key=abc" });
await run("given back", "defer", "/.env");
await run("given back, a POST", "defer", "/api/internal/export", { method: "POST", body: "key=abc" });
await run("a trap's 204", 204, "/.env");
const later = globalThis.setTimeout, waited = [];
globalThis.setTimeout = (f, ms) => (waited.push(ms), later(f, 1));
await run("silent", "silent", "/.env");
await run("silent, a POST", "silent", "/api/internal/export", { method: "POST", body: "key=abc" });
out.short = { got: waited.join(), calls: [] };
const asks = ["seconds=1e9", "seconds=10abc", "seconds=%205", "seconds=-1", "seconds=0", "seconds=0x10", "seconds=1_0", "seconds=9223372036854775808", "seconds=" + "9".repeat(400),
  "seconds=", "seconds=x&seconds=5", "SECONDS=5", "seconds=7&seconds=99", "seconds=%2B8", "seconds=285", "seconds=286&a=b%20c&seconds=1", "seconds=9223372036854775807"];
const holds = [];
for (const q of asks) {
  waited.length = 0;
  await run("silent, " + q, "silent", "/debug/pprof/profile?" + q);
  holds.push([q, waited[0], out["silent, " + q].got, out["silent, " + q].calls[0].url.split("?")[1]]);
  delete out["silent, " + q];
}
out.holds = { got: JSON.stringify(holds), calls: [] };
waited.length = 0;
await run("silent, other", "silent", "/.env?seconds=99");
await run("silent, held", "silent", "/debug/pprof/profile");
await run("silent, held, a POST", "silent", "/debug/pprof/profile", { method: "POST", body: "x" });
await run("held, a front's 504", 504, "/debug/pprof/profile");
await run("held, away", "refused", "/debug/pprof/profile");
globalThis.setTimeout = later;
out.waited = { got: waited.join(), calls: [] };
for (const status of [404, 413, 431, 500, 502, 503, 504, 508]) await run("status " + status, status, "/.env");
await run("serve asks", "ok", "/robots.txt", {}, { "X-Loop-Check": mine });
await run("serve asks, rotated", "ok", "/robots.txt", {}, { "X-Loop-Check": both });
await run("another serve", "ok", "/robots.txt", {}, { "X-Loop-Check": other });
await run("its mark with a query", "ok", "/robots.txt?a", {}, { "X-Loop-Check": mine });
await run("serve asks for a head", "ok", "/robots.txt", { method: "HEAD" }, { "X-Loop-Check": headed });
await run("a guess", "ok", "/robots.txt", {}, { "X-Loop-Check": "zz,,0" });
await run("its mark for another path", "ok", "/robots.txt", {}, { "X-Loop-Check": elsewhere });
await run("its mark for another method", "ok", "/robots.txt", {}, { "X-Loop-Check": posted });
await run("an old mark", "ok", "/robots.txt", {}, { "X-Loop-Check": old });
await run("a mark from ahead", "ok", "/robots.txt", {}, { "X-Loop-Check": ahead });
await run("serve asks for a trap", "ok", "/.env", {}, { "X-Loop-Check": elsewhere });
let macs = 0;
const { importKey, verify } = crypto.subtle;
crypto.subtle.importKey = (...a) => (macs++, importKey.apply(crypto.subtle, a));
crypto.subtle.verify = (...a) => (macs++, verify.apply(crypto.subtle, a));
for (const long of [",".repeat(15000), Array(200).fill(other).join(), other + "," + other + "," + mine, mine + "x"]) {
  await run("a long mark", "ok", "/robots.txt", {}, { "X-Loop-Check": long });
}
out.macs = { got: String(macs), calls: [] };
// Whose address is sent, where the client wrote one of its own.
const chain = { "X-Forwarded-For": "198.51.100.66, 203.0.113.9" };
await run("vercel, a list", "ok", "/.env", {}, chain);
process.env.VERCEL_ENV = "development"; // as vercel env pull writes both
await run("pulled", "ok", "/.env");
process.env.VERCEL_ENV = "";
await run("vercel, an empty name for it", "ok", "/.env");
delete process.env.VERCEL_ENV;
await run("vercel, no name for it", "ok", "/.env");
process.env.VERCEL_ENV = "production";
delete process.env.VERCEL;
await run("not on vercel", "ok", "/.env");
await run("not on vercel, a list", "ok", "/.env", {}, chain);
proxy = last;
await run("last, a list", "ok", "/.env", {}, chain);
await run("last, no address", "ok", "/.env", {}, { "X-Forwarded-For": "198.51.100.66, what" });
await run("last, empty", "ok", "/.env", {}, { "X-Forwarded-For": "198.51.100.66," });
await run("last, v6", "ok", "/.env", {}, { "X-Forwarded-For": "198.51.100.66, 2001:db8::9" });
proxy = header;
await run("header", "ok", "/.env", {}, { ...chain, "X-Client-Ip": "203.0.113.10" });
await run("header, a list", "ok", "/.env", {}, { ...chain, "X-Client-Ip": "198.51.100.66, 203.0.113.10" });
await run("header, not there", "ok", "/.env", {}, chain);
proxy = none;
await run("none", "ok", "/.env", {}, chain);
proxy = byDefault;
delete process.env.BAITWIRE_EDGE_SECRET;
await run("no secret", "ok", "/.env");
out.said = { got: said.join("\n"), calls: [] };
print(JSON.stringify(out));
`

// The proxy.ts, run: under Node, which strips its types, and not in Next.js.
func TestTheNextjsProxyRoutesAsItSays(t *testing.T) {
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("no node here to run proxy.ts in")
	}
	if b, _ := exec.Command(node, "-p", "process.features.typescript").Output(); strings.TrimSpace(string(b)) != "strip" {
		t.Skip("this node does not run TypeScript")
	}
	plan := strings.Replace(edgePlan, `{"id":"backup",`, `{"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"},{"id":"cpu","path":"/debug/pprof/profile","content_type":"text/plain","body":"x","seconds":30},{"id":"backup",`, 1)
	ts, err := edge(t, plan, "--for", "nextjs", "--to", "https://traps.shop.example", "--client-ip", "vercel")
	if err != nil {
		t.Fatal(err)
	}
	sources := map[string]string{}
	for name, from := range map[string]string{"last": "last-xff", "header": "header:X-Client-Ip", "none": "none"} {
		if sources[name], err = edge(t, plan, "--for", "nextjs", "--to", "https://traps.shop.example", "--client-ip", from); err != nil || !strings.Contains(sources[name], " --client-ip "+from+"\n") {
			t.Fatalf("%s: %v\n%s", from, err, sources[name])
		}
	}
	dir := t.TempDir()
	for name, text := range map[string]string{
		"proxy.ts": ts, "last.ts": sources["last"], "header.ts": sources["header"], "none.ts": sources["none"], "harness.mjs": nextHarness, "package.json": `{"type":"module"}`,
		"node_modules/next/package.json": `{"type":"module","exports":{"./server":"./server.js"}}`,
		"node_modules/next/server.js":    `export const NextResponse = { next: () => "NEXT" };`,
	} {
		at := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(at), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(at, []byte(text), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// The marks are serve's own: what it puts on a request and what proxy.ts makes of it are held together here.
	up, now := &url.URL{Scheme: "http", Host: "app"}, time.Now()
	key := newCircle(up, []byte(edgeKey))
	marks := []string{key.mark("GET", "/robots.txt", now), newCircle(up, []byte(oldEdgeKey), []byte(edgeKey)).mark("GET", "/robots.txt", now),
		newCircle(up, []byte(oldEdgeKey)).mark("GET", "/robots.txt", now), key.mark("GET", "/.env", now), key.mark("POST", "/robots.txt", now),
		key.mark("GET", "/robots.txt", now.Add(-12*time.Second)), key.mark("GET", "/robots.txt", now.Add(12*time.Second)), key.mark("HEAD", "/robots.txt", now)}
	if strings.Contains(strings.Join(marks, ""), edgeKey) {
		t.Fatal("a mark holds the secret")
	}
	cmd := exec.Command(node, "harness.mjs")
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "BAITWIRE_EDGE_SECRET="+edgeKey+"\n", "MARKS="+strings.Join(marks, ";"))
	raw, err := cmd.Output()
	if err != nil {
		var exit *exec.ExitError
		if errors.As(err, &exit) {
			t.Fatalf("node: %v\n%s", err, exit.Stderr)
		}
		t.Fatal(err)
	}
	type call struct{ Method, URL, Redirect, Body, Xff, Xfh, Xfp, Edge, Coding, Defer, Left string }
	var out map[string]struct {
		Got   string
		Calls []call
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatalf("%v: %s", err, raw)
	}
	for name, want := range map[string]struct {
		got   string
		asked int
	}{
		"trap": {"200 TRAP W/1", 1}, "page": {"NEXT", 0}, "json": {"NEXT", 0},
		"in a folder": {"200 TRAP W/1", 1}, "beside a folder": {"NEXT", 0}, "post": {"200 TRAP W/1", 1},
		"redirect":    {"301 MOVED https://shop.example/.git/", 1}, // Next.js takes a whole URL alone, and sends it as a path
		"odd headers": {"200 TRAP W/1", 1},
		"away":        {"NEXT", 1}, "away, a POST": {"NEXT", 1}, "cut": {"NEXT", 1}, "cut, a POST": {"NEXT", 1},
		"a front's 502, a POST": {"NEXT", 1}, "given back": {"NEXT", 1}, "given back, a POST": {"NEXT", 1}, "a trap's 204": {"204  W/1", 1},
		"status 413": {"NEXT", 1}, "status 431": {"NEXT", 1}, "status 508": {"NEXT", 1},
		"silent": {"NEXT", 1}, "silent, a POST": {"NEXT", 1}, "short": {"10000,10000", 0},
		"silent, other": {"NEXT", 1}, "silent, held": {"504  null", 1}, "silent, held, a POST": {"504  null", 1}, "held, away": {"NEXT", 1}, "waited": {"10000,40000,40000,40000,40000", 0},
		"its mark for another path": {"200 TRAP W/1", 1}, "its mark for another method": {"200 TRAP W/1", 1}, "an old mark": {"200 TRAP W/1", 1}, "a mark from ahead": {"200 TRAP W/1", 1},
		"serve asks for a trap": {"NEXT", 0}, "serve asks for a head": {"NEXT", 0}, "a long mark": {"200 TRAP W/1", 1}, "macs": {"0", 0}, "its mark with a query": {"200 TRAP W/1", 1},
		"status 404": {"404 TRAP W/1", 1}, "status 500": {"500 TRAP W/1", 1},
		"status 502": {"NEXT", 1}, "status 503": {"NEXT", 1}, "status 504": {"NEXT", 1}, "held, a front's 504": {"NEXT", 1},
		"serve asks": {"NEXT", 0}, "serve asks, rotated": {"NEXT", 0}, "another serve": {"200 TRAP W/1", 1}, "a guess": {"200 TRAP W/1", 1},
		"no secret": {"NEXT", 0}, "said": {"", 0},
	} {
		if got := out[name]; got.Got != want.got || len(got.Calls) != want.asked {
			t.Errorf("%s: %+v, want %+v", name, got, want)
		}
	}
	if t.Failed() {
		return
	}
	if c := out["trap"].Calls[0]; c != (call{"GET", "https://traps.shop.example/.env?a=b", "manual", "", "203.0.113.9", "shop.example", "https", edgeKey, "identity", "1", ""}) {
		t.Errorf("a trap was asked for as %+v", c)
	}
	// proxy.ts waits for a held trap as long as serve holds it: the same
	// queries are put to the rule in Guard.serve. A hold it cannot wait out is
	// asked of serve shorter, and no late one shows the app's answer.
	var holds [][4]any
	if err := json.Unmarshal([]byte(out["holds"].Got), &holds); err != nil || len(holds) != 17 {
		t.Fatalf("%v: %s", err, out["holds"].Got)
	}
	shorter := 0
	for _, h := range holds {
		asked, sent := h[0].(string), h[3].(string)
		q, _ := url.ParseQuery(sent)
		sec, err := strconv.ParseInt(q.Get("seconds"), 10, 64)
		if sec <= 0 || err != nil {
			sec = 30
		}
		if h[1].(float64) != float64(sec+10)*1000 || sec > nextHold || h[2] != "504  null" {
			t.Errorf("%s: waited %v ms, sent %s, which serve holds for %d s, answered %v", asked, h[1], sent, sec, h[2])
		}
		if sent != asked {
			shorter++
			if q.Get("seconds") != "285" || len(q["seconds"]) != 1 || strings.Contains(asked, "a=b") && q.Get("a") != "b c" {
				t.Errorf("%s was sent as %s", asked, sent)
			}
		}
	}
	if shorter != 2 {
		t.Errorf("%d holds were made shorter, want 2", shorter)
	}
	// The secret vouches for one address from a source the operator named, or for none.
	for name, want := range map[string]string{
		"trap": "203.0.113.9", "pulled": "", "vercel, no name for it": "", "vercel, an empty name for it": "", "vercel, a list": "", "not on vercel": "", "not on vercel, a list": "",
		"last, a list": "203.0.113.9", "last, no address": "", "last, empty": "", "last, v6": "2001:db8::9",
		"header": "203.0.113.10", "header, a list": "", "header, not there": "", "none": "",
	} {
		if got := out[name]; len(got.Calls) != 1 || got.Calls[0].Xff != want || got.Calls[0].Edge != edgeKey {
			t.Errorf("%s: %+v, want the address %q", name, got, want)
		}
	}
	for name, got := range out {
		for _, c := range got.Calls {
			if strings.Contains(c.Xff, "198.51.100.66") || strings.Contains(c.Xff, ",") {
				t.Errorf("%s: serve was sent the client's own word, %q", name, c.Xff)
			}
			if c.Xfp != "https" { // by the URL, and not as the client wrote it
				t.Errorf("%s: the scheme is %q", name, c.Xfp)
			}
			if c.Left != "" {
				t.Errorf("%s: sent on: %s", name, c.Left)
			}
		}
	}
	if c := out["post"].Calls[0]; c.Method != "POST" || c.Body != "key=abc" {
		t.Errorf("a POST to a trap: %+v", c)
	}
}

// An app that is its own edge, as a Next.js one is, takes more spellings for a
// trap's path than serve does and sends them back with the secret and an
// address of its own finding. So what comes past the edge never reaches it: it
// gets the app's not-found answer, and no alert.
func TestWhoComesPastTheEdgeDoesNotReachTheApp(t *testing.T) {
	const notFound = "<h1>this app has no such page</h1>"
	var asked locked
	var at atomic.Pointer[string]
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serve := at.Load(); serve != nil && r.Header.Get("User-Agent") == "test" {
			fmt.Fprintln(&asked, r.RequestURI)
			if strings.Contains(r.RequestURI, ".env") { // as proxy.ts, which finds an address the client wrote
				req, _ := http.NewRequest("GET", "http://"+*serve+"/.env", nil)
				req.Header.Set("X-Baitwire-Edge", edgeKey)
				req.Header.Set("X-Forwarded-For", "198.51.100.77")
				if res, err := http.DefaultClient.Do(req); err == nil {
					res.Body.Close()
				}
			}
		}
		w.Header().Set("Content-Type", "text/html")
		w.WriteHeader(http.StatusNotFound)
		io.WriteString(w, notFound)
	}))
	t.Cleanup(app.Close)
	dir := t.TempDir()
	addr, _ := serving(t, "--upstream", app.URL, "--sensor", "--plan", write(t, "plan.json", edgePlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", filepath.Join(dir, "alerts.jsonl"), "--edge-secret", write(t, "edge", edgeKey))
	at.Store(&addr)
	raw := func(target string, headers ...string) string {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(20 * time.Second))
		fmt.Fprintf(c, "GET %s HTTP/1.1\r\nHost: x\r\nUser-Agent: test\r\nX-Forwarded-For: 198.51.100.77\r\nConnection: close\r\n%s\r\n", target, strings.Join(headers, ""))
		b, _ := io.ReadAll(c)
		return string(b)
	}
	for _, target := range []string{"/.env.rsc", "/_next/data/x/.env.json", "/.env#x", "/./.env", "/x/%2e%2e/.env", "/%2eenv", "/page"} {
		if got := raw(target); !strings.HasPrefix(got, "HTTP/1.1 404 ") || !strings.HasSuffix(got, notFound) {
			t.Errorf("%s:\n%s", target, got)
		}
	}
	if got := raw("/.env"); !strings.Contains(got, "KEY=") {
		t.Errorf("a trap, past the edge:\n%s", got)
	}
	if s := asked.String(); s != "" {
		t.Errorf("the app was asked for\n%s", s)
	}
	alerts, _ := os.ReadFile(filepath.Join(dir, "alerts.jsonl"))
	if n := strings.Count(string(alerts), "\n"); n != 1 || !strings.Contains(string(alerts), `"client":"127.0.0.1"`) || strings.Contains(string(alerts), "198.51.100.77") {
		t.Errorf("%d alerts:\n%s", n, alerts)
	}
	raw("/page", "X-Baitwire-Edge: "+edgeKey+"\r\n") // through the edge it does
	if s := asked.String(); s != "/page\n" {
		t.Errorf("through the edge the app was asked for %q", s)
	}
}

// Behind an edge that is the app itself serve passes on no request: it answers
// one or gives it back, and what it needs of the app it asks for itself.
func TestServeGivesARequestBackToTheApp(t *testing.T) {
	var asked locked
	var at atomic.Pointer[string]
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if at.Load() != nil {
			r.Write(&asked)
		}
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("X-Echo", r.Header.Get(circleHeader))
			w.Header().Set("Link", "</"+r.Header.Get(circleHeader)+">; rel=preload")
			w.WriteHeader(http.StatusEarlyHints)
			w.Header().Del("Link")
			io.WriteString(w, "User-agent: *\nDisallow: /admin/\n")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	started := make(chan struct{})
	upstreamAsked = func() { close(started) }
	t.Cleanup(func() { upstreamAsked = func() {} })
	alerts, access := filepath.Join(t.TempDir(), "alerts.jsonl"), filepath.Join(t.TempDir(), "access.jsonl")
	addr, _ := serving(t, "--upstream", app.URL, "--public-url", "https://shop.example", "--sensor", "--plan", write(t, "plan.json", edgePlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", alerts, "--access-log", access, "--edge-secret", write(t, "edge", edgeKey))
	select {
	case <-started:
	case <-time.After(20 * time.Second):
		t.Fatal("serve did not finish asking its upstream")
	}
	at.Store(&addr)
	const secret = "the client's own"
	ask := func(method, target, body string, headers ...string) (*http.Response, string) {
		t.Helper()
		req, _ := http.NewRequest(method, "http://"+addr+target, strings.NewReader(body))
		for i, h := range append([]string{"X-Baitwire-Edge", edgeKey, "X-Baitwire-Defer", "1", "X-Forwarded-For", "203.0.113.24", "X-Forwarded-Host", "shop.example", "X-Forwarded-Proto", "https",
			"User-Agent", secret, "Cookie", "c=" + secret, "X-Any", secret}, headers...) {
			if i%2 == 0 {
				req.Header.Del(h)
			} else if h != "" {
				req.Header.Set(append([]string{"X-Baitwire-Edge", "", "X-Baitwire-Defer", "", "X-Forwarded-For", "", "X-Forwarded-Host", "", "X-Forwarded-Proto", "", "User-Agent", "", "Cookie", "", "X-Any", ""}, headers...)[i-1], h)
			}
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return res, string(b)
	}
	back := func(res *http.Response) bool {
		return res.StatusCode == 204 && res.Header.Get(proxy.DeferHeader) == "1"
	}
	res, env := ask("GET", "/.env?constructor=1", "")
	key := strings.TrimSpace(strings.TrimPrefix(env, "KEY="))
	if len(key) < 32 || back(res) {
		t.Fatalf("the trap: %d %q", res.StatusCode, env)
	}
	if res, body := ask("GET", "/robots.txt?constructor=1&nxtI1", ""); !strings.Contains(body, "Disallow: /admin/") || !strings.Contains(body, "Disallow: /backup/") || res.Header.Get("X-Echo") != "" {
		t.Errorf("robots.txt: %v\n%s", res.Header, body)
	}
	for _, c := range [][2]string{{"PUT", "/.env?constructor=1"}, {"POST", "/.env"}, {"DELETE", "/backup/"}, {"GET", "/page"}, {"GET", "/%2eenv"}, {"OPTIONS", "/robots.txt"}} {
		body := ""
		if c[0] == "PUT" {
			body = "password=" + key + strings.Repeat("x", 3<<20)
		}
		if res, got := ask(c[0], c[1], body); !back(res) || got != "" {
			t.Errorf("%s %s: %d %q", c[0], c[1], res.StatusCode, got)
		}
	}
	// Whatever is asked, and however: the app hears serve's own questions alone.
	before := asked.String()
	forged := newCircle(&url.URL{}, []byte(oldEdgeKey)).mark("GET", "/.env", time.Now())
	for _, method := range []string{"GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS"} {
		for _, path := range []string{"/.env", "/backup", "/backup/", "/api/internal/export", "/robots.txt", "/", "/page", "/.env.rsc", "/x/%2e%2e/.env"} {
			for _, query := range []string{"", "?constructor=1", "?nxtI1&2", "?nxtPnxtPa=1&x=.rsc.rsc", "?all=1"} {
				res, _ := ask(method, path+query, "", "Connection", circleHeader, circleHeader, forged, "X-Forwarded-For", "203.0.113.99")
				if res.StatusCode >= 500 {
					t.Errorf("%s %s%s: %d", method, path, query, res.StatusCode)
				}
			}
		}
	}
	for line := range strings.Lines(strings.TrimPrefix(asked.String(), before)) {
		if strings.Contains(line, " HTTP/1.1") && !regexp.MustCompile(`^GET /(robots\.txt|[a-z0-9]{4,}/?|api/internal/[a-z0-9]{6}) HTTP/1\.1\r\n$`).MatchString(line) {
			t.Errorf("the app was asked %q", line)
		}
	}
	if s := asked.String(); strings.Contains(s, "203.0.113.99") || strings.Contains(s, forged) || strings.Contains(s, "constructor") {
		t.Error("the app was sent what a client wrote")
	}
	// A mark that is none is a client's like any header: the request is
	// answered, logged and alerted on as any.
	if b, _ := os.ReadFile(alerts); !strings.Contains(string(b), `"client":"203.0.113.99"`) {
		t.Errorf("a client with a made-up mark raised no alert:\n%s", b)
	}
	got := before
	// Not for whoever has no secret, nor for an edge that does not ask.
	if res, _ := ask("GET", "/page", "", "X-Baitwire-Edge", oldEdgeKey); res.StatusCode != 404 || res.Header.Get(proxy.DeferHeader) != "" {
		t.Errorf("a client with the word and no secret: %d %v", res.StatusCode, res.Header)
	}
	if strings.Contains(got, secret) || strings.Contains(got, "203.0.113.24") || strings.Contains(got, "constructor") || strings.Contains(got, key) || strings.Contains(strings.ToLower(got), "baitwire") {
		t.Errorf("the app was sent what a client wrote:\n%s", got)
	}
	lines := regexp.MustCompile(`(?m)^[A-Z]+ /.* HTTP/1\.1`).FindAllString(got, -1)
	if len(lines) != 2 || !regexp.MustCompile(`^GET /[a-z0-9]{4} HTTP`).MatchString(lines[0]) || lines[1] != "GET /robots.txt HTTP/1.1" || strings.Count(got, "\nHost: shop.example") != 2 || strings.Count(got, "X-Forwarded-Proto: https") != 2 {
		t.Errorf("the app was asked\n%s", got)
	}
	if res, _ := ask("GET", "/page", "", "X-Baitwire-Defer", ""); res.StatusCode != 404 || !strings.Contains(asked.String(), "GET /page HTTP/1.1") {
		t.Errorf("an edge that takes nothing back: %d", res.StatusCode)
	}
	b, _ := os.ReadFile(alerts)
	var last guard.Event
	list := regexp.MustCompile(`(?m)^.*"client":"203\.0\.113\.24".*$`).FindAllString(string(b), -1)
	json.Unmarshal([]byte(list[len(list)-1]), &last)
	if len(list) != 2 || last.Client != "203.0.113.24" || last.Signal != "secret_reuse" || last.Level != "confirmed" || last.Method != "PUT" || last.Served != 0 || last.Writes != 0 {
		t.Errorf("the alerts are\n%s", b)
	}
	n := 0
	for range 200 {
		b, _ = os.ReadFile(access)
		if n = len(regexp.MustCompile(`"client":"203\.0\.113\.24"[^\n]*"status":0,"bytes":0[^\n]*"deferred":true`).FindAll(b, -1)); n == 6 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n != 6 {
		t.Errorf("%d lines for 6 requests given back:\n%s", n, b)
	}
	var out strings.Builder
	if err := run([]string{"report", "--alert-log", alerts, "--access-log", access, "--plan", write(t, "plan.json", edgePlan), "--client", "203.0.113.24"}, &out); err != nil || !strings.Contains(out.String(), "given back to the app, answer unknown") {
		t.Errorf("report: %v\n%s", err, &out)
	}
}

// And so in every mode that takes the secret, with traps or none: a sensor
// gives such a request back, and any other serve refuses it.
func TestNoModePassesOnWhatTheEdgeTakesBack(t *testing.T) {
	var clients atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Any") != "" || r.Method != "GET" && r.Method != "HEAD" {
			clients.Add(1)
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	planned := []string{"--plan", write(t, "plan.json", edgePlan), "--secret-file", write(t, "secret", testSecret), "--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl")}
	for name, more := range map[string][]string{"no plan": nil, "in front": planned, "blocking": append(slices.Clone(planned), "--policy", "block", "--block-from", "suspect"), "a sensor": append(slices.Clone(planned), "--sensor")} {
		t.Run(name, func(t *testing.T) {
			addr, _ := serving(t, append([]string{"--upstream", app.URL, "--edge-secret", write(t, "edge", edgeKey)}, more...)...)
			for _, method := range []string{"GET", "PUT", "POST", "OPTIONS"} {
				for _, path := range []string{"/hit", "/.env", "/robots.txt?constructor=1", "/?nxtI1&2"} {
					req, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader("x"))
					req.Header.Set("X-Any", "a client's")
					req.Header.Set("X-Baitwire-Edge", edgeKey)
					req.Header.Set("X-Baitwire-Defer", "1")
					req.Header.Set("X-Forwarded-For", "203.0.113.24")
					res, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					res.Body.Close()
					if name != "a sensor" && res.StatusCode != http.StatusLoopDetected {
						t.Errorf("%s %s: %d", method, path, res.StatusCode)
					}
				}
			}
			if n := clients.Swap(0); n != 0 {
				t.Errorf("%d requests of a client reached the app", n)
			}
		})
	}
}

// serve's own questions come from one address, which may meet a limit that no
// client has: that must not take the plan's lines or the traps away.
func TestALimitOnServeShowsNoTrap(t *testing.T) {
	for name, refuse := range map[string]func(w http.ResponseWriter){
		"429": func(w http.ResponseWriter) { w.WriteHeader(429) }, "403": func(w http.ResponseWriter) { w.WriteHeader(403) }, "503": func(w http.ResponseWriter) { w.WriteHeader(503) },
		"cut": func(w http.ResponseWriter) { panic(http.ErrAbortHandler) },
	} {
		for _, late := range []bool{true, false} { // once there is a copy, or before
			t.Run(fmt.Sprint(name, " ", late), func(t *testing.T) {
				var limited, no atomic.Bool
				var robots atomic.Int32
				app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if limited.Load() || no.Load() && r.URL.Path == "/robots.txt" {
						w.Header().Set("X-Limited", "1")
						refuse(w)
						return
					}
					if r.URL.Path == "/robots.txt" {
						w.Header().Set("Content-Type", "text/plain")
						io.WriteString(w, "User-agent: *\nDisallow: /admin/\n")
						robots.Add(1)
						return
					}
					http.NotFound(w, r)
				}))
				app.Config.ErrorLog = log.New(io.Discard, "", 0)
				app.Start()
				defer app.Close()
				no.Store(!late)
				started := make(chan struct{})
				upstreamAsked = func() { close(started) }
				defer func() { upstreamAsked = func() {} }()
				addr, said := serving(t, "--upstream", app.URL, "--sensor", "--plan", write(t, "plan.json", edgePlan), "--secret-file", write(t, "secret", testSecret),
					"--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"), "--edge-secret", write(t, "edge", edgeKey))
				<-started
				ask := func(path string) (*http.Response, string) {
					req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
					req.Header.Set("X-Baitwire-Edge", edgeKey)
					req.Header.Set("X-Baitwire-Defer", "1")
					req.Header.Set("X-Forwarded-For", "203.0.113.24")
					res, err := http.DefaultClient.Do(req)
					if err != nil {
						t.Fatal(err)
					}
					defer res.Body.Close()
					b, _ := io.ReadAll(res.Body)
					return res, string(b)
				}
				_, was := ask("/robots.txt")
				limited.Store(true)
				for range 3 {
					if res, body := ask("/robots.txt"); late && (body != was || !strings.Contains(body, "/admin/") || !strings.Contains(body, "/backup/")) || !late && res.Header.Get(proxy.DeferHeader) == "" {
						t.Errorf("robots.txt: %d %v %q, and before %q", res.StatusCode, res.Header, body, was)
					}
					if res, body := ask("/.env"); res.StatusCode != 200 || !strings.HasPrefix(body, "KEY=") || res.Header.Get("X-Limited") != "" {
						t.Errorf("a trap: %d %v %q", res.StatusCode, res.Header, body)
					}
					if res, _ := ask("/api/internal/export"); res.StatusCode != 401 || res.Header.Get("X-Limited") != "" {
						t.Errorf("the lock: %d %v", res.StatusCode, res.Header)
					}
				}
				if n := strings.Count(said.String(), "there is no copy from before"); n != map[bool]int{true: 0, false: 1}[late] {
					t.Errorf("%d lines about it:\n%s", n, said)
				}
			})
		}
	}
}

// A second instance learns the app while the first is behind the app's own edge:
// what it asks is signed, so that it learns the app and not the first's traps.
func TestASecondInstanceLearnsTheAppAndNotTheFirst(t *testing.T) {
	plan := strings.Replace(edgePlan, `{"id":"backup",`, `{"id":"llm","path":"/svc/llm/*","closed":true,"status":401,"content_type":"application/json","body":"{}"},{"id":"backup",`, 1)
	known := newCircle(&url.URL{}, []byte(edgeKey))
	var first atomic.Pointer[string]
	var toFirst atomic.Int32
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		routed := r.URL.Path == "/.env" || r.URL.Path == "/robots.txt" || strings.HasPrefix(r.URL.Path, "/svc/llm/") || r.URL.Path == "/api/internal/export" || strings.HasPrefix(r.URL.Path, "/backup")
		signed := (r.Method == "GET" || r.Method == "HEAD") && r.URL.RawQuery == "" && known.own(r.Header.Get(circleHeader), r.Method, r.URL.EscapedPath(), time.Now())
		if at := first.Load(); at != nil && routed && !signed { // as proxy.ts
			toFirst.Add(1)
			req, _ := http.NewRequest(r.Method, "http://"+*at+r.RequestURI, nil)
			req.Header = r.Header.Clone()
			req.Header.Set("X-Baitwire-Edge", edgeKey)
			req.Header.Set("X-Baitwire-Defer", "1")
			req.Header.Set("X-Forwarded-For", "192.0.2.1")
			res, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			defer res.Body.Close()
			if res.Header.Get(proxy.DeferHeader) == "" {
				for k, vs := range res.Header {
					w.Header()[k] = vs
				}
				w.WriteHeader(res.StatusCode)
				io.Copy(w, res.Body)
				return
			}
		}
		if r.URL.Path == "/robots.txt" {
			w.Header().Set("Content-Type", "text/plain")
			io.WriteString(w, "User-agent: *\nDisallow: /admin/\n")
			return
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	alerts, second := filepath.Join(t.TempDir(), "alerts.jsonl"), filepath.Join(t.TempDir(), "second.jsonl")
	args := []string{"--upstream", app.URL, "--sensor", "--plan", write(t, "plan.json", plan), "--secret-file", write(t, "secret", testSecret), "--edge-secret", write(t, "edge", edgeKey)}
	addr, _ := serving(t, append(slices.Clone(args), "--alert-log", alerts)...)
	first.Store(&addr)
	opened := make(chan net.Listener, 1)
	listen = func(network, _ string) (net.Listener, error) {
		l, err := net.Listen(network, "127.0.0.1:0")
		opened <- l
		return l, err
	}
	t.Cleanup(func() { listen = net.Listen })
	asked, done := make(chan struct{}), make(chan error, 1)
	upstreamAsked = func() { close(asked) }
	t.Cleanup(func() { upstreamAsked = func() {} })
	go func() {
		done <- run(append([]string{"serve", "--access-log", filepath.Join(t.TempDir(), "access.jsonl"), "--alert-log", second}, args...), io.Discard)
	}()
	l := <-opened
	select {
	case <-asked:
	case err := <-done:
		t.Fatalf("the second ended: %v", err)
	case <-time.After(20 * time.Second):
		t.Fatal("the second did not start")
	}
	ask := func(at, path string) string {
		req, _ := http.NewRequest("GET", "http://"+at+path, nil)
		req.Header.Set("X-Baitwire-Edge", edgeKey)
		req.Header.Set("X-Baitwire-Defer", "1")
		req.Header.Set("X-Forwarded-For", "203.0.113.24")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return fmt.Sprint(res.StatusCode, " ", string(b))
	}
	for _, path := range []string{"/robots.txt", "/api/internal/export", "/svc/llm/v1/models", "/backup/"} {
		if a, b := ask(addr, path), ask(l.Addr().String(), path); a != b || path == "/robots.txt" && strings.Count(b, "/backup/") != 1 {
			t.Errorf("%s: the first answers %q, the second %q", path, a, b)
		}
	}
	if n := toFirst.Load(); n != 0 {
		t.Errorf("%d questions of the second's went to the first", n)
	}
	for _, f := range []string{alerts, second} {
		if b, _ := os.ReadFile(f); strings.Count(string(b), "\n") != strings.Count(string(b), `"client":"203.0.113.24"`) {
			t.Errorf("one alerts on the other:\n%s", b)
		}
	}
	l.Close()
	<-done
}

// The copy of robots.txt is for every client: it holds nothing of one answer,
// and only an answer that came whole is kept.
func TestTheKeptRobotsIsWholeAndNobodys(t *testing.T) {
	var mode atomic.Pointer[string]
	set := func(s string) { mode.Store(&s) }
	set("ok")
	var n atomic.Int32
	reached := make(chan bool, 8)
	app := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := fmt.Sprintf("%08x", 0x10000000+n.Add(1)*7919)
		w.Header().Set("X-Request-Id", id)
		w.Header().Set("Set-Cookie", "sid="+id)
		w.Header().Set("X-Frame-Options", "DENY")
		if r.URL.Path != "/robots.txt" {
			w.WriteHeader(404)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		w.Header().Set("X-Trace-Id", id) // on this answer alone, so not learned
		whole := "User-agent: *\nDisallow: /admin/\nDisallow: /more/\n"
		switch *mode.Load() {
		case "ok":
			w.Header().Set("Expires", "Thu, 01 Jan 2026 00:00:00 GMT")
			io.WriteString(w, whole)
		case "cut": // with a length, and then without
			w.Header().Set("Content-Length", strconv.Itoa(len(whole)))
			io.WriteString(w, whole[:20])
			panic(http.ErrAbortHandler)
		case "cut, chunked":
			io.WriteString(w, whole[:20])
			http.NewResponseController(w).Flush()
			panic(http.ErrAbortHandler)
		case "slow":
			io.WriteString(w, whole[:20])
			http.NewResponseController(w).Flush()
			reached <- true
			time.Sleep(300 * time.Millisecond)
			io.WriteString(w, whole[20:])
		case "limited":
			w.WriteHeader(429)
		}
	}))
	app.Config.ErrorLog = log.New(io.Discard, "", 0)
	app.Start()
	defer app.Close()
	addr, _ := serving(t, "--upstream", app.URL, "--sensor", "--plan", write(t, "plan.json", edgePlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"), "--edge-secret", write(t, "edge", edgeKey))
	ask := func(ctx context.Context) (http.Header, string, error) {
		req, _ := http.NewRequestWithContext(ctx, "GET", "http://"+addr+"/robots.txt", nil)
		req.Header.Set("X-Baitwire-Edge", edgeKey)
		req.Header.Set("X-Baitwire-Defer", "1")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			return nil, "", err
		}
		defer res.Body.Close()
		b, err := io.ReadAll(res.Body)
		return res.Header, string(b), err
	}
	_, was, err := ask(context.Background())
	if err != nil || !strings.Contains(was, "/more/") || !strings.Contains(was, "/backup/") {
		t.Fatalf("%v %q", err, was)
	}
	ids := map[string]bool{}
	for _, m := range []string{"limited", "cut", "cut, chunked", "limited", "ok"} {
		set(m)
		h, body, err := ask(context.Background())
		if err != nil || body != was {
			t.Errorf("%s: %v %q, want %q", m, err, body, was)
		}
		if h.Get("Set-Cookie") != "" || h.Get("X-Frame-Options") != "DENY" || m != "ok" && (h.Get("X-Trace-Id") != "" || h.Get("Expires") != "") {
			t.Errorf("%s: headers %v", m, h)
		}
		if id := h.Get("X-Request-Id"); len(id) != 8 || ids[id] {
			t.Errorf("%s: the id is %q, after %v", m, id, ids)
		} else {
			ids[id] = true
		}
	}
	// A client that hangs up midway ends its own request and not the question.
	set("slow")
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-reached; cancel() }()
	if _, _, err := ask(ctx); err == nil {
		t.Error("the client did not hang up")
	}
	time.Sleep(500 * time.Millisecond)
	set("limited")
	if _, body, err := ask(context.Background()); err != nil || body != was {
		t.Errorf("after a client hung up: %v %q", err, body)
	}
}

// Without --sensor serve is in front of the app, and an app that is its own edge
// sends it its own clients' requests again. It refuses those, and the app
// answers: none is taken for a client at serve's address.
func TestWithoutSensorServeTakesNothingFromANextEdge(t *testing.T) {
	var serve atomic.Pointer[string]
	var handled, refused atomic.Int32
	known := newCircle(&url.URL{}, []byte(edgeKey))
	app := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimSuffix(r.URL.Path, ".rsc") // as Next.js reads it
		own := (r.Method == "GET" || r.Method == "HEAD") && known.own(r.Header.Get(circleHeader), r.Method, path, time.Now())
		if at := serve.Load(); at != nil && !own && (path == "/.env" || path == "/api/internal/export" || path == "/robots.txt") { // as proxy.ts
			body, _ := io.ReadAll(r.Body)
			req, _ := http.NewRequest(r.Method, "http://"+*at+path, strings.NewReader(string(body)))
			req.Header = r.Header.Clone()
			req.Header.Set("X-Baitwire-Edge", edgeKey)
			req.Header.Set("X-Baitwire-Defer", "1")
			req.Header.Set("X-Forwarded-For", "192.0.2.1") // serve's own address, as the app sees it
			res, err := http.DefaultTransport.RoundTrip(req)
			if err != nil {
				t.Error(err)
				return
			}
			res.Body.Close()
			if res.StatusCode != http.StatusLoopDetected {
				t.Errorf("%s %s from the edge: %d", r.Method, path, res.StatusCode)
			}
			refused.Add(1)
		}
		if serve.Load() != nil && r.Header.Get("User-Agent") == "test" {
			handled.Add(1)
		}
		http.NotFound(w, r)
	}))
	t.Cleanup(app.Close)
	alerts := filepath.Join(t.TempDir(), "alerts.jsonl")
	addr, said := serving(t, "--upstream", app.URL, "--plan", write(t, "plan.json", edgePlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", alerts, "--edge-secret", write(t, "edge", edgeKey))
	serve.Store(&addr)
	ask := func(method, path, bearer string) string {
		req, _ := http.NewRequest(method, "http://"+addr+path, nil)
		req.Header.Set("User-Agent", "test")
		if bearer != "" {
			req.Header.Set("Authorization", "Bearer "+bearer)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	key := strings.TrimSpace(strings.TrimPrefix(ask("GET", "/.env", ""), "KEY=")) // a client of serve's own, past the edge
	if len(key) < 32 {
		t.Fatalf("the trap: %q", key)
	}
	handled.Store(0)
	for i, c := range [][3]string{{"GET", "/.env.rsc", ""}, {"GET", "/api/internal/export.rsc", key}, {"POST", "/.env.rsc", key}, {"GET", "/page", ""}} {
		if ask(c[0], c[1], c[2]); handled.Load() != int32(i+1) {
			t.Errorf("%s %s reached the app %d times", c[0], c[1], handled.Load()-int32(i))
		}
	}
	if refused.Load() != 3 {
		t.Errorf("%d requests came back", refused.Load())
	}
	b, _ := os.ReadFile(alerts)
	if strings.Contains(string(b), "192.0.2.1") || !strings.Contains(string(b), `"client":"127.0.0.1"`) {
		t.Errorf("the alerts:\n%s", b)
	}
	if n := strings.Count(said.String(), "WARNING: requests arrive from a Next.js edge"); n != 1 || !strings.Contains(said.String(), "(1 so far)") {
		t.Errorf("%d warnings:\n%s", n, said)
	}
}

// An edge that has the secret, takes nothing back and is named as the upstream
// sends serve its own questions and what it passes on. Each comes back once.
func TestWithoutSensorAnEdgeAsTheUpstreamMakesNoLoop(t *testing.T) {
	var serve atomic.Pointer[string]
	var passes atomic.Int32
	edge := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		at := serve.Load()
		if at == nil {
			http.NotFound(w, r)
			return
		}
		if passes.Add(1) > 50 {
			w.WriteHeader(599)
			return
		}
		u, _ := url.Parse("http://" + *at)
		p := &httputil.ReverseProxy{Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.Out.Header.Set("X-Baitwire-Edge", edgeKey)
			pr.Out.Header.Set("X-Forwarded-For", "192.0.2.1")
		}}
		p.ServeHTTP(w, r)
	}))
	t.Cleanup(edge.Close)
	access := filepath.Join(t.TempDir(), "access.jsonl")
	addr, said := serving(t, "--upstream", edge.URL, "--plan", write(t, "plan.json", edgePlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"), "--access-log", access, "--edge-secret", write(t, "edge", edgeKey))
	serve.Store(&addr)
	n := int32(0)
	for _, c := range [][2]string{{"GET", "/page"}, {"POST", "/.env"}, {"GET", "/robots.txt?a"}, {"GET", "/robots.txt"}} {
		req, _ := http.NewRequest(c[0], "http://"+addr+c[1], nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if n++; res.StatusCode != http.StatusLoopDetected || passes.Load() != n {
			t.Errorf("%s %s: %d after %d passes, want 508 after one", c[0], c[1], res.StatusCode, passes.Load()-n+1)
			passes.Store(n)
		}
	}
	if s := said.String(); strings.Count(s, "a request serve passed on to its upstream "+edge.URL+" came back (GET /page)") != 1 || strings.Contains(s, "Next.js") {
		t.Errorf("the log:\n%s", s)
	}
	back := 0
	for range 200 {
		b, _ := os.ReadFile(access)
		if back = len(regexp.MustCompile(`"client":"192\.0\.2\.1"[^\n]*"status":508`).FindAll(b, -1)); back == 4 {
			if strings.Contains(string(b), `"sensor"`) {
				t.Errorf("a line says that a sensor wrote it:\n%s", b)
			}
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if back != 4 {
		t.Errorf("%d lines for the four that came back", back)
	}
}

func TestEdgeRefusesATrapThatNextjsCannotCarry(t *testing.T) {
	for trap, want := range map[string]string{
		`"status":503,"content_type":"text/plain","body":"x"`:  "the trap odd answers 503, which proxy.ts takes",
		`"content_type":"text/plain","body":"x","seconds":286`: "the trap odd is held for 286 seconds",
	} {
		plan := strings.Replace(edgePlan, `{"id":"backup",`, `{"id":"odd","path":"/odd",`+trap+`},{"id":"backup",`, 1)
		if _, err := edge(t, plan, "--for", "nextjs", "--to", "https://t.example", "--client-ip", "none"); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}

// With an edge secret serve knows its edge: a peer that only looks like a
// proxy is a client like any other, and is blocked. Without one it is spared.
func TestAnEdgeSecretEndsWhatAnUnlistedPeerIsSpared(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/account" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "the account")
	}))
	defer up.Close()
	for _, c := range []struct {
		more    []string
		blocked bool
	}{{nil, false}, {[]string{"--edge-secret", write(t, "edge", edgeKey)}, true}} {
		t.Run(strings.Join(c.more, " "), func(t *testing.T) { // each ends its serve
			addr, said := serving(t, append([]string{"--upstream", up.URL, "--plan", write(t, "plan.json", testPlan), "--secret-file", write(t, "secret", testSecret),
				"--alert-log", filepath.Join(t.TempDir(), "alerts.jsonl"), "--policy", "block"}, c.more...)...)
			_, env := from(t, "203.0.113.20", "http://"+addr+"/.env")
			token := regexp.MustCompile(`KEY=(\w+)`).FindStringSubmatch(env)
			if token == nil {
				t.Fatalf("the trap: %q", env)
			}
			from(t, "203.0.113.20", "http://"+addr+"/account", "Authorization", "Bearer "+token[1])
			if code, body := from(t, "203.0.113.20", "http://"+addr+"/account"); (code == 404) != c.blocked {
				t.Errorf("%v: the peer got %d %q", c.more, code, body)
			}
			if strings.Contains(said.String(), blockSpares) == c.blocked {
				t.Errorf("%v: the start says\n%s", c.more, said)
			}
		})
	}
}

func TestEdgeRefusesAClientIPItCannotUse(t *testing.T) {
	if _, err := edge(t, edgePlan, "--for", "nextjs", "--to", "https://t.example"); err == nil || !strings.Contains(err.Error(), "needs --client-ip") || !strings.Contains(err.Error(), "none for a next start that clients reach directly") {
		t.Errorf("without --client-ip: %v", err)
	}
	for _, from := range []string{"xff", "header:", "header:X-Forwarded-For", "header:x-forwarded-for", `header:x"y`, "header:a b", "Vercel"} {
		if _, err := edge(t, edgePlan, "--for", "nextjs", "--to", "https://t.example", "--client-ip", from); err == nil || !strings.Contains(err.Error(), "--client-ip is vercel, last-xff") {
			t.Errorf("%q: %v", from, err)
		}
	}
	if _, err := edge(t, edgePlan, "--for", "nginx", "--client-ip", "vercel"); err == nil || !strings.Contains(err.Error(), "with --for nextjs") {
		t.Errorf("nginx: %v", err)
	}
}

// The redirect that edge has the operator put in next.config takes the slash
// off a path of this site's, and never makes another site's address.
func TestTheRedirectForNextjsStaysOnTheSite(t *testing.T) {
	node, err := exec.LookPath("node") // Go's patterns have no lookahead
	if err != nil {
		t.Skip("no node here to match the pattern with")
	}
	out, err := edge(t, edgePlan, "--for", "nextjs", "--to", "https://t.example", "--client-ip", "vercel")
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`source: ("[^\n]*"), destination: "/:path"`).FindStringSubmatch(out)
	var source string
	if m == nil || json.Unmarshal([]byte(m[1]), &source) != nil {
		t.Fatalf("no redirect in\n%s", out)
	}
	pattern := "^" + strings.Replace(source, "/:path(", "/(", 1) + "$" // as path-to-regexp makes it
	for path, want := range map[string]bool{
		"/about/": true, "/a/b.c/": true, "/backups/": true, "/backup/x/": true, "/a%2Fb/": true, "/evil.example/": true,
		"/backup/": false, "/": false, "/about": false,
		"//evil.example/": false, "///evil.example/": false, `/\evil.example/`: false, `/\/evil.example/`: false, `//\evil.example/`: false,
		"/%2Fevil.example/": false, "/%2f/evil.example/": false, "/%5Cevil.example/": false, "/%5cevil.example/": false, "/a//evil.example/": false,
	} {
		got, err := exec.Command(node, "-e", "process.stdout.write(String(new RegExp(process.argv[1]).test(process.argv[2])))", pattern, path).Output()
		if err != nil || string(got) != map[bool]string{true: "true", false: "false"}[want] {
			t.Errorf("%s: redirected %s (%v), want %v", path, got, err, want)
		}
	}
}

// An upstream that is a Next.js app with another secret sends serve's own
// requests back: the message at the end names that too.
func TestServeSaysThatTheAppMayHaveAnotherSecret(t *testing.T) {
	if s := nextHint(true); !strings.Contains(s, "BAITWIRE_EDGE_SECRET") || nextHint(false) != "" {
		t.Errorf("got %q", s)
	}
	up, now := &url.URL{Scheme: "http", Host: "app"}, time.Now()
	a, b := newCircle(up, []byte(edgeKey)), newCircle(up, []byte(edgeKey))
	if !b.own(a.mark("GET", "/x", now), "GET", "/x", now) { // two instances with one secret know each other's requests
		t.Error("another instance does not know the mark")
	}
}
