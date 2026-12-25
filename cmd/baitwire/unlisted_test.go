package main

import (
	"bytes"
	"errors"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

var nextPort atomic.Uint32

func init() { nextPort.Store(rand.Uint32N(12000)) }

// freeAddr is an address that nothing listens on. Its port is below those a
// system gives out by itself, from 32768 up, so nothing takes it before the
// test does. Two calls give the same only once all 12,000 have been tried.
func freeAddr(t *testing.T) string {
	t.Helper()
	for range 100 {
		l, err := net.Listen("tcp", "127.0.0.1:"+strconv.Itoa(20000+int(nextPort.Add(1)*7919%12000)))
		if err == nil {
			defer l.Close()
			return l.Addr().String()
		}
	}
	t.Fatal("no free port")
	return ""
}

// serving runs serve with args until the test ends, and gives its address
// and what it logs.
func serving(t *testing.T, args ...string) (addr string, said *shared) {
	t.Helper()
	addr = freeAddr(t)
	said = &shared{}
	log.SetOutput(said)
	done := make(chan error, 1)
	go func() {
		done <- run(append([]string{"serve", "--listen", addr, "--access-log", filepath.Join(t.TempDir(), "access.jsonl")}, args...), io.Discard)
	}()
	eventually(t, func() bool {
		select {
		case err := <-done:
			t.Fatalf("serve returned: %v", err)
		default:
		}
		return strings.Contains(said.String(), "listening on ")
	})
	t.Cleanup(func() {
		self, _ := os.FindProcess(os.Getpid())
		self.Signal(os.Interrupt)
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
		log.SetOutput(os.Stderr)
	})
	return addr, said
}

func eventually(t *testing.T, ok func() bool) {
	t.Helper()
	for i := 0; !ok(); i++ {
		if i == 400 {
			t.Fatal("waited 20 s")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// from asks as a proxy on this machine does for a visitor.
func from(t *testing.T, visitor, url string, hdr ...string) (int, string) {
	t.Helper()
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("X-Forwarded-For", visitor)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := (&http.Client{Transport: &http.Transport{DisableKeepAlives: true}}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(body)
}

// The proxy in front was left out of --trusted-proxies: one visitor uses its
// fake secret, and with --policy block another still reaches the app. serve
// says what is wrong in its log, its health and its list of clients.
func TestAProxyLeftOutOfTrustedProxiesCutsNobodyOff(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/account" {
			http.NotFound(w, r)
			return
		}
		io.WriteString(w, "the account")
	}))
	defer up.Close()
	admin := freeAddr(t)
	alerts := filepath.Join(t.TempDir(), "alerts.jsonl")
	addr, said := serving(t, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", alerts, "--policy", "block", "--admin", admin)

	_, env := from(t, "203.0.113.20", "http://"+addr+"/.env")
	token := regexp.MustCompile(`KEY=(\w+)`).FindStringSubmatch(env)
	if token == nil {
		t.Fatalf("the trap: %q", env)
	}
	from(t, "203.0.113.20", "http://"+addr+"/account", "Authorization", "Bearer "+token[1])
	if code, body := from(t, "203.0.113.10", "http://"+addr+"/account"); code != 200 || body != "the account" {
		t.Errorf("another visitor got %d %q, not the app", code, body)
	}

	if !strings.Contains(said.String(), blockSpares) {
		t.Errorf("the start does not say whom blocking spares:\n%s", said)
	}
	if n := strings.Count(said.String(), "warning: 127.0.0.1 sends X-Forwarded-For"); n != 1 || !strings.Contains(said.String(), "start serve with --trusted-proxies 127.0.0.1\n") {
		t.Errorf("%d warnings in the log, want one that names the flag:\n%s", n, said)
	}
	raw, _ := os.ReadFile(alerts)
	if !strings.Contains(string(raw), `"signal":"secret_reuse","from":"suspect","level":"confirmed"`) || !strings.Contains(string(raw), `"not_blocked":"unlisted_proxy"`) {
		t.Errorf("the alert log does not say the client was confirmed and why it is not blocked:\n%s", raw)
	}
	var out strings.Builder
	if err := run([]string{"health", "--admin", admin}, &out); !errors.Is(err, errUnwell) || !strings.Contains(out.String(), "\n  127.0.0.1 sends X-Forwarded-For") {
		t.Errorf("health: %v\n%s", err, &out)
	}
	out.Reset()
	if err := run([]string{"clients", "--admin", admin}, &out); err != nil || !strings.Contains(out.String(), ", not blocked: see below") ||
		!strings.Contains(out.String(), "0 blocked.") || !strings.Contains(out.String(), "--trusted-proxies does not name") || strings.Contains(out.String(), "With --policy block those get") {
		t.Errorf("clients: %v\n%s", err, &out)
	}
	out.Reset()
	if err := run([]string{"report", "--alert-log", alerts, "--access-log", write(t, "access.jsonl", "")}, &out); err != nil || !strings.Contains(out.String(), "127.0.0.1: not blocked, though the policy blocks") {
		t.Errorf("report: %v\n%s", err, &out)
	}
	var lines strings.Builder
	if err := stream(strings.NewReader(string(raw)), &term{w: &lines}); err != nil || !strings.Contains(lines.String(), "Not blocked: this looks like the address of a proxy in front") {
		t.Errorf("watch: %v\n%s", err, &lines)
	}
}

// Without an allow file there is nothing to read again on SIGHUP, and a
// reload hook that sends one must not end serve.
func TestSIGHUPWithoutAnAllowFileEndsNothing(t *testing.T) {
	// Caught here too: a serve that does not would take the test run with it.
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGHUP)
	defer signal.Stop(caught)
	withTerminal(t, false)
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	addr, said := serving(t, "--upstream", up.URL)
	self, err := os.FindProcess(os.Getpid())
	if err != nil {
		t.Fatal(err)
	}
	if err := self.Signal(syscall.SIGHUP); err != nil {
		t.Skipf("cannot signal this process: %v", err)
	}
	eventually(t, func() bool { return strings.Contains(said.String(), "SIGHUP: nothing to reload") })
	if code, _ := from(t, "203.0.113.10", "http://"+addr+"/"); code != 404 {
		t.Errorf("after SIGHUP serve answered %d", code)
	}
}

// withTerminal has serve find a terminal on its standard input, or none.
func withTerminal(t *testing.T, is bool) {
	was := onTerminal
	onTerminal = func() bool { return is }
	t.Cleanup(func() { onTerminal = was })
}

// Closing the terminal serve runs in sends SIGHUP, maybe twice: serve stops,
// and the request in flight still gets its answer.
func TestSIGHUPFromAClosedTerminalStopsServe(t *testing.T) {
	caught := make(chan os.Signal, 1)
	signal.Notify(caught, syscall.SIGHUP)
	defer signal.Stop(caught)
	withTerminal(t, true)
	asked, answer := make(chan bool, 1), make(chan bool)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked <- true
		<-answer
		io.WriteString(w, "the app")
	}))
	defer up.Close()
	said := &shared{}
	log.SetOutput(said)
	defer log.SetOutput(os.Stderr)
	addr := freeAddr(t)
	done := make(chan error, 1)
	go func() {
		done <- run([]string{"serve", "--listen", addr, "--upstream", up.URL, "--access-log", filepath.Join(t.TempDir(), "access.jsonl")}, io.Discard)
	}()
	eventually(t, func() bool { return strings.Contains(said.String(), "listening on ") })
	got := make(chan string, 1)
	go func() {
		res, err := http.Get("http://" + addr + "/")
		if err != nil {
			got <- err.Error()
			return
		}
		defer res.Body.Close()
		body, _ := io.ReadAll(res.Body)
		got <- string(body)
	}()
	<-asked
	self, _ := os.FindProcess(os.Getpid())
	if err := self.Signal(syscall.SIGHUP); err != nil {
		close(answer)
		t.Skipf("cannot signal this process: %v", err)
	}
	eventually(t, func() bool { return strings.Contains(said.String(), "stopping: requests in flight have ") })
	self.Signal(syscall.SIGHUP)
	close(answer)
	if body := <-got; body != "the app" {
		t.Errorf("the request in flight got %q", body)
	}
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
	if strings.Contains(said.String(), "nothing to reload") {
		t.Errorf("it took the signal for a reload:\n%s", said)
	}
}

// ::ffff:10.0.0.1 in --trusted-proxies and in --allow is the peer 10.0.0.1.
func TestAMappedAddressInAFlagNamesTheIPv4Peer(t *testing.T) {
	list, err := prefixes("::ffff:10.0.0.1")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := guard.ParsePlan([]byte(testPlan))
	if err != nil {
		t.Fatal(err)
	}
	m, err := canary.New([]byte(testSecret))
	if err != nil {
		t.Fatal(err)
	}
	var client string
	app := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { client = r.RemoteAddr; io.WriteString(w, "the app") })
	ask := func(h http.Handler) string {
		r := httptest.NewRequest("GET", "/.env", nil)
		r.RemoteAddr = "10.0.0.1:4000"
		r.Header.Set("X-Forwarded-For", "203.0.113.7")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w.Body.String()
	}
	if ask(proxy.RealIP(app, list)); client != "203.0.113.7:0" {
		t.Errorf("--trusted-proxies: the client is %s", client)
	}
	if got := ask(guard.New(app, guard.Config{Plan: plan, Minter: m, Alerts: io.Discard, Allow: list})); got != "the app" {
		t.Errorf("--allow: a trap's path answered %q, not the app", got)
	}
}

// serve that was told of one proxy blocks another private peer that sends
// the header, and warns of it all the same.
func TestServeWithANamedProxySparesNoOther(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	alerts := filepath.Join(t.TempDir(), "alerts.jsonl")
	addr, said := serving(t, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", alerts, "--policy", "block", "--block-suspects", "--trusted-proxies", "10.9.9.9")
	from(t, "203.0.113.20", "http://"+addr+"/.env")
	raw, _ := os.ReadFile(alerts)
	if !strings.Contains(string(raw), `"level":"suspect"`) || strings.Contains(string(raw), "not_blocked") {
		t.Errorf("the alert log:\n%s", raw)
	}
	if strings.Contains(said.String(), blockSpares) {
		t.Error("it says that it spares a proxy, with one named")
	}
	if !strings.Contains(said.String(), "warning: 127.0.0.1 sends X-Forwarded-For") {
		t.Errorf("no warning in the log:\n%s", said)
	}
}

// serve with --trusted-proxies none has no proxy in front: it spares no peer
// that sends the header, believes nothing it says, and still warns of it.
func TestServeWithNoProxySparesNone(t *testing.T) {
	up := httptest.NewServer(http.NotFoundHandler())
	defer up.Close()
	alerts := filepath.Join(t.TempDir(), "alerts.jsonl")
	addr, said := serving(t, "--upstream", up.URL, "--plan", write(t, "plan.json", testPlan), "--secret-file", write(t, "secret", testSecret),
		"--alert-log", alerts, "--policy", "block", "--block-suspects", "--trusted-proxies", "none")
	from(t, "203.0.113.20", "http://"+addr+"/.env")
	raw, _ := os.ReadFile(alerts)
	if !strings.Contains(string(raw), `"level":"suspect"`) || strings.Contains(string(raw), "not_blocked") || strings.Contains(string(raw), "203.0.113.20") {
		t.Errorf("the alert log:\n%s", raw)
	}
	if strings.Contains(said.String(), blockSpares) {
		t.Error("it says that it spares a proxy, with none in front")
	}
	if !strings.Contains(said.String(), "warning: 127.0.0.1 sends X-Forwarded-For") {
		t.Errorf("no warning in the log:\n%s", said)
	}
}

// none stands alone: with an address beside it, the flag is refused.
func TestTrustedProxiesNoneStandsAlone(t *testing.T) {
	err := run([]string{"serve", "--upstream", "http://127.0.0.1:1", "--trusted-proxies", "none,10.0.0.1"}, io.Discard)
	if err == nil || !strings.Contains(err.Error(), "--trusted-proxies") {
		t.Errorf("got %v", err)
	}
}

// Without the site's address scan says which settings the fake .env goes
// without, and with it writes them.
func TestScanNamesTheSettingsItLeavesOut(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"requirements.txt": "fastapi\n", ".env.example": "APP_URL=http://localhost:8000\n",
		"config.py": "class Settings(BaseSettings):\n    app_url: str\n    region_code: str\n",
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	for _, c := range []struct {
		url  []string
		said bool
	}{{nil, true}, {[]string{"--public-url", "https://shop.example"}, false}} {
		plan := filepath.Join(t.TempDir(), "plan.json")
		var out bytes.Buffer
		if err := scanCmd(append([]string{"--dir", dir, "--plan-out", plan, "--secret-out", plan + ".secret"}, c.url...), &out); err != nil {
			t.Fatal(err)
		}
		if got := strings.Contains(out.String(), "leaves out APP_URL,"); got != c.said || !strings.Contains(out.String(), "value for REGION_CODE,") {
			t.Errorf("%v: %s", c.url, out.String())
		}
		b, err := os.ReadFile(plan)
		if err != nil || bytes.Contains(b, []byte("APP_URL=https://shop.example")) == c.said || bytes.Contains(b, []byte("APP_URL=http://localhost")) {
			t.Errorf("%v: %v\n%s", c.url, err, b)
		}
	}
}
