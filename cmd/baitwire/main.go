// Command baitwire runs the proxy that sits in front of a web application,
// and checks a trap plan against that application before it is served.
package main

import (
	"cmp"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/DogukanK/baitwire/internal/canary"
	"github.com/DogukanK/baitwire/internal/check"
	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

const usage = `usage:
  baitwire serve --upstream URL [--listen ADDR] [--access-log PATH [--log-query-values]] [--trusted-proxies CIDRS]
                 [--edge-secret FILE [--previous-edge-secret FILE]]
                 [--tls-cert FILE --tls-key FILE]
                 [--header-timeout DURATION] [--body-timeout DURATION] [--send-timeout DURATION] [--idle-timeout DURATION]
                 [--plan FILE --secret-file FILE --alert-log PATH [--ttl DURATION] [--keep-levels]
                  [--secret-period DURATION] [--previous-secret FILE]
                  [--webhook URL|@FILE [--webhook-format FORMAT] [--webhook-level LEVEL] [--webhook-digest DURATION]]
                  [--policy observe|block [--block-from confirmed|trail|suspect | --block-suspects]]
                  [--detect-masked] [--sensor [--tap ADDR]] [--search-budget PERCENT]
                  [--allow CIDRS] [--allow-file FILE] [--observe-only FILE] [--ipv6-prefix BITS] [--instance NAME]
                  [--admin 127.0.0.1:PORT|unix:PATH] [--public-url URL]]
  baitwire check --plan FILE --upstream URL [--served URL] [--public-url URL] [--strict | --allow-unjudged]
  baitwire scan --dir PROJECT [--plan-out FILE] [--secret-out FILE] [--stack PROFILE] [--add FILE]... [--public-url URL]
                [--endpoint PATH] [--allow-partial] [--against PLAN]
  baitwire init [--dir PROJECT | --no-source] [--stack PROFILE] [--public-url URL] [--upstream URL] [--endpoint PATH]
                [--behind-proxy no|nginx|caddy|other] [--yes]
  baitwire report [--alert-log PATH] [--access-log PATH] [--plan FILE] [--ipv6-prefix BITS] [--allow-file FILE]
                  [--client ADDR [--export md|json [--show-address]]]
                  [--html FILE [--redact [--show-address]]]
  baitwire watch [--alert-log PATH] [--last N]
  baitwire rehearse --upstream URL [--plan FILE] [--secret-file FILE] [--public-url URL] [--policy observe|block]
  baitwire demo [--policy observe|block]
  baitwire health [--admin 127.0.0.1:PORT|unix:PATH] [--alive] [--timeout DURATION]
  baitwire webhook [--admin 127.0.0.1:PORT|unix:PATH] [--test] [--resend] [--timeout DURATION]
  baitwire allow [--add ADDRESS --note TEXT] [--file FILE] [--admin 127.0.0.1:PORT|unix:PATH]
  baitwire clients [--release CLIENT] [--all] [--admin 127.0.0.1:PORT|unix:PATH]
  baitwire edge --for nginx|caddy|worker|nextjs|paths [--plan FILE] [--to ADDRESS] [--app ADDRESS]
                [--edge-secret FILE] [--client-ip SOURCE] [--tap ADDRESS]
                --for ingress|httproute|helm [--plan FILE] [--to SERVICE:PORT] [--host NAME]
                [--class NAME] [--tls SECRET] [--gateway [NAMESPACE/]NAME] [--tap SERVICE:PORT]
  baitwire version`

// errFindings means a check ran and found something; the findings are already printed.
var errFindings = errors.New("the plan did not pass")

// errUnjudged means check found nothing, and could not see any trap's path
// either, or with --strict not every one; the note that names them is
// already printed.
var errUnjudged = errors.New("some traps could not be judged")

// errNoCommand means baitwire was run with nothing after its name.
var errNoCommand = errors.New("no command given")

func main() { os.Exit(status(run(os.Args[1:], os.Stdout), os.Stderr)) }

// status is what the process ends with, once it has said what went wrong.
func status(err error, stderr io.Writer) int {
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp): // asked for the flags, and they are printed
		return 0
	case errors.Is(err, errFindings), errors.Is(err, errUnwell), errors.Is(err, errNotTaken), errors.Is(err, errNotAbove):
		return 1
	case errors.Is(err, errUnjudged):
		return 3
	case errors.Is(err, errNoCommand):
		fmt.Fprintln(stderr, overview())
		return 2
	}
	fmt.Fprintln(stderr, "baitwire:", err)
	return 2
}

func run(args []string, stdout io.Writer) error {
	if len(args) == 0 {
		return errNoCommand
	}
	err := dispatch(args, stdout)
	if h, ok := errors.AsType[wantsHelp](err); ok {
		commandHelp(stdout, h.fs)
	}
	return err
}

func dispatch(args []string, stdout io.Writer) error {
	switch args[0] {
	case "serve":
		return serve(args[1:])
	case "check":
		return checkCmd(args[1:], stdout)
	case "scan":
		return scanCmd(args[1:], stdout)
	case "init":
		return initCmd(args[1:], os.Stdin, stdout)
	case "report":
		return reportCmd(args[1:], stdout)
	case "watch":
		return watchCmd(args[1:], stdout)
	case "rehearse":
		return rehearseCmd(args[1:], stdout)
	case "demo":
		return demoCmd(args[1:], stdout)
	case "health":
		return healthCmd(args[1:], stdout)
	case "webhook":
		return webhookCmd(args[1:], stdout)
	case "allow":
		return allowCmd(args[1:], stdout)
	case "clients":
		return clientsCmd(args[1:], stdout)
	case "edge":
		return edgeCmd(args[1:], stdout)
	case "version", "-version", "--version":
		fmt.Fprintln(stdout, "baitwire", version())
		return nil
	case "help", "-h", "-help", "--help":
		return helpFor(args[1:], stdout)
	}
	return unknown(args[0])
}

// release is the version a build with no version control at hand was
// given, as the container image is: -ldflags "-X main.release=v0.1.0".
var release string

// version is the module version go install stamped (v0.1.0, or a
// pseudo-version from a checkout) and the commit it was built from.
func version() string {
	if release != "" {
		return release
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return "unknown"
	}
	v := info.Main.Version
	for _, s := range info.Settings {
		switch {
		case s.Key == "vcs.revision":
			v += " " + s.Value[:min(12, len(s.Value))]
		case s.Key == "vcs.modified" && s.Value == "true":
			v += " (modified)"
		}
	}
	return v
}

// flags is a command's flag set. It prints nothing itself: run answers a
// request for help, and a mistake is said once, by status.
func flags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.Usage = func() {}
	return fs
}

// parse reads the flags and refuses a word after them: the parser stops at
// it, so a directory given without --dir, and every flag after it, would
// be ignored.
func parse(fs *flag.FlagSet, args []string) error {
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return wantsHelp{fs}
		}
		return flagError(fs, err)
	}
	if fs.NArg() > 0 {
		return misused{fmt.Sprintf("%s takes only flags, got %q\nUsage:\n%s", fs.Name(), fs.Arg(0), synopsis(fs.Name()))}
	}
	return nil
}

func upstreamURL(s string) (*url.URL, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("--upstream must be a URL such as http://app:3000, got %q", s)
	}
	return u, nil
}

// client asks the app as a careful visitor would: one answer per request,
// redirects included, since a redirect is the answer, and uncompressed, as a
// trap is served. With as, it asks as a client of baitwire's at that URL is
// forwarded: with its Host and scheme, which an app may check, as Django
// checks ALLOWED_HOSTS and Rails' force_ssl the scheme.
func client(as *url.URL) *http.Client {
	var t http.RoundTripper = proxy.Transport
	if as != nil {
		t = forwarded{as}
	}
	return &http.Client{Transport: t, Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

// forwarded sends a request as proxy.Forward sends a client's.
type forwarded struct{ as *url.URL }

func (f forwarded) RoundTrip(r *http.Request) (*http.Response, error) {
	r = r.Clone(r.Context())
	r.Host = f.as.Host
	r.Header.Set("X-Forwarded-Proto", f.as.Scheme)
	proxy.Sign(r)
	return proxy.Transport.RoundTrip(r)
}

// webhookURL is the URL --webhook gives, or the file it names after an @
// holds. An error never quotes it: it goes to the log, and the token in a
// chat webhook's URL lets anyone post there.
func webhookURL(v string) (string, error) {
	if v == "" {
		return "", nil
	}
	if file, ok := strings.CutPrefix(v, "@"); ok {
		b, err := os.ReadFile(file)
		if err != nil {
			return "", fmt.Errorf("--webhook: %w", err)
		}
		v = strings.TrimSpace(string(b))
	}
	if w, err := url.Parse(v); err != nil || !slices.Contains([]string{"http", "https", "smtp", "smtps"}, w.Scheme) || w.Host == "" {
		return "", errors.New("--webhook must be an http(s) URL, an smtp(s) one for mail, or @FILE for a file that holds one")
	}
	return v, nil
}

func serve(args []string) error {
	fs := flags("serve")
	listenAddr := fs.String("listen", defaultListen, "address to listen on: the default is reached from this machine alone, :8080 from every interface")
	upstream := fs.String("upstream", "", "URL of the application to protect")
	accessLog := fs.String("access-log", "-", "access log path, or - for stdout")
	logQueryValues := fs.Bool("log-query-values", false, "the access log keeps the values in a query string, tokens among them, and a fake secret in a path; without it, it keeps the names and writes * for each value")
	planFile := fs.String("plan", "", "trap plan; without it every request is simply forwarded")
	secretFile := fs.String("secret-file", "", "deployment secret, at least 32 bytes, mode 0600, or 0640 for a group that runs baitwire (with --plan)")
	secretPeriod := fs.Duration("secret-period", guard.DefaultSecretPeriod, "how long a client is handed the same fake secrets, at least 168h, a week: one confirms its client in that period and the next, and is only logged after that; 0 for fake secrets that never change (with --plan)")
	previousSecret := fs.String("previous-secret", "", "the deployment secret before this one, after a rotation: fake secrets made with it still count until they expire. Leave it out if that secret has leaked (with --plan)")
	alertLog := fs.String("alert-log", "", "alert log path, or - for stdout (with --plan)")
	webhook := fs.String("webhook", "", "URL that also receives the alerts, best effort, or @FILE, a file that holds it: a chat webhook's URL is a secret, and a command line is not (with --plan)")
	webhookFormat := fs.String("webhook-format", "", "what the webhook is sent: json (the alert line), or a message for slack (also Mattermost, Rocket.Chat), discord, telegram, ntfy or email; by default what the address asks for, and json where it does not say (with --webhook)")
	webhookLevel := fs.String("webhook-level", "normal", "the webhook is sent the alerts of clients at this level or above: normal (every alert), suspect or confirmed (with --webhook)")
	webhookDigest := fs.Duration("webhook-digest", 0, "the webhook is also sent a count of the alerts this often, as 24h: it says what a quiet channel left out, and that the proxy is up (with --webhook)")
	ttl := fs.Duration("ttl", 24*time.Hour, "how long a client stays suspect or confirmed after its last signal")
	keepLevels := fs.Bool("keep-levels", false, "at start, give each client the level the alert log says it has: without it every client is normal again after a restart, a blocked one too (with --alert-log FILE)")
	trustedProxies := fs.String("trusted-proxies", "", "comma-separated addresses or CIDR ranges of proxies in front whose X-Forwarded-For names the client, or none for no proxy in front")
	edgeSecret := fs.String("edge-secret", "", "a file with a secret of at least 32 random bytes, in hex or base64, mode 0600 as --secret-file: a request that has it in the header X-Baitwire-Edge comes through your edge, whatever its address, and its X-Forwarded-For names the client. For an edge with no address of its own, as a Worker or a Next.js app on Vercel; with --trusted-proxies as well, either is enough")
	previousEdgeSecret := fs.String("previous-edge-secret", "", "the edge secret before this one, while an edge still sends it. Leave it out if that secret has leaked (with --edge-secret)")
	tlsCert := fs.String("tls-cert", "", "certificate file, to serve HTTPS (with --tls-key)")
	tlsKey := fs.String("tls-key", "", "private key file (with --tls-cert)")
	headerTimeout := fs.Duration("header-timeout", 10*time.Second, "how long a client may take to send a request's headers; 0 is no limit")
	bodyTimeout := fs.Duration("body-timeout", 2*time.Minute, "how long a client may send nothing more of a request's body before it is answered 408: it counts from the last piece, so an upload that is slow but goes on is never cut, nor is one the app has started to answer; 0 is no limit")
	sendTimeout := fs.Duration("send-timeout", 5*time.Minute, "how long a client may take nothing more of an answer before its connection is closed: it counts from the last piece, and a stream with nothing to send is not cut; 0 is no limit")
	idleTimeout := fs.Duration("idle-timeout", 2*time.Minute, "how long a connection stays open between two requests; 0 is no limit")
	policy := fs.String("policy", "observe", "what a confirmed client gets: observe (the app, as before) or block (the app's not-found answer; traps still answer) (with --plan)")
	blockFrom := fs.String("block-from", "", "block a client from here on: confirmed (it sent back a fake secret it was given: what --policy block does alone), trail (also once it read a trap and went on to the export endpoint, or to a second trap of another kind that holds secrets) or suspect (also from its first trap read; crawlers that ignore robots.txt and scanners are blocked too). It turns --policy block on (with --plan)")
	blockSuspects := fs.Bool("block-suspects", false, "with --policy block, the same as --block-from suspect")
	detectMasked := fs.Bool("detect-masked", false, "also confirm a client that read a trap and sends back a fake secret of its own with the middle hidden, as abcdef...wxyz: what an agent sends whose tools mask secrets before its model sees them (with --plan)")
	allow := fs.String("allow", "", "comma-separated addresses or CIDR ranges that go straight to the app, such as your own scanners (with --plan)")
	allowFrom := fs.String("allow-file", "", "a file of more such clients, a line each with a note, which baitwire allow adds to: read at start, when serve is sent SIGHUP and when baitwire allow asks (with --plan)")
	observeOnly := fs.String("observe-only", "", "a file of ranges, a line each with a note, whose clients are alerted on and never blocked: shared addresses you know, as an office's. Read at start and when serve is sent SIGHUP (with --plan)")
	instance := fs.String("instance", "", "the name of this serve, which each of its alerts carries; this machine's host name by default (with --plan)")
	ipv6Prefix := fs.Int("ipv6-prefix", 64, "how many leading bits of an IPv6 address name its client, 48 to 128; 128 makes each address a client (with --plan)")
	sensor := fs.Bool("sensor", false, "sensor mode: the edge in front sends only the trap paths here, as baitwire edge has it do, and the rest straight to the app. A fake secret sent to the app is then not seen without --tap, and nothing can be blocked, so --policy block is refused (with --plan)")
	tapAddr := fs.String("tap", "", "address for copies of the requests the edge sends straight to the app, as 127.0.0.1:8091: nginx's mirror makes them, as baitwire edge --for nginx --tap has it do. Each is searched for fake secrets, logged and answered 204, and never passed on. Only --trusted-proxies may send them (with --sensor)")
	searchBudget := fs.Int("search-budget", 25, "how much of the machine's CPU time the search of request bodies for fake secrets may take, 1 to 100 percent: past it a body goes to the app unsearched, and is counted; 100 is no limit (with --plan)")
	adminAddr := fs.String("admin", "", "where the admin listener is: a loopback address, as 127.0.0.1:9091, or unix:PATH for a socket file that only serve's user and group can open. It has the clients above normal and their release, the proxy's health and counts, the webhook's deliveries (with --plan)")
	publicURL := fs.String("public-url", "", "URL clients reach the app at, such as https://shop.example, if its host is not the upstream's: the app is learned at start-up with that Host and scheme (with --plan)")
	if err := parse(fs, args); err != nil {
		return err
	}
	u, err := upstreamURL(*upstream)
	if err != nil {
		return err
	}
	as := &url.URL{Scheme: "http", Host: u.Host} // as proxy.Forward sends a client's request with no proxy in front
	if *tlsCert != "" {
		as.Scheme = "https"
	}
	if *publicURL != "" {
		if as, err = upstreamURL(*publicURL); err != nil {
			return fmt.Errorf("--public-url must be a URL such as https://shop.example, got %q", *publicURL)
		}
	}
	if (*tlsCert == "") != (*tlsKey == "") {
		return errors.New("--tls-cert and --tls-key go together")
	}
	// none says there is no proxy in front: no peer is believed, as with the
	// flag left out, and none is spared for looking like a proxy either.
	noProxy := strings.TrimSpace(*trustedProxies) == "none"
	var trusted []netip.Prefix
	if !noProxy {
		if trusted, err = prefixes(*trustedProxies); err != nil {
			return fmt.Errorf("--trusted-proxies: %w", err)
		}
	}
	edgeSecrets, err := loadEdgeSecrets(*edgeSecret, *previousEdgeSecret)
	if err != nil {
		return err
	}
	noKnownEdge := len(trusted) == 0 && len(edgeSecrets) == 0 && !noProxy

	if *policy != "observe" && *policy != "block" {
		return fmt.Errorf("--policy is observe or block, got %q", *policy)
	}
	switch *blockFrom {
	case "", "confirmed", "trail", "suspect":
	default:
		return fmt.Errorf("--block-from is confirmed, trail or suspect, got %q", *blockFrom)
	}
	if *sensor && (*policy == "block" || *blockSuspects || *blockFrom != "") {
		return errors.New("--sensor means only the trap paths come through serve, and a client's other requests go straight to the app: there is nothing here to block. Leave --policy block, --block-from and --block-suspects out, or put serve in front of every request")
	}
	if *blockFrom != "" {
		if *policy != "block" && given(fs, "policy") {
			return fmt.Errorf("--policy %s blocks nobody, and --block-from says from where on to block: give one of them", *policy)
		}
		if *blockSuspects && *blockFrom != "suspect" {
			return fmt.Errorf("--block-suspects is --block-from suspect, and --block-from is %s: give one of them", *blockFrom)
		}
		*policy, *blockSuspects = "block", *blockFrom == "suspect"
	}
	if *blockSuspects && *policy != "block" {
		return errors.New("--block-suspects needs --policy block")
	}
	if *tapAddr != "" && !*sensor {
		return errors.New("--tap takes copies of the requests that an edge sends straight to the app, and only with --sensor does it send any there: without it they all come through serve, which searches them itself. Leave --tap out, or add --sensor")
	}
	if *sensor && len(trusted) == 0 && len(edgeSecrets) == 0 {
		return errors.New("--sensor means an edge in front sends the trap paths here, so every request comes from the edge's address and all clients would be one: name that address with --trusted-proxies, 127.0.0.1 for an edge on this machine, or give the edge a secret with --edge-secret where it has no address of its own")
	}
	if *tapAddr != "" && len(trusted) == 0 {
		return errors.New("--tap takes copies from the addresses in --trusted-proxies alone, --edge-secret or not: name the edge's there")
	}
	allowed, err := prefixes(*allow)
	if err != nil {
		return fmt.Errorf("--allow: %w", err)
	}
	if *ipv6Prefix < 48 || *ipv6Prefix > 128 {
		return fmt.Errorf("--ipv6-prefix is 48 to 128 bits, got %d", *ipv6Prefix)
	}
	if *searchBudget < 1 || *searchBudget > 100 {
		return fmt.Errorf("--search-budget is 1 to 100 percent, got %d", *searchBudget)
	}
	for name, d := range map[string]time.Duration{"header-timeout": *headerTimeout, "body-timeout": *bodyTimeout, "send-timeout": *sendTimeout, "idle-timeout": *idleTimeout} {
		if d < 0 {
			return fmt.Errorf("--%s must not be negative, got %s", name, d)
		}
	}
	if *planFile == "" { // without a plan serve only forwards: a flag for the traps would be ignored, and the operator misled
		var orphans []string
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "secret-file", "secret-period", "previous-secret", "alert-log", "webhook", "webhook-format", "webhook-level", "webhook-digest", "ttl", "keep-levels", "policy", "block-from", "block-suspects", "detect-masked", "allow", "allow-file", "observe-only", "instance", "ipv6-prefix", "admin", "public-url", "sensor", "tap", "search-budget":
				orphans = append(orphans, "--"+f.Name)
			}
		})
		if len(orphans) > 0 {
			return fmt.Errorf("without --plan serve only forwards, so %s would do nothing", strings.Join(orphans, ", "))
		}
	}
	if len(*instance) > maxInstance {
		return fmt.Errorf("--instance is a name of at most %d bytes", maxInstance)
	}
	if !given(fs, "instance") {
		*instance, _ = os.Hostname() // without one the alerts name no serve
	}
	if *keepLevels && (*alertLog == "" || *alertLog == "-") {
		return errors.New("--keep-levels reads the levels from the alert log, so it needs --alert-log FILE")
	}
	var admin net.Listener
	var adminSrv *http.Server
	if *adminAddr != "" {
		if admin, err = listenAdmin(*adminAddr); err != nil {
			return fmt.Errorf("--admin: %w", err)
		}
		defer admin.Close()
	}

	// SIGHUP says one of two things. To a serve that runs in a terminal it
	// says that the terminal was closed, and serve stops. Else it is a service
	// manager's reload hook, caught from the start, allow file or not: left
	// alone it ends the process. One started with SIGHUP ignored, as nohup
	// does, was asked to outlive its terminal.
	closes := onTerminal() && !signal.Ignored(syscall.SIGHUP)
	hup := make(chan os.Signal, 1)
	if !closes { // else it ends serve at once until there are requests to let finish, as SIGTERM does
		signal.Notify(hup, syscall.SIGHUP)
	}
	defer func() {
		signal.Stop(hup)
		close(hup)
	}()

	h := proxy.Forward(u)
	var g *guard.Guard
	var round *circle                    // finds an upstream that is the edge itself
	var routed []string                  // the paths an edge sends here: it asks the upstream for each
	if *sensor || len(edgeSecrets) > 0 { // which may be an edge that takes its requests back, sensor or not
		round = newCircle(u, edgeSecrets...)
		round.only.Store(*sensor && len(edgeSecrets) > 0)
		round.live.Store(!*sensor) // a sensor asks its upstream first
		h = round.out(h, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if g == nil { // without a plan there is no copy of the app's
				http.NotFound(w, r)
				return
			}
			g.NotFound(w, r)
		}))
	}
	serving := "no plan, so no traps"
	var learnOn func(context.Context) // where the app could not be learned yet: goes on asking it
	var alerts io.Writer
	if *planFile != "" {
		if *secretFile == "" || *alertLog == "" {
			return errors.New("--plan needs --secret-file and --alert-log")
		}
		hook, err := webhookURL(*webhook)
		if err != nil {
			return err
		}
		format := *webhookFormat
		if format != "" && !slices.Contains(guard.Formats, format) {
			return fmt.Errorf("--webhook-format is one of %s, got %q", strings.Join(guard.Formats, ", "), format)
		}
		least, ok := map[string]guard.Level{"normal": guard.Normal, "suspect": guard.Suspect, "confirmed": guard.Confirmed}[*webhookLevel]
		if !ok {
			return fmt.Errorf("--webhook-level is normal, suspect or confirmed, got %q", *webhookLevel)
		}
		if *webhookDigest != 0 && *webhookDigest < time.Minute {
			return errors.New("--webhook-digest is at least 1m")
		}
		if hook == "" {
			var orphans []string
			fs.Visit(func(f *flag.Flag) {
				if strings.HasPrefix(f.Name, "webhook-") {
					orphans = append(orphans, "--"+f.Name)
				}
			})
			if len(orphans) > 0 {
				return fmt.Errorf("%s needs --webhook", strings.Join(orphans, ", "))
			}
		} else {
			if format == "" {
				format = guard.FormatOf(hook)
			}
			if err := guard.CheckWebhook(hook, format); err != nil {
				return fmt.Errorf("--webhook: %w", err)
			}
		}
		if *ttl <= 0 {
			return errors.New("--ttl must be positive")
		}
		if *secretPeriod != 0 && *secretPeriod < guard.MinSecretPeriod {
			return fmt.Errorf("--secret-period is at least 168h, a week, or 0 for fake secrets that never change, got %s", *secretPeriod)
		}
		raw, err := os.ReadFile(*planFile)
		if err != nil {
			return unreadable(err)
		}
		plan, err := guard.ParsePlan(raw)
		if err != nil {
			return err
		}
		secret, err := guard.LoadSecret(*secretFile)
		if err != nil {
			return unreadable(err)
		}
		for _, s := range edgeSecrets { // whoever runs the edge could make any client's fake secrets
			if string(s) == string(secret) {
				return errors.New("--edge-secret holds the same secret as --secret-file: the edge must not have the one the fake secrets are made with. Make another: openssl rand -hex 32")
			}
		}
		minter, err := canary.New(secret)
		if err != nil {
			return err
		}
		var previous *canary.Minter
		if *previousSecret != "" {
			old, err := guard.LoadSecret(*previousSecret)
			if err != nil {
				return fmt.Errorf("--previous-secret: %w", unreadable(err))
			}
			if string(old) == string(secret) {
				return errors.New("--previous-secret holds the same secret as --secret-file: it names the one from before the rotation")
			}
			if previous, err = canary.New(old); err != nil {
				return err
			}
		}
		f, err := appendTo(*alertLog)
		if err != nil {
			return err
		}
		alerts = proxy.Whole(f)
		if *alertLog != "-" {
			if err := endLastLine(*alertLog, alerts); err != nil {
				return fmt.Errorf("alert log: %w", err)
			}
		}
		budget := float64(*searchBudget) / 100 * float64(runtime.GOMAXPROCS(0))
		if *searchBudget == 100 {
			budget = 0
		}
		// Where the app may be its own edge, another instance of serve is behind
		// it, and would answer a question that is not signed with its traps.
		signed := func(ctx context.Context) context.Context { return ctx }
		if len(edgeSecrets) > 0 {
			signed = func(ctx context.Context) context.Context { return proxy.Signing(ctx, round.sign) }
		}
		parity, unlearned := learn(signed(context.Background()), u, as, plan)
		g = guard.New(h, guard.Config{Plan: plan, Minter: minter, SecretPeriod: *secretPeriod, PreviousMinter: previous, Alerts: alerts, Webhook: hook, WebhookFormat: format, WebhookLevel: least, WebhookDigest: *webhookDigest, TTL: *ttl, Parity: parity, SearchBudget: budget,
			Block: *policy == "block", BlockSuspects: *blockSuspects, BlockTrail: *blockFrom == "trail", SpareUnlisted: noKnownEdge, DetectMasked: *detectMasked, Sensor: *sensor, Allow: allowed, AllowFile: *allowFrom, ObserveFile: *observeOnly, Instance: *instance, IPv6Prefix: *ipv6Prefix,
			Upstream: u, As: as, Version: version()})
		if !*sensor && len(edgeSecrets) > 0 && round.isApp(client(as), u, samplePaths(plan)) {
			return fmt.Errorf("the upstream %s is a Next.js app with baitwire's proxy.ts, and so its own edge: add --sensor. Without it serve would pass on a request that comes past that edge, the app would send it back, and the alert would name serve's address", u)
		}
		if unlearned != nil {
			g.NotLearned(unlearned)
			learnOn = func(ctx context.Context) { learnLater(signed(ctx), g, u, as, plan) }
		}
		h = g
		serving = fmt.Sprintf("%d traps, policy %s", len(plan.Decoys), *policy)
		if *sensor {
			serving = fmt.Sprintf("%d traps, sensor mode: only the trap paths are expected here, so a fake secret sent to the app is not seen", len(plan.Decoys))
			if routed = samplePaths(plan); len(routed) == 0 {
				return fmt.Errorf("%s has no trap: an edge would send a sensor nothing", *planFile)
			}
			if *tapAddr != "" {
				serving = fmt.Sprintf("%d traps, sensor mode: the trap paths are expected here, and copies of the other requests at the tap", len(plan.Decoys))
			}
		}
		if *blockSuspects {
			serving += ", suspects too"
		} else if *blockFrom == "trail" {
			serving += ", from the trail on"
		}
		if *keepLevels {
			unknown, newer, err := recall(g, *alertLog, time.Now().Add(-*ttl))
			if err != nil {
				return fmt.Errorf("--keep-levels: %w", err)
			}
			suspect, confirmed := g.Recalled()
			serving += fmt.Sprintf(", %d confirmed and %d suspect", confirmed, suspect)
			if n := g.OnTrail(); n > 0 {
				serving += fmt.Sprintf(" (%d of them on the trail)", n)
			}
			serving += " from the alert log"
			if unknown > 0 { // a block that would hold nobody must not pass for one
				serving += fmt.Sprintf(" (%s of it left out: with --ipv6-prefix %d no client is named so)", count(unknown, "line"), *ipv6Prefix)
			}
			if newer > 0 { // after a step back to an older baitwire: the levels those lines hold are not kept
				serving += fmt.Sprintf(" (%s of it left out: a newer baitwire wrote them, and this one reads the alert log up to v%d)", count(newer, "line"), guard.AlertSchema)
			}
		}
		if *observeOnly != "" {
			n, err := g.ReloadObserve()
			if err != nil {
				return fmt.Errorf("--observe-only: %w", err)
			}
			serving += fmt.Sprintf(", %s of %s never blocked", count(n, "range"), *observeOnly)
		}
		if *allowFrom != "" {
			// After the levels: a client the file covers is released from one.
			s, err := g.ReloadAllow()
			if err != nil {
				return fmt.Errorf("--allow-file: %w", err)
			}
			if len(s.Entries) == 0 {
				serving += fmt.Sprintf(", nobody let through by %s yet", *allowFrom)
			} else {
				serving += fmt.Sprintf(", %s of %s let through", count(len(s.Entries), "line"), *allowFrom)
			}
		}
	}

	out := alerts // one log for both: a piece of a line of the one is kept from the other's
	if alerts == nil || filepath.Clean(*accessLog) != filepath.Clean(*alertLog) {
		if out, err = openAccessLog(*accessLog); err != nil {
			return err
		}
	}
	access := proxy.NewAccessLog(out)
	defer func() {
		if left := access.Close(flushFor); left > 0 {
			log.Printf("access log: stopped with %s not written", count(left, "line"))
		}
	}()
	if g != nil {
		g.AccessLog = access
		defer g.Close(tellFor) // before the access log's end: the handlers that were cut still write their lines
		if admin != nil {
			adminSrv = &http.Server{Handler: g.Admin(), ReadHeaderTimeout: 10 * time.Second}
			go adminSrv.Serve(admin)
		}
	}
	onAsked := upstreamAsked // taken before the port opens, which a test waits for
	l, err := listen("tcp", *listenAddr)
	if err != nil {
		return err
	}
	var tapSrv *http.Server
	if *tapAddr != "" {
		tap, err := listen("tcp", *tapAddr)
		if err != nil {
			l.Close()
			return fmt.Errorf("--tap: %w", err)
		}
		copies := g.Tap(func(h http.Handler) http.Handler { return proxy.Logged(proxy.Sensor(h), access, *logQueryValues) })
		tapSrv = &http.Server{
			Handler:           proxy.Paced(proxy.RealIP(copies, trusted), *bodyTimeout, *sendTimeout),
			ReadHeaderTimeout: *headerTimeout,
		}
		defer tapSrv.Close()
		go tapSrv.Serve(g.TapListener(tapSrv, tap, trusted))
		log.Printf("tap: taking copies of the requests for the app on %s, from %s alone", tap.Addr(), *trustedProxies)
	}
	if *sensor {
		h = proxy.Sensor(h)
	}
	logged := func(h http.Handler) http.Handler {
		return proxy.RealIP(proxy.Logged(h, access, *logQueryValues), trusted, edgeSecrets...)
	}
	handler := logged(h)
	if len(edgeSecrets) > 0 && len(trusted) > 0 {
		log.Printf("--trusted-proxies %s is believed without the secret of --edge-secret: whoever can send from there, as through a tunnel or a web server on that address, names any client. Leave it out unless that edge has no secret: %s", *trustedProxies, docsPage("deploy")+"#an-edge-with-no-address-of-its-own-the-edge-secret")
	}
	if round != nil {
		handler = round.wrap(handler, u, func(h http.Handler) http.Handler {
			if *sensor {
				h = proxy.Sensor(h)
			}
			return logged(h)
		})
	}
	handler = proxy.Paced(handler, *bodyTimeout, *sendTimeout)
	srv := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: *headerTimeout,
		IdleTimeout:       *idleTimeout, // no read or write timeout, which would cut streams and long uploads: see proxy.Paced
	}
	if g != nil {
		srv.RegisterOnShutdown(g.Shutdown)
	}
	// On SIGINT or SIGTERM, stop taking connections and let requests in
	// flight finish, for up to 30 s; a held trap ends at once. From then on
	// a second signal ends the process as it would any other.
	// SIGHUP stays caught: a closed terminal may send it twice, by the shell
	// and by the system.
	open, closed := context.WithCancel(context.Background())
	defer closed()
	if closes {
		signal.Notify(hup, syscall.SIGHUP)
	}
	go func() {
		for range hup {
			switch {
			case closes:
				closed()
			case g == nil || *allowFrom == "" && *observeOnly == "":
				log.Print("SIGHUP: nothing to reload, since serve runs without --allow-file and --observe-only. A changed plan or flag takes a restart")
			default:
				if *allowFrom != "" {
					reloaded(g.ReloadAllow())
				}
				if *observeOnly != "" {
					if n, err := g.ReloadObserve(); err != nil {
						log.Printf("observe-only file: %v; the list is as before, %s", err, count(n, "range"))
					} else {
						log.Printf("observe-only file: read again, %s of %s never blocked", count(n, "range"), *observeOnly)
					}
				}
			}
		}
	}()
	ctx, stop := signal.NotifyContext(open, os.Interrupt, syscall.SIGTERM)
	defer stop()
	if learnOn != nil {
		learned := make(chan struct{})
		go func() {
			defer close(learned)
			learnOn(ctx)
		}()
		defer func() { // told to stop, or not able to listen: the app is asked nothing more
			stop()
			<-learned
		}()
	}
	done := make(chan error, 1)
	go func() {
		<-ctx.Done()
		stop()
		log.Printf("stopping: requests in flight have %s to end", grace)
		done <- drain(grace, srv, tapSrv, adminSrv)
	}()
	log.Printf("listening on %s for the app at %s: %s", l.Addr(), u, serving)
	if !given(fs, "listen") {
		log.Print(loopbackOnly)
	}
	if *policy == "block" && noKnownEdge {
		log.Print(blockSpares)
	}
	if *sensor {
		go func() {
			back, err := round.ask(client(as), u, routed)
			if back {
				srv.Close()
				if adminSrv != nil {
					adminSrv.Close()
				}
				return
			}
			round.live.Store(true)
			onAsked()
			if err != nil {
				log.Printf("could not ask the upstream whether it sends the trap paths back here, as an edge named in place of the app would (%v). A request that does come back is answered 508 and logged", err)
			}
		}()
	}
	if g != nil && len(edgeSecrets) > 0 {
		go g.KeepRobots()
	}
	if *tlsCert != "" {
		err = srv.ServeTLS(l, *tlsCert, *tlsKey)
	} else {
		err = srv.Serve(l)
	}
	if errors.Is(err, http.ErrServerClosed) {
		if round != nil && round.seen.Load() && !round.live.Load() {
			return fmt.Errorf("the upstream %s sent a request for a trap's path back here: it is the edge that routes the trap paths, not the app. A request for robots.txt, or for a trap's path spelled another way, would go round between the two until one of them gave up. Name the app itself with --upstream, as on a port the edge does not route.%s", u, nextHint(len(edgeSecrets) > 0))
		}
		return <-done
	}
	return err
}

// nextHint is what else a request that came back may mean where the edge has
// a secret: baitwire's proxy.ts tells serve's own requests by it.
func nextHint(secret bool) string {
	if !secret {
		return ""
	}
	return " If the upstream is a Next.js app with baitwire's proxy.ts, its BAITWIRE_EDGE_SECRET is not the secret of --edge-secret, or its clock and this one are more than ten seconds apart"
}

// loadEdgeSecrets reads the secret an edge sends, and the one before it.
func loadEdgeSecrets(file, previous string) ([][]byte, error) {
	if file == "" {
		if previous != "" {
			return nil, errors.New("--previous-edge-secret needs --edge-secret, the one that came after it")
		}
		return nil, nil
	}
	secret, err := guard.LoadEdgeSecret(file)
	if err != nil {
		return nil, fmt.Errorf("--edge-secret: %w", unreadable(err))
	}
	if previous == "" {
		return [][]byte{secret}, nil
	}
	old, err := guard.LoadEdgeSecret(previous)
	if err != nil {
		return nil, fmt.Errorf("--previous-edge-secret: %w", unreadable(err))
	}
	if string(old) == string(secret) {
		return nil, errors.New("--previous-edge-secret holds the same secret as --edge-secret: it names the one from before the rotation")
	}
	return [][]byte{secret, old}, nil
}

// onTerminal says whether serve's standard input is a terminal; a test says
// so itself.
var onTerminal = func() bool { return terminal(os.Stdin) }

// reloaded logs what reading the allow file again came to.
func reloaded(s guard.AllowState, err error) {
	if err != nil {
		log.Printf("allow file: %v; the list is as before, %s", err, count(len(s.Entries), "line"))
		return
	}
	log.Printf("allow file: read again, %s of %s let through", count(len(s.Entries), "line"), s.File)
	if len(s.Released) > 0 {
		log.Printf("allow file: released %s, which it now covers", strings.Join(s.Released, ", "))
	}
}

// maxInstance is how long --instance may be; a host name has 64 at most.
const maxInstance = 128

// grace is how long requests in flight get once serve is told to stop.
const grace = 30 * time.Second

// Then the webhook gets tellFor to take what waits for it, and the access
// log flushFor to be written.
const (
	tellFor  = 5 * time.Second
	flushFor = 2 * time.Second
)

// drain stops the servers: no new connections, and up to d for the
// requests in flight. A stream that is still open then is cut, and that is
// no failure: serve was asked to stop and did, so it ends with status 0,
// and a service manager does not mark it failed.
//
// All stop at once: one that a request holds open, as a copy stuck on its
// way to the tap, must not leave another taking new ones.
func drain(d time.Duration, servers ...*http.Server) error {
	ctx, cancel := context.WithTimeout(context.Background(), d)
	defer cancel()
	errs := make([]error, len(servers))
	var all sync.WaitGroup
	for i, srv := range servers {
		if srv == nil {
			continue
		}
		all.Go(func() {
			errs[i] = srv.Shutdown(ctx)
			if errors.Is(errs[i], context.DeadlineExceeded) {
				log.Printf("still open after %s, and closed: a stream or a long request", d)
				errs[i] = srv.Close()
			}
		})
	}
	all.Wait()
	return cmp.Or(errs...)
}

var listen = net.Listen // a test sends localhost elsewhere

// upstreamAsked is called once serve has asked its upstream whether the trap paths
// come back, and found that they do not: a test waits for it.
var upstreamAsked = func() {}

// defaultListen is where serve listens when it is not told: on loopback, so
// that a first run puts neither the traps nor the app behind them on the
// network. A web server on the same host reaches it there.
const defaultListen = "127.0.0.1:8080"

// loopbackOnly is said at start when --listen was left out, for the operator
// whose container or second machine now gets no answer.
const loopbackOnly = "--listen was not given, so only this machine reaches " + defaultListen +
	": in a container, or to take requests from other machines, add --listen :8080"

// blockSpares is said at start where blocking leaves a proxy nobody named
// alone, and so whoever passes for one: see guard.Config's SpareUnlisted.
const blockSpares = "--policy block without --trusted-proxies: a client on a private network that sends X-Forwarded-For from its first request is not blocked, since it may be a proxy in front with every visitor behind it. Its alerts still go out. If you have a proxy in front, name it with --trusted-proxies, and this ends. If you have none, --trusted-proxies none ends it too"

// given reports whether the command line set the flag.
func given(fs *flag.FlagSet, name string) (set bool) {
	fs.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

// listenAdmin listens where --admin says: on a loopback address, or with
// unix:PATH on a socket file.
func listenAdmin(addr string) (net.Listener, error) {
	if path, ok := socketPath(addr); ok {
		return listenSocket(path)
	}
	l, err := listenLoopback(addr)
	if err != nil && (strings.HasPrefix(addr, "/") || strings.HasPrefix(addr, ".")) {
		return nil, fmt.Errorf("%w; for a socket write unix:%s", err, addr)
	}
	return l, err
}

// socketPath is the path in unix:PATH, and whether addr is written so.
func socketPath(addr string) (string, bool) {
	if len(addr) >= 5 && strings.EqualFold(addr[:5], "unix:") {
		return addr[5:], true
	}
	return "", false
}

// socketMode is who may connect to the admin socket: serve's user and its
// group. On loopback whatever runs on the machine may, the app too, and
// the listener has no password.
const socketMode = 0o660

// socketFolderMode is the folder serve makes for the socket where there is
// none: its group may look in, as it may connect.
const socketFolderMode = 0o750

// socketPathMost is how long a socket's path may be: a system takes about
// 100 bytes, some a few more.
const socketPathMost = 100

// listenSocket listens on a socket file at path, made so that nobody but
// serve's user and group can connect, in a folder where nobody else can
// put another in its place. A socket left there by a serve that was killed
// is replaced; one that still answers, or any other file, is not.
//
// Where the socket's folder is not there, serve makes it, for its user and
// its group alone: that last folder only, in one that is there. A place
// that every user writes to, as /tmp or the volume a pod is given, then
// needs nobody to make a folder of serve's own in it first.
func listenSocket(path string) (net.Listener, error) {
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("unix: takes the socket's whole path, as unix:/run/baitwire/admin.sock, got %q", path)
	}
	l, err := listenOwnSocket(path)
	if errors.Is(err, syscall.EAFNOSUPPORT) {
		return nil, fmt.Errorf("%w: a systemd unit that names address families needs AF_UNIX among them, in RestrictAddressFamilies", err)
	}
	return l, err
}

// listenLoopback listens on addr only if it is a loopback address: the
// admin listener has no authentication, and a client that reached it could
// release itself.
func listenLoopback(addr string) (net.Listener, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	if a, err := netip.ParseAddr(host); host != "localhost" && (err != nil || !a.IsLoopback()) {
		return nil, fmt.Errorf("%q is not a loopback address; use 127.0.0.1:PORT", addr)
	}
	l, err := listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if a, ok := l.Addr().(*net.TCPAddr); !ok || !a.IP.IsLoopback() { // a hosts file can send localhost elsewhere
		l.Close()
		return nil, fmt.Errorf("%q resolved to %s, not a loopback address; use 127.0.0.1:PORT", addr, l.Addr())
	}
	return l, nil
}

// prefixes reads a comma-separated list of addresses and CIDR ranges. An
// IPv4 one written as IPv6 is the IPv4 one, which is how requests name it.
func prefixes(s string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		p, err := guard.ParseClient(f)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// learnWait is how long serve waits at start for an app it can learn, and
// so until it listens.
var learnWait = 2 * time.Minute

// learn waits for the app, as it may still be starting, and copies the
// shape of its answers. Without it traps still work, but stand out more:
// the error says why there is none.
func learn(ctx context.Context, u, as *url.URL, plan *guard.Plan) (*guard.Parity, error) {
	ctx, cancel := context.WithTimeout(ctx, learnWait)
	defer cancel()
	for waited := false; ; waited = true {
		p, err := learnOnce(ctx, u, as, plan)
		if err == nil {
			return p, nil
		}
		if errors.Is(err, guard.ErrUnstable) || ctx.Err() != nil {
			log.Printf("trap answers carry only the plan's headers for now, and serve goes on asking the app: %v", err)
			return nil, err
		}
		if !waited { // else serve looks hung while the app starts
			log.Printf("waiting up to %s for the app at %s to answer: %v", learnWait, u, err)
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// learnAgain is how long serve waits before it asks an app again that it
// could not learn at start; each wait is twice the one before, up to
// learnMost. An app that answers, but not twice the same, is asked up to
// every learnRare: it may have been starting, and may be like that.
var (
	learnAgain = 2 * time.Second
	learnMost  = time.Minute
	learnRare  = 10 * time.Minute
)

// learnLater asks the app until it can be learned, and gives the guard what
// it learned. It ends with ctx.
func learnLater(ctx context.Context, g *guard.Guard, u, as *url.URL, plan *guard.Plan) {
	for wait := learnAgain; ; {
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		asking, cancel := context.WithTimeout(ctx, 2*time.Minute) // an app that stalls is asked again too
		p, err := learnOnce(asking, u, as, plan)
		cancel()
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			g.Learned(p)
			log.Print("the traps and a blocked client's not-found answer look like the app's from now on")
			return
		}
		g.NotLearned(err)
		most := learnMost
		if errors.Is(err, guard.ErrUnstable) {
			most = learnRare
		}
		wait = min(2*wait, most)
	}
}

// learnOnce asks the app once and says in the log what it learned.
func learnOnce(ctx context.Context, u, as *url.URL, plan *guard.Plan) (*guard.Parity, error) {
	p, err := guard.Learn(ctx, u, client(as))
	if err != nil {
		return nil, err
	}
	stamp := ""
	if p.WritesTime() {
		stamp = ", with the time of each answer"
	}
	log.Printf("learned the app's not-found answer (%d, %d bytes%s) and %s it always sends", p.NotFoundStatus, len(p.NotFoundBody), stamp, count(len(p.Ambient), "header"))
	if kinds := p.Compresses(); len(kinds) > 0 {
		log.Printf("the app compresses %s with gzip: a trap of that type and size goes out compressed the same way to a client that takes gzip", strings.Join(kinds, ", "))
		if codings := p.BrowserCodings(); len(codings) > 0 {
			log.Printf("the app gives a browser that offers it %s: a trap goes out so too, its bytes stored in it, not compressed", strings.Join(codings, " or "))
		}
		if from, by := p.CompressesFrom(); from > 0 {
			log.Printf("the app compresses as %s does, from %d bytes by default: a trap of a type it compresses goes out compressed from there, where no answer of the app's said otherwise", by, from)
		}
	}
	if p.CompressionCut() {
		log.Print("the app took too long to show how it compresses its answers: what was not learned stays as before, and such a trap goes out uncompressed")
	}
	if p.RangesCut() {
		log.Print("the app gave no answer to one of the questions about ranges of its base page, or took too long: a file trap answers a range it does not take as Go's file code does, not as the app's file server")
	}
	if err := p.LearnPlan(ctx, u, client(as), plan); err != nil {
		log.Printf("traps not yet learned wear the headers learned at the app's root, and locks answer as the plan says: %v", err)
	}
	if err := p.LearnCasing(ctx, u, as, plan); err != nil {
		log.Printf("header names go out as Go writes them, as Etag: %v", err)
	} else if names := p.HeaderNames(); len(names) > 0 {
		log.Printf("the app writes these header names its own way, and so does every answer over HTTP/1.1: %s", strings.Join(names, ", "))
	}
	return p, nil
}

func checkCmd(args []string, stdout io.Writer) error {
	fs := flags("check")
	planFile := fs.String("plan", "", "trap plan to check")
	upstream := fs.String("upstream", "", "URL of the application, asked directly")
	served := fs.String("served", "", "URL of a running baitwire serving this plan; adds the fingerprint test")
	publicURL := fs.String("public-url", "", "URL clients reach the app at, if its host is not the upstream's, as serve's --public-url: the app is asked with that Host and scheme")
	strict := fs.Bool("strict", false, "end with status 3 when some traps could not be judged, as behind a login, where without it only a note says so: for a script that must not go on then")
	unjudged := fs.Bool("allow-unjudged", false, "end with status 0 also when none of the traps could be judged, once you have compared their paths with your routes yourself")
	if err := parse(fs, args); err != nil {
		return err
	}
	u, err := upstreamURL(*upstream)
	if err != nil {
		return err
	}
	if *strict && *unjudged {
		return errors.New("--strict and --allow-unjudged ask for opposite things: give one of them")
	}
	if *planFile == "" {
		return errors.New("--plan is required: the plan that scan wrote, baitwire-plan.json unless you named another")
	}
	var as *url.URL
	if *publicURL != "" {
		if as, err = upstreamURL(*publicURL); err != nil {
			return fmt.Errorf("--public-url must be a URL such as https://shop.example, got %q", *publicURL)
		}
	}
	raw, err := os.ReadFile(*planFile)
	if err != nil {
		return err
	}
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		fmt.Fprintf(stdout, "G1 %v\nconflict: 1 finding above\n", err)
		return errFindings
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	found, err := check.Gates(ctx, plan, u, client(as))
	if err != nil {
		return fmt.Errorf("check asks the running app, and it did not answer: %w", err)
	}
	hidden, err := check.Hidden(ctx, plan, u, client(as))
	if err != nil {
		return err
	}
	if *served != "" {
		s, err := upstreamURL(*served)
		if err != nil {
			return fmt.Errorf("--served: %w", err)
		}
		more, err := check.Fingerprint(ctx, plan, s, client(as))
		if err != nil {
			return err
		}
		found = append(found, more...)
	}
	note := func() { // the traps work either way: a note, not a finding
		if len(hidden) > 0 {
			fmt.Fprintf(stdout, "note: the app answers made-up paths beside these with a refusal, an error or a redirect, as behind a login, so a page of yours there would not show. Compare them with your routes: %s\n", strings.Join(hidden, " "))
		}
		if s := check.Unnamed(plan); as != nil && s != "" {
			fmt.Fprintf(stdout, "note: a trap file says %s; scan with --public-url %s so it names the site\n", s, *publicURL)
		}
	}
	for _, f := range found {
		fmt.Fprintf(stdout, "%s %s\n", f.Gate, f.Detail)
	}
	note()
	// The last line is the verdict, one of three, so that a person and a
	// script read the same thing: passed, conflict, or could not judge.
	paths := map[string]bool{} // a path may be a trap's and robots.txt's both: Hidden names it once
	for _, d := range plan.Decoys {
		paths[d.Path] = true
	}
	for _, r := range plan.RobotsDisallow {
		paths[r] = true
	}
	all := len(paths)
	if n := len(found); n > 0 {
		fmt.Fprintf(stdout, "conflict: %d %s above\n", n, plural(n, "finding", "findings"))
		return errFindings
	}
	checked := fmt.Sprintf("%d traps and %d robots.txt entries checked", len(plan.Decoys), len(plan.RobotsDisallow))
	if *served != "" {
		checked += fmt.Sprintf("; served at %s, nothing set the traps apart from the app", *served)
	}
	if n := len(hidden); n > 0 {
		if n < all {
			fmt.Fprintf(stdout, "could not judge: %d of the %d paths, named in the note above; nothing was found on the others (%s)\n", n, all, checked)
		} else {
			why := ""
			if !*unjudged {
				why = ". So nothing was checked, and the status is 3; --allow-unjudged ends with 0 once you have compared them yourself"
			}
			fmt.Fprintf(stdout, "could not judge: any of the %d paths, named in the note above (%s)%s\n", all, checked, why)
		}
		if *strict || n >= all && !*unjudged {
			return errUnjudged
		}
		return nil
	}
	fmt.Fprintf(stdout, "passed: %s\n", checked)
	return nil
}

// plural picks the word for n things.
func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

// appendTo opens a log, or standard output for "-".
func appendTo(path string) (*os.File, error) {
	if path == "-" {
		return os.Stdout, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
}

// openAccessLog opens the access log, and ends a last line left torn in it.
// Where that fails, as on a full disk, serve starts all the same: the app is
// behind it, and the log is not worth the site.
func openAccessLog(path string) (io.Writer, error) {
	f, err := appendTo(path)
	if err != nil {
		return nil, err
	}
	out := proxy.Whole(f)
	if path != "-" {
		if err := endLastLine(path, out); err != nil {
			log.Printf("access log: %v", err)
		}
	}
	return out, nil
}

// unreadable adds what to do to a file serve may not read, as the plan and
// the secret scan writes 0600 are to the image's user.
func unreadable(err error) error {
	if errors.Is(err, fs.ErrPermission) {
		return fmt.Errorf("%w: serve's user cannot read it. In a container it runs as 65532: make the file mode 0640 and pass its group with --group-add (%s)", err, docsPage("deploy"))
	}
	return err
}
