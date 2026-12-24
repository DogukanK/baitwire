package main

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/check"
	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/scan"
)

// steps is how many titles init numbers.
const steps = 6

// setup is what init has learned and chosen so far.
type setup struct {
	t          *term
	dir        string
	p          *scan.Project
	plan       *guard.Plan
	planFile   string
	secretFile string
	public     *url.URL // the URL clients use, if one was given
	upstream   *url.URL
	up         bool // the app answered at upstream
	block      bool
	listen     string
	admin      bool   // serve's admin listener, on adminAddr
	hookFile   string // the file that holds the address alerts are sent to, if one was given
	hookFormat string // its format, where the address does not say
	hookAll    bool   // every alert goes there, not only confirmations and a daily count
	proxy      string // what passes requests to baitwire on this machine: no, nginx, caddy or other
	proxyAt    string // the address that proxy connects from
	given      answers

	// For play alone. The demo sets them: its app is the built-in one, and
	// its copy of the proxy writes the two logs that report then reads.
	sample   string    // what the app is called in what play says: "your app" when empty
	alertsTo io.Writer // the copy's alert log, besides the lines play keeps in memory
	accessTo io.Writer // the copy's access log
}

// answers are what init's flags said: a question whose answer is here is
// not asked. "" is no answer.
type answers struct {
	dir, stack, public, upstream, endpoint, proxy string
	noSource                                      bool
}

// proxies are the answers to what passes requests to baitwire.
var proxies = []string{"no", "nginx", "caddy", "other"}

// adminAddr is where init has serve's admin listener, as the docs do.
const adminAddr = "127.0.0.1:9091"

// initCmd walks a first-time user from their source tree to a running
// proxy. It asks one thing at a time, with a default for each, says before
// each step what it is about to do and after it what now exists and why
// that matters, and can play an attacker against a throwaway copy of the
// proxy so the user sees a trap fire. It drives scan, check and serve and
// changes nothing they do; with no one at the keyboard every question takes
// its default, and nothing is started.
func initCmd(args []string, in io.Reader, stdout io.Writer) error {
	fs := flags("init")
	var a answers
	fs.StringVar(&a.dir, "dir", "", "your app's source directory")
	fs.BoolVar(&a.noSource, "no-source", false, "you have only the app's URL and not its source: the generic profile's traps, with no setting names of your app in them")
	fs.StringVar(&a.stack, "stack", "", "the profile, as scan's --stack: "+strings.Join(scan.Stacks(), ", "))
	fs.StringVar(&a.public, "public-url", "", "URL clients reach the app at, such as https://shop.example")
	fs.StringVar(&a.upstream, "upstream", "", "where the app is running now, such as http://127.0.0.1:3000")
	fs.StringVar(&a.endpoint, "endpoint", "", "the path of the locked endpoint, as scan's --endpoint")
	fs.StringVar(&a.proxy, "behind-proxy", "", "what passes requests to baitwire on this machine: no, nginx, caddy or other. For all but no, serve runs with --trusted-proxies, so that each visitor is a client of its own")
	yes := fs.Bool("yes", false, "ask nothing: every question without a flag takes its default, as with no keyboard. Nothing is started")
	if err := parse(fs, args); err != nil {
		return err
	}
	if err := a.check(); err != nil {
		return err
	}
	t := newTerm(in, stdout)
	if *yes {
		t.eof, t.live = true, false
	}
	return guide(t, a)
}

// check refuses an answer that a question would have refused, before
// anything is read or written.
func (a *answers) check() (err error) {
	if a.noSource && a.dir != "" {
		return errors.New("--dir names the app's source and --no-source says there is none: give one of them")
	}
	if a.noSource && a.stack != "" && a.stack != "generic" {
		return errors.New("--no-source takes the generic profile: a stack's own traps are made from its source")
	}
	if a.stack != "" && !slices.Contains(scan.Stacks(), a.stack) {
		return fmt.Errorf("--stack: no profile %q, there are %s", a.stack, strings.Join(scan.Stacks(), ", "))
	}
	if a.public, err = siteURL(a.public); err != nil {
		return fmt.Errorf("--public-url: %w", err)
	}
	if a.upstream != "" {
		if _, err := upstreamURL(a.upstream); err != nil {
			return err
		}
	}
	if a.endpoint != "" {
		if err := scan.ValidEndpoint(a.endpoint); err != nil {
			return fmt.Errorf("--endpoint: %w", err)
		}
	}
	if a.proxy != "" && !slices.Contains(proxies, a.proxy) {
		return fmt.Errorf("--behind-proxy is one of %s, got %q", strings.Join(proxies, ", "), a.proxy)
	}
	return nil
}

// guide takes the steps in turn. Someone at a keyboard who ends the input
// (Ctrl-D) means to stop, so init stops there and writes nothing more; a
// pipe that runs dry means to take the defaults.
func guide(t *term, given answers) (err error) {
	defer func() {
		if r := recover(); r == (stopped{}) {
			err = errors.New("init stopped where the input ended; run it again to go on")
		} else if r != nil {
			panic(r)
		}
	}()
	s := &setup{t: t, given: given}
	t.banner()
	for _, step := range []func() error{s.app, s.traps, s.check, s.mode, s.rehearse, s.finish} {
		if err := step(); err != nil {
			return err
		}
	}
	return nil
}

// app finds the source tree and reads it.
func (s *setup) app() error {
	t := s.t
	t.step(1, "Your app")
	t.why("I read the app's source for its stack, its routes and the names of its settings.",
		"I run none of its code, open no .env and send nothing anywhere.")

	stack, err := s.source()
	if err != nil {
		return err
	}
	if stack != "" {
		var p *scan.Project
		if err := t.wait("reading "+s.dir, func() (err error) {
			p, err = scan.Inspect(s.dir, stack)
			return err
		}); err != nil {
			return err
		}
		if p.Partial {
			return fmt.Errorf("%s has more files than I read, so a trap could sit on a route I did not see. Run init again with --dir and the app's own folder in it, or make the plan with baitwire scan --allow-partial", s.dir)
		}
		s.p = p
		found := fmt.Sprintf("%d setting names, %d routes", len(p.Env), len(p.Routes))
		if p.HasSpec {
			found += ", an OpenAPI file"
		}
		t.done("Read it as a %s app: %s.", p.Stack, found)
		if len(p.Unread) > 0 {
			t.note("scan could not open %s, so routes and settings there were not read.", strings.Join(p.Unread, ", "))
		}
		if noRoutes(p) {
			t.note("I found none of the app's routes, so only the check in step 3 can tell whether a trap sits on one.")
		}
	} else {
		t.done("Going by the app's address alone, with the generic profile, which fits any app.")
		t.note("the traps name no setting of your app's, and I know none of its routes: the check in step 3 tells whether a trap sits on one.")
	}

	site := s.given.public
	if site == "" {
		t.say("")
		t.say("  With the address your users type, the fake files name your real site, not localhost,")
		t.say("  and some fake keys are for services on it, so whoever tries one there is confirmed.")
	}
	for site == "" {
		a := t.ask("Public URL of the app, such as https://shop.example (Enter skips)", "")
		if a == "" {
			break
		}
		if site, err = siteURL(a); err != nil {
			t.warn("%v.", err)
		}
	}
	if site != "" {
		if s.public, err = upstreamURL(site); err != nil {
			return err
		}
	}
	if s.p == nil {
		host := ""
		if s.public != nil {
			host = s.public.Hostname()
		}
		s.p = scan.NoSource(host)
	}
	s.p.PublicURL, s.p.Endpoint = site, s.given.endpoint
	return nil
}

// source finds the app's source directory, s.dir, and the profile to read
// it with. That is "" for an app known by its URL alone.
func (s *setup) source() (stack string, err error) {
	t := s.t
	if s.given.noSource {
		return "", nil
	}
	const noSource = "init was run where there is no source. Give it your app's folder with --dir, or run it with --no-source if you have only the app's URL"
	def, hinted := ".", map[string]bool{}
	if s.given.dir == "" {
		stacks, framework, apps := scan.Detect(".")
		if len(stacks) == 0 && framework == "" && len(apps) > 0 {
			def, hinted["."] = filepath.FromSlash(apps[0].Dir), true
			t.say("  No app at the top of this directory, but below it: %s.", held(apps))
		} else if len(stacks) == 0 && framework == "" && !scan.HasSource(".") {
			def = "" // an empty folder, made for init's own files as the docs say
			t.say("  This folder holds no source, which is right for the files I write. Name your app's.")
		}
	}
	if s.given.dir == "" {
		t.say("  If you have only the app's URL and not its source, answer url.")
	}
	for {
		if s.dir = s.given.dir; s.dir == "" {
			s.dir = t.ask("Your app's source directory", def)
		}
		if s.dir == "" {
			if t.eof {
				return "", errors.New(noSource)
			}
			t.warn("There is no source here to read. Give the folder your app is in, such as ~/src/myapp, or url.")
			continue
		}
		if s.given.dir == "" && strings.EqualFold(s.dir, "url") { // a folder of that name is ./url
			return "", nil
		}
		if rest, ok := strings.CutPrefix(s.dir, "~/"); ok { // no shell read the answer
			if home, err := os.UserHomeDir(); err == nil {
				s.dir = filepath.Join(home, rest)
			}
		}
		if fi, err := os.Stat(s.dir); err != nil || !fi.IsDir() {
			t.warn("%s is not a directory.", s.dir)
			if t.eof || s.given.dir != "" {
				return "", fmt.Errorf("%s is not a directory", s.dir)
			}
			continue
		}
		if s.given.stack != "" {
			return s.given.stack, nil
		}
		stacks, framework, apps := scan.Detect(s.dir)
		if len(stacks) == 0 && len(apps) > 0 && !hinted[s.dir] { // say it once; a second answer of the same directory stands
			hinted[s.dir] = true
			if s.given.dir == "" {
				t.say("  %s holds no app I have a profile for at its top, but below it: %s.", s.dir, held(apps))
				if def = filepath.Join(s.dir, filepath.FromSlash(apps[0].Dir)); framework != "" {
					def = s.dir
				}
				continue
			} else if framework == "" {
				return "", fmt.Errorf("%s holds no app at its top, but below it: %s. Name the one baitwire stands in front of with --dir, or give --stack generic", s.dir, held(apps))
			}
		}
		switch {
		case len(stacks) == 1:
			return stacks[0], nil
		case len(stacks) > 1:
			t.warn("%s all show in the dependencies here.", strings.Join(stacks, " and "))
			return s.stack(stacks[0]), nil
		case framework != "":
			t.say("  This looks like %s, which has no profile of its own yet: I take generic, which fits any app.", framework)
			return "generic", nil
		}
		t.warn("I could not read the project's stack: no package.json, go.mod, requirements.txt,")
		t.say("    pyproject.toml, setup.py, pom.xml, Gemfile, composer.json or .csproj here names a")
		t.say("    framework I know.")
		return s.stack("generic"), nil
	}
}

// stack asks for a profile by name.
func (s *setup) stack(def string) string {
	for {
		a := s.t.ask("Which stack is it? generic fits any app, list shows them all", def)
		switch {
		case a == "list":
			s.t.say("    %s", strings.Join(scan.Stacks(), "\n    "))
		case slices.Contains(scan.Stacks(), a):
			return a
		default:
			s.t.warn("I have no profile %q.", a)
		}
	}
}

// held lists the apps below a folder in a line, some of them where there
// are many.
func held(apps []scan.App) string {
	const most = 12
	var out []string
	for _, a := range apps[:min(len(apps), most)] {
		out = append(out, a.Dir+" ("+cmp.Or(a.Framework, a.Stack)+")")
	}
	if more := len(apps) - most; more > 0 {
		out = append(out, fmt.Sprintf("and %d more", more))
	}
	return strings.Join(out, ", ")
}

// traps proposes the plan and writes it with the secret, or takes a plan
// that is already there.
func (s *setup) traps() error {
	t := s.t
	t.step(2, "The trap plan")
	t.why("From that I pick the fake files an attacker goes looking for, and fill them with",
		"your app's own setting names and made-up values. No real secret goes into them.")
	raw, err := scan.Propose(s.p)
	if err != nil {
		return err
	}
	if s.p.Config != "" {
		t.note("the app keeps its settings in %s, so the traps hold a fake one with made-up secrets, after %s.", s.p.Config, s.p.Sample)
	}
	if s.p.Thin != "" && s.dir != "" {
		t.warn("%s.", thin(s.p))
	}
	if s.p.Clash != "" {
		if raw, err = s.moveEndpoint(raw); err != nil {
			return err
		}
	}
	for _, l := range missing(s.p) {
		t.note("%s.", l)
	}
	reuse, replace := false, false
	s.planFile = t.ask("Write the trap plan to", "baitwire-plan.json")
	for !reuse && !replace {
		if _, err := os.Stat(s.planFile); errors.Is(err, os.ErrNotExist) {
			break
		} else if err != nil {
			return err
		}
		t.say("  %s is already there.", s.planFile)
		t.table("    ", [][2]string{
			{"use", "take it as it is"},
			{"name", "write the new plan under another name"},
			{"replace", "write the new plan here; the old one is kept as " + unused(s.planFile+".old")},
		})
		switch t.pick("Which?", "use", "use", "name", "replace") {
		case "use":
			b, err := os.ReadFile(s.planFile)
			if err == nil {
				_, err = guard.ParsePlan(b)
			}
			if err != nil {
				t.warn("serve would not take it: %v", err)
				if t.eof {
					return err
				}
				continue
			}
			raw, reuse = b, true
		case "name":
			s.planFile = t.ask("Its name", unused(s.planFile))
		case "replace":
			replace = true
		}
	}
	if reuse {
		plan, err := guard.ParsePlan(raw)
		if err != nil {
			return err
		}
		s.p.Beside(plan)
	}
	for _, n := range notes(s.p) { // of the plan taken, new or not
		t.note("%s.", n)
	}
	for {
		s.secretFile = t.ask("Write the deployment secret to", "baitwire-secret")
		err := outputs(s.planFile, s.secretFile)
		if err != nil {
			t.warn("%v.", err)
		} else if _, err = guard.LoadSecret(s.secretFile); err == nil || errors.Is(err, os.ErrNotExist) {
			break
		} else {
			t.warn("%s is there and serve would not take it: %v", s.secretFile, err)
		}
		if t.eof {
			return err
		}
	}
	var kept bool
	if reuse {
		kept, err = secretAt(s.secretFile)
	} else {
		if replace { // not before: whoever stops at a question still has the plan where it was
			old := unused(s.planFile + ".old")
			if samePath(old, s.secretFile) { // where the secret goes next
				old = unused(old + ".old")
			}
			if err := os.Rename(s.planFile, old); err != nil {
				return err
			}
			t.say("  The old plan is now %s.", old)
		}
		kept, err = scan.Write(s.planFile, s.secretFile, raw)
	}
	if err != nil {
		return err
	}
	if s.plan, err = guard.ParsePlan(raw); err != nil {
		return err
	}

	t.say("")
	t.say("  %d traps:", len(s.plan.Decoys))
	const most = 12
	var rows [][2]string
	for _, d := range s.plan.Decoys[:min(len(s.plan.Decoys), most)] {
		rows = append(rows, [2]string{d.Path, imitates(d, s.plan)})
	}
	t.table("    ", rows)
	if more := len(s.plan.Decoys) - most; more > 0 {
		t.say("    and %d more, all in %s", more, s.planFile)
	}
	if n := len(s.plan.RobotsDisallow); n > 0 {
		t.say("")
		t.say("  robots.txt gets %d more %s, the breadcrumbs. A crawler that obeys it stays away", n, plural(n, "line", "lines"))
		t.say("  from the traps; whatever reads it as a map is led to them:")
		for _, r := range s.plan.RobotsDisallow {
			t.say("    Disallow: %s", r)
		}
	}

	t.say("")
	if reuse {
		t.done("Using %s as it is.", s.planFile)
	} else {
		t.done("Wrote %s.", s.planFile)
	}
	t.say("    The traps, as JSON you can read and review. No secret is in it, so it can go in")
	t.say("    version control, in a private repository: it names the traps.")
	if kept {
		t.done("Kept the secret in %s: fake secrets already handed out still raise an alert.", s.secretFile)
	} else {
		t.done("Wrote %s, mode 600: only you can read it.", s.secretFile)
	}
	t.say("    Every fake secret is made from it, a different set for each client. Keep it out of")
	t.say("    git, and keep it across deploys: with a new one, fake secrets already handed out")
	t.say("    are no longer recognised.")
	if tree := workTree(s.secretFile); tree != "" {
		t.note("it is inside the git work tree at %s; make sure .gitignore covers %s.", tree, s.secretFile)
	}
	return nil
}

// moveEndpoint asks where the locked endpoint should go when the app may
// answer at each place scan tried, or at the one --endpoint named.
func (s *setup) moveEndpoint(raw []byte) ([]byte, error) {
	t := s.t
	t.warn("The locked endpoint, a made-up internal API, may stand where your app answers: %s.", s.p.Clash)
	t.say("    The check in step 3 tells. If you know a free path beside your API, give it here.")
	for {
		a := t.ask("Its path, such as /api/ops/export (Enter leaves it)", "")
		if a == "" {
			return raw, nil
		}
		if err := scan.ValidEndpoint(a); err != nil {
			t.warn("%v.", err)
			continue
		}
		s.p.Endpoint = a
		var err error
		if raw, err = scan.Propose(s.p); err != nil || s.p.Clash == "" {
			return raw, err
		}
		t.warn("The app may answer there too: %s.", s.p.Clash)
	}
}

// unused is name, or name with the first number that makes it a file that
// is not there: baitwire-plan-2.json, baitwire-plan.json.old-2.
func unused(name string) string {
	ext := filepath.Ext(name)
	if ext != ".json" {
		ext = ""
	}
	for i, try := 2, name; ; i++ {
		if _, err := os.Lstat(try); err != nil {
			return try
		}
		try = fmt.Sprintf("%s-%d%s", strings.TrimSuffix(name, ext), i, ext)
	}
}

// secretAt makes sure file holds a deployment secret, for a plan that was
// already there: one that is there is kept, as scan keeps it.
func secretAt(file string) (kept bool, err error) {
	if _, err := guard.LoadSecret(file); err == nil {
		return true, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return false, err
	}
	key := make([]byte, 32)
	rand.Read(key)
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return false, err
	}
	_, err = f.WriteString(hex.EncodeToString(key) + "\n")
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return false, err
}

// imitates says in a few words what a trap passes for.
func imitates(d guard.Decoy, p *guard.Plan) string {
	switch id := d.ID; {
	case strings.HasPrefix(id, "llm-"):
		return "an LLM gateway on your site, which turns the fake keys down"
	case id == "object-store":
		return "an S3 store on your site, which turns the fake keys down"
	case strings.HasPrefix(id, "forge-"):
		return "a git server on your site, which turns the fake token down"
	case id == "mcp-config":
		return "a project's list of MCP servers"
	case id == "mcp-server":
		return "that MCP server, which turns the fake token down"
	case id == "env":
		return "an exposed .env file"
	case id == "env-old":
		return "an older copy of the .env file"
	case strings.HasPrefix(id, "git-"):
		return "a .git folder published with the site"
	case id == "backup-redirect":
		return "a backup folder, asked for without its slash"
	case strings.HasPrefix(id, "backup-index"):
		return "a web server's listing of a backup folder"
	case strings.HasPrefix(id, "backup-"):
		return "a config file left in that backup"
	case strings.HasPrefix(id, "openapi"):
		for _, o := range p.Decoys {
			if at, _, _ := strings.Cut(o.Path, "?"); o.Requires != "" && strings.Contains(d.Body, at) {
				return "the API's description, which names the internal endpoint"
			}
		}
		return "the API's description"
	case strings.HasPrefix(id, "pprof-"):
		return "Go's profiling pages"
	case strings.HasPrefix(id, "actuator-"):
		return "Spring Boot's actuator"
	case id == "database-yml":
		return "Rails' database settings"
	case id == "appsettings":
		return "ASP.NET's settings file"
	case d.Guessed:
		return "a locked admin route: 401 until a fake token from another trap opens it"
	case d.Requires != "":
		return "a locked internal API: 401 until a fake token from another trap opens it"
	}
	return "a file an attacker goes looking for"
}

// check asks where the app runs and holds the plan against it.
func (s *setup) check() error {
	t := s.t
	t.step(3, "Check against the running app")
	t.why("A trap must not sit on a path your app serves itself. I ask the app for each trap",
		"path and for a made-up path beside it, and compare the two answers.")
	if s.given.upstream != "" {
		u, err := upstreamURL(s.given.upstream)
		if err != nil {
			return err
		}
		s.upstream = u
	}
	for def := "http://127.0.0.1:" + port(s.p); s.upstream == nil; {
		a := t.ask("Where the app is running now, as a URL", def)
		u, err := upstreamURL(a)
		if err == nil {
			s.upstream = u
			break
		}
		t.warn("%q is not a URL such as http://127.0.0.1:3000.", a)
	}
	later := func() {
		cmd := "baitwire check --plan " + shellQuote(s.planFile) + " --upstream " + shellQuote(s.upstream.String())
		if s.public != nil {
			cmd += " --public-url " + shellQuote(s.public.String())
		}
		t.say("  Not checked. To check later: %s", cmd)
	}
	for !s.up {
		err := reach(s.upstream)
		if err == nil {
			s.up = true
			break
		}
		t.warn("Nothing answers at %s (%v).", s.upstream, err)
		a, ok := t.line("Start the app and press Enter to try again, give another URL, or type skip:")
		if !ok || slices.Contains([]string{"skip", "s", "n", "no"}, strings.ToLower(a)) {
			later()
			return nil
		}
		if a == "" {
			continue
		}
		if u, err := upstreamURL(a); err == nil {
			s.upstream = u
		} else {
			t.warn("%q is not a URL such as http://127.0.0.1:3000.", a)
		}
	}
	if !t.confirm("Check the plan against it now?", true) {
		later()
		return nil
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	var found []check.Finding
	var hidden []string
	paths := len(s.plan.Decoys) + len(s.plan.RobotsDisallow)
	if err := t.wait(fmt.Sprintf("asking %s about %d paths", s.upstream, paths), func() (err error) {
		if found, err = check.Gates(ctx, s.plan, s.upstream, client(s.public)); err != nil {
			return err
		}
		hidden, err = check.Hidden(ctx, s.plan, s.upstream, client(s.public))
		return err
	}); err != nil {
		t.warn("The check could not finish: %v.", err)
		later()
		return nil
	}

	// A finding names its path after "trap" or "robots entry", before a colon.
	clashes, judged := 0, map[int]bool{}
	unseen := map[string]bool{} // where a page of the app's would not show
	for _, h := range hidden {
		unseen[h] = true
	}
	verdict := func(gate, path string) string {
		for i, f := range found {
			if _, detail, ok := strings.Cut(f.Detail, " "+path+": "); ok && f.Gate == gate {
				judged[i] = true
				clashes++
				return t.paint(red, "CLASH") + ": " + detail
			}
		}
		if unseen[path] {
			return t.paint(yellow, "could not judge")
		}
		return t.paint(green, "free")
	}
	var rows [][2]string
	for _, d := range s.plan.Decoys {
		rows = append(rows, [2]string{d.Path, verdict("G2", d.Path)})
	}
	for _, r := range s.plan.RobotsDisallow {
		rows = append(rows, [2]string{"robots.txt: " + r, verdict("G3", r)})
	}
	t.table("    ", rows)
	t.say("")
	for i, f := range found {
		if !judged[i] {
			t.warn("%s %s", f.Gate, f.Detail)
		}
	}
	if len(hidden) > 0 {
		t.note("beside these the app answers made-up paths with a refusal, an error or a redirect, as behind a login, so a page of yours there would not show. Compare them with your routes: %s", strings.Join(hidden, " "))
	}
	if v := check.Unnamed(s.plan); s.public != nil && v != "" {
		t.note("a trap file says %s, though you gave a public URL; it was written before you did. Replace the plan to have it name the site.", v)
	}
	if clashes == 0 && len(hidden) > 0 {
		t.warn("I could not judge %d of the %d paths, so they are not known to be free.", len(hidden), paths)
		return nil
	}
	if clashes == 0 {
		t.done("All %d paths are free: the app serves none of them itself.", paths)
		return nil
	}
	t.warn("%d of %d sit on something the app answers itself. Served like this, the trap would", clashes, paths)
	t.say("    stand in front of that page. Leave such a trap out with scan's --add and omit")
	t.say("    (%s), or move the route, then run init again.", docsPage("traps"))
	if !t.confirm("Go on with the plan as it is?", false) {
		return errFindings
	}
	return nil
}

// port is the port the app's own settings name, or the one its stack
// listens on where nobody says.
func port(p *scan.Project) string {
	for _, name := range []string{"PORT", "APP_PORT", "API_PORT", "SERVER_PORT", "HTTP_PORT", "WEB_PORT"} { // PORT first: hosts set that one
		for _, v := range p.Env {
			if n, err := strconv.Atoi(v.Example); v.Name == name && err == nil && n > 0 && n < 65536 {
				return v.Example
			}
		}
	}
	switch p.Stack {
	case "python-django", "python-fastapi", "php-laravel":
		return "8000"
	case "python-flask":
		return "5000"
	case "java-spring", "dotnet-aspnet", "go-http":
		return "8080"
	}
	return "3000" // Express, Fastify, Next.js, Rails
}

// reach tells whether anything takes a connection at u, and if not, why
// not in the fewest words: "connection refused".
func reach(u *url.URL) error {
	host := u.Host
	if u.Port() == "" {
		host = net.JoinHostPort(u.Hostname(), map[string]string{"http": "80", "https": "443"}[u.Scheme])
	}
	c, err := net.DialTimeout("tcp", host, 2*time.Second)
	if err != nil {
		for next := errors.Unwrap(err); next != nil; next = errors.Unwrap(err) {
			err = next
		}
		return err
	}
	return c.Close()
}

// mode asks what a confirmed client gets and where the proxy listens.
func (s *setup) mode() error {
	t := s.t
	t.step(4, "How it runs")
	t.why("baitwire stands in front of the app: clients talk to baitwire, and it passes on",
		"everything but the trap paths.")
	t.table("    ", [][2]string{
		{"observe", "alert only; nobody is cut off. The safe way to start."},
		{"block", "a client that used a fake secret gets your app's not-found page from then on."},
	})
	s.block = t.pick("Start with which?", "observe", "observe", "block") == "block"

	def := "127.0.0.1:8080"
	if s.upstream.Port() == "8080" {
		def = "127.0.0.1:8081"
	}
	for {
		s.listen = t.ask("Address baitwire listens on", def)
		host, port, err := net.SplitHostPort(s.listen)
		if n, perr := strconv.Atoi(port); err != nil || perr != nil || n < 1 || n > 65535 {
			t.warn("%q is not an address such as 127.0.0.1:8080, or :8080 for every interface.", s.listen)
			continue
		}
		if s.proxyAt, err = proxyFrom(s.listen); err != nil {
			t.warn("%v. Give an address such as 127.0.0.1:%s.", err, port)
			continue
		}
		if a, err := netip.ParseAddr(host); host == "" || err == nil && a.IsUnspecified() {
			t.note("that is every network interface: whoever can reach this machine reaches")
			t.say("    the app and the traps through baitwire. Right for a server; on your own")
			t.say("    machine, 127.0.0.1:%s keeps it to you.", port)
		} else if local(host) {
			t.say("    Only this machine reaches it there. On a server, listen on :%s or put it behind", port)
			t.say("    your web server: %s", docsPage("deploy"))
		}
		break
	}

	if s.proxy = s.given.proxy; s.proxy == "" {
		t.say("")
		t.say("  Behind a web server on this machine, every request comes from that server. baitwire")
		t.say("  must know it, to tell one visitor from another.")
		s.proxy = t.pick("Does nginx, Caddy or another proxy on this machine pass requests to baitwire?", "no", proxies...)
	}
	if s.proxy == "no" {
		t.say("    If you put one in front later, run serve with --trusted-proxies: without it all")
		t.say("    visitors are one client, and block would cut them all off.")
	}

	// Asked, not assumed: it has no password. The other way to clear a
	// level is a restart, which clears them all.
	t.say("")
	t.say("  The admin listener lists the clients above normal and puts one back to normal after")
	t.say("  a false alarm. It is on %s, has no password, and takes requests from this", adminAddr)
	t.say("  machine only: fine on a server of your own, not where others have an account.")
	t.say("  Without it, clearing one client takes a restart, which clears them all.")
	s.admin = t.confirm("Run serve with it?", false)
	return s.told()
}

// told asks where alerts go when no terminal is open, and tries the
// address. It is kept in a file beside the plan, since whoever has it can
// post there, and serve reads it from that file.
func (s *setup) told() error {
	t := s.t
	file := filepath.Join(filepath.Dir(s.planFile), "baitwire-webhook")
	t.say("")
	t.say("  Alerts go to alerts.jsonl, and baitwire watch shows them in a terminal. To hear of")
	t.say("  one with no terminal open, baitwire can also send it to an address of yours:")
	t.table("    ", [][2]string{
		{"Slack", "https://hooks.slack.com/services/..."},
		{"Discord", "https://discord.com/api/webhooks/..."},
		{"Telegram", "https://api.telegram.org/botTOKEN/sendMessage?chat_id=ID"},
		{"ntfy", "https://ntfy.sh/TOPIC"},
		{"email", "smtp://USER:PASSWORD@HOST:587/?from=ADDRESS&to=ADDRESS"},
		{"other", "any https URL: it is sent each alert as a JSON line"},
	})
	t.say("  How to get each: %s", docsPage("alerts"))
	had := ""
	if b, err := os.ReadFile(file); err == nil {
		had = strings.TrimSpace(string(b))
	}
	for {
		prompt, addr := "Address to send alerts to (Enter for none)", ""
		if had != "" {
			prompt = "Address to send alerts to (Enter keeps the one in " + file + ", none for none)"
		}
		s.hookFormat = ""
		a, answered := t.line(prompt + ":")
		switch {
		case a == "" && had != "":
			addr = had
		case a == "" || strings.EqualFold(a, "none"):
			t.say("    None. To add one later, give serve --webhook: %s", docsPage("alerts"))
			return nil
		default:
			addr = a
		}
		format := guard.FormatOf(addr)
		if u, err := url.Parse(addr); format == guard.FormatJSON && err == nil && u.Scheme != "" {
			t.say("    That address does not say what it takes.")
			format = t.pick("Send it what?", guard.FormatJSON, guard.FormatJSON, guard.FormatSlack, guard.FormatDiscord, guard.FormatNtfy)
			s.hookFormat = format
		}
		if err := guard.CheckWebhook(addr, format); err != nil {
			t.warn("That will not work: %v.", err)
			if t.eof {
				return nil
			}
			continue
		}
		// Only for someone who is there to see it: with no answers left, the
		// address from before is kept as it is and nothing is sent.
		if answered && t.confirm("Send a first message there now, to see that it arrives?", true) {
			var failed error
			t.wait("sending", func() error { failed = guard.Hello(addr, format); return nil })
			if failed != nil {
				t.warn("It did not arrive: %v.", failed)
				if !t.confirm("Keep this address all the same?", false) {
					if t.eof {
						return nil
					}
					continue
				}
			} else {
				t.done("Sent as %s: look for \"baitwire is set up\" there.", format)
			}
		}
		if addr != had {
			// Written beside and moved into place: a file that was there with
			// a wider mode never holds the new address, and a link there is
			// replaced, not followed.
			tmp, err := os.CreateTemp(filepath.Dir(file), ".baitwire-webhook-*")
			if err != nil {
				return err
			}
			_, werr := tmp.WriteString(addr + "\n")
			if cerr := tmp.Close(); werr == nil {
				werr = cerr
			}
			if werr == nil {
				werr = os.Rename(tmp.Name(), file)
			}
			if werr != nil {
				os.Remove(tmp.Name())
				return werr
			}
		} else if err := os.Chmod(file, 0o600); err != nil { // the one from before, whatever its mode was
			return err
		}
		s.hookFile = file
		break
	}
	t.say("")
	t.say("  Scanners read traps on every public address all day, and each read is an alert.")
	t.table("    ", [][2]string{
		{"confirmed", "a message when a client is confirmed, and one a day that counts the rest."},
		{"all", "a message for every client that reads a trap, too."},
	})
	s.hookAll = t.pick("Send which?", "confirmed", "confirmed", "all") == "all"
	return nil
}

// local tells a host that names this machine alone.
func local(host string) bool {
	a, err := netip.ParseAddr(host)
	return host == "localhost" || err == nil && a.IsLoopback()
}

// serveArgs is the serve command the choices make, as its arguments.
func (s *setup) serveArgs() []string {
	args := []string{"serve", "--listen", s.listen, "--upstream", s.upstream.String(),
		"--plan", s.planFile, "--secret-file", s.secretFile,
		"--alert-log", "alerts.jsonl", "--access-log", "access.jsonl"}
	if s.admin {
		args = append(args, "--admin", adminAddr)
	}
	if s.hookFile != "" {
		args = append(args, "--webhook", "@"+s.hookFile)
		if s.hookFormat != "" {
			args = append(args, "--webhook-format", s.hookFormat)
		}
		if !s.hookAll {
			args = append(args, "--webhook-level", "confirmed", "--webhook-digest", "24h")
		}
	}
	if s.block {
		args = append(args, "--policy", "block")
	}
	if s.public != nil {
		args = append(args, "--public-url", s.public.String())
	}
	if s.proxy != "" && s.proxy != "no" {
		args = append(args, "--trusted-proxies", s.proxyAt)
	}
	return args
}

// proxyFrom is the address a proxy on this machine connects from to a serve
// that listens on listen. To one of the machine's own addresses that is the
// same address, not the loopback one. Where serve listens on every
// interface, front has the proxy use 127.0.0.1.
func proxyFrom(listen string) (string, error) {
	host, _, err := net.SplitHostPort(listen)
	if err != nil {
		return "", err
	}
	if host == "" {
		return "127.0.0.1", nil
	}
	a, err := netip.ParseAddr(host)
	if err != nil { // a name: serve listens on its first IPv4 address, or its first where it has none
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		found, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(found) == 0 {
			return "", fmt.Errorf("the name %q has no address I can find from here, so serve could not listen on it", host)
		}
		a = found[max(0, slices.IndexFunc(found, func(x netip.Addr) bool { return x.Unmap().Is4() }))]
	}
	switch a = a.Unmap(); {
	case a.IsUnspecified(), a.Is4() && a.IsLoopback(): // the kernel connects from 127.0.0.1 to all of 127.0.0.0/8
		return "127.0.0.1", nil
	}
	return a.WithZone("").String(), nil
}

// front prints what the proxy in front needs in its own configuration.
func (s *setup) front() {
	t := s.t
	host, port, _ := net.SplitHostPort(s.listen)
	every := host == ""
	if a, err := netip.ParseAddr(host); err == nil && a.IsUnspecified() {
		every = true
	}
	if every {
		host = "127.0.0.1"
	}
	to, site := net.JoinHostPort(host, port), "shop.example"
	if s.public != nil {
		site = s.public.Host
	}
	var lines []string
	switch s.proxy {
	case "nginx":
		t.say("  In nginx, the location that passed requests to your app now passes them to baitwire:")
		lines = []string{"location / {", "    proxy_pass http://" + to + ";", "    proxy_set_header Host $host;", "    proxy_set_header X-Forwarded-For $remote_addr;",
			"    proxy_set_header X-Forwarded-Host $host;", "    proxy_set_header X-Forwarded-Proto $scheme;", "    proxy_buffering off;", "}"}
	case "caddy":
		t.say("  In your Caddyfile, the site now passes requests to baitwire:")
		lines = []string{site + " {", "    reverse_proxy " + to, "}"}
	case "other":
		t.say("  Have your proxy pass requests to http://%s, and set these headers itself on each:", to)
		lines = []string{"X-Forwarded-For    the visitor's address", "X-Forwarded-Host   the host the visitor asked for", "X-Forwarded-Proto  http or https, as the visitor came"}
	default:
		return
	}
	for _, l := range lines {
		t.say("    %s", l)
	}
	t.say("  serve trusts the proxy at %s, the address it comes from this way.", s.proxyAt)
	if every {
		t.say("  baitwire listens on every address of this machine: have the proxy use 127.0.0.1, as")
		t.say("  here. Over another one it comes from that one, which --trusted-proxies must name.")
	}
	t.say("  More on it, as with a CDN in front: %s", docsPage("deploy"))
	t.say("")
}

// finish writes the script that starts the proxy, says what there is now
// and what to remember, and offers to start it.
func (s *setup) finish() error {
	t := s.t
	t.step(6, "Start")
	args := s.serveArgs()
	// The build that wrote the script runs it, not the first baitwire on PATH,
	// which may be an older one, or none for a binary run from where it was
	// downloaded.
	self := "baitwire"
	if exe, err := os.Executable(); err == nil {
		self = exe
	}
	quoted := []string{shellQuote(self)}
	for _, a := range args {
		quoted = append(quoted, shellQuote(a))
	}
	cmd := strings.Join(quoted, " ")
	script := filepath.Join(filepath.Dir(s.planFile), "baitwire-serve.sh")
	text := []byte("#!/bin/sh\n# Written by baitwire init: the proxy, as chosen there.\nexec " + cmd + "\n")
	// A script that is there may hold what its owner added to it by hand, a
	// webhook or the proxies in front, and is not written over: it is kept
	// under another name, as a plan that is replaced is. Renamed and not
	// written through, so a link there is moved and not followed.
	kept := ""
	if fi, err := os.Lstat(script); err == nil {
		if old, rerr := os.ReadFile(script); !fi.Mode().IsRegular() || rerr != nil || !bytes.Equal(old, text) {
			kept = unused(script + ".old")
			if err := os.Rename(script, kept); err != nil {
				return err
			}
		}
	}
	if err := os.WriteFile(script, text, 0o755); err != nil {
		return err
	}
	run := script
	if !filepath.IsAbs(run) && !strings.HasPrefix(run, ".") {
		run = "." + string(filepath.Separator) + run
	}
	t.done("Wrote %s, which runs:", script)
	t.say("    %s", cmd)
	if kept != "" {
		t.note("the %s that was there is kept as %s: carry over what you had added to it.", filepath.Base(script), kept)
	}

	t.say("")
	s.front()
	t.say("  %s", t.paint(bold, "What you have"))
	have := [][2]string{
		{s.planFile, "the traps: readable, reviewable, no secret in it"},
		{s.secretFile, "makes each client's fake secrets: private, out of git, kept across deploys"},
	}
	if s.hookFile != "" {
		have = append(have, [2]string{s.hookFile, "where alerts are sent: private, out of git, since whoever has it can post there"})
	}
	t.table("    ", append(have,
		[2]string{script, "starts the proxy as chosen here"},
		[2]string{"alerts.jsonl", "one line per signal, once it runs; baitwire report reads it"}))
	t.say("")
	t.say("  %s", t.paint(bold, "What to remember"))
	t.say("    1. A user never meets a trap: no page of yours links to one.")
	t.say("    2. %s means a client read a trap. Scanners do that too, so it is a hint.", t.paint(yellow, "suspect"))
	t.say("    3. %s means it sent back a fake secret made for it alone. Nobody does that", t.paint(red, "confirmed"))
	t.say("       by accident, so it is the line to be woken for.")
	if s.admin {
		t.say("    4. A level lasts 24h after the client's last signal (--ttl). To clear one at once:")
		t.say("       baitwire clients --release ADDRESS")
	} else {
		t.say("    4. A level lasts 24h after the client's last signal (--ttl). To clear one sooner,")
		t.say("       restart serve, which clears them all, or run it with --admin %s.", adminAddr)
	}
	t.say("    5. baitwire watch shows alerts as they come. When one does, baitwire report")
	t.say("       tells what that client did and what the app answered it.")
	if s.public == nil {
		t.say("    6. You gave no public URL, so the fake files say localhost. Before going live,")
		t.say("       run init again with it.")
	}
	t.say("")
	t.say("  Going live (Docker, systemd, nginx, a CDN in front): %s", docsPage("deploy"))
	t.say("")
	if !t.confirm("Start baitwire now, in the foreground?", false) {
		t.say("  When you are ready: %s", run)
		return nil
	}
	t.say("  Starting. Ctrl-C stops it.")
	return serve(args[1:])
}

// shellQuote wraps a field in single quotes when a shell would otherwise
// split or read it, so the written baitwire-serve.sh runs a value with a
// space or a special character as one argument.
func shellQuote(s string) string {
	if s != "" && !strings.ContainsAny(s, " \t\n'\"\\$`&|;<>()*?[]#~") {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
