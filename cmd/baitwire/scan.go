package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/scan"
)

func scanCmd(args []string, stdout io.Writer) error {
	fs := flags("scan")
	dir := fs.String("dir", ".", "the project's source tree")
	planOut := fs.String("plan-out", "baitwire-plan.json", "where to write the proposed plan; - is standard output, and what scan has to say then goes to standard error")
	secretOut := fs.String("secret-out", "baitwire-secret", "the deployment secret: written if it is not there, kept if it is")
	stack := fs.String("stack", "", "the profile, when the project's dependencies show none or more than one: "+strings.Join(scan.Stacks(), ", "))
	against := fs.String("against", "", "a plan made earlier: write nothing, and tell how it stands to the source now. Ends with status 1 when the app answers where a trap or a robots.txt entry of the plan is")
	publicURL := fs.String("public-url", "", "URL clients reach the app at, such as https://shop.example: the trap files name it in the app's own address settings (APP_URL, ALLOWED_HOSTS), and as the host of the git server, LLM gateway, object store and MCP server their fake keys are for")
	endpoint := fs.String("endpoint", "", "the path of the locked endpoint, such as /api/ops/export, where the one scan would pick does not suit your app")
	partial := fs.Bool("allow-partial", false, "go on where the source has more files than scan reads, with the routes and settings of those it read; without it scan writes nothing then")
	var added [][]byte
	fs.Func("add", "a file of your own traps, in the profile format, added to the stack's; may be repeated", func(name string) error {
		b, err := os.ReadFile(name)
		added = append(added, b)
		return err
	})
	if err := parse(fs, args); err != nil {
		return err
	}
	// What is wrong with the command line is said before the source is read,
	// which takes a while for a large one.
	if given(fs, "against") {
		if *against == "" {
			return errors.New("scan --against takes the plan's file, and was given an empty name")
		}
		var named []string
		fs.Visit(func(f *flag.Flag) {
			if f.Name == "plan-out" || f.Name == "secret-out" {
				named = append(named, "--"+f.Name)
			}
		})
		if len(named) > 0 {
			return fmt.Errorf("scan --against writes nothing, so leave out %s", strings.Join(named, " and "))
		}
	} else if err := outputs(*planOut, *secretOut); err != nil {
		return err
	}
	site, err := siteURL(*publicURL)
	if err != nil {
		return fmt.Errorf("--public-url: %w", err)
	}
	if *endpoint != "" {
		if err := scan.ValidEndpoint(*endpoint); err != nil {
			return fmt.Errorf("--endpoint: %w", err)
		}
	}
	tick, done := reading(os.Stderr, time.Now(), decorated(os.Stderr))
	p, err := scan.Inspect(*dir, *stack, tick)
	done()
	if err != nil {
		return err
	}
	if p.Partial && !*partial {
		return errPartial
	}
	p.PublicURL, p.Endpoint = site, *endpoint
	if *against != "" {
		return compare(stdout, p, *against, added)
	}
	plan, err := scan.Propose(p, added...)
	if err != nil {
		return err
	}
	var kept bool
	written := *planOut
	if written == "-" {
		if kept, err = secretAt(*secretOut); err != nil {
			return err
		}
		if _, err := stdout.Write(plan); err != nil {
			return err
		}
		stdout, written = os.Stderr, "the plan to standard output," // the plan alone is what a pipe takes
	} else if kept, err = scan.Write(*planOut, *secretOut, plan); err != nil {
		return err
	}
	fmt.Fprint(stdout, read(p))
	if kept {
		fmt.Fprintf(stdout, "\nwrote %s and kept the secret in %s, so fake secrets already handed out are still recognised\n", written, *secretOut)
	} else {
		fmt.Fprintf(stdout, "\nwrote %s and %s (keep the secret out of version control and across deploys)\n", written, *secretOut)
	}
	if p.Config != "" {
		fmt.Fprintf(stdout, "note: the app keeps its settings in %s, so the traps hold a fake one with made-up secrets, after %s\n", p.Config, p.Sample)
	}
	if p.Thin != "" {
		fmt.Fprintf(stdout, "warning: %s\n", thin(p))
	}
	if tree := workTree(*secretOut); tree != "" { // whoever reads the secret can tell the fakes and mint them for another client
		fmt.Fprintf(stdout, "note: the secret is inside the git work tree at %s; make sure .gitignore covers %s\n", tree, *secretOut)
	}
	if p.Partial { // routes past the cap are unread, so a trap may sit on one: check finds it against the app
		fmt.Fprintf(stdout, "note: the walk stopped at its file limit, so some routes and settings were not read; give --dir the app's own folder\n")
	}
	if len(p.Unread) > 0 { // a trap may sit on a route in there: check finds it against the app
		fmt.Fprintf(stdout, "note: scan could not open %s, so routes and settings there were not read\n", strings.Join(p.Unread, ", "))
	}
	if p.Clash != "" {
		fmt.Fprintf(stdout, "note: the locked endpoint may stand where the app answers, at %s: run the check below before you serve this plan, or name a free path with --endpoint\n", p.Clash)
	}
	if noRoutes(p) {
		fmt.Fprintf(stdout, "note: scan found none of the app's routes, so it cannot tell whether a trap sits on one: run the check below. If this is not the app's own folder, name that with --dir\n")
	}
	for _, n := range notes(p) {
		fmt.Fprintf(stdout, "note: %s\n", n)
	}
	if site == "" {
		fmt.Fprintf(stdout, "note: scan was not given the site's address, so the fake keys are of services elsewhere, where nobody here sees them tried. With --public-url the traps also name a git server on your own site and, where the app uses one, an LLM gateway, an object store and an MCP server: a fake key tried there confirms the client\n")
	}
	for _, s := range missing(p) {
		fmt.Fprintf(stdout, "note: %s\n", s)
	}
	next := "baitwire check --plan " + *planOut + " --upstream URL"
	if *planOut == "-" {
		next = "baitwire check --plan FILE --upstream URL"
	}
	if site != "" {
		next += " --public-url " + site
	}
	fmt.Fprintf(stdout, "next, against the running app: %s\n", next)
	return nil
}

// thin says that the plan's fake settings may not be taken for the app's,
// why, and what helps.
func thin(p *scan.Project) string {
	return p.Thin + ": someone who knows the app may see that the file is made up. Where the app keeps its settings in a file of its own, add a sample of it to the source, such as config.example.yml, or a trap for it with --add"
}

// missing says which settings a live app would have the fake files go
// without: those that hold the site's address, which scan was
// not given, and those the code requires that scan has no value for.
func missing(p *scan.Project) (out []string) {
	names := func(s []string) string {
		if more := len(s) - 6; more > 0 {
			return strings.Join(s[:6], ", ") + fmt.Sprintf(" and %d more", more)
		}
		return strings.Join(s, ", ")
	}
	if len(p.Unaddressed) > 0 {
		out = append(out, "the fake .env leaves out "+names(p.Unaddressed)+", which would hold the site's address: localhost or a made-up domain there would show the file for a fake. Give the address with --public-url and scan writes them")
	}
	if len(p.Unfilled) > 0 {
		out = append(out, "scan has no safe and believable value for "+names(p.Unfilled)+", which the app's code requires or takes only certain values for. Whoever knows the code may miss it in the fake .env: give one in a file of your own with --add, under extra_env and env_defaults")
	}
	return out
}

// errPartial is a source with more files than scan reads: a route it did
// not read may be where it would put a trap.
var errPartial = errors.New("the source has more files than scan reads, so a route or a setting may be missing. Nothing was written. Give --dir the app's own folder, or take what was read with --allow-partial")

// noRoutes tells an app of a stack whose routes scan reads that gave none.
func noRoutes(p *scan.Project) bool { return p.Stack != "generic" && len(p.Routes) == 0 }

// siteURL is the address clients reach the app at, as the trap files name
// it: a scheme and a host. "" stays "".
func siteURL(s string) (string, error) {
	if s == "" {
		return "", nil
	}
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return "", fmt.Errorf("%q is not a URL such as https://shop.example", s)
	}
	site := u.Scheme + "://" + u.Host
	if u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" || u.Fragment != "" {
		return "", fmt.Errorf("the traps stand at the top of the site, so give its address alone, %s, and not %q", site, s)
	}
	return site, nil
}

// outputs refuses names for the plan and the secret that cannot both be
// written.
func outputs(plan, secret string) error {
	if secret == "-" {
		return errors.New("the secret goes to a file, never to standard output: name one with --secret-out")
	}
	if plan != "-" && samePath(plan, secret) {
		return fmt.Errorf("the plan and the secret are both to be written to %s: each needs a file of its own, since the secret is private and the plan is not", plan)
	}
	return nil
}

// samePath tells whether two names are one file, there already or not.
func samePath(a, b string) bool {
	real := func(name string) string {
		abs, err := filepath.Abs(name)
		if err != nil {
			return filepath.Clean(name)
		}
		if dir, err := filepath.EvalSymlinks(filepath.Dir(abs)); err == nil {
			return filepath.Join(dir, filepath.Base(abs))
		}
		return abs
	}
	return real(a) == real(b)
}

// reading tells a person at a terminal how far a long walk is, on one line
// of w that done takes away: from a second after start on, five times a
// second at most. A short walk shows none, nor does one with no terminal.
func reading(w io.Writer, start time.Time, terminal bool) (tick func(files int), done func()) {
	last, shown := start.Add(800*time.Millisecond), false
	return func(files int) {
			if now := time.Now(); terminal && now.Sub(last) >= 200*time.Millisecond {
				last, shown = now, true
				fmt.Fprintf(w, "\rreading the source: %d files so far\033[K", files)
			}
		}, func() {
			if shown {
				fmt.Fprint(w, "\r\033[K")
			}
		}
}

// read is what scan read of the project, in a line without its end.
func read(p *scan.Project) string {
	name := p.Org + "/" + p.Repo
	if p.Org == p.Repo { // no owner was found, so the traps use the project's name for it
		name = p.Repo
	}
	s := fmt.Sprintf("%s project %s: %d setting names, %d routes", p.Stack, name, len(p.Env), len(p.Routes))
	if p.HasSpec {
		s += ", an OpenAPI file"
	}
	return s
}

// compare tells how a plan made earlier stands to the source now. Its last
// line is the verdict, one of three, as check's is: conflict, behind or
// current.
func compare(stdout io.Writer, p *scan.Project, file string, added [][]byte) error {
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", file, err)
	}
	if len(plan.Decoys) == 0 {
		return fmt.Errorf("%s has no traps: it is no plan to compare", file)
	}
	d, err := scan.Compare(p, plan, added...)
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, read(p))
	for _, x := range d.Taken {
		fmt.Fprintf(stdout, "taken    %s (%s): %s\n", x.Path, x.ID, x.Why)
	}
	for _, x := range d.Robots {
		fmt.Fprintf(stdout, "robots   %s: %s, and robots.txt would send crawlers away from it\n", x.Path, x.Why)
	}
	for _, s := range d.Settings {
		fmt.Fprintf(stdout, "setting  %s: the app reads it, and no trap file names it\n", s)
	}
	for _, id := range d.Unset {
		fmt.Fprintf(stdout, "unset    %s: a scan would set this trap now, and the plan has none\n", id)
	}
	for _, at := range d.Missing {
		fmt.Fprintf(stdout, "missing  %s: the plan's mappings name it and no trap answers there, so a client gets the app's 404 and sees the listing is made up\n", at)
	}
	for _, s := range d.Unlisted {
		fmt.Fprintf(stdout, "unlisted %s: a scan would name it in robots.txt now, and the plan does not\n", s)
	}
	for _, x := range d.Moved {
		fmt.Fprintf(stdout, "moved    %s (%s): %s\n", x.Path, x.ID, x.Why)
	}
	if len(d.Own) > 0 { // the operator's own, or of an --add file not named here
		fmt.Fprintf(stdout, "note: %d of the plan's traps %s not this profile's (%s): compared with the routes alone. If they are from a file of your own, name it with --add\n",
			len(d.Own), plural(len(d.Own), "is", "are"), strings.Join(d.Own, ", "))
	}
	if p.Partial {
		fmt.Fprintf(stdout, "note: the walk stopped at its file limit, so some routes and settings were not read; give --dir the app's own folder\n")
	}
	if len(p.Unread) > 0 { // a trap may sit on a route in there: check finds it against the app
		fmt.Fprintf(stdout, "note: scan could not open %s, so routes and settings there were not read\n", strings.Join(p.Unread, ", "))
	}
	compared := fmt.Sprintf("%d traps and %d robots.txt %s compared with the source", d.Traps, d.Entries, plural(d.Entries, "entry", "entries"))
	behind := len(d.Settings) + len(d.Unset) + len(d.Missing) + len(d.Unlisted) + len(d.Moved)
	switch n := len(d.Taken) + len(d.Robots); {
	case n > 0:
		fmt.Fprintf(stdout, "conflict: %d of the plan's paths %s where the app answers now. Take %s out of %s, or scan again into a new file with --plan-out, and run check on it before serve reads it\n", n, plural(n, "is", "are"), plural(n, "it", "them"), file)
		return errFindings
	case behind > 0:
		fmt.Fprintf(stdout, "behind: nothing of the plan is in the app's way, and a new scan would hold more (%s). To take it: scan again into a new file with --plan-out, then check\n", compared)
	default:
		fmt.Fprintf(stdout, "current: %s\n", compared)
	}
	return nil
}

// notes are what a person should know of a proposed plan that no check
// against the running app tells.
func notes(p *scan.Project) (out []string) {
	if p.Names != "" {
		out = append(out, fmt.Sprintf("the app answers %s, so the fake backup is in a folder whose name starts with a dot, which users can seldom pick", p.Names))
	}
	if len(p.Shadows) > 0 { // check sees only the names taken by then
		out = append(out, fmt.Sprintf("the app answers %s, so a user who picks the name of a trap (%s) would get the trap's page; reserve %s in the app, or leave the trap out with --add and omit",
			p.Names, strings.Join(p.Shadows, ", "), plural(len(p.Shadows), "it", "them")))
	}
	if p.ShowsEnv {
		out = append(out, "the app's settings expose its own /actuator/env, which names the settings and the profiles it really runs with: a client can compare the fake ones with it. Take env out of management.endpoints.web.exposure.include, and leave the other endpoints you need")
	}
	return out
}

// workTree is the folder holding a .git above file, if any. It asks no git:
// git run in a project can run that project's commands.
func workTree(file string) string {
	abs, err := filepath.Abs(file)
	if err != nil {
		return ""
	}
	for dir := filepath.Dir(abs); ; dir = filepath.Dir(dir) {
		if _, err := os.Lstat(filepath.Join(dir, ".git")); err == nil {
			return dir
		}
		if filepath.Dir(dir) == dir {
			return ""
		}
	}
}
