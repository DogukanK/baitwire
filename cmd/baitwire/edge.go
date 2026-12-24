package main

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// edgeCmd writes the piece of an edge's configuration that sends the
// plan's trap paths, and nothing else, to baitwire: sensor mode, for a
// site that will not put a proxy in front of every request.
func edgeCmd(args []string, stdout io.Writer) error {
	fs := flags("edge")
	planFile := fs.String("plan", "baitwire-plan.json", "the trap plan: its paths are the ones sent to baitwire")
	kind := fs.String("for", "", "what routes the requests: nginx, caddy, worker (a Cloudflare Worker), nextjs (the proxy.ts of a Next.js 16 app), on Kubernetes ingress, httproute or helm (values for the chart), or paths for the bare list")
	to := fs.String("to", "", "where serve listens, as the edge reaches it: host:port for nginx and caddy (127.0.0.1:8080 if left out), an https:// URL for worker and nextjs, baitwire's Service as NAME:PORT for ingress and httproute (baitwire:80 if left out)")
	host := fs.String("host", "", "for ingress and httproute, which need it: the site's name, as the app's own Ingress or route has it, shop.example or *.shop.example")
	class := fs.String("class", "", "for ingress: its ingressClassName, as the app's own Ingress has it")
	tls := fs.String("tls", "", "for ingress: the Secret with the site's certificate, as the app's own Ingress names it under tls")
	gateway := fs.String("gateway", "", "for httproute: the Gateway the site is on, as NAME or NAMESPACE/NAME")
	tap := fs.String("tap", "", "where serve's --tap listens: every request but those for the trap paths is then also copied there, to be searched for fake secrets. For nginx an address and port, as 127.0.0.1:8091; for httproute baitwire's Service and the port it has for the tap, as baitwire:8091, and the piece says what to add to the app's own route")
	edgeSecret := fs.String("edge-secret", "", "for nginx and caddy: the file serve's --edge-secret names. The piece then sends that secret with each request and so holds it: keep the piece as private as the file. A worker and nextjs read it from BAITWIRE_EDGE_SECRET at run time, and are made without this flag")
	clientIP := fs.String("client-ip", "", "for nextjs, which needs it: where the app finds the client's address, which serve then believes. vercel: X-Forwarded-For, for an app deployed on Vercel, which writes it itself. last-xff: the last address in X-Forwarded-For, where a proxy of yours in front of the app adds it. header:NAME: a header your proxy sets anew on every request. none: serve is told no address, which is right for a next start that clients reach directly")
	app := fs.String("app", "", "where the app listens, as host:port (for nginx and caddy): with it a trap path's request goes to the app while serve cannot be reached, so robots.txt stays up and a trap is the app's not-found answer; without it those paths answer 502 meanwhile")
	if err := parse(fs, args); err != nil {
		return err
	}
	raw, err := os.ReadFile(*planFile)
	if err != nil {
		return err
	}
	plan, err := guard.ParsePlan(raw)
	if err != nil {
		return fmt.Errorf("%s: %w", *planFile, err)
	}
	paths := trapPaths(plan)
	if len(paths) == 0 {
		return fmt.Errorf("%s has no trap: there is nothing to route", *planFile)
	}
	if k := *kind; k != "ingress" && k != "httproute" {
		for _, f := range []struct{ name, value, what string }{
			{"--host", *host, "an Ingress or an HTTPRoute, with --for ingress or --for httproute"},
			{"--class", *class, "an Ingress, with --for ingress"},
			{"--tls", *tls, "an Ingress, with --for ingress"},
			{"--gateway", *gateway, "an HTTPRoute, with --for httproute"},
		} {
			if f.value != "" {
				return fmt.Errorf("%s is for %s", f.name, f.what)
			}
		}
	}
	if given(fs, "client-ip") && *kind != "nextjs" {
		return errors.New("--client-ip is for a Next.js app, with --for nextjs: the other edges see the client's address themselves")
	}
	if *tap != "" {
		if why := noTap[*kind]; why != "" {
			return errors.New("--tap is for nginx and httproute: " + why)
		}
	}
	var secret string
	if *edgeSecret != "" {
		if why := noEdgeSecret[*kind]; why != "" {
			return errors.New("--edge-secret is for nginx and caddy: " + why)
		}
		b, err := guard.LoadEdgeSecret(*edgeSecret)
		if err != nil {
			return fmt.Errorf("--edge-secret: %w", err)
		}
		secret = string(b)
	}
	switch *kind {
	case "paths":
		if *to != "" || *app != "" {
			return errors.New("--to and --app name where the paths are sent, and --for paths only lists them")
		}
		for _, p := range paths {
			fmt.Fprintln(stdout, p)
		}
		return nil
	case "ingress", "httproute", "helm":
		if *app != "" {
			return errors.New("--app is for nginx and caddy: an Ingress or a route has one place to send a path, and while baitwire's pods are away the trap paths answer as the controller answers for a Service with no pod")
		}
		for _, p := range paths {
			if folder, ok := folderOf(p); ok {
				p = folder
			}
			if why := notRouted(p); why != "" {
				return fmt.Errorf("the trap path %q %s, and is not written as an exact path, which a controller would read in its own way: take the trap out of the plan, or write its route by hand", p, why)
			}
		}
		if *kind == "helm" {
			if *to != "" {
				return errors.New("--to names baitwire's Service, and the chart knows its own: --for helm writes the paths as values")
			}
			helmEdge(stdout, madeBy(*planFile, *kind, "", ""), paths)
			return nil
		}
		if *to == "" {
			*to = "baitwire:80"
		}
		service, port, ok := strings.Cut(*to, ":")
		n, err := strconv.Atoi(port)
		if !ok || !dnsLabel(service) || err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("--to is baitwire's Service and its port, as baitwire:80, got %q", *to)
		}
		if *host != "" && !hostName(*host) {
			return fmt.Errorf("--host is the site's name, as shop.example or *.shop.example, got %q", *host)
		}
		// Rules with no name are for every site the controller serves, and
		// with Traefik they come before each site's own.
		needsHost := func(object string) error {
			if *host != "" {
				return nil
			}
			return fmt.Errorf("--for %s needs --host, the site's name as the app's own %s has it: rules without one would take these paths from every site on the controller, or lose to a rule that names the site. Where the controller has one site and no name for it, take the name out of what is written", *kind, object)
		}
		made := "baitwire edge --plan " + cmdWord(*planFile) + " --for " + *kind + " --to " + *to
		if *host != "" {
			made += " --host " + cmdWord(*host)
		}
		if *kind == "ingress" {
			if *gateway != "" {
				return errors.New("--gateway is for --for httproute: an Ingress names its controller with --class")
			}
			if *class != "" && !dnsName(*class) {
				return fmt.Errorf("--class is the ingressClassName, as traefik, got %q", *class)
			}
			if *tls != "" && (!dnsName(*tls) || *host == "") {
				return fmt.Errorf("--tls is the Secret with the certificate for --host, as shop-tls with --host shop.example, got %q", *tls)
			}
			if *class != "" {
				made += " --class " + *class
			}
			if *tls != "" {
				made += " --tls " + *tls
			}
			if err := needsHost("Ingress"); err != nil {
				return err
			}
			ingressEdge(stdout, made, service, n, *host, *class, *tls, paths)
			return nil
		}
		if *class != "" || *tls != "" {
			return errors.New("--class and --tls are for --for ingress: a route is on the Gateway that --gateway names, which has the certificate")
		}
		namespace, name, both := strings.Cut(*gateway, "/")
		if !both {
			namespace, name = "", *gateway
		}
		if !dnsName(name) || both && !dnsLabel(namespace) {
			return fmt.Errorf("--gateway is the Gateway the site is on, as web or gateways/web, got %q", *gateway)
		}
		if len(paths) > routeRules*routeMatches {
			return fmt.Errorf("%d trap paths are more than one HTTPRoute holds (%d): write a second route by hand for the rest", len(paths), routeRules*routeMatches)
		}
		if err := needsHost("route"); err != nil {
			return err
		}
		made += " --gateway " + *gateway
		var copies *kubeService
		if *tap != "" {
			name, port, ok := strings.Cut(*tap, ":")
			n, err := strconv.Atoi(port)
			if !ok || !dnsLabel(name) || err != nil || n < 1 || n > 65535 {
				return fmt.Errorf("--tap is baitwire's Service and the port it has for serve's --tap, as baitwire:8091, got %q", *tap)
			}
			if *tap == *to {
				return fmt.Errorf("--tap and --to are both %s: one is for the copies, the other for the trap paths", *to)
			}
			made += " --tap " + *tap
			copies = &kubeService{name, n}
		}
		httpRouteEdge(stdout, made, copies, service, n, *host, namespace, name, paths)
		return nil
	case "nginx", "caddy":
		if *to == "" {
			*to = defaultListen
		}
		if !hostPort(*to) {
			return fmt.Errorf("--to is where serve listens, as host:port, got %q", *to)
		}
		if *app != "" && !hostPort(*app) {
			return fmt.Errorf("--app is where the app listens, as host:port, got %q", *app)
		}
		if *app == *to {
			return fmt.Errorf("--app and --to are both %s: one is the app's address, the other serve's", *to)
		}
		// A path goes into the configuration as it is: one that would end a
		// word there, or start a variable or a pattern, is not written at
		// all. Nor is one with a percent sign: the plan has the path as it is
		// sent, and nginx and Caddy match it decoded.
		for _, p := range paths {
			p = strings.TrimSuffix(reName.ReplaceAllString(p, ""), "/*") // the {name} and the /* are written as a pattern
			if i := special(p); i >= 0 {
				return fmt.Errorf("the trap path %q has a character that a %s configuration does not take as a plain part of a path (%q): take the trap out of the plan, or write its route by hand", p, *kind, p[i])
			}
		}
		if *tap != "" {
			// nginx looks up a name in the address of a copy, which has the
			// request's own path after it, only with a resolver, and without
			// one says so in its error log alone.
			if ap, err := netip.ParseAddrPort(*tap); err != nil || ap.Port() == 0 || ap.Addr().Zone() != "" {
				return fmt.Errorf("--tap is the address where serve's --tap listens, as 127.0.0.1:8091, and no name, which nginx would look up only with a resolver of its own: got %q", *tap)
			}
			if *tap == *to || *tap == *app {
				return fmt.Errorf("--tap is %s, and so is --to or --app: the copies go to a port of their own, the one serve's --tap has", *tap)
			}
		}
		if *kind == "caddy" && *app != "" && secret != "" {
			return errors.New("with --app, Caddy sends a request to serve or to the app from one place and with the same headers, so the app would be sent the secret: leave --app or --edge-secret out")
		}
		made := madeBy(*planFile, *kind, *to, *app)
		if secret != "" {
			made += " --edge-secret " + cmdWord(*edgeSecret)
		}
		if *tap != "" {
			made += " --tap " + *tap
		}
		if *kind == "nginx" {
			nginxEdge(stdout, made, *to, *app, *tap, secret, paths)
		} else {
			caddyEdge(stdout, made, *to, *app, secret, paths)
		}
		return nil
	case "worker", "nextjs":
		if *app != "" {
			return errors.New("--app is for nginx and caddy: a Worker sends what serve does not take to your origin, which it knows, and a Next.js app answers it itself")
		}
		u, err := url.Parse(*to)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" && u.Path != "/" || u.RawQuery != "" || u.User != nil || u.Fragment != "" {
			return fmt.Errorf("--to is where %s reaches serve, as https://HOST, got %q", map[string]string{"worker": "a Cloudflare Worker", "nextjs": "the Next.js app"}[*kind], *to)
		}
		if *kind == "nextjs" {
			if *clientIP == "" {
				return errors.New("--for nextjs needs --client-ip, since serve believes the address it gives: vercel for an app deployed on Vercel, last-xff or header:NAME behind a proxy of your own, or none for a next start that clients reach directly, where the address cannot be known")
			}
			held := map[string]int{}
			for _, d := range plan.Decoys {
				if d.Status >= 502 && d.Status <= 504 {
					return fmt.Errorf("the trap %s answers %d, which an edge takes for a server that is away: take it out of the plan for a Next.js app", d.ID, d.Status)
				}
				if d.Seconds > nextHold {
					return fmt.Errorf("the trap %s is held for %d seconds, and Node's fetch waits no longer than 300: have it held for %d at most", d.ID, d.Seconds, nextHold)
				}
				if d.Seconds > 0 {
					at, _, _ := strings.Cut(d.Path, "?")
					held[at] = max(held[at], d.Seconds)
				}
			}
			from, ok := nextClient(*clientIP)
			if !ok {
				return fmt.Errorf("--client-ip is vercel, last-xff, header:NAME or none, got %q", *clientIP)
			}
			nextEdge(stdout, madeBy(*planFile, *kind, "https://"+u.Host, "")+" --client-ip "+*clientIP, "https://"+u.Host, from, held, paths)
			return nil
		}
		workerEdge(stdout, madeBy(*planFile, *kind, "https://"+u.Host, ""), "https://"+u.Host, paths)
		return nil
	case "":
		return errors.New("--for says what routes the requests: nginx, caddy, worker, nextjs, ingress, httproute, helm, or paths")
	}
	return fmt.Errorf("--for is nginx, caddy, worker, nextjs, ingress, httproute, helm or paths, got %q", *kind)
}

// noTap is why --tap is not taken for an edge.
var noTap = map[string]string{
	"caddy":   "Caddy has no directive that sends a copy of a request to a second place, only plugins do. Put nginx in front for that, or all requests through serve",
	"worker":  "a Worker would send each request of the site a second time, through Cloudflare, and that was not tried",
	"nextjs":  "proxy.ts would have to run for every request of the site, and that was not tried",
	"ingress": "an Ingress has no field for a copy of a request. Where your controller has a way of its own, set it up on the app's own Ingress, to send to the port serve's --tap has: the deploy guide says what the copy must carry",
	"helm":    "the chart gives serve no port for copies yet",
	"paths":   "--for paths only lists the paths. Copy every other request, and none for these",
}

// noEdgeSecret is why --edge-secret is not taken for an edge.
var noEdgeSecret = map[string]string{
	"worker":    "a Worker reads the secret from its binding BAITWIRE_EDGE_SECRET, which wrangler secret put sets, so that no file of the Worker's holds it. Leave the flag out",
	"nextjs":    "proxy.ts reads the secret from the environment variable BAITWIRE_EDGE_SECRET, so that no file of the app's holds it. Leave the flag out",
	"ingress":   "the controller's pods have addresses of their own, for --trusted-proxies",
	"httproute": "the Gateway's pods have addresses of their own, for --trusted-proxies",
	"helm":      "the controller's pods have addresses of their own, for --trusted-proxies",
	"paths":     "--for paths only lists the paths",
}

// special finds in a word the first character that would not stand in an
// nginx or Caddy configuration as a plain part of it: one that ends a
// word there or a line, or starts a variable, a pattern or a comment. -1
// if it has none.
func special(s string) int {
	return strings.IndexFunc(s, func(r rune) bool { return r <= ' ' || r > '~' || strings.ContainsRune("\"'`\\$;{}#*%", r) })
}

// hostPort tells an address that can stand in a configuration as it is.
func hostPort(s string) bool {
	host, port, err := net.SplitHostPort(s)
	return err == nil && host != "" && port != "" && special(s) < 0 && !strings.Contains(s, "/")
}

// madeBy is the command that made a piece, for the comment at its head:
// run again, it makes the same piece. A word that would not stand on a
// comment's line as it is, as a file name with a line break in it, is
// written quoted.
func madeBy(plan, kind, to, app string) string {
	made := "baitwire edge --plan " + cmdWord(plan) + " --for " + kind
	if to != "" {
		made += " --to " + cmdWord(to)
	}
	if app != "" {
		made += " --app " + cmdWord(app)
	}
	return made
}

// cmdWord is a word of a command as it stands on a comment's line: quoted
// where it would not stand there as it is.
func cmdWord(s string) string {
	if special(s) >= 0 {
		return strconv.Quote(s)
	}
	return s
}

// trapPaths are the paths serve answers itself with this plan, in order:
// each trap's, without the query some are for, and robots.txt where the
// plan adds to it. One with a value of the client's in its path is as the
// plan has it, /api/tenants/{tenant}/export, and one that answers a folder
// ends in /*: see guard.Shape and folderOf.
func trapPaths(plan *guard.Plan) []string {
	return pathsOf(plan, func(d guard.Decoy) string { return d.Path })
}

// samplePaths are trapPaths as a client asks for them.
func samplePaths(plan *guard.Plan) []string {
	return pathsOf(plan, func(d guard.Decoy) string { return d.Sample() })
}

// folderOf is the folder that such a value stands in, or that such a trap
// answers, without a slash at its end, for an edge whose rules take a path or a prefix and no pattern.
func folderOf(p string) (folder string, ok bool) {
	if folder, ok := strings.CutSuffix(p, "/*"); ok {
		return folder, true
	}
	before, _, ok := strings.Cut(p, "{")
	return strings.TrimSuffix(before, "/"), ok
}

// prefixed says what follows from a prefix for the folder of such a trap,
// for the head of a piece that has one.
func prefixed(paths []string) (lines []string) {
	for _, p := range paths {
		if strings.HasSuffix(p, "/*") { // the trap answers all of it, and serve lets no path out of it through
			continue
		}
		if folder, ok := folderOf(p); ok {
			lines = append(lines, "",
				"NOTE: "+folder+" is routed whole, as a prefix.",
				"The trap in it has a value of the client's own in its path, and these",
				"rules take no pattern. serve passes every other request below it on to",
				"the app. So whatever rules the site has for that folder, as a login or",
				"an address list, must be repeated here, or they no longer apply to it.",
				"And the controller must resolve /../ in a path, encoded or not, before",
				"it picks a rule: one that does not lets a request for another page of",
				"the app through here.")
		}
	}
	return lines
}

func pathsOf(plan *guard.Plan, path func(guard.Decoy) string) []string {
	var paths []string
	if len(plan.RobotsDisallow) > 0 {
		paths = append(paths, "/robots.txt")
	}
	for _, d := range plan.Decoys {
		p, _, _ := strings.Cut(path(d), "?")
		paths = append(paths, p)
	}
	slices.Sort(paths)
	return slices.Compact(paths)
}

// edgeHead is what each piece starts with, as comments in its own syntax.
func edgeHead(w io.Writer, mark, made string, lines ...string) {
	fmt.Fprintf(w, "%s baitwire, sensor mode: these paths, the plan's traps, go to baitwire, and\n", mark)
	fmt.Fprintf(w, "%s every other request goes where it went before. Made by\n", mark)
	fmt.Fprintf(w, "%s   %s\n", mark, made)
	fmt.Fprintf(w, "%s Make it again when the plan changes: a trap that is not routed here is\n", mark)
	fmt.Fprintf(w, "%s never served.\n", mark)
	for _, l := range lines {
		fmt.Fprintln(w, strings.TrimRight(mark+" "+l, " "))
	}
}

func nginxEdge(w io.Writer, made, to, app, tap, secret string, paths []string) {
	lines := []string{
		"",
		"Include it in the server block. serve runs with",
		"  --sensor --trusted-proxies ADDRESS",
		"where ADDRESS is the one nginx reaches it from, 127.0.0.1 on one machine,",
		"and with the app itself as its --upstream, never this server.",
		"",
		"A location the server has already for one of these paths, as for",
		"robots.txt, is a duplicate to nginx, which then will not load: take",
		"yours out.",
	}
	if secret != "" {
		lines = append(lines, holdsSecret...)
	}
	if slices.ContainsFunc(paths, func(p string) bool { _, ok := guard.Shape(p); return ok }) {
		lines = append(lines, "",
			"Include it before every location of the server's that has a pattern",
			"(~ or ~*): one of these has one too, and of several that match nginx",
			"takes the first. It matches the trap alone, so the locations the site has",
			"for other paths of that folder, with their access rules, stay in force. A",
			"location of the site's with ^~ for that folder or one above it comes",
			"before all patterns, and the trap would not be served.")
	}
	if app == "" {
		lines = append(lines, "", "While serve cannot be reached these paths answer 502, robots.txt among", "them: --app HOST:PORT sends them to the app meanwhile.")
	} else {
		lines = append(lines, "", "While serve cannot be reached these paths go to the app at "+app+":", "its own robots.txt, and its not-found answer where a trap was.")
	}
	if tap != "" {
		lines = append(lines, "",
			"Every other request is copied to serve's --tap at "+tap+", body and",
			"all, passwords and cookies among it: keep that way private. nginx reads",
			"a request's body whole before it goes on to the app, and a client's next",
			"request on a connection waits until the copy of the one before it is",
			"answered. A location of the site's with a mirror of its own does not",
			"take this one: write the line \"mirror "+tapLocation+";\" there too. No",
			"copy is made of a request that nginx answers itself with return, or",
			"refuses by its own rules.",
			"",
			"WARNING: a rewrite of the server block's, outside any location, runs on",
			"the copy too, whose path is "+tapLocation+", with no slash before it. One",
			"that takes every path, as",
			"    if (!-e $request_filename) { rewrite ^(.*)$ /index.php?q=$1 last; }",
			"sends the copy to the app as a second request, body and all. Have it",
			"take only a path with a slash: ^(/.*)$ in place of ^(.*)$, and ^/ in",
			"place of ^ or a lone dot.")
	}
	edgeHead(w, "#", made, lines...)
	if tap != "" {
		// The location has no slash at its start, so no client can ask for
		// it: internal alone would answer nginx's 404 where the app has its
		// own. nginx makes a copy each time it takes a request to another
		// location, as / to /index.html or to an error page; the variable is
		// the request's, and lets the first through.
		fmt.Fprintf(w, "mirror %s;\n", tapLocation)
		fmt.Fprintln(w, "mirror_request_body on;")
		fmt.Fprintf(w, "location = %s {\n", tapLocation)
		fmt.Fprintln(w, "    internal;")
		fmt.Fprintln(w, "    # One copy of a request, also where nginx takes it to a second location.")
		fmt.Fprintln(w, "    uninitialized_variable_warn off;")
		fmt.Fprintln(w, "    if ($baitwire_copied) { return 204; }")
		fmt.Fprintln(w, "    set $baitwire_copied 1;")
		fmt.Fprintf(w, "    proxy_pass http://%s$request_uri;\n", tap)
		fmt.Fprintln(w, "    proxy_http_version 1.1;")
		fmt.Fprintln(w, "    proxy_set_header Host $host;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-For $remote_addr;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-Host $host;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-Proto $scheme;")
		fmt.Fprintln(w, "    # A tap that is away or slow holds a client up no longer than this.")
		fmt.Fprintln(w, "    proxy_connect_timeout 250ms;")
		fmt.Fprintln(w, "    proxy_send_timeout 1s;")
		fmt.Fprintln(w, "    proxy_read_timeout 1s;")
		fmt.Fprintln(w, "    # Whatever the server block has for these stays out of it: a cache would")
		fmt.Fprintln(w, "    # keep the tap's empty answer for the page, and an error page is a request.")
		fmt.Fprintln(w, "    proxy_cache off;")
		fmt.Fprintln(w, "    proxy_intercept_errors off;")
		fmt.Fprintln(w, "    error_page 500 502 503 504 = @baitwire_tap_gone;")
		fmt.Fprintln(w, "}")
		fmt.Fprintln(w, "location @baitwire_tap_gone {")
		fmt.Fprintln(w, "    return 204;")
		fmt.Fprintln(w, "}")
	}
	// nginx answers the path without the slash at the end of an exact
	// location that is proxied with a redirect of its own, where the app
	// would say it has no such thing: that path goes to serve too, which
	// passes on to the app what is no trap.
	routed := slices.Clone(paths)
	for _, p := range paths {
		if bare := strings.TrimSuffix(p, "/"); bare != p && bare != "" && !slices.Contains(routed, bare) {
			routed = append(routed, bare)
		}
	}
	slices.Sort(routed)
	for _, p := range routed {
		match := "= " + p
		if shape, ok := guard.Shape(p); ok { // of the path decoded, and with its dots resolved
			match = "~ ^" + shape + "$"
		}
		fmt.Fprintf(w, "location %s {\n", match)
		if tap != "" {
			fmt.Fprintln(w, "    mirror off;")
		}
		fmt.Fprintf(w, "    proxy_pass http://%s;\n", to)
		fmt.Fprintln(w, "    proxy_http_version 1.1;")
		fmt.Fprintln(w, "    proxy_set_header Host $host;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-For $remote_addr;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-Host $host;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-Proto $scheme;")
		if secret != "" { // hex or base64, so a plain word: see guard.LoadEdgeSecret
			fmt.Fprintf(w, "    proxy_set_header %s \"%s\";\n", proxy.EdgeHeader, secret)
		}
		fmt.Fprintln(w, "    proxy_buffering off;")
		fmt.Fprintln(w, "    proxy_cache off;") // a trap's answer is made for one client
		if app != "" {
			fmt.Fprintln(w, "    proxy_connect_timeout 250ms;")
			fmt.Fprintln(w, "    error_page 502 504 = @baitwire_away;")
		}
		fmt.Fprintln(w, "}")
	}
	if app != "" {
		// nginx makes the 502 or 504 itself, and serve's own answer with
		// that status is passed to the client. It makes one as well where
		// it reached serve and serve ended the connection, or took longer
		// than proxy_read_timeout, as a held trap may: that request is
		// not the app's, so it keeps nginx's answer. Only where no
		// connection was made, and $upstream_connect_time is "-", does
		// the request go to the app.
		fmt.Fprintln(w, "location @baitwire_away {")
		if tap != "" {
			fmt.Fprintln(w, "    mirror off;")
		}
		fmt.Fprintln(w, "    # To the app only where no connection to baitwire was made.")
		fmt.Fprintln(w, `    set $baitwire_reached "$upstream_connect_time $upstream_status";`)
		fmt.Fprintln(w, `    if ($baitwire_reached ~ "^[0-9.]+ 502$") { return 502; }`)
		fmt.Fprintln(w, `    if ($baitwire_reached ~ "^[0-9.]+ 504$") { return 504; }`)
		fmt.Fprintf(w, "    proxy_pass http://%s;\n", app)
		fmt.Fprintln(w, "    proxy_set_header Host $host;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-For $remote_addr;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-Host $host;")
		fmt.Fprintln(w, "    proxy_set_header X-Forwarded-Proto $scheme;")
		fmt.Fprintln(w, "}")
	}
}

// tapLocation is the name of the location that sends the copies. The
// server's own rewrite rules see it as a path: the dot has it pass for a
// file with those that add a slash to every other path.
const tapLocation = "baitwire.tap"

// holdsSecret is said at the head of a piece that has the edge's secret.
var holdsSecret = []string{
	"",
	"THIS FILE HOLDS A SECRET, the one serve reads with --edge-secret: whoever",
	"has it can tell serve that a request came from any address. Keep it mode",
	"0600 and owned by who loads the configuration, as root, and out of version",
	"control. With it serve needs no --trusted-proxies for this edge.",
}

func caddyEdge(w io.Writer, made, to, app, secret string, paths []string) {
	lines := []string{
		"",
		"Import it in the site block, before any handle block of your own: of",
		"several that match, Caddy runs the first. serve runs with",
		"  --sensor --trusted-proxies ADDRESS",
		"where ADDRESS is the one Caddy reaches it from, 127.0.0.1 on one machine,",
		"and with the app itself as its --upstream, never this site.",
		"",
		"The paths are matched as the client sent them, so a try_files or a",
		"rewrite of the site's does not take a trap's request elsewhere first.",
	}
	if secret != "" {
		lines = append(lines, holdsSecret...)
	}
	if app == "" {
		lines = append(lines, "", "While serve cannot be reached these paths answer 502, robots.txt among", "them: --app HOST:PORT sends them to the app meanwhile.")
	} else {
		lines = append(lines, "", "While serve cannot be reached these paths go to the app at "+app+":", "its own robots.txt, and its not-found answer where a trap was. Caddy", "asks serve again five seconds after it found it away.")
	}
	edgeHead(w, "#", made, lines...)
	// The request as the client sent it, before any rewrite of the site's,
	// and to the letter: another spelling of a trap's path, as /%2eenv, is
	// the site's to answer, as it is behind nginx.
	alts := make([]string, len(paths))
	for i, p := range paths {
		alts[i] = regexp.QuoteMeta(p) // a path has no quote or backtick: edge refused those
		if shape, ok := guard.Shape(p); ok {
			alts[i] = shape
		}
	}
	fmt.Fprintln(w, "@baitwire expression `{http.request.orig_uri}.matches(r\"^(?:"+strings.Join(alts, "|")+")(?:[?].*)?$\")`")
	fmt.Fprintln(w, "handle @baitwire {")
	fmt.Fprintln(w, "\trewrite * {http.request.orig_uri}")
	if app == "" {
		if secret != "" {
			fmt.Fprintf(w, "\treverse_proxy %s {\n\t\theader_up %s \"%s\"\n\t}\n", to, proxy.EdgeHeader, secret)
		} else {
			fmt.Fprintf(w, "\treverse_proxy %s\n", to)
		}
		fmt.Fprintln(w, "}")
		return
	}
	// The app stands behind serve as a second upstream, taken only while
	// the first is down: a connection that could not be made marks serve
	// down for fail_duration, and the request is tried again, at the app.
	fmt.Fprintf(w, "\treverse_proxy %s %s {\n", to, app)
	fmt.Fprintln(w, "\t\tlb_policy first")
	fmt.Fprintln(w, "\t\tlb_try_duration 1s")
	fmt.Fprintln(w, "\t\tlb_try_interval 50ms")
	fmt.Fprintln(w, "\t\tfail_duration 5s")
	fmt.Fprintln(w, "\t\ttransport http {")
	fmt.Fprintln(w, "\t\t\tdial_timeout 250ms")
	fmt.Fprintln(w, "\t\t}")
	fmt.Fprintln(w, "\t}")
	fmt.Fprintln(w, "}")
}

// circleHeader names the header a sensor puts on what it passes on to its
// upstream, with a value of its own that no one else knows.
const circleHeader = "X-Loop-Check"

// A circle finds an upstream that is the edge itself. A sensor marks every
// request it passes on to its upstream; the app answers it, and an edge
// that routes the path sends it back to serve, which knows its own mark.
// Left alone, a request for robots.txt, which serve asks its upstream for,
// would go round between the two until one of them ran out of connections.
//
// At start serve asks its upstream for each trap path so marked, and does
// not start if one comes back. A request that comes back later, as from an
// edge that routes by the Host a client names, or one changed since, is
// answered 508 and logged.
type circle struct {
	keys [][]byte
	edge bool         // the edge has a secret, and so is known
	base string       // the path of the upstream's URL, without a slash at its end
	seen atomic.Bool  // a request came back
	cuts atomic.Int64 // when a loop was last logged as cut, in seconds
	mu   sync.Mutex
	away map[string]passed // by its nonce, each request that is with the app now
	live atomic.Bool       // serve has started: one that comes back now is logged
	said atomic.Int64      // when one was last logged, in seconds
}

// passed is a request that serve passed on: the mark it got, whole, and the
// address of the client it was passed on for.
type passed struct{ marks, client string }

// The mark is the time, a nonce of the request's own, and an HMAC of both with
// the method, the path and the query. An app that shows a client the headers it
// got gives away that very request, for a minute, and a nonce that counts while
// the request lasts: see cut. With edge secrets the HMAC is under them: an edge
// that is part of the app itself, as a Next.js proxy.ts, can then tell serve's
// own requests and leave them to the app.
func newCircle(upstream *url.URL, secrets ...[]byte) *circle {
	edge := len(secrets) > 0
	if !edge {
		b := make([]byte, 32)
		rand.Read(b)
		secrets = [][]byte{b}
	}
	return &circle{keys: secrets, edge: edge, away: map[string]passed{}, base: strings.TrimSuffix(upstream.EscapedPath(), "/")}
}

// markLasts is how many seconds a mark counts, before and after its time: the
// clocks of serve and of the app may differ by that much.
const markLasts = 60

// mark is what a request passed on at now carries: one mark for each secret,
// since an edge may still have the old one.
func (c *circle) mark(method, path, query string, now time.Time) string {
	return c.markWith(newNonce(), method, path, query, now)
}

func (c *circle) markWith(nonce, method, path, query string, now time.Time) string {
	marks := make([]string, len(c.keys))
	for i, key := range c.keys {
		marks[i] = markOf(key, strconv.FormatInt(now.Unix(), 10), nonce, method, path, query)
	}
	return strings.Join(marks, ",")
}

func newNonce() string {
	b := make([]byte, 16)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func markOf(key []byte, at, nonce, method, path, query string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(at + "|" + nonce + "|" + method + "|" + resolved(path) + "?" + plainQuery(query)))
	return at + "." + nonce + "." + hex.EncodeToString(m.Sum(nil))
}

const oneMark = `[0-9]{10}\.[0-9a-f]{32}\.[0-9a-f]{64}`

var reMarks = regexp.MustCompile("^" + oneMark + "(?:," + oneMark + ")?$")

// lately are the marks in a header's value, if it is one of serve's, whose
// time is not over.
func lately(marks string, now time.Time) (out []string) {
	if !reMarks.MatchString(marks) {
		return nil
	}
	for mark := range strings.SplitSeq(marks, ",") {
		at, _, _ := strings.Cut(mark, ".")
		if sec, _ := strconv.ParseInt(at, 10, 64); sec >= now.Unix()-markLasts && sec <= now.Unix()+markLasts {
			out = append(out, mark)
		}
	}
	return out
}

// own says whether marks are of a request like this one that serve passed on
// lately. The edge may have taken the upstream's own path off it.
func (c *circle) own(marks, method, path, query string, now time.Time) bool {
	for _, mark := range lately(marks, now) {
		at, rest, _ := strings.Cut(mark, ".")
		nonce, _, _ := strings.Cut(rest, ".")
		for _, key := range c.keys {
			for _, p := range []string{path, c.base + path} {
				if hmac.Equal([]byte(mark), []byte(markOf(key, at, nonce, method, p, query))) {
					return true
				}
			}
		}
	}
	return false
}

// back finds the request that serve passed on and that is still with the app,
// by the mark on one that came through the edge. The mark must be the very one
// serve made for it, HMAC and all: it is compared with what was sent, since the
// request may be changed. One named by the same client is that client's replay
// of what the app showed it, and not a loop: a loop is named by the app's
// address or serve's. A loop is taken note of once.
func (c *circle) back(r *http.Request) (loop, replay bool) {
	marks := r.Header.Get(circleHeader)
	if !reMarks.MatchString(marks) {
		return false, false
	}
	nonce := marks[11:43]
	c.mu.Lock()
	defer c.mu.Unlock()
	p, ok := c.away[nonce]
	if !ok || !hmac.Equal([]byte(marks), []byte(p.marks)) {
		return false, false
	}
	if clientOf(r) == p.client {
		return false, true
	}
	delete(c.away, nonce)
	return true, false
}

// clientOf is the address of a request's client, under proxy.RealIP.
func clientOf(r *http.Request) string {
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		return ap.Addr().Unmap().String()
	}
	return r.RemoteAddr
}

// cut ends a loop through an edge that has the secret, whatever changed the
// request on its way: Next.js rewrites paths and queries by rules of its own,
// and one that it made another of is no client's. It gets unknown, the app's
// not-found answer, with no alert, and its line in the access log says so.
//
// A replay is served as any request, and its alerts say what it is. But out
// does not pass it on: with an edge that names a loop by the client's own
// address, as --client-ip last-xff with nothing between serve and the app, it
// may be a loop after all, and ends there.
func (c *circle) cut(next, unknown http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		loop, replay := false, false
		if c.edge && proxy.FromTrusted(r) {
			loop, replay = c.back(r)
		}
		if replay {
			r = guard.Replay(r)
		}
		if !loop {
			next.ServeHTTP(w, r)
			return
		}
		if at := time.Now().Unix(); at-c.cuts.Swap(at) >= 60 {
			log.Printf("cut a loop: a request serve passed on to the app came back through the edge as %s %.200q. It was answered as not found, and so is each that comes back", r.Method, r.URL.Path)
		}
		proxy.MarkLoop(r)
		unknown.ServeHTTP(w, r)
	})
}

// resolved is a path as JavaScript's URL reads it, and so proxy.ts: with its
// parts of dots gone, encoded or not, and a backslash a slash.
func resolved(path string) string {
	parts := strings.Split(strings.ReplaceAll(path, `\`, "/"), "/")
	var out []string
	for i, part := range parts {
		switch strings.ReplaceAll(strings.ToLower(part), "%2e", ".") {
		case "..":
			if len(out) > 1 { // the first is the empty one before the slash
				out = out[:len(out)-1]
			}
		case ".":
		default:
			out = append(out, part)
			continue
		}
		if i == len(parts)-1 {
			out = append(out, "")
		}
	}
	return strings.Join(out, "/")
}

var reReplaced = regexp.MustCompile(`(?:%EF%BF%BD)+`)

// plainQuery is a query as JavaScript's URLSearchParams writes it, which is
// how Next.js passes one on: ?a as a=, and each character spelled one way.
// Next.js takes _rsc off, its own. Bytes that are no UTF-8 become one
// replacement character: the two count them differently.
func plainQuery(query string) string {
	var out []string
	word := func(s string) string {
		var b []byte
		for i := 0; i < len(s); i++ {
			if s[i] == '%' && i+2 < len(s) {
				if v, err := hex.DecodeString(s[i+1 : i+3]); err == nil {
					b, i = append(b, v...), i+2
					continue
				}
			}
			if s[i] == '+' {
				b = append(b, ' ')
				continue
			}
			b = append(b, s[i])
		}
		s = url.QueryEscape(strings.ToValidUTF8(string(b), "\uFFFD"))
		return strings.NewReplacer("%2A", "*", "~", "%7E").Replace(s)
	}
	for pair := range strings.SplitSeq(query, "&") {
		name, value, _ := strings.Cut(pair, "=")
		if name = word(name); pair != "" && name != "_rsc" {
			out = append(out, name+"="+word(value))
		}
	}
	return reReplaced.ReplaceAllString(strings.Join(out, "&"), "%EF%BF%BD")
}

// sentPath is the path of a request as it was sent, as proxy.Forward sends it on.
func sentPath(r *http.Request) string {
	if sent, _, _ := strings.Cut(r.RequestURI, "?"); strings.HasPrefix(sent, "/") {
		return sent
	}
	return r.URL.EscapedPath()
}

// out marks what serve passes on to its upstream. Where the edge has a secret,
// that is only what came through it: an app that is its own edge reads some
// paths in ways serve does not, as /.env.rsc for /.env, and would send such a
// request back under another client's address. Whoever comes past the edge gets
// unknown, the app's not-found answer as serve learned it.
func (c *circle) out(next, unknown http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c.edge && (!proxy.FromTrusted(r) || guard.Replayed(r)) {
			unknown.ServeHTTP(w, r)
			return
		}
		r = r.Clone(r.Context()) // the mark is for the upstream: the request serve logs and searches has none
		nonce := newNonce()
		marks := c.markWith(nonce, r.Method, c.base+sentPath(r), r.URL.RawQuery, time.Now())
		c.mu.Lock()
		c.away[nonce] = passed{marks, clientOf(r)}
		c.mu.Unlock()
		defer func() { // also where the proxy gives the answer up, which it does by panicking
			c.mu.Lock()
			delete(c.away, nonce)
			c.mu.Unlock()
		}()
		r.Header.Set(circleHeader, marks)
		r = proxy.Withhold(r, nonce)
		next.ServeHTTP(w, r)
	})
}

// wrap answers a marked request itself: it is no client's. Where the edge has a
// secret it does so only while serve asks its upstream at start, and then cut does.
func (c *circle) wrap(next http.Handler, upstream *url.URL) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if marks := r.Header.Get(circleHeader); marks == "" || c.edge && c.live.Load() || !c.own(marks, r.Method, sentPath(r), r.URL.RawQuery, time.Now()) {
			next.ServeHTTP(w, r)
			return
		}
		c.seen.Store(true)
		if now := time.Now().Unix(); c.live.Load() && now-c.said.Swap(now) >= 60 {
			log.Printf("a request serve passed on to its upstream %s came back (%s %s): the upstream is the edge that routes the trap paths here, or sends this path here. It was answered 508, and so is each that comes back; name the app itself with --upstream", upstream, r.Method, r.URL.Path)
		}
		http.Error(w, "508 Loop Detected", http.StatusLoopDetected)
	})
}

// ask sends a marked request for each path, to where proxy.Forward would
// send a client's, and tells whether one came back; if the upstream gave no
// answer at all, the error of the first that failed.
func (c *circle) ask(cl *http.Client, upstream *url.URL, paths []string) (back bool, err error) {
	for _, p := range paths {
		req, e := http.NewRequest(http.MethodGet, strings.TrimSuffix(upstream.String(), "/")+p, nil)
		if e != nil {
			continue
		}
		req.Header.Set(circleHeader, c.mark(req.Method, req.URL.EscapedPath(), req.URL.RawQuery, time.Now()))
		resp, e := cl.Do(req)
		if e != nil {
			if err == nil {
				err = e
			}
			continue
		}
		io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if c.seen.Load() {
			return true, nil
		}
	}
	return c.seen.Load(), err
}

// exactAndShapes tells the paths a script compares as they are from those it
// matches with a pattern, which it returns whole.
func exactAndShapes(paths []string) (exact, shapes []string) {
	for _, p := range paths {
		if shape, ok := guard.Shape(p); ok {
			shapes = append(shapes, "^"+shape+"$")
		} else {
			exact = append(exact, p)
		}
	}
	return exact, shapes
}

func workerEdge(w io.Writer, made, to string, paths []string) {
	edgeHead(w, "//", made,
		"",
		"Deploy it on the route of your site, as shop.example/*, and give it the",
		"secret serve has, which is not in this file:",
		"  wrangler secret put BAITWIRE_EDGE_SECRET < baitwire-edge-secret",
		"serve is reached at the address below, over HTTPS, and runs with",
		"  --sensor --edge-secret baitwire-edge-secret",
		"with your origin as its --upstream, and without --trusted-proxies: an",
		"address there, as a tunnel's 127.0.0.1, is believed without the secret,",
		"and other customers' Workers come from it too.",
		"",
		"Tried in workerd on one machine, and not on Cloudflare: the deploy guide",
		"says what to check there before you rely on it.")
	exact, shapes := exactAndShapes(paths)
	list, _ := json.MarshalIndent(exact, "", "  ")
	fmt.Fprintf(w, "const BAITWIRE = %q;\n", to)
	fmt.Fprintf(w, "const TRAPS = new Set(%s);\n", list)
	routes := "TRAPS.has(url.pathname)"
	if shapes != nil {
		patterns, _ := json.Marshal(shapes)
		fmt.Fprintln(w, "// And a trap with a value of the client's own in its path, or one that answers a")
		fmt.Fprintln(w, "// folder: those paths alone, and nothing with an encoded character in it.")
		fmt.Fprintf(w, "const SHAPES = %s.map((shape) => new RegExp(shape));\n", patterns)
		routes = "(" + routes + " || SHAPES.some((shape) => shape.test(url.pathname)))"
	}
	fmt.Fprintln(w, "// What Cloudflare answers when it found no baitwire to connect to. Not 504 or")
	fmt.Fprintln(w, "// 524: those say baitwire was reached and took long, as a held trap may.")
	fmt.Fprintln(w, "const NOT_REACHED = new Set([521, 522, 523, 530]);")
	fmt.Fprintln(w, "// What it, or a tunnel, may answer then too, and so may your origin through")
	fmt.Fprintln(w, "// baitwire: only a read is asked again.")
	fmt.Fprintln(w, "const MAYBE = new Set([502, 520]);")
	fmt.Fprintln(w)
	fmt.Fprint(w, `export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (!`+routes+`) {
      return fetch(request); // to your origin, as before
    }
    // The same request, to baitwire: its method, headers and body.
    const trap = new Request(BAITWIRE + url.pathname + url.search, request.clone());
    trap.headers.set("X-Forwarded-For", request.headers.get("CF-Connecting-IP") ?? "");
    trap.headers.set("X-Forwarded-Host", url.host);
    trap.headers.set("X-Forwarded-Proto", url.protocol.replace(":", ""));
    trap.headers.delete("X-Baitwire-Edge");
    if (env?.BAITWIRE_EDGE_SECRET) {
      trap.headers.set("X-Baitwire-Edge", env.BAITWIRE_EDGE_SECRET.trim());
    }
    let answer = null;
    try {
      answer = await fetch(trap, { redirect: "manual" });
    } catch {
      // baitwire could not be reached
    }
    // While baitwire is away the path is your origin's: its own robots.txt, and
    // its not-found answer where a trap was. But no request that changes
    // something is sent twice.
    const read = request.method === "GET" || request.method === "HEAD";
    if (answer !== null && NOT_REACHED.has(answer.status) || read && (answer === null || MAYBE.has(answer.status))) {
      return fetch(request);
    }
    if (answer === null) {
      return new Response(null, { status: 502 });
    }
    return answer;
  },
};
`)
}

// rePathSyntax is what path-to-regexp, which reads a matcher of Next.js,
// takes for more than a plain character of a path.
var rePathSyntax = regexp.MustCompile(`[{}()\[\]:*+?\\]`)

// nextMatchers are the paths as config.matcher of a Next.js proxy has them:
// see https://nextjs.org/docs/app/api-reference/file-conventions/proxy.
func nextMatchers(paths []string) []string {
	out := make([]string, len(paths))
	plain := func(s string) string { return rePathSyntax.ReplaceAllString(s, `\$0`) }
	for i, p := range paths {
		out[i] = plain(p)
		if shape, ok := guard.Shape(p); ok { // its pattern goes in a group, between the plain parts
			before, after := strings.TrimSuffix(p, "/*"), ""
			if before == p {
				before, after, _ = strings.Cut(p, "{")
				_, after, _ = strings.Cut(after, "}")
			}
			group := strings.TrimSuffix(strings.TrimPrefix(shape, regexp.QuoteMeta(before)), regexp.QuoteMeta(after))
			out[i] = plain(before) + "(" + group + ")" + plain(after)
		}
	}
	return out
}

// slashed are the paths that end in a slash, which a Next.js app redirects
// before its proxy runs.
func slashed(paths []string) (out []string) {
	for _, p := range paths {
		if bare := strings.TrimSuffix(p, "/"); bare != p && bare != "" {
			out = append(out, bare)
		}
	}
	return out
}

var reHeaderName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]*$`)

// nextClient is the expression by which proxy.ts finds the client's address,
// for a --client-ip. The secret vouches for what it gives, so it is never the
// header as it came, which a client may have begun: one that is a list where
// one address belongs is dropped by oneAddress.
func nextClient(from string) (expression string, ok bool) {
	const xff = `request.headers.get("x-forwarded-for")`
	switch from {
	case "vercel":
		// vercel env pull writes both to .env.local, which next start reads
		// too: development is what it writes unless told otherwise.
		return `process.env.VERCEL === "1" && (process.env.VERCEL_ENV || "development") !== "development" ? ` + xff + " : null", true
	case "last-xff":
		return xff + `?.split(",").at(-1)`, true
	case "none":
		return "null", true
	}
	name, ok := strings.CutPrefix(from, "header:")
	if !ok || !reHeaderName.MatchString(name) || strings.EqualFold(name, "X-Forwarded-For") { // last-xff is for that one
		return "", false
	}
	return fmt.Sprintf("request.headers.get(%q)", strings.ToLower(name)), true
}

func nextEdge(w io.Writer, made, to, client string, held map[string]int, paths []string) {
	lines := []string{
		"",
		"Next.js 16: save it as proxy.ts beside the folder app or pages, in src",
		"where that is. Set the environment variable BAITWIRE_EDGE_SECRET to the",
		"secret serve has, which is not in this file: without it every request",
		"is the app's. serve is reached at the address below and runs with",
		"  --sensor --edge-secret baitwire-edge-secret",
		"and with the app itself as its --upstream. Only this app is meant to reach",
		"serve: let no one else, where you can.",
		"",
		"THE CLIENT'S ADDRESS is what clientAddress() below finds, by --client-ip,",
		"and serve believes it. Choose what whoever is in front of the app writes",
		"itself: vercel for an app deployed on Vercel and nowhere else, last-xff or",
		"header:NAME behind a proxy of your own. A next start that clients reach",
		"directly cannot know the address, since all it has is what the client",
		"wrote: choose none there, and alerts name the app's own address.",
		"",
		"The app has a proxy.ts or a middleware.ts already? Next.js takes one:",
		"copy all but proxy and config into it, begin its function with",
		"  const trap = await baitwire(request);",
		"  if (trap) return trap;",
		"and add the paths of the matcher below to its own, if it has one.",
	}
	if dirs := slashed(paths); dirs != nil {
		for i, d := range dirs {
			dirs[i] = regexp.QuoteMeta(strings.TrimPrefix(d, "/"))
		}
		// The path goes into the redirect's Location: one that began with two
		// slashes, or with a backslash, would be another site's address there.
		// So no part of it is empty, holds a backslash or begins with either encoded.
		const part = `(?!%2[fF]|%5[cC])[^/\\]+`
		source, _ := json.Marshal("/:path((?!(?:" + strings.Join(dirs, "|") + ")/$)" + part + "(?:/" + part + ")*)/")
		lines = append(lines, "",
			"NOTE: a trap here ends in a slash, and Next.js takes the slash off with a",
			"redirect before this runs: a client would go round between the two. Put",
			"this in next.config, which redirects every other path as before:",
			"  skipTrailingSlashRedirect: true,",
			"  async redirects() {",
			"    return [{ source: "+string(source)+", destination: \"/:path\", permanent: true }];",
			"  },")
	}
	edgeHead(w, "//", made, lines...)
	exact, shapes := exactAndShapes(paths)
	js := func(v any) string {
		var b strings.Builder
		enc := json.NewEncoder(&b)
		enc.SetEscapeHTML(false)
		enc.SetIndent("", "  ")
		enc.Encode(v)
		return strings.TrimSpace(b.String())
	}
	fmt.Fprint(w, "import { NextResponse } from \"next/server\";\nimport type { NextRequest } from \"next/server\";\n\n")
	fmt.Fprintf(w, "const BAITWIRE = %q;\n", to)
	fmt.Fprintf(w, "const TRAPS = new Set<string>(%s);\n", js(append([]string{}, exact...))) // [], where there is none
	routed := "TRAPS.has(path)"
	if shapes != nil {
		fmt.Fprintln(w, "// And a trap with a value of the client's own in its path, or one that answers a folder.")
		fmt.Fprintf(w, "const SHAPES = %s.map((shape) => new RegExp(shape));\n", js(shapes))
		routed = "(" + routed + " || SHAPES.some((shape) => shape.test(path)))"
	}
	wait, query, hold, late := "NO_ANSWER", "search", "", ""
	if len(held) > 0 {
		fmt.Fprintln(w, "// Traps that are held before they answer: the seconds, where the request asks for none.")
		fmt.Fprintf(w, "const HELD = new Map<string, number>(Object.entries(%s));\n", js(held))
		fmt.Fprintf(w, "const LONGEST = %d;\n", nextHold)
		wait, query, hold = "NO_ANSWER + hold", "query", "  const { hold, query } = held(path, search);\n"
		late = "    if (hold > 0 && late.signal.aborted) {\n      return new Response(null, { status: 504 }); // serve has it: the app's answer would show that this path is a trap\n    }\n"
	}
	fmt.Fprint(w, strings.NewReplacer("ROUTED", routed, "CLIENT", client, "WAIT", wait, "QUERY", query, "HOLD", hold, "LATE", late).Replace(nextBody))
	if len(held) > 0 {
		fmt.Fprint(w, nextHeld)
	}
	list := strings.ReplaceAll(js(nextMatchers(paths)), "\n", "\n  ")
	fmt.Fprintf(w, "// Next.js reads this when it builds, so it must stay as plain text. It also\n// matches a trap's path with .json after it, which baitwire() leaves to the app.\nexport const config = {\n  matcher: %s,\n};\n", list)
}

// nextHold is how long a trap may be held behind a proxy.ts, in seconds, so
// that its answer comes before Node's fetch gives up, after 300.
const nextHold = 285

// nextHeld is how much longer proxy.ts waits for a trap that is held. It
// reads the query as Guard.serve does, with strconv.ParseInt.
var nextHeld = `// How long serve holds this one, in milliseconds, and the query to ask it with.
// serve takes a whole number above 0 that fits in 64 bits, from the first
// seconds of the query, and else holds it as planned.
function held(path: string, search: string): { hold: number; query: string } {
  const planned = HELD.get(path);
  if (planned === undefined) {
    return { hold: 0, query: search };
  }
  const params = new URLSearchParams(search);
  const text = params.get("seconds") ?? "";
  const asked = /^[+-]?[0-9]+$/.test(text) ? BigInt(text.replace("+", "")) : BigInt(0);
  if (asked <= BigInt(0) || asked > BigInt("9223372036854775807")) {
    return { hold: planned * 1000, query: search };
  }
  if (asked <= BigInt(LONGEST)) {
    return { hold: Number(asked) * 1000, query: search };
  }
  params.set("seconds", String(LONGEST)); // fetch would give up before serve answers
  return { hold: LONGEST * 1000, query: "?" + params };
}

`

// nextBody is the rest of proxy.ts, with ROUTED for the test of a path,
// CLIENT for nextClient, WAIT for how long an answer may take to begin, HOLD
// for what works that out, QUERY for the query sent on and LATE for what a
// held trap answers when that time is over.
var nextBody = `// Of one connection, or set anew by fetch, which refuses some of them.
const NOT_SENT = new Set([
  "connection", "content-length", "expect", "host", "keep-alive", "proxy-connection",
  "te", "trailer", "transfer-encoding", "upgrade",
]);
// How long baitwire may take to begin its answer, in milliseconds.
const NO_ANSWER = 10_000;
// What fetch says where no connection was made, so that nothing was sent.
const NOT_REACHED = new Set(["ECONNREFUSED", "ENOTFOUND", "EAI_AGAIN", "EHOSTUNREACH", "ENETUNREACH", "UND_ERR_CONNECT_TIMEOUT"]);

export async function proxy(request: NextRequest) {
  return (await baitwire(request)) ?? NextResponse.next();
}

// baitwire's answer to a request for a trap, or null: the app's to answer.
async function baitwire(request: NextRequest): Promise<Response | null> {
  const { basePath, pathname } = request.nextUrl;
  const path = basePath + pathname;
  const search = settled(request.nextUrl.search);
  const secret = process.env.BAITWIRE_EDGE_SECRET?.trim();
  if (!secret || !ROUTED) {
    return null;
  }
  if (await asksTheApp(request, path, search, secret)) {
    return null;
  }
  // The same request, to baitwire, but for who sent it: the client may have
  // written the headers for that itself.
  const headers = new Headers(request.headers);
  for (const name of [...headers.keys()]) {
    if (NOT_SENT.has(name) || name.startsWith("x-vercel-")) {
      headers.delete(name);
    }
  }
  for (const name of ["x-forwarded-for", "forwarded", "x-real-ip"]) {
    headers.delete(name);
  }
  const client = clientAddress(request);
  if (client) {
    headers.set("x-forwarded-for", client);
  }
  headers.set("accept-encoding", "identity"); // fetch would unpack the answer
  headers.set("x-forwarded-host", request.headers.get("host") ?? "");
  headers.set("x-forwarded-proto", request.nextUrl.protocol === "https:" ? "https" : "http");
  headers.set("x-baitwire-edge", secret);
  // Without baitwire's answer the app gets the request, but not one it may have
  // had already, through baitwire, unless that is a read.
  const read = request.method === "GET" || request.method === "HEAD";
  const away = (sent: boolean) => (read || !sent ? null : new Response(null, { status: 502 }));
  const late = new AbortController();
HOLD  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const body = read ? undefined : await request.arrayBuffer();
    timer = setTimeout(() => late.abort(), WAIT);
    const answer = await fetch(BAITWIRE + path + QUERY, {
      method: request.method,
      headers,
      body,
      redirect: "manual",
      cache: "no-store",
      signal: late.signal,
    });
    clearTimeout(timer); // a body may take as long as it takes
    // baitwire's word that it did not reach the app, or that of whatever takes
    // TLS off in front that it did not reach baitwire. It may be the app's own
    // answer too, which it then gives to this read again.
    // And 431 is the app's server, which refused serve's request unread: its
    // headers are longer than the client's own, which may be short enough.
    if (read && answer.status >= 502 && answer.status <= 504 || answer.status === 431) {
      await answer.body?.cancel();
      return null;
    }
    const sent = new Headers(answer.headers);
    for (const name of ["connection", "keep-alive", "transfer-encoding"]) {
      sent.delete(name);
    }
    const to = sent.get("location");
    if (to !== null) {
      sent.set("location", new URL(to, request.url).href); // Next.js takes no other, and sends it as a path
    }
    return new Response(answer.body, { status: answer.status, headers: sent });
  } catch (error) { // it may quote a header, so it is not logged
LATE    const code = (error as { cause?: { code?: unknown } } | null)?.cause?.code;
    return away(!NOT_REACHED.has(String(code)));
  } finally {
    clearTimeout(timer);
  }
}

// The query as Next.js leaves it. On every pass it takes one nxtP or nxtI off
// each name and one .rsc off the end, so that a query serve signed would come
// to the app as another. Those are its own and mean nothing here.
function settled(search: string): string {
  const params = new URLSearchParams(search);
  params.delete("_rsc");
  for (const name of [...params.keys()]) {
    if (/^nxt[PI][\s\S]/.test(name)) {
      params.delete(name);
    }
  }
  const query = String(params).replace(/(?:\.rsc)+$/, "");
  return query && "?" + query;
}

// The client's address, from where nobody but the platform or your own proxy
// can write it, or null.
function clientAddress(request: NextRequest): string | null {
  return oneAddress(CLIENT);
}

// A list, or anything else that is not one address, is null.
function oneAddress(found: string | null | undefined): string | null {
  const address = found?.trim() ?? "";
  return /^[0-9A-Fa-f.:[\]]+$/.test(address) ? address : null;
}

// serve asks the app too, as for its robots.txt, and marks each request with
// the time, a nonce and an HMAC under the secret of both with the method, the
// path and the query. That request is the app's: sent back to serve, it would go
// round. During a rotation there are two marks. Anything else is not looked at.
async function asksTheApp(request: NextRequest, path: string, search: string, secret: string): Promise<boolean> {
  const marks = request.headers.get("x-loop-check") ?? "";
  if (!/^` + oneMark + "(?:," + oneMark + `)?$/.test(marks)) {
    return false;
  }
  const text = new TextEncoder();
  const key = await crypto.subtle.importKey("raw", text.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["verify"]);
  const query = search.slice(1).replace(/(?:%EF%BF%BD)+/g, "%EF%BF%BD"); // as serve writes it
  for (const mark of marks.split(",")) {
    const [at, nonce, hex] = mark.split(".");
    if (Math.abs(Date.now() / 1000 - Number(at)) > ` + strconv.Itoa(markLasts) + `) {
      continue;
    }
    const mac = Uint8Array.from(hex.match(/../g) ?? [], (byte) => parseInt(byte, 16));
    if (await crypto.subtle.verify("HMAC", key, mac, text.encode(` + "`${at}|${nonce}|${request.method}|${path}?${query}`" + `))) {
      return true;
    }
  }
  return false;
}

`

// What one HTTPRoute holds in every version of the Gateway API: 16 rules,
// and 8 matches in a rule before version 1.2 raised that to 64.
const (
	routeRules   = 16
	routeMatches = 8
)

var (
	reName     = regexp.MustCompile(`\{\w+\}`)
	reDNSLabel = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$`)
	reDNSName  = regexp.MustCompile(`^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$`)
	// The characters an HTTPRoute's path may have, but the percent sign:
	// the plan has a path as it is sent, and a controller matches it as it
	// reads it, which is its own business.
	rePathChars = regexp.MustCompile(`^/[-A-Za-z0-9/._~!$&'()*+,;=:@]*$`)
)

func dnsLabel(s string) bool { return reDNSLabel.MatchString(s) }
func dnsName(s string) bool  { return len(s) <= 253 && reDNSName.MatchString(s) }

// hostName is a site's name as an Ingress and an HTTPRoute take it: a DNS
// name, or one with a star for its first part, and no address.
func hostName(s string) bool {
	rest := strings.TrimPrefix(s, "*.")
	_, err := netip.ParseAddr(rest)
	return dnsName(rest) && err != nil && len(s) <= 253
}

// notRouted says why a path is written in no exact rule of an Ingress or
// an HTTPRoute, or "" if it is. The APIs take more: a percent sign with
// two digits, and an Ingress nearly anything. But a controller decodes
// and cleans a path in its own way before it matches, and the plan has
// the path as it is sent.
func notRouted(p string) string {
	switch {
	case len(p) > 1024:
		return "is longer than 1024 characters"
	case !strings.HasPrefix(p, "/"):
		return "does not start with a slash"
	case strings.Contains(p, "%"):
		return "has a percent sign"
	case !rePathChars.MatchString(p):
		i := strings.IndexFunc(p, func(r rune) bool { return !rePathChars.MatchString("/" + string(r)) })
		return fmt.Sprintf("has a character (%q)", p[i])
	case strings.Contains(p, "//"), strings.Contains(p, "/./"), strings.Contains(p, "/../"), strings.HasSuffix(p, "/."), strings.HasSuffix(p, "/.."):
		return "has an empty part or one of dots alone"
	}
	return ""
}

// kubePath is a path of trapPaths as a route's match has it, and the kind of
// match: a folder is a prefix, in the API's own word for it, which both
// match by whole parts.
func kubePath(p, prefix string) (at, kind string) {
	if folder, ok := folderOf(p); ok {
		return folder, prefix
	}
	return p, "Exact"
}

// Traefik orders the rules of Ingresses by their length, where the Ingress
// API has an exact path come before a prefix: its rule for the prefix /
// under a host is longer than its rule for the exact path /.env. This
// annotation gives the rules of an Ingress a place of their own, above
// what a rule's length comes to.
const (
	traefikPriority = "traefik.ingress.kubernetes.io/router.priority"
	trapPriority    = 100000
)

// kubeHead is what each piece for Kubernetes starts with.
func kubeHead(w io.Writer, made string, lines ...string) {
	edgeHead(w, "#", made, append([]string{
		"",
		"serve runs with --sensor, with the controller's pods in",
		"--trusted-proxies, and with the app's Service as its --upstream: the",
		"chart does that with sensor.enabled, see --for helm.",
	}, lines...)...)
}

// ingressEdge writes an Ingress with one exact rule for each trap path.
// The site's own Ingress stays as it is: of two rules that match a
// request, an exact one comes before a prefix.
func ingressEdge(w io.Writer, made, service string, port int, host, class, tls string, paths []string) {
	lines := []string{
		"",
		"Apply it in the namespace of baitwire's Service: an Ingress names a",
		"Service of its own namespace. The app's own Ingress stays as it is:",
		"an exact path comes before a prefix. What that Ingress has in",
		"annotations for the whole site, as a redirect to HTTPS, this one",
		"needs too, or a trap answers where a page redirects.",
		"",
		"While baitwire has no pod that is ready, these paths answer as the",
		"controller answers for a Service with none, robots.txt among them.",
	}
	kubeHead(w, made, append(lines, prefixed(paths)...)...)
	fmt.Fprintln(w, "apiVersion: networking.k8s.io/v1")
	fmt.Fprintln(w, "kind: Ingress")
	fmt.Fprintln(w, "metadata:")
	fmt.Fprintln(w, "  name: baitwire-traps")
	fmt.Fprintln(w, "  annotations:")
	fmt.Fprintln(w, "    # Traefik puts the longer rule first, not the exact one: without this a")
	fmt.Fprintln(w, "    # short path, as /.env, goes to the site's own rule for /. Other")
	fmt.Fprintln(w, "    # controllers do not read it.")
	fmt.Fprintf(w, "    %s: %q\n", traefikPriority, strconv.Itoa(trapPriority))
	fmt.Fprintln(w, "spec:")
	// Every name is in quotes: a class named 123 or a host that begins
	// with a star is else no text to a YAML reader.
	if class != "" {
		fmt.Fprintf(w, "  ingressClassName: %s\n", yamlString(class))
	}
	if tls != "" {
		fmt.Fprintln(w, "  tls:")
		fmt.Fprintln(w, "    - hosts:")
		fmt.Fprintf(w, "        - %s\n", yamlString(host))
		fmt.Fprintf(w, "      secretName: %s\n", yamlString(tls))
	}
	fmt.Fprintln(w, "  rules:")
	fmt.Fprintf(w, "    - host: %s\n", yamlString(host))
	fmt.Fprintln(w, "      http:")
	fmt.Fprintln(w, "        paths:")
	for _, p := range paths {
		at, kind := kubePath(p, "Prefix")
		fmt.Fprintf(w, "          - path: %s\n", yamlString(at))
		fmt.Fprintf(w, "            pathType: %s\n", kind)
		fmt.Fprintln(w, "            backend:")
		fmt.Fprintln(w, "              service:")
		fmt.Fprintf(w, "                name: %s\n", yamlString(service))
		fmt.Fprintln(w, "                port:")
		fmt.Fprintf(w, "                  number: %d\n", port)
	}
}

// kubeService is a Service and a port of it.
type kubeService struct {
	name string
	port int
}

// httpRouteEdge writes an HTTPRoute with an exact match for each trap
// path. The site's own route stays: the Gateway API puts an exact match
// before any prefix, whichever route it is in.
func httpRouteEdge(w io.Writer, made string, copies *kubeService, service string, port int, host, namespace, gateway string, paths []string) {
	var mirror []string
	if copies != nil {
		// Not a rule of this route: of two that match all of the site, the
		// Gateway takes the older route's, which is the app's.
		mirror = []string{"",
			"The copies for serve's --tap are made by the app's own route, since the",
			"requests go there. Add this to each of its rules, beside backendRefs,",
			"and to none of the rules below:",
			"",
			"      filters:",
			"        - type: RequestMirror",
			"          requestMirror:",
			"            backendRef:",
			"              name: " + yamlString(copies.name),
			"              port: " + strconv.Itoa(copies.port),
			"",
			"In another namespace than baitwire's Service it needs the namespace",
			"there too, and a ReferenceGrant beside the Service. The copies hold",
			"passwords and cookies: let the Gateway's pods alone reach that port."}
	}
	kubeHead(w, made, append(append([]string{
		"",
		"Apply it in the namespace of baitwire's Service: a route names a",
		"Service of its own namespace. The app's own route stays as it is:",
		"where both have the site's name, an exact match comes before a",
		"prefix, in whichever route it is. A route with a longer name for",
		"the site comes before both. A Gateway of another namespace must",
		"allow routes from this one.",
		"",
		"While baitwire has no pod that is ready, these paths answer as the",
		"Gateway answers for a Service with none, robots.txt among them.",
	}, mirror...), prefixed(paths)...)...)
	fmt.Fprintln(w, "apiVersion: gateway.networking.k8s.io/v1")
	fmt.Fprintln(w, "kind: HTTPRoute")
	fmt.Fprintln(w, "metadata:")
	fmt.Fprintln(w, "  name: baitwire-traps")
	fmt.Fprintln(w, "spec:")
	fmt.Fprintln(w, "  parentRefs:")
	fmt.Fprintf(w, "    - name: %s\n", yamlString(gateway))
	if namespace != "" {
		fmt.Fprintf(w, "      namespace: %s\n", yamlString(namespace))
	}
	fmt.Fprintln(w, "  hostnames:")
	fmt.Fprintf(w, "    - %s\n", yamlString(host))
	fmt.Fprintln(w, "  rules:")
	for len(paths) > 0 {
		n := min(len(paths), routeMatches)
		fmt.Fprintln(w, "    - matches:")
		for _, p := range paths[:n] {
			fmt.Fprintln(w, "        - path:")
			at, kind := kubePath(p, "PathPrefix")
			fmt.Fprintf(w, "            type: %s\n", kind)
			fmt.Fprintf(w, "            value: %s\n", yamlString(at))
		}
		fmt.Fprintln(w, "      backendRefs:")
		fmt.Fprintf(w, "        - name: %s\n", yamlString(service))
		fmt.Fprintf(w, "          port: %d\n", port)
		paths = paths[n:]
	}
}

// helmEdge writes the trap paths as values for the chart, which makes the
// Ingress or the route of them.
func helmEdge(w io.Writer, made string, paths []string) {
	edgeHead(w, "#", made, append([]string{
		"",
		"Values for the chart in deploy/helm/baitwire, beside your own:",
		"  helm upgrade baitwire deploy/helm/baitwire -f values.yaml -f this-file.yaml",
		"The chart then runs serve with --sensor, and its Ingress or its",
		"HTTPRoute has these paths alone. The app's own Ingress or route stays.",
	}, prefixed(paths)...)...)
	fmt.Fprintln(w, "sensor:")
	fmt.Fprintln(w, "  enabled: true")
	fmt.Fprintln(w, "  paths:")
	for _, p := range paths {
		if folder, ok := folderOf(p); ok {
			p = folder + "/*" // the chart's word for a prefix
		}
		fmt.Fprintf(w, "    - %s\n", yamlString(p))
	}
}

// yamlString is a string as YAML reads it back unchanged: in double
// quotes, which take what JSON's take. An ampersand stays one.
func yamlString(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}
