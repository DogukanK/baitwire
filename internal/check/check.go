// Package check holds the gates a plan must pass before it is served, and
// a self-test that probes a running baitwire for the tells that would let
// a careful client tell trap answers from the app's own.
package check

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/scan"
)

// Finding is one failed rule.
type Finding struct {
	Gate   string `json:"gate"`
	Detail string `json:"detail"`
}

type answer struct {
	status int
	header http.Header
	body   []byte
	took   time.Duration
}

func get(ctx context.Context, c *http.Client, base *url.URL, path string) (answer, error) {
	return fetch(ctx, c, base, path, "identity") // compare bodies as sent, not as decompressed
}

// fetch asks for path, accepting the content codings given.
func fetch(ctx context.Context, c *http.Client, base *url.URL, path, accept string) (answer, error) {
	return ask(ctx, c, base, http.MethodGet, path, accept)
}

// ask sends path with method and an empty body.
func ask(ctx context.Context, c *http.Client, base *url.URL, method, path, accept string) (answer, error) {
	u := *base
	path, u.RawQuery, _ = strings.Cut(path, "?") // a trap may be for one query
	// A trap's path is written as it is sent, percent-encoded (/caf%C3%A9):
	// set as Path alone, its % would be escaped again and another path asked.
	u.RawPath = strings.TrimSuffix(base.EscapedPath(), "/") + path
	plain, err := url.PathUnescape(u.RawPath)
	if err != nil {
		return answer{}, err
	}
	u.Path = plain
	req, err := http.NewRequestWithContext(ctx, method, u.String(), nil)
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Accept-Encoding", accept) // set, so the client hands the body back as sent
	start := time.Now()
	res, err := c.Do(req)
	if err != nil {
		return answer{}, err
	}
	defer res.Body.Close()
	body, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return answer{res.StatusCode, res.Header, body, time.Since(start)}, err
}

// Gates checks a parsed plan against the app it will stand in front of:
// G2, no trap path is a path the app serves; G3, no robots.txt entry is;
// G4, baitwire can copy the app's not-found answer, as serve learns it.
// Either would hide or expose something real. A path is the app's own when
// it is answered differently from a made-up sibling with its extension,
// once each path is taken out of its answer: some apps answer unknown paths under a prefix
// their own way (Juice Shop: a 500 page under /api/ that repeats the path).
// The plan's own validation (names, paths, placeholders, tells) is G1 and
// happens in ParsePlan.
func Gates(ctx context.Context, p *guard.Plan, upstream *url.URL, c *http.Client) ([]Finding, error) {
	var out []Finding
	// against asks the app for p and for sib, a made-up path like it, and
	// says how it answered p if it answers that itself.
	against := func(method, p, query, sib string) (own *answer, err error) {
		a, err := ask(ctx, c, upstream, method, p+query, "identity")
		if err != nil {
			return nil, err
		}
		b, err := ask(ctx, c, upstream, method, sib+query, "identity")
		if err != nil {
			return nil, err
		}
		without := func(body []byte, p string) []byte { // the path, with or without the query or the slashes at its ends or with its slashes written &#47; as Tomcat's, as the answer repeats it, and the digits of a timestamp in it, as Spring's
			for _, s := range []string{p + query, p, strings.Trim(p, "/"), strings.ReplaceAll(p, "/", "&#47;")} {
				body = bytes.ReplaceAll(body, []byte(s), nil)
			}
			return reDigits.ReplaceAll(body, []byte("0"))
		}
		differs := a.status != b.status || !bytes.Equal(without(a.body, p), without(b.body, sib))
		if differs && a.status == b.status {
			// A not-found page with a nonce or a request id differs from
			// itself: when a second made-up path differs from the first as
			// well, only the status can tell the app's own path apart.
			sib2 := strings.Replace(sib, "xxxxxx", "xxxxxz", 1)
			c2, err := ask(ctx, c, upstream, method, sib2+query, "identity")
			if err != nil {
				return nil, err
			}
			differs = c2.status != b.status || bytes.Equal(without(c2.body, sib2), without(b.body, sib))
		}
		if !differs {
			return nil, nil
		}
		return &a, nil
	}
	probe := func(gate, what, method, name, p string) error { // name is p as the plan writes it
		p, query, _ := strings.Cut(p, "?") // a trap for one query: its sibling is asked the same query
		dir, slash := path.Dir(strings.TrimSuffix(p, "/")), ""
		if strings.HasSuffix(p, "/") {
			slash = "/"
		}
		// The sibling keeps the path's extension: Rails answers an unknown
		// /x.yml in YAML and an unknown /x with an empty page, by the
		// extension alone, to a client that sends no Accept.
		ext := ""
		if base := path.Base(p); slash == "" && reExt.MatchString(path.Ext(base)) && path.Ext(base) != base {
			ext = path.Ext(base)
		}
		sib := strings.TrimSuffix(dir, "/") + "/" + strings.Repeat("x", 6) + fmt.Sprint(time.Now().UnixNano()%1e6) + ext + slash
		if query != "" {
			query = "?" + query
		}
		a, err := against(method, p, query, sib)
		if err != nil {
			return err
		}
		if a != nil {
			if method != http.MethodGet {
				what = method + " to " + what
			}
			out = append(out, Finding{gate, fmt.Sprintf("%s %s: the app answers it itself (%d, %d bytes), not as it answers paths that do not exist", what, name, a.status, len(a.body))})
		}
		return nil
	}
	// alone looks for what the app has at the folder that a value in a trap's
	// path stands in, and below it: an Ingress sends baitwire that folder
	// whole, past the rules the site has for it. It is held against a made-up
	// folder, since a route for any name in it answers every name alike.
	alone := func(d guard.Decoy, at string) error {
		before, _, ok := strings.Cut(d.Path, "/{")
		if !ok {
			return nil
		}
		value, _, _ := strings.Cut(strings.TrimPrefix(at, before+"/"), "/")
		sib := path.Join(path.Dir(before), "xxxxxx"+fmt.Sprint(time.Now().UnixNano()%1e6))
		for _, rest := range []string{"", "/", "/" + value, "/" + value + "/", "/" + value + "/wwwwww"} {
			a, err := against(http.MethodGet, before+rest, "", sib+rest)
			if err != nil {
				return err
			}
			if a != nil {
				out = append(out, Finding{"G2", fmt.Sprintf("trap %s: the app answers %s itself (%d, %d bytes), and the folder %s must be the trap's alone", d.Path, before+rest, a.status, len(a.body), before)})
				return nil
			}
		}
		return nil
	}
	// all looks for what the app has in the folder of a closed trap, which
	// answers all of it: at the folder, at a name in it and at what a client
	// of the service asks for first, by the two methods apps have most of.
	all := func(d guard.Decoy) error {
		folder := d.Folder()
		sib := path.Join(path.Dir(folder), "xxxxxx"+fmt.Sprint(time.Now().UnixNano()%1e6))
		for _, rest := range []string{"", "/", "/" + strings.Repeat("v", 12), "/v1/models"} {
			for _, method := range []string{http.MethodGet, http.MethodPost} {
				a, err := against(method, folder+rest, "", sib+rest)
				if err != nil {
					return err
				}
				if a != nil {
					out = append(out, Finding{"G2", fmt.Sprintf("trap %s: the app answers %s to %s itself (%d, %d bytes), and the folder must be the trap's alone", d.Path, method, folder+rest, a.status, len(a.body))})
					return nil
				}
			}
		}
		return nil
	}
	for i := range p.Decoys {
		d := p.Decoys[i]
		if d.Folder() != "" {
			if err := all(d); err != nil {
				return nil, err
			}
			continue
		}
		at := d.Sample()
		if err := probe("G2", "trap", http.MethodGet, d.Path, at); err != nil {
			return nil, err
		}
		// serve answers a POST on a locked endpoint and a closed trap too, where Express, Fastify,
		// gin and Rails answer GET on a POST-only route with their plain 404.
		if (d.Requires != "" || d.Closed) && !named(out, "G2", d.Path) {
			if err := probe("G2", "trap", http.MethodPost, d.Path, at); err != nil {
				return nil, err
			}
		}
		if !named(out, "G2", d.Path) {
			if err := alone(d, at); err != nil {
				return nil, err
			}
		}
	}
	for _, r := range p.RobotsDisallow {
		if err := probe("G3", "robots entry", http.MethodGet, r, r); err != nil {
			return nil, err
		}
	}
	if _, err := guard.Learn(ctx, upstream, c); errors.Is(err, guard.ErrUnstable) {
		out = append(out, Finding{"G4", fmt.Sprintf("%v: traps would wear only the plan's headers, and a blocked client would get a 404 that is not the app's", err)})
	}
	return out, nil
}

// Hidden returns the paths of the plan that the gates could not judge: beside
// them the app answers a made-up path with a refusal, an error or a redirect,
// as an app behind a login does, and it may answer a real one the same.
func Hidden(ctx context.Context, p *guard.Plan, upstream *url.URL, c *http.Client) ([]string, error) {
	var paths, out []string
	asked := map[string]string{} // the path to ask for in place of one with a {name} in it
	for _, d := range p.Decoys {
		paths, asked[d.Path] = append(paths, d.Path), d.Sample()
	}
	beside := map[string]int{}
	for _, full := range append(paths, p.RobotsDisallow...) {
		bare, _, _ := strings.Cut(cmp.Or(asked[full], full), "?")
		dir := path.Dir(strings.TrimSuffix(bare, "/"))
		if beside[dir] == 0 {
			a, err := get(ctx, c, upstream, path.Join(dir, strings.Repeat("w", 24)))
			if err != nil {
				return nil, err
			}
			beside[dir] = a.status
		}
		s := beside[dir]
		judged := s/100 == 2 || s == http.StatusNotFound || s == http.StatusGone
		if !judged && !slices.Contains(out, full) {
			out = append(out, full)
		}
	}
	return out, nil
}

var (
	reDigits = regexp.MustCompile(`[0-9]+`)
	reExt    = regexp.MustCompile(`^\.[A-Za-z0-9]{1,12}$`)
)

// named tells whether a finding of gate names path.
func named(out []Finding, gate, path string) bool {
	return slices.ContainsFunc(out, func(f Finding) bool { return f.Gate == gate && strings.Contains(f.Detail, " "+path+":") })
}

// Headers that may differ between any two answers of the same app.
var volatile = map[string]bool{
	"Content-Type": true, "Content-Length": true, "Transfer-Encoding": true, "Set-Cookie": true, "Date": true,
}

var (
	fileOnly  = []string{"Etag", "Last-Modified", "Accept-Ranges"}
	errorOnly = []string{"Vary", "Content-Language", "Content-Disposition", "Www-Authenticate"} // Spring's and Tomcat's errors carry these alone
)

// regime names the headers of one answer that belong to the part of the
// app it came from, not to it being an error.
func regime(h http.Header) string {
	h = h.Clone()
	for _, k := range errorOnly {
		h.Del(k)
	}
	return names(h)
}

func names(h http.Header) string {
	var n []string
	for k := range h {
		if !volatile[k] {
			n = append(n, k)
		}
	}
	sort.Strings(n)
	return strings.Join(n, ",")
}

// Fingerprint probes a running baitwire (served) the way a careful client
// would. F1: a file trap answers three identical requests identically.
// F2: a file trap carries the same headers as the app's own files, fetched
// through the same baitwire: its base page when that is a file, or else
// what its not-found answers share with that page; a redirect or a
// streamed answer, what they share; a trap where the app answers with
// headers other than at its root, as Spring under its context path, its
// answer beside the trap. F3: Server and X-Powered-By on traps match the
// app's answer beside them, a proxy in front included. F4: traps are not all
// much faster than the app. F5: a trap of a type the app compresses, as
// large as an answer it compressed, is compressed too. F6: a trap sets the
// cookies every answer of the app sets, as express-session does for a client
// without one.
func Fingerprint(ctx context.Context, p *guard.Plan, served *url.URL, c *http.Client) ([]Finding, error) {
	var out []Finding
	var real []answer // the app's own answers, through baitwire; this also gives it their timing
	for i := 0; i < 10; i++ {
		a, err := get(ctx, c, served, fmt.Sprintf("/%s%d", strings.Repeat("z", 20), i))
		if err != nil {
			return nil, err
		}
		real = append(real, a)
	}
	fastest := slices.MinFunc(real, func(a, b answer) int { return int(a.took - b.took) }).took
	base, err := get(ctx, c, served, "/")
	if err != nil {
		return nil, err
	}
	always := real[0].header // an error handler may add headers to its errors alone
	if base.status < 500 {
		always = http.Header{}
		for k, v := range real[0].header {
			if base.header[k] != nil {
				always[k] = v
			}
		}
	}
	if base.status >= 400 { // an error too: what its handler adds is on both
		always = always.Clone()
		guard.DropErrorHeaders(always, always.Get("Content-Type"))
	}
	always = guard.DropPageHeaders(always.Clone())
	every := cookieNames(base.header)
	for _, a := range real {
		own := cookieNames(a.header)
		maps.DeleteFunc(every, func(n string, _ bool) bool { return !own[n] })
	}
	cookies := slices.Sorted(maps.Keys(every))
	squeezed := map[string]int{} // the smallest answer of each type the app compressed
	for at, plain := range map[string]answer{"/": base, fmt.Sprintf("/%s%d", strings.Repeat("z", 20), 0): real[0]} {
		if plain.header.Get("Content-Length") == "" {
			continue // sent chunked, it is compressed whatever its size: no measure of where the app starts
		}
		a, err := fetch(ctx, c, served, at, browser)
		if err != nil {
			return nil, err
		}
		if n, ok := squeezed[mediaType(a.header)]; coded(a.header) && (!ok || len(plain.body) < n) {
			squeezed[mediaType(a.header)] = len(plain.body)
		}
	}
	files := always
	if base.status == http.StatusOK && base.header.Get("Last-Modified") != "" && base.header.Get("Accept-Ranges") != "" {
		files = base.header // a file server's base page is one of its files
	}

	var trapTimes []time.Duration
	areas := map[string]answer{} // the app's answer beside each trap's directory, through baitwire
	for _, d := range p.Decoys {
		if d.Requires != "" {
			continue // a generated answer has a shape of its own
		}
		if d.Closed { // and so has another service's, but for what a proxy or the app puts on every answer
			got, err := get(ctx, c, served, d.Sample())
			if err != nil {
				return nil, err
			}
			bare, _, _ := strings.Cut(d.Sample(), "?")
			beside, err := get(ctx, c, served, path.Join(path.Dir(cmp.Or(d.Folder(), bare)), strings.Repeat("y", 24)))
			if err != nil {
				return nil, err
			}
			guard.DropPageHeaders(beside.header) // a Next.js app's pages alone have those
			for _, k := range []string{"Server", "X-Powered-By"} {
				if got.header.Get(k) != beside.header.Get(k) {
					out = append(out, Finding{"F3", fmt.Sprintf("%s: %s is %q, the app says %q", d.Path, k, got.header.Get(k), beside.header.Get(k))})
				}
			}
			continue
		}
		at := d.Path
		if d.Seconds > 0 {
			if strings.Contains(at, "?") {
				continue // a trap for this very query can't be asked for a shorter hold
			}
			at += "?seconds=1" // held as long as it is asked to be, so not timed
		}
		var seen []answer
		for i := 0; i < 3; i++ {
			a, err := get(ctx, c, served, at)
			if err != nil {
				return nil, err
			}
			seen = append(seen, a)
			if d.Seconds == 0 {
				trapTimes = append(trapTimes, a.took)
			}
		}
		for _, a := range seen[1:] {
			if a.status != seen[0].status || names(a.header) != names(seen[0].header) || !bytes.Equal(a.body, seen[0].body) {
				out = append(out, Finding{"F1", d.Path + ": the answer changes between identical requests"})
				break
			}
		}
		own, app := seen[0].header.Clone(), files.Clone()
		var drop []string
		if d.Status != 0 || d.Streamed || d.Page { // a redirect or a handler's answer is no file: it lacks a file's ETag and Last-Modified on any server
			app, drop = always.Clone(), fileOnly
		}
		trap, _, _ := strings.Cut(d.Path, "?")
		dir := path.Dir(strings.TrimSuffix(trap, "/"))
		area, ok := areas[dir]
		if !ok {
			if area, err = get(ctx, c, served, path.Join(dir, strings.Repeat("y", 24))); err != nil {
				return nil, err
			}
			areas[dir] = area
		}
		if regime(area.header) != regime(real[0].header) { // the app answers here with headers of its own, as Spring under its context path
			app, drop = guard.DropPageHeaders(area.header.Clone()), append(slices.Clone(fileOnly), errorOnly...)
		}
		for _, k := range drop {
			own.Del(k)
			app.Del(k)
		}
		if app["Vary"] == nil && own.Get("Vary") == "Accept-Encoding" && guard.NextPage(base.header) && variesByCoding(base.header) {
			own.Del("Vary") // whatever compresses the app's answers put it there: see variesByCoding
		}
		for k := range d.Headers { // the plan gives this trap these on purpose: neither side counts them
			own.Del(k)
			app.Del(k)
		}
		if got, want := names(own), names(app); got != want {
			out = append(out, Finding{"F2", fmt.Sprintf("%s: headers [%s], the app's own answers have [%s]", d.Path, got, want)})
		}
		says := guard.DropPageHeaders(area.header.Clone())
		for _, k := range []string{"Server", "X-Powered-By"} {
			if seen[0].header.Get(k) != says.Get(k) {
				out = append(out, Finding{"F3", fmt.Sprintf("%s: %s is %q, the app says %q", d.Path, k, seen[0].header.Get(k), says.Get(k))})
			}
		}
		if n, ok := squeezed[mediaType(seen[0].header)]; ok && d.Seconds == 0 && seen[0].status == http.StatusOK && len(seen[0].body) >= n {
			a, err := fetch(ctx, c, served, at, browser)
			if err != nil {
				return nil, err
			}
			if !coded(a.header) {
				out = append(out, Finding{"F5", fmt.Sprintf("%s: %d bytes of %s come uncompressed; the app compresses its own from %d", d.Path, len(seen[0].body), mediaType(seen[0].header), n)})
			}
		}
		sets := cookieNames(seen[0].header)
		var unset []string
		for _, n := range cookies {
			if !sets[n] {
				unset = append(unset, n)
			}
		}
		if len(unset) > 0 {
			out = append(out, Finding{"F6", fmt.Sprintf("%s: sets no %s cookie, which every answer of the app sets", d.Path, strings.Join(unset, ", "))})
		}
	}
	// A trap answered from memory is quicker than the app; it only tells
	// when every trap answer is far quicker than every real one.
	if len(trapTimes) > 0 && slices.Max(trapTimes) < fastest/2 {
		out = append(out, Finding{"F4", fmt.Sprintf("every trap answered within %s; the app's fastest answer took %s", slices.Max(trapTimes), fastest)})
	}
	return out, nil
}

// browser is the Accept-Encoding of a browser, or of a client that copies one.
const browser = "gzip, deflate, br"

// coded says an answer came compressed.
func coded(h http.Header) bool {
	e := h.Get("Content-Encoding")
	return e != "" && !strings.EqualFold(e, "identity")
}

// variesByCoding says that the app's page names Accept-Encoding in its Vary.
// next start adds that to every answer of a type it compresses, a trap's too
// where the app's own proxy.ts passes it on. DropPageHeaders takes the Vary
// off the page, so without this the trap would seem to have one more.
func variesByCoding(h http.Header) bool {
	return strings.Contains(strings.ToLower(strings.Join(h.Values("Vary"), ",")), "accept-encoding")
}

// mediaType is an answer's Content-Type without its parameters.
func mediaType(h http.Header) string {
	t, _, _ := strings.Cut(h.Get("Content-Type"), ";")
	return strings.ToLower(strings.TrimSpace(t))
}

// cookieNames are the names of the cookies an answer sets.
func cookieNames(h http.Header) map[string]bool {
	names := map[string]bool{}
	for _, c := range (&http.Response{Header: h}).Cookies() {
		names[c.Name] = true
	}
	return names
}

var (
	reSetting = regexp.MustCompile(`(?m)^(\w+)=(.*?)\r?$`)
	// reNoSite is a value that names no site, as an own-address setting
	// holds it in a plan scanned without --public-url.
	reNoSite = regexp.MustCompile(`^(\*|(https?://)?(localhost|127\.0\.0\.1|0\.0\.0\.0)(:\d+)?/?)?$`)
)

// Unnamed returns the first own-address setting in a trap that names no
// site, or "" when none does: scan, not given the site's URL, could not
// name the site there.
func Unnamed(p *guard.Plan) string {
	for _, d := range p.Decoys {
		for _, m := range reSetting.FindAllStringSubmatch(d.Body, -1) {
			if scan.OwnAddress(m[1]) && reNoSite.MatchString(m[2]) {
				return m[1] + "=" + m[2]
			}
		}
	}
	return ""
}
