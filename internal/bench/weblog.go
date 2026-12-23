package bench

import (
	"bufio"
	"cmp"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"maps"
	"math"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// The kinds of client a web log is split into. The rule was fixed before any
// policy was scored on a real log, and is not to be fitted to a result:
//
//   - declared crawler: more than half of its requests carry a user agent that
//     says so (declaredCrawler). Anyone can write one, so some are scanners.
//   - ordinary: any other client that loaded a page's parts as a browser does,
//     two or more different files of the kinds in pageAssets, each with a
//     Referer and answered 200, 206 or 304, and of whose requests more than
//     half were answered below 400.
//   - other: the rest. Scanners and scripts, but also a person who loaded one
//     file or had them all cached.
//
// The second half of "ordinary" leaves out clients with many not-found answers,
// so it favours the two rules that count those.
const (
	classOrdinary = "ordinary"
	classCrawler  = "declared crawler"
	classOther    = "other"
)

var weblogClasses = []string{classOrdinary, classCrawler, classOther}

// pageAssets are the files a page has a browser load. Not .ico: crawlers and
// scanners fetch the favicon alone.
var pageAssets = strings.Fields(".css .js .mjs .png .jpg .jpeg .gif .svg .webp .avif .bmp .woff .woff2 .ttf .otf .eot")

// declaredCrawler says whether a user agent names a crawler. Cubot makes
// phones, and their browsers say so.
func declaredCrawler(ua string) bool {
	ua = strings.ReplaceAll(strings.ToLower(ua), "cubot", "")
	return slices.ContainsFunc([]string{"bot", "crawl", "spider", "slurp", "facebookexternalhit", "mediapartners"}, func(s string) bool {
		return strings.Contains(ua, s)
	})
}

// logLine is one line of a log in the combined format.
type logLine struct {
	client, method, target, referer, ua string
	at                                  time.Time
	status                              uint16
}

const logTime = "02/Jan/2006:15:04:05 -0700"

// parseLogLine reads a line of the combined format; what follows the user
// agent is left out. A request that is not one, such as a TLS handshake sent
// to the plain port, has no method and no target, but its answer still counts.
func parseLogLine(s string) (l logLine, ok bool) {
	l.client, s, ok = strings.Cut(s, " ")
	if !ok || l.client == "" {
		return l, false
	}
	_, s, ok = strings.Cut(s, "[")
	if !ok {
		return l, false
	}
	stamp, s, ok := strings.Cut(s, "] ")
	if !ok {
		return l, false
	}
	var err error
	if l.at, err = time.Parse(logTime, stamp); err != nil {
		return l, false
	}
	request, s, ok := quoted(s)
	if !ok {
		return l, false
	}
	status, s, _ := strings.Cut(strings.TrimSpace(s), " ")
	code, err := strconv.ParseUint(status, 10, 16)
	if err != nil {
		return l, false
	}
	l.status = uint16(code)
	_, s, _ = strings.Cut(s, " ") // the size
	if l.referer, s, ok = quoted(s); !ok {
		return l, false
	}
	if l.ua, _, ok = quoted(s); !ok {
		return l, false
	}
	if method, rest, ok := strings.Cut(request, " "); ok {
		target, proto, _ := strings.Cut(rest, " ")
		// A proxy's form of the target names the host too.
		if _, after, abs := strings.Cut(target, "://"); abs && !strings.HasPrefix(target, "/") {
			if i := strings.IndexByte(after, '/'); i >= 0 {
				target = after[i:]
			} else {
				target = "/"
			}
		}
		if strings.HasPrefix(proto, "HTTP/") && (strings.HasPrefix(target, "/") || target == "*") {
			l.method, l.target = method, target
		}
	}
	return l, true
}

// quoted is the text in the quotes that s begins with, after spaces, as it is
// written, and what follows them. A quote after a backslash does not end it.
func quoted(s string) (text, rest string, ok bool) {
	s = strings.TrimLeft(s, " ")
	if s == "" || s[0] != '"' {
		return "", s, false
	}
	for i := 1; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case '"':
			return s[1:i], s[i+1:], true
		}
	}
	return "", s, false
}

// logRequest is a request as it is held while the log is read: a big log has
// tens of millions, so the text is kept once in weblogReader.texts.
type logRequest struct {
	at             int64 // the log has whole seconds
	target, method uint32
	status         uint16
	crawler, asset bool
}

type weblogReader struct {
	texts   []string
	index   map[string]uint32
	clients map[string][]logRequest
	agents  map[string]bool // user agent to declaredCrawler
	lines   int
	unread  int // lines not in the combined format
	from    time.Time
	to      time.Time
}

func (r *weblogReader) id(s string) uint32 {
	i, ok := r.index[s]
	if !ok {
		i = uint32(len(r.texts))
		s = strings.Clone(s) // not the whole line
		r.texts, r.index[s] = append(r.texts, s), i
	}
	return i
}

func (r *weblogReader) read(in io.Reader) error {
	lines := bufio.NewReaderSize(in, 1<<20)
	for {
		s, err := lines.ReadString('\n')
		if err != nil && err != io.EOF {
			return err
		}
		if s = strings.TrimRight(s, "\r\n"); s != "" {
			r.lines++
			if l, ok := parseLogLine(s); ok {
				r.add(l)
			} else {
				r.unread++
			}
		}
		if err == io.EOF {
			return nil
		}
	}
}

func (r *weblogReader) add(l logLine) {
	crawler, known := r.agents[l.ua]
	if !known {
		crawler = declaredCrawler(l.ua)
		r.agents[strings.Clone(l.ua)] = crawler
	}
	p, _, _ := strings.Cut(l.target, "?")
	loaded := l.status == 200 || l.status == 206 || l.status == 304
	key := guard.ClientOf(l.client, 0) // as the edge tells clients apart
	if _, ok := r.clients[key]; !ok {
		key = strings.Clone(key)
	}
	r.clients[key] = append(r.clients[key], logRequest{
		at: l.at.Unix(), target: r.id(l.target), method: r.id(l.method), status: l.status, crawler: crawler,
		asset: loaded && l.referer != "" && l.referer != "-" && slices.Contains(pageAssets, strings.ToLower(path.Ext(p))),
	})
	if r.from.IsZero() || l.at.Before(r.from) {
		r.from = l.at
	}
	if l.at.After(r.to) {
		r.to = l.at
	}
}

// classify sorts a client by the rule at weblogClasses.
func classify(reqs []logRequest) string {
	crawler, good := 0, 0
	assets := map[uint32]bool{}
	for _, q := range reqs {
		if q.crawler {
			crawler++
		}
		if q.status < 400 {
			good++
		}
		if q.asset {
			assets[q.target] = true
		}
	}
	switch {
	case 2*crawler > len(reqs):
		return classCrawler
	case len(assets) >= 2 && 2*good > len(reqs):
		return classOrdinary
	}
	return classOther
}

// view is a client's requests as the policies take them.
func (r *weblogReader) view(reqs []logRequest) view {
	v := view{access: make([]proxy.Entry, len(reqs))}
	for i, q := range reqs {
		p, query, _ := strings.Cut(r.texts[q.target], "?")
		if plain, err := url.PathUnescape(p); err == nil { // as the edge's log writes it
			p = plain
		}
		v.access[i] = proxy.Entry{TS: time.Unix(q.at, 0), Method: r.texts[q.method], Path: p, Query: query, Status: int(q.status)}
	}
	slices.SortStableFunc(v.access, func(a, b proxy.Entry) int { return a.TS.Compare(b.TS) })
	return v
}

// trapPlans reads every plan under dir. A file without traps, such as the
// notes on what to leave out in plans/add, is passed over.
func trapPlans(dir string) (names []string, plans [][]guard.Decoy, err error) {
	err = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(p) != ".json" {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		if !strings.Contains(string(b), `"decoys"`) {
			return nil
		}
		plan, err := guard.ParsePlan(b)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		name, _ := filepath.Rel(dir, p)
		names, plans = append(names, strings.TrimSuffix(filepath.ToSlash(name), ".json")), append(plans, plan.Decoys)
		return nil
	})
	if err == nil && plans == nil {
		err = fmt.Errorf("no trap plan under %s", dir)
	}
	return names, plans, err
}

// allTraps are the traps of all plans, one for each path, named by it: ids
// repeat from plan to plan.
func allTraps(plans [][]guard.Decoy) []guard.Decoy {
	var out []guard.Decoy
	seen := map[string]bool{}
	for _, d := range slices.Concat(plans...) {
		if !seen[d.Path] {
			seen[d.Path] = true
			d.ID = d.Path
			out = append(out, d)
		}
	}
	return out
}

// planned is first-trap on a log of a site that served no traps: the first
// request that a trap would have answered.
func planned(params string, traps []guard.Decoy) policy {
	return policy{"first-trap", params, func(v view) (firing, bool) {
		v.projected = traps
		return firstTrap(v)
	}, false}
}

// causeCount is how many clients of a class a rule's one path flagged.
type causeCount struct {
	clients int
	found   int // of them, those the site answered 2xx there: it has something at that path
}

// WeblogReport is what Weblog found.
type WeblogReport struct {
	policies []policy
	plans    int                               // how many of the last policies are first-trap with one plan
	clients  map[string]int                    // by class
	requests map[string]int                    // by class
	flagged  []map[string]int                  // by policy, then class
	traps    map[string]map[string]*causeCount // by class, then trap: every trap read, not only the first
	list     map[string]map[string]*causeCount // by class, then pattern of the static list: the first match
	lines    int
	unread   int
	from, to time.Time
}

// Weblog scores the policies that need no trap to have been served on the
// access logs of one site. Whoever uses a fake secret cannot be seen there, so
// confirm and trail are not among them. The logs may come in any order. Each
// client's requests are held in memory, in 24 bytes each.
func Weblog(files []string, o ReplayOptions) (*WeblogReport, error) {
	if err := o.check(); err != nil {
		return nil, err
	}
	names, plans, err := trapPlans(o.PlanDir)
	if err != nil {
		return nil, err
	}
	union := allTraps(plans)
	r := &weblogReader{index: map[string]uint32{}, clients: map[string][]logRequest{}, agents: map[string]bool{}}
	for _, f := range files {
		if err := r.readFile(f); err != nil {
			return nil, fmt.Errorf("%s: %w", f, err)
		}
	}
	if len(r.clients) == 0 {
		return nil, errors.New("no line in the combined log format found")
	}

	rep := &WeblogReport{
		clients: map[string]int{}, requests: map[string]int{},
		traps: map[string]map[string]*causeCount{}, list: map[string]map[string]*causeCount{},
		lines: r.lines, unread: r.unread, from: r.from, to: r.to, plans: len(plans),
	}
	rep.policies = []policy{planned(fmt.Sprintf("any of %d paths", len(union)), union)}
	listAt := 0
	for _, p := range o.policies() {
		switch p.name {
		case "confirm", "first-trap", "trail": // they rest on alerts, and a log has none
			continue
		case "static-list":
			listAt = len(rep.policies)
		}
		rep.policies = append(rep.policies, p)
	}
	rep.policies = append(rep.policies, o.sweep()...)
	for i, name := range names {
		rep.policies = append(rep.policies, planned(name, plans[i]))
	}
	rep.flagged = make([]map[string]int, len(rep.policies))
	for i := range rep.flagged {
		rep.flagged[i] = map[string]int{}
	}
	for _, reqs := range r.clients {
		class, v := classify(reqs), r.view(reqs)
		rep.clients[class]++
		rep.requests[class] += len(reqs)
		anyTrap := false
		for i, p := range rep.policies {
			if i == len(rep.policies)-len(plans) && !anyTrap {
				break // no plan has a trap that all of them lack
			}
			f, _ := p.first(v)
			anyTrap = anyTrap || i == 0 && !f.never()
			if f.never() {
				continue
			}
			rep.flagged[i][class]++
			if i == listAt {
				note(rep.list, class, f.cause, false)
			}
		}
		if !anyTrap {
			continue
		}
		read := map[string]bool{} // trap to whether the site has something there
		for _, e := range v.access {
			if d := wouldRead(union, e); d != nil {
				read[d.ID] = read[d.ID] || e.Status/100 == 2
			}
		}
		for id, found := range read {
			note(rep.traps, class, id, found)
		}
	}
	return rep, nil
}

func note(in map[string]map[string]*causeCount, class, cause string, found bool) {
	if in[class] == nil {
		in[class] = map[string]*causeCount{}
	}
	c := in[class][cause]
	if c == nil {
		c = &causeCount{}
		in[class][cause] = c
	}
	c.clients++
	if found {
		c.found++
	}
}

func (r *weblogReader) readFile(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	if filepath.Ext(name) != ".gz" {
		return r.read(f)
	}
	z, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	return r.read(z)
}

// shareText is k of n with the share and its exact 95% interval, by whichever
// tail is the shorter to add up: a log has 100,000 clients and more.
func shareText(k, n int) string {
	if n == 0 {
		return "-"
	}
	var low, high float64
	if 2*k <= n {
		low, high = ClopperPearson(k, n)
	} else {
		low, high = ClopperPearson(n-k, n)
		low, high = 1-high, 1-low
	}
	return fmt.Sprintf("%d of %d: %s%% (%s%% to %s%%)", k, n, percent(float64(k)/float64(n)), percent(low), percent(high))
}

// percent writes a share in percent to two significant digits, and one below a
// thousandth of a percent as just that.
func percent(share float64) string {
	p := 100 * share
	switch {
	case p == 0 || p >= 10:
		return strconv.FormatFloat(p, 'f', 0, 64)
	case p < 0.001:
		return "<0.001"
	}
	return strconv.FormatFloat(p, 'f', min(3, 1-int(math.Floor(math.Log10(p)))), 64)
}

const weblogNotes = `How to read this:
- Nobody was served a trap. first-trap is the first request for a path that a trap of the lab's plans has, so
  that baitwire would have made the client a suspect. With all plans at once it is an upper bound: a site has
  one plan, and scan sets no trap at a path that the app answers itself.
- Nobody could use a fake secret either, so confirm and trail are not here.
- ordinary: loaded two or more different files of a page, each with a Referer, and more than half of its requests
  were answered below 400. declared crawler: more than half of its requests have a crawler's user agent, which
  anyone can write. other: the rest, scanners and scripts, but also people who loaded less than that.
- A client is an address, or an IPv6 /64. Many people may share one, and one person may have several.
- The log's times are the whole seconds at which it was written, not when each request came.
`

// Text is the report as plain-text tables. It holds no address and no path
// that a client sent, only those of the plans and of the list.
func (rep *WeblogReport) Text() string {
	var b strings.Builder
	table := func(rows func(row func(...string))) {
		w := tabwriter.NewWriter(&b, 0, 0, 2, ' ', 0)
		rows(func(cells ...string) { fmt.Fprintln(w, strings.Join(cells, "\t")) })
		w.Flush()
	}
	fmt.Fprintf(&b, "LOG: %d lines, %d not in the combined format, %s to %s\n", rep.lines, rep.unread, rep.from.UTC().Format(time.DateOnly), rep.to.UTC().Format(time.DateOnly))
	all := 0
	table(func(row func(...string)) {
		row("  clients", "", "requests")
		for _, c := range weblogClasses {
			row("  "+c, strconv.Itoa(rep.clients[c]), strconv.Itoa(rep.requests[c]))
			all += rep.clients[c]
		}
	})
	rows := func(title string, policies []policy, from int) {
		b.WriteString("\n" + title + "\n")
		table(func(row func(...string)) {
			row(slices.Concat([]string{"  rule", "setting"}, weblogClasses, []string{"all"})...)
			for i, p := range policies {
				cells, sum := []string{"  " + p.name, p.params}, 0
				for _, c := range weblogClasses {
					k := rep.flagged[from+i][c]
					sum += k
					cells = append(cells, shareText(k, rep.clients[c]))
				}
				row(append(cells, shareText(sum, all))...)
			}
		})
	}
	main := len(rep.policies) - rep.plans
	rows("CLIENTS FLAGGED, with the exact 95% interval", rep.policies[:main], 0)
	rows("FIRST TRAP, one plan at a time", rep.policies[main:], main)
	causes := func(title string, of map[string]map[string]*causeCount, found bool) {
		b.WriteString("\n" + title + "\n")
		table(func(row func(...string)) {
			for _, c := range weblogClasses {
				paths := slices.SortedFunc(maps.Keys(of[c]), func(x, y string) int {
					return cmp.Or(of[c][y].clients-of[c][x].clients, strings.Compare(x, y))
				})
				for _, p := range paths {
					cells := []string{"  " + c, p, strconv.Itoa(of[c][p].clients)}
					if found {
						cells = append(cells, fmt.Sprintf("%d answered 2xx", of[c][p].found))
					}
					row(cells...)
				}
			}
		})
	}
	causes("TRAPS READ, by how many clients: every trap, not only the first", rep.traps, true)
	causes("PATH LIST, by the pattern that matched first", rep.list, false)
	b.WriteString("\n" + weblogNotes)
	return b.String()
}
