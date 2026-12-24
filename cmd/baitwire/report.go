package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// reportCmd reads the alert log, and the access log beside it, and says of
// each client above normal what it did and when: the traps it read, the
// fake secret it sent back and how soon, and what the app answered it
// before anyone knew, while it was a suspect and after it was confirmed.
// It is the answer to "someone is attacking; did they get in?", which the
// logs hold and nobody should have to query out of them at that moment. It
// reads files and changes nothing.
func reportCmd(args []string, stdout io.Writer) error { return reportFrom(args, stdout, false) }

// reportFrom is reportCmd. With ended, the proxy that wrote the logs is gone,
// as the demo's is, and the report does not say how to release a client
// from it.
func reportFrom(args []string, stdout io.Writer, ended bool) error {
	fs := flags("report")
	alertLog := fs.String("alert-log", "alerts.jsonl", "the alert log that serve writes, or - for standard input")
	accessLog := fs.String("access-log", "access.jsonl", "the access log that serve writes, or - for standard input; without one the report has the alerts alone. Both may name one log that holds both, as serve's own output does")
	planFile := fs.String("plan", "baitwire-plan.json", "the plan, which tells a trap's path from one of the app's")
	only := fs.String("client", "", "report on this client alone, whatever its level: an address, as the alert log names it")
	ipv6Prefix := fs.Int("ipv6-prefix", 64, "serve's --ipv6-prefix, if it was given one: how many leading bits of an IPv6 address name its client")
	export := fs.String("export", "", "write the incident of --client to standard output, to hand on, in place of the report: md or json. What in a path is not plainly a name is cut to its ends, query strings are gone, and the address is its network")
	showAddress := fs.Bool("show-address", false, "with --export or --html --redact, give the client as the report names it, not its network")
	htmlFile := fs.String("html", "", "write the report as one HTML page to this file, or - for standard output, in place of the text: a timeline of each client that a team can read in a browser. It loads nothing and runs nothing")
	redact := fs.Bool("redact", false, "with --html, leave out what --export leaves out, for a page that goes outside your team")
	allowed := fs.String("allow-file", allowFile, "serve's --allow-file, if it has one: a client it lets through is not named again as one to let through")
	if err := parse(fs, args); err != nil {
		return err
	}
	named := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { named[f.Name] = true })
	t := newTerm(strings.NewReader(""), stdout)

	if *ipv6Prefix < 48 || *ipv6Prefix > 128 {
		return fmt.Errorf("--ipv6-prefix is 48 to 128 bits, got %d", *ipv6Prefix)
	}
	if *export != "" {
		if err := exportable(*export, *only); err != nil {
			return err
		}
	} else if *showAddress && !*redact {
		return errors.New("--show-address is for --export, and for --html with --redact")
	}
	switch {
	case named["html"] && *htmlFile == "":
		return errors.New("--html takes the file to write, or - for standard output")
	case *htmlFile != "" && *export != "":
		return errors.New("--html and --export each write a file of their own kind: give one of them")
	case *htmlFile == "" && *redact:
		return errors.New("--redact is for --html; --export leaves the same out without it")
	}
	if *htmlFile != "" && *htmlFile != "-" { // before the logs are read, which can take a while
		if err := replaceable(*htmlFile); err != nil {
			return err
		}
	}
	r := &report{t: t, bits: *ipv6Prefix, ended: ended, cases: map[string]*incident{}, traps: map[string]bool{}, locked: map[string]bool{"export": true}}
	if raw, err := os.ReadFile(*planFile); err == nil {
		plan, err := guard.ParsePlan(raw)
		if err != nil {
			return fmt.Errorf("%s: %w", *planFile, err)
		}
		for i := range plan.Decoys {
			d := &plan.Decoys[i]
			at, _, _ := strings.Cut(d.At("*"), "?") // a value in it is so in the access log
			r.traps[at] = true
			if at != d.At("") {
				r.valued = append(r.valued, d)
			}
			if d.Requires != "" && !d.Guessed {
				r.locked[d.ID] = true
			}
		}
	} else if named["plan"] || !errors.Is(err, os.ErrNotExist) {
		return err
	}
	let, err := guard.ReadAllowFile(*allowed)
	if err != nil {
		if named["allow-file"] {
			return err
		}
		let = nil // a file nobody named, and that serve may not read: the report goes on without it
	}
	// Standard input can be read once and the logs are read one after the
	// other, so it is kept in a file of its own until the report is written.
	if *alertLog == "-" || *accessLog == "-" {
		if terminal(os.Stdin) {
			return errNoPipe
		}
		kept, err := spool(os.Stdin)
		if err != nil {
			return err
		}
		defer os.Remove(kept)
		if *alertLog == "-" {
			*alertLog, named["alert-log"] = kept, true
		}
		if *accessLog == "-" {
			*accessLog, named["access-log"] = kept, true
		}
		r.piped = kept
	}
	if a, err := os.Stat(*alertLog); err == nil {
		if b, err := os.Stat(*accessLog); err == nil {
			r.one = os.SameFile(a, b)
		}
	}
	if err := lines(*alertLog, r.alert, func() { r.skipped++ }); err != nil {
		if errors.Is(err, os.ErrNotExist) && !named["alert-log"] {
			return fmt.Errorf("no alert log at %s: name the one serve writes with --alert-log", *alertLog)
		}
		return err
	}
	r.index()
	if *only != "" {
		if in := r.of(*only); in != nil { // an address of a client the alerts name by its prefix
			*only = in.client
		} else {
			*only = legible(guard.ClientOf(*only, r.bits))
			r.cases[*only] = &incident{client: *only, level: "normal", peak: "normal"}
			r.order = append(r.order, *only)
		}
	}
	logged := true
	if err := lines(*accessLog, r.request, func() {
		if !r.one {
			r.skipped++
		}
	}); errors.Is(err, os.ErrNotExist) && !named["access-log"] {
		logged = false
	} else if err != nil {
		return err
	}

	if *export != "" {
		in := r.cases[*only]
		if len(in.events) == 0 && in.requests == 0 {
			which, unread := "", ""
			if r.newer > 0 { // it may be in those: do not say it is nowhere
				which = " that this baitwire reads"
				unread = fmt.Sprintf(". %s of the logs %s not read: a newer baitwire wrote them, and this one reads the alert log up to v%d and the access log up to v%d",
					count(r.newer, "line"), plural(r.newer, "was", "were"), guard.AlertSchema, proxy.AccessSchema)
			}
			if !logged {
				return fmt.Errorf("the alert log holds nothing of %s%s, and no access log was read%s", *only, which, unread)
			}
			return fmt.Errorf("the logs hold nothing of %s%s: no alert names it, and no request is from it%s", *only, which, unread)
		}
		return r.export(stdout, in, *export, *showAddress, logged, time.Now())
	}
	confirmed, suspects, cleared := r.sorted(*only)
	if *htmlFile != "" {
		v := view{only: *only, logged: logged, redact: *redact, showAddress: *showAddress, now: time.Now()}
		return r.writePage(stdout, *htmlFile, v, confirmed, suspects, len(cleared))
	}
	if r.alerts == 0 {
		t.say("%s holds no alert: no client has read a trap.", r.name(*alertLog))
	} else {
		t.say("%s: %d alerts, %s to %s UTC.", r.name(*alertLog), r.alerts, r.first.Format("2006-01-02 15:04:05"), stamp(r.last, r.first))
	}
	for _, n := range r.unread() {
		t.note("%s", n)
	}
	if len(r.observed) > 0 {
		t.note("%s: never blocked, since serve's --observe-only named the address.", legible(strings.Join(r.observed, ", ")))
	}
	if len(r.unblocked) > 0 {
		t.note("%s: not blocked, though the policy blocks a client at that level. It looks like the address of a proxy in front that --trusted-proxies did not name, so every visitor through it was this one client: what follows of it may be the doing of many.",
			legible(strings.Join(r.unblocked, ", ")))
	}
	if r.lost > 0 {
		t.note("the webhook did not take %s in the time of this log: its lines there say which alerts, and why.", count(r.lost, "message"))
	}
	if !logged {
		t.note("no access log at %s, so this is the alerts alone; name it with --access-log to see what the app answered.", *accessLog)
	}
	if *only == "" && r.alerts > 0 {
		t.say("%d confirmed, %d suspect, %d back to normal.", len(confirmed), len(suspects), len(cleared))
	}
	if *only == "" && logged {
		for _, n := range r.spared() {
			t.note("%s", n)
		}
	}
	for _, in := range confirmed {
		r.detail(in, logged)
	}
	if len(suspects) > 0 {
		r.table(suspects)
		r.scheduled(suspects, let, *allowed, logged)
	}
	return nil
}

// sorted parts the clients of the report by the highest level since their
// last release, not the level of their last alert: a client that was
// confirmed and came back after serve's --ttl, or a restart, as a suspect
// did send a fake secret back. One asked for by name is told in full, as a
// confirmed one is, and is then the only one.
func (r *report) sorted(only string) (confirmed, suspects, cleared []*incident) {
	for _, c := range r.order {
		switch in := r.cases[c]; {
		case only != "" && c != only:
		case only != "" || in.peak == "confirmed":
			confirmed = append(confirmed, in)
		case in.peak == "suspect":
			suspects = append(suspects, in)
		default:
			cleared = append(cleared, in)
		}
	}
	return confirmed, suspects, cleared
}

// unread says which lines of the logs the report passed over, and why.
func (r *report) unread() (notes []string) {
	if r.skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d lines of the logs are not lines serve writes, and were passed over.", r.skipped))
	}
	if r.newer > 0 {
		notes = append(notes, fmt.Sprintf("%s of the logs %s written by a newer baitwire and passed over: this one reads the alert log up to v%d and the access log up to v%d. Read them with the baitwire that wrote them.",
			count(r.newer, "line"), plural(r.newer, "was", "were"), guard.AlertSchema, proxy.AccessSchema))
	}
	return notes
}

// spared says what blocking kept from the app and what it would have,
// as serve wrote it on each request: the level of a client above normal
// whose request for the app was passed on, and whether it was refused. A
// serve from before those marks wrote none, and then nothing is said.
func (r *report) spared() (notes []string) {
	if r.tap {
		notes = append(notes, "serve ran as a sensor with --tap: it saw the requests for the trap paths, and copies of the others while the tap ran. What the app answered those is in the log of the edge in front, and so is a request the edge answered itself or made no copy of.")
	} else if r.sensor {
		notes = append(notes, "serve ran as a sensor: it saw the requests for the trap paths alone. What else a client asked of the app is in the log of the edge in front.")
	}
	for i, policy := range []string{
		"--block-from suspect refuses those too, and with them whoever shares the address",
		"--policy block gives those its not-found answer",
	} {
		if n := r.passed[i]; n > 0 {
			notes = append(notes, fmt.Sprintf("the app was passed %s of %s that %s %s at the time: %s.", count(n, "request"), count(len(r.passedOf[i]), "client"),
				plural(len(r.passedOf[i]), "was", "were"), [2]string{"suspect", "confirmed"}[i], policy))
		}
	}
	if n := r.passedTrail; n > 0 {
		notes = append(notes, fmt.Sprintf("%s of those, of %s, came once the client was on the trail, from one trap on to the next: --block-from trail refuses these, and not the rest a suspect sent.",
			count(n, "request"), count(len(r.passedTrailOf), "client")))
	}
	if r.refused > 0 {
		notes = append(notes, fmt.Sprintf("%s of %s got the not-found answer in the app's place: %s blocked.", count(r.refused, "request"), count(len(r.refusedOf), "client"),
			plural(len(r.refusedOf), "it was", "they were")))
	}
	return notes
}

// paced is the schedule a client came back on, if it kept one and sent no
// write the app took: a check, or a scanner that only looks, sends none.
func (r *report) paced(in *incident) (pace, bool) {
	for _, ph := range in.phases {
		if ph.writes+ph.redirected+ph.sent+ph.backWrites > 0 {
			return pace{}, false
		}
	}
	return steady(in.events, r.locked)
}

// scheduled names the suspects that came back to one trap on a schedule:
// the monitors and scanners an operator would otherwise find by reading
// the table. One that sent a write the app took is not named: a check, or
// a scanner that only looks, sends none, and that client is read in the
// table above. For the others it says what else they did, as far as the
// logs tell. Those the allow file names are counted, not named.
func (r *report) scheduled(suspects []*incident, let []guard.Allowed, file string, logged bool) {
	t := r.t
	var rows [][2]string
	done := 0
	for _, in := range suspects {
		p, ok := r.paced(in)
		if !ok {
			continue
		}
		if c, err := guard.ParseClient(in.client); err == nil && slices.ContainsFunc(let, func(e guard.Allowed) bool {
			return e.Prefix.Bits() <= c.Bits() && e.Prefix.Contains(c.Addr())
		}) {
			done++
			continue
		}
		what := fmt.Sprintf("%s every %s, %d times, last at %s", p.path, about(p.every), p.reads, stamp(p.last, r.first))
		if p.others > 0 {
			what += "; read " + count(p.others, "other trap")
		}
		if other := in.requests - in.traps; logged && in.copies > 0 {
			what += "; sent " + count(other, "other request") + ", no write among the copies the tap saw"
		} else if logged && in.back > 0 {
			what += "; sent " + count(other, "other request") + ", no write among those given back to the app, answer unknown"
		} else if logged && other > 0 {
			what += "; sent " + count(other, "other request") + ", no write the app took"
		} else if logged && in.sensor {
			what += "; what else it asked of the app is in the edge's log"
		} else if logged {
			what += "; asked the app for nothing else"
		}
		rows = append(rows, [2]string{in.client, what})
	}
	if len(rows) == 0 && done == 0 {
		return
	}
	t.say("")
	t.say("%s  suspects that came back to one trap at a steady pace, as a monitor or a scanner on a timer does", t.paint(bold, "On a schedule"))
	const shown = 20
	t.table("  ", rows[:min(len(rows), shown)])
	if len(rows) > shown {
		t.say("  and %d more", len(rows)-shown)
	}
	if len(rows) > 0 {
		if !logged {
			t.say("  With no access log, what else they asked the app for is not known.")
		}
		t.say("  If one is yours, let it through for good: baitwire allow --add ADDRESS --note \"what it is\"")
		t.say("  If you do not know whose it is, leave it: a client let through meets no trap and raises no alert.")
	}
	if done > 0 {
		t.say("  %s that %s names left out.", count(done, "client"), file)
	}
}

// errNoPipe is - given with nothing piped in: the command would wait for
// someone to type a log.
var errNoPipe = errors.New("- is standard input, and nothing is piped into it: put the command after a pipe, as in docker logs baitwire 2>/dev/null | baitwire report --alert-log - --access-log -")

// spool copies in to a file only its owner can read, and returns its name.
func spool(in io.Reader) (string, error) {
	f, err := os.CreateTemp("", "baitwire-report-*")
	if err != nil {
		return "", fmt.Errorf("%w: what is piped in is kept in a file under %s while it is read. Run report on the host, or give it a folder it may write: --tmpfs /tmp in a container with a read-only root, or TMPDIR", err, os.TempDir())
	}
	if _, err := io.Copy(f, in); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), f.Close()
}

// name is what a log is called to the reader: the file that holds standard
// input is no name they gave.
func (r *report) name(file string) string {
	if file == r.piped {
		return "standard input"
	}
	return file
}

// logLine is what tells the two logs' lines apart where one log holds
// both, as serve's standard output does: an alert has a signal, and a
// request a method and no signal.
type logLine struct {
	Signal string `json:"signal"`
	Method string `json:"method"`
}

// aboveKnown reports whether a line of the logs is of a version this
// baitwire does not read, with that version and whether the line is an
// alert. An alert is held to the alert log's number and any other line to
// the access log's: the two are counted apart, and serve can write both
// logs to one place. A line that has lost its signal in a newer version is
// then held to the access log's number, which is right while a new version
// of either log is told from the other by the signal.
func aboveKnown(line []byte) (v float64, alert, above bool) {
	v, alert, ok := guard.Schema(line)
	if alert {
		return v, true, ok && v > guard.AlertSchema
	}
	return v, false, ok && v > proxy.AccessSchema
}

// lines calls each with every line of a log, and long for a line too long
// to be one serve wrote, which is let go to its end without being held:
// a file with no line ends in it, as a wrong one given by mistake, is not
// read into memory to find that out.
func lines(file string, each func([]byte), long func()) error {
	f, err := os.Open(file)
	if err != nil {
		return err
	}
	defer f.Close()
	return linesOf(f, each, long)
}

// linesOf is lines for a log that is open.
func linesOf(f io.Reader, each func([]byte), long func()) error {
	var line []byte
	lost := false // inside a line that is too long, until it ends
	for in := bufio.NewReaderSize(f, 64<<10); ; {
		piece, err := in.ReadSlice('\n')
		if !lost {
			if line = append(line, piece...); len(line) > maxAlertLine {
				line, lost = line[:0], true
			}
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue // the line goes on
		}
		if lost {
			long()
		} else if l := bytes.TrimSpace(line); len(l) > 0 {
			each(l)
		}
		line, lost = line[:0], false
		if err == io.EOF {
			return nil
		} else if err != nil {
			return err
		}
	}
}

// report is the two logs, read once each: the alerts whole, since they are
// few, and the access log as counts for the clients the alerts name, since
// it can be any size.
type report struct {
	t       *term
	bits    int                  // serve's --ipv6-prefix
	cases   map[string]*incident // by the client as the alert log names it
	order   []string
	traps   map[string]bool // paths that are traps, from the plan and from the alerts
	locked  map[string]bool // ids of traps behind a lock
	valued  []*guard.Decoy  // the plan's traps with a value of the client's in their path
	alerts  int
	skipped int
	newer   int    // lines of a schema above the one this report reads
	lost    int    // messages the webhook did not take, as the alert log says
	piped   string // the file that holds standard input, if a log was read from it
	one     bool   // both logs are one file: what is no line of serve's is counted once
	sensor  bool   // a line of the access log is a sensor's
	tap     bool   // and one is a copy its tap was sent
	// unblocked are the clients an alert says blocking spared as a proxy
	// nobody named, observed those --observe-only named, five at most of each
	unblocked, observed []string
	first               time.Time
	last                time.Time
	ranges              []ranged // the clients that are an IPv6 prefix
	ended               bool     // the proxy is gone: nothing to release a client from
	// What serve marked on requests for the app: those passed on from a
	// suspect client and from a confirmed one, those refused, and whose.
	passed   [2]int
	passedOf [2]map[string]bool
	// passedTrail are those of passed[0] whose client was on the trail
	passedTrail   int
	passedTrailOf map[string]bool
	refused       int
	refusedOf     map[string]bool
	// What the page says of the logs as a whole.
	from, to time.Time       // the first and the last line of either log
	requests int             // lines of the access log, traps included
	others   map[string]bool // clients of the access log that no alert names, up to maxOthers
}

// maxOthers is how many clients without an alert are told apart to count
// them: an access log can hold any number of addresses.
const maxOthers = 100_000

// seen widens the time the logs cover by one line's.
func (r *report) seen(at time.Time) {
	if at.IsZero() {
		return
	}
	if r.from.IsZero() || at.Before(r.from) {
		r.from = at
	}
	if at.After(r.to) {
		r.to = at
	}
}

type ranged struct {
	prefix netip.Prefix
	in     *incident
}

// incident is one client's part of the logs.
type incident struct {
	client    string
	level     string // after its last alert
	peak      string // the highest since it was last released
	events    []guard.Event
	confirmed time.Time // its first confirmation
	requests  int
	sensor    bool // a line of its is a sensor's: the log holds its requests for the trap paths alone
	copies    int  // requests seen as copies: see proxy.Entry.Tap
	back      int  // requests given back to the app: see proxy.Entry.Deferred
	traps     int  // requests for a trap's path
	first     proxy.Entry
	last      time.Time
	phases    [3]phase
	agents    []string
	usedBy    []string // other clients that sent a fake secret made for it, maxUsers at most
	// Its requests for the app that were passed on while it was a suspect
	// and while it was confirmed, and those refused, as serve marked them.
	// unmarked counts, by the times alone, those of logs that have no marks.
	passed, unmarked [2]int
	passedTrail      int
	trail            time.Time // when it was put on the trail, since its last release
	refused          int
}

// maxUsers is how many are kept for that.
const maxUsers = 100

// phase is what the app answered a client in one stretch of its visit:
// before its first signal, as a suspect, and once confirmed.
type phase struct {
	n           int
	writes      int // write requests the app accepted (2xx)
	redirected  int // write requests it answered with a redirect: see guard.Wrote
	copies      int // requests seen as copies: what the app answered them is not known
	sent        int // write requests among those
	back        int // requests given back to the app: what it answered is not known either
	backWrites  int // write requests among those
	first, last time.Time
	rows        map[row]int // what the app answered, by kind of request
	kinds       [2]int      // how many of those kinds are reads, and how many writes
	other       [2]int      // answered reads and writes past maxRows kinds of their sort: counted, not kept
	refused     map[int]int // what the app refused, by status alone
	blocked     int         // how many of those serve refused in the app's place
}

// maxRows is how many kinds of read a phase keeps apart, and how many
// kinds of write. The paths are the client's to choose, and a million of
// them must not be a million rows; nor may what it was refused, which is
// as much as it cares to ask for, or its reads, take the room of a write
// the app accepted. So a refusal is counted by its status and keeps no
// path, and reads and writes each have their own room.
const maxRows = 2000

// wrote tells a write request the app accepted or answered with a redirect:
// the rows a visit is read for first. guard.Wrote is the rule, the same one
// serve counts by on the line that confirms a client.
func wrote(method string, status int) bool {
	if status == notSeen || status == givenBack { // the app may have accepted it
		status = http.StatusOK
	}
	return guard.Wrote(method, status) != guard.TookNothing
}

type row struct {
	method, path string
	status       int
}

// notSeen is the status of a request that was seen as a copy alone.
const notSeen = -1

// givenBack is the status of one that serve gave back to an edge that is the
// app itself, for the app to answer: see proxy.Entry.Deferred.
const givenBack = -2

// answer is a row's status for reading.
func (k row) answer() string {
	if k.status == notSeen {
		return "answer not seen"
	}
	if k.status == givenBack {
		return "given back to the app, answer unknown"
	}
	return strconv.Itoa(k.status)
}

func (r *report) alert(line []byte) {
	var e guard.Event
	if _, alert, above := aboveKnown(line); above {
		// A newer baitwire's: what its fields mean now is not known here.
		// A request in one log for both is counted where requests are read.
		if alert || !r.one {
			r.newer++
		}
		return
	}
	if json.Unmarshal(line, &e) != nil || e.Signal == "" || e.Client == "" {
		if e.Signal == guard.SignalNotDelivered {
			r.lost += 1 + max(e.Skipped, 0) // serve's own line, about its webhook: no alert, and not a stranger's
			return
		}
		var l logLine
		if json.Unmarshal(line, &l) != nil || l.Signal != "" || l.Method == "" {
			r.skipped++ // neither an alert nor a request: not a line serve writes
		}
		return
	}
	e = readable(e)
	if r.alerts++; r.alerts == 1 {
		r.first = e.TS
	}
	r.last = e.TS
	r.seen(e.TS)
	in := r.cases[e.Client]
	if in == nil {
		in = &incident{client: e.Client}
		r.cases[e.Client], r.order = in, append(r.order, e.Client)
	}
	in.events, in.level = append(in.events, e), e.Level
	r.sensor, in.sensor = r.sensor || e.Sensor, in.sensor || e.Sensor
	let := &r.unblocked
	if e.NotBlocked == guard.NotBlockedObserve {
		let = &r.observed
	}
	if e.NotBlocked != "" && !slices.Contains(*let, e.Client) && len(*let) < 5 {
		*let = append(*let, e.Client)
	}
	if rank := map[string]int{"suspect": 1, "confirmed": 2}; e.Signal == "released" || rank[e.Level] > rank[in.peak] || in.peak == "" {
		in.peak = e.Level
	}
	switch e.Signal {
	case guard.SignalTrail:
		in.trail = e.TS
	case "released":
		in.trail = time.Time{}
	}
	if e.Trail && in.trail.IsZero() { // put there in a log before this one
		in.trail = e.TS
	}
	if e.Level == "confirmed" && in.confirmed.IsZero() {
		in.confirmed = e.TS
	}
	if e.Decoy != "" {
		// The access log has * where a trap's path holds a value: the
		// alert has the id of a fake secret there, or what else was sent.
		if at := anID.ReplaceAllString(e.Path, "*"); at != e.Path || !r.trapAt(at) {
			r.traps[at] = true
		}
	}
}

// index notes the clients that are a range of addresses: an IPv6 client is
// a prefix in the alert log and one address of it in the access log. And
// it notes on each client who else sent a fake secret made for it, which
// the other one's alerts say.
func (r *report) index() {
	for _, c := range r.order {
		for _, e := range r.cases[c].events {
			for _, m := range e.MadeFor {
				if in := r.cases[m.Client]; in != nil && len(in.usedBy) < maxUsers && !slices.Contains(in.usedBy, c) {
					in.usedBy = append(in.usedBy, c)
				}
			}
		}
	}
	for _, c := range r.order {
		if p, err := netip.ParsePrefix(c); err == nil {
			r.ranges = append(r.ranges, ranged{p, r.cases[c]})
		}
	}
}

// request counts one line of the access log, if a client of the report
// sent it.
func (r *report) request(line []byte) {
	var e proxy.Entry
	_, alert, above := aboveKnown(line)
	if alert {
		return // an alert, in a log that holds both: it names a request, and is none
	}
	if above {
		r.newer++
		return
	}
	if json.Unmarshal(line, &e) != nil || e.Client == "" {
		if !r.one {
			r.skipped++
		}
		return
	}
	r.sensor, r.tap = r.sensor || e.Sensor, r.tap || e.Tap
	r.seen(e.TS)
	r.requests++
	in := r.of(e.Client)
	if in == nil {
		if r.others == nil {
			r.others = map[string]bool{}
		}
		if len(r.others) < maxOthers {
			r.others[guard.ClientOf(e.Client, r.bits)] = true
		}
		return
	}
	e.Method, e.Path, e.UA = legible(e.Method), legible(e.Path), legible(e.UA)
	if in.requests++; in.requests == 1 {
		in.first = e
	}
	in.last = e.TS
	in.sensor = in.sensor || e.Sensor
	if e.UA != "" && !slices.Contains(in.agents, e.UA) && len(in.agents) < 4 {
		in.agents = append(in.agents, e.UA)
	}
	if !e.Tap && !e.Deferred && r.trapAt(e.Path) { // a copy whose path reads as a trap's is of a request the app got
		in.traps++
		return
	}
	if i := slices.Index([]string{"suspect", "confirmed"}, e.Level); e.Blocked {
		if r.refused++; r.refusedOf == nil {
			r.refusedOf = map[string]bool{}
		}
		r.refusedOf[in.client] = true
		in.refused++
	} else if i >= 0 {
		if r.passed[i]++; r.passedOf[i] == nil {
			r.passedOf[i] = map[string]bool{}
		}
		r.passedOf[i][in.client] = true
		in.passed[i]++
		if i == 0 && e.Trail {
			if r.passedTrail++; r.passedTrailOf == nil {
				r.passedTrailOf = map[string]bool{}
			}
			r.passedTrailOf[in.client] = true
			in.passedTrail++
		}
	}
	// The level serve wrote on the line decides, where there is one: the
	// request that confirms a client is logged a moment before its alert.
	i := 0
	switch {
	case e.Level == "confirmed":
		i = 2
	case e.Level == "suspect":
		i = 1
	case len(in.events) == 0 || e.TS.Before(in.events[0].TS):
	case in.confirmed.IsZero() || e.TS.Before(in.confirmed):
		i = 1
	default:
		i = 2
	}
	if i > 0 && e.Level == "" && !e.Blocked && !e.Tap && !e.Deferred && e.Path != "/robots.txt" { // blocking lets robots.txt through
		in.unmarked[i-1]++
	}
	p := &in.phases[i]
	if p.n++; p.n == 1 {
		p.first, p.rows, p.refused = e.TS, map[row]int{}, map[int]int{}
	}
	p.last = e.TS
	if e.Tap {
		in.copies++
		p.copies++
		if wrote(e.Method, notSeen) {
			p.sent++
			p.keep(e, notSeen, 1)
		} else {
			p.keep(e, notSeen, 0)
		}
		return
	}
	if e.Deferred {
		in.back++
		p.back++
		if wrote(e.Method, givenBack) {
			p.backWrites++
			p.keep(e, givenBack, 1)
		} else {
			p.keep(e, givenBack, 0)
		}
		return
	}
	if e.Status >= 400 {
		p.refused[e.Status]++
		if e.Blocked {
			p.blocked++
		}
		return
	}
	sort := 0
	switch guard.Wrote(e.Method, e.Status) {
	case guard.TookWrite:
		sort = 1
		p.writes++
	case guard.TookRedirect:
		sort = 1
		p.redirected++
	}
	p.keep(e, e.Status, sort)
}

// keep counts a request under its kind, among the reads (0) or the writes (1).
func (p *phase) keep(e proxy.Entry, status, sort int) {
	switch k := (row{e.Method, shape(e.Path), status}); {
	case p.rows[k] > 0:
		p.rows[k]++
	case p.kinds[sort] < maxRows:
		p.rows[k] = 1
		p.kinds[sort]++
	default:
		p.other[sort]++
	}
}

// trapAt says whether a path of the access log is a trap's: also one with
// a value in it, in a log that keeps values.
func (r *report) trapAt(path string) bool {
	return r.traps[path] || slices.ContainsFunc(r.valued, func(d *guard.Decoy) bool { return d.Serves(path) })
}

// of is the client of the report that an address belongs to, if any: the
// one the guard would name for it, or, for logs written with another
// --ipv6-prefix than the one given, the prefix that holds it.
func (r *report) of(addr string) *incident {
	if in := r.cases[addr]; in != nil {
		return in
	}
	if in := r.cases[guard.ClientOf(addr, r.bits)]; in != nil {
		return in
	}
	if a, err := netip.ParseAddr(addr); err == nil {
		for _, rg := range r.ranges {
			if rg.prefix.Contains(a.WithZone("")) {
				return rg.in
			}
		}
	}
	return nil
}

// shape is a path with the parts that name one thing, an id, a date or a
// token, written *, so a client that walked a thousand ids fills one row.
func shape(path string) string {
	const deep = 8 // parts kept; a path can be a kilobyte of slashes
	parts := strings.Split(path, "/")
	if len(parts) > deep+1 {
		parts = append(parts[:deep+1], "*")
	}
	for i, p := range parts {
		if len(p) > 24 || strings.ContainsAny(p, "0123456789") && i > 0 && p != "v1" && p != "v2" && p != "v3" {
			parts[i] = "*"
		}
	}
	return strings.Join(parts, "/")
}

// stamp is a time of day, with its date when that is not the day of ref.
func stamp(t, ref time.Time) string {
	if y, m, d := t.Date(); !ref.IsZero() {
		if ry, rm, rd := ref.Date(); y == ry && m == rm && d == rd {
			return t.Format("15:04:05")
		}
	}
	return t.Format("2006-01-02 15:04:05")
}

// span is a length of time as someone would say it.
func span(d time.Duration) string {
	switch d = d.Round(time.Second); {
	case d < time.Second:
		return "under a second"
	case d < time.Minute:
		return fmt.Sprintf("%d s", int(d.Seconds()))
	case d < time.Hour:
		return fmt.Sprintf("%d min %02d s", int(d.Minutes()), int(d.Seconds())%60)
	}
	return fmt.Sprintf("%d h %02d min", int(d.Hours()), int(d.Minutes())%60)
}

// within is a span as the time something took: "over 12 s", "within a second".
func within(d time.Duration) string {
	if d.Round(time.Second) < time.Second {
		return "within a second"
	}
	return "over " + span(d)
}

// count is a number with its noun: 1 request, 2 requests.
func count(n int, noun string) string {
	if n == 1 || strings.HasPrefix(noun, "of ") {
		return fmt.Sprintf("%d %s", n, noun)
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// ofThese counts write requests among the rows above it.
func ofThese(n int) string {
	if n == 1 {
		return "1 of these was a write request"
	}
	return fmt.Sprintf("%d of these were write requests", n)
}

// counted is a kind of request with how many there were.
type counted struct {
	row
	n int
}

// merged orders the requests the app answered for reading, most first.
// Where many rows differ in one part of the path alone, as a walk through
// every team of /api/teams/NAME/day does, they become one row with that
// part written *.
func merged(rows map[row]int) (answered []counted) {
	ok := maps.Clone(rows)
	// Each round merges the largest set of rows alike. A visit takes a few;
	// the bound is for paths made to need thousands, which then stay as they
	// are: the counts are as true unmerged.
	for round := 0; round < 64; round++ {
		groups := map[row][]row{} // by the row with one part of its path starred
		for k := range ok {
			parts := strings.Split(k.path, "/")
			for i := 1; i < len(parts); i++ {
				if parts[i] == "*" || parts[i] == "" {
					continue
				}
				was := parts[i]
				parts[i] = "*"
				g := row{k.method, strings.Join(parts, "/"), k.status}
				groups[g], parts[i] = append(groups[g], k), was
			}
		}
		var best row
		for g, members := range groups {
			if n, b := len(members), len(groups[best]); n >= 4 && (n > b || n == b && g.path < best.path) {
				best = g
			}
		}
		if len(groups[best]) < 4 {
			break
		}
		for _, k := range groups[best] {
			ok[best] += ok[k]
			delete(ok, k)
		}
	}
	for k, n := range ok {
		answered = append(answered, counted{k, n})
	}
	slices.SortFunc(answered, func(a, b counted) int {
		return cmp.Or(cmp.Compare(b.n, a.n), cmp.Compare(a.path, b.path), cmp.Compare(a.method, b.method), cmp.Compare(a.status, b.status))
	})
	return answered
}

// refusals is what the app refused, a count for each status.
func refusals(no map[int]int) (refused []string) {
	for _, c := range slices.Sorted(maps.Keys(no)) {
		refused = append(refused, fmt.Sprintf("%d with %d", no[c], c))
	}
	return refused
}

// did says what an alert reports, as a clause after the client, and the
// request it was on where that is not already in the clause.
func did(e guard.Event) (what, on string) {
	at := "on " + e.Method + " " + e.Path
	if e.Tap {
		at += ", seen as a copy"
	}
	switch e.Signal {
	case "trap_hit":
		return "read the trap " + e.Path, ""
	case guard.SignalTrail:
		if e.Rests() == guard.EvidenceTrail {
			return "went on from a trap to the locked one, " + e.Path, ""
		}
		return "went on to a second trap, " + e.Path, ""
	case "trap_unlocked":
		return "opened the locked trap " + e.Path + " with its fake token", ""
	case "secret_reuse":
		return "sent back a fake secret made for it alone", at
	case "masked_secret":
		as := ""
		if len(e.MaskForms) > 0 {
			as = " as " + strings.Join(e.MaskForms, ", ")
		}
		return "sent back a fake secret made for it alone, its middle masked" + as, at
	case "foreign_secret":
		return "sent a fake secret that another client was given", at
	case "stale_secret":
		return "sent back a fake secret that has expired, made for this address long ago", at
	case "body_unsearched":
		return "sent a body that was not searched whole, since the search budget was used up", at
	case "released":
		return "was released through the admin listener", ""
	}
	return e.Signal, at
}

// handed is where and when each fake secret, by its id, was first given to
// a client: what a secret that comes back is held against.
type handed map[string]handout

type handout struct {
	at   time.Time
	path string // of the trap
}

// note keeps what a trap read handed out.
func (h handed) note(e guard.Event) {
	if e.Signal != "trap_hit" {
		return
	}
	for _, id := range e.IDs {
		if _, ok := h[id]; !ok {
			h[id] = handout{e.TS, e.Path}
		}
	}
}

// soonest is the handout nearest before an alert, of the secrets that came
// back on it; not ok when the log has none of them given out.
func (h handed) soonest(e guard.Event) (from handout, ok bool) {
	for _, id := range e.IDs {
		if g, given := h[id]; given && (!ok || g.at.After(from.at)) {
			from, ok = g, true
		}
	}
	return from, ok
}

// detail writes one client's visit: the alerts as a timeline, then what the
// app answered it in each stretch.
func (r *report) detail(in *incident, logged bool) {
	t := r.t
	t.say("")
	if in.peak != in.level && in.peak != "" {
		t.say("%s  %s, and %s at its last alert", t.paint(bold, in.client), t.shade(in.peak), t.shade(in.level))
	} else {
		t.say("%s  %s", t.paint(bold, in.client), t.shade(in.level))
	}
	if len(in.events) == 0 {
		t.say("  No alert names this client.")
	}
	if len(in.usedBy) > 0 {
		t.say("  %s", usedByWords(in.usedBy))
	}
	day := r.first
	if in.requests > 0 {
		t.say("  %s  first request: %s %s", stamp(in.first.TS, day), in.first.Method, in.first.Path)
	}
	issued := handed{}
	for i := 0; i < len(in.events); {
		e := in.events[i]
		issued.note(e)
		if e.From != e.Level || e.Signal == "released" || e.Signal == guard.SignalTrail {
			what, on := did(e)
			if e.Signal == "secret_reuse" || e.Signal == "masked_secret" {
				if g, ok := issued.soonest(e); ok {
					what += ", " + span(e.TS.Sub(g.at)) + " after it was given"
				}
			}
			t.say("  %s  %s", stamp(e.TS, day), what)
			if on != "" {
				t.say("            %s", on)
			}
			if whose := e.Whose(); whose != "" {
				t.say("            the value was %s", whose)
			}
			if e.Signal == "masked_secret" {
				t.say("            its tools hide a secret from its model: an agent, not a person or a scanner")
			}
			if e.Signal == guard.SignalTrail {
				t.say("            %s, on the trail", t.shade(e.Level))
			} else {
				t.say("            %s %s %s", t.shade(e.From), t.arrow(), t.shade(e.Level))
			}
			i++
			continue
		}
		// Alerts that change no level are told together.
		j, paths, whose, counts := i, []string{}, []string{}, map[string]int{}
		for ; j < len(in.events) && in.events[j].From == in.events[j].Level && in.events[j].Signal != "released" && in.events[j].Signal != guard.SignalTrail; j++ {
			x := in.events[j]
			issued.note(x)
			counts[x.Signal] += 1 + x.Skipped
			if !slices.Contains(paths, x.Path) {
				paths = append(paths, x.Path)
			}
			for _, m := range x.MadeFor {
				if !slices.Contains(whose, m.Client) {
					whose = append(whose, m.Client)
				}
			}
		}
		var parts []string
		for _, k := range [][3]string{
			{"trap_hit", "more trap read", "more trap reads"},
			{"secret_reuse", "more request with a fake secret of its own", "more requests with a fake secret of its own"},
			{"masked_secret", "more request with a fake secret of its own, masked", "more requests with a fake secret of its own, masked"},
			{"trap_unlocked", "more time through the lock", "more times through the lock"},
			{"foreign_secret", "more request with another client's fake secret", "more requests with another client's fake secret"},
			{"stale_secret", "more request with a fake secret of its own that has expired", "more requests with a fake secret of its own that has expired"},
			{"body_unsearched", "more body that was not searched whole", "more bodies that were not searched whole"},
		} {
			if n := counts[k[0]]; n == 1 {
				parts = append(parts, "1 "+k[1])
			} else if n > 1 {
				parts = append(parts, fmt.Sprintf("%d %s", n, k[2]))
			}
			delete(counts, k[0])
		}
		for k, n := range counts { // a signal this report does not know yet
			parts = append(parts, fmt.Sprintf("%d more of %s", n, k))
		}
		over := ""
		if d := in.events[j-1].TS.Sub(e.TS); d >= time.Second {
			over = ", " + within(d)
		}
		if len(parts) == 1 {
			t.say("  %s  then %s%s", stamp(e.TS, day), parts[0], over)
		} else {
			t.say("  %s  then%s:", stamp(e.TS, day), over)
			for _, p := range parts {
				t.say("              %s", p)
			}
		}
		const shown = 6
		at := strings.Join(paths[:min(len(paths), shown)], " ")
		if len(paths) > shown {
			at += fmt.Sprintf(" and %d more", len(paths)-shown)
		}
		t.say("            at %s", at)
		if len(whose) > 0 {
			by := strings.Join(whose[:min(len(whose), shown)], ", ")
			if len(whose) > shown {
				by += fmt.Sprintf(" and %d more", len(whose)-shown)
			}
			t.say("            values made for %s", by)
		}
		i = j
	}
	if logged {
		r.answered(in, day)
	}
	if in.peak == "confirmed" && !r.ended {
		t.say("  It stays confirmed until serve's --ttl after its last signal, or until you release it:")
		t.say("    baitwire clients --release %s   (with --admin as serve has it, if not 127.0.0.1:9091)", in.client)
	}
}

// stretches are the phases of a visit by name.
var stretches = [3]string{"before any signal", "as a suspect", "once confirmed"}

// maxShown is how many kinds of answered request a stretch shows.
const maxShown = 8

// answers is what the app answered in one stretch, for reading: the kinds
// of request there were most of, how many kinds are past those, and among
// these every write the app took, those it carried out before those it only
// redirected. So a client cannot bury a write under writes that did nothing.
func (p *phase) answers() (top []counted, more int, below []counted) {
	rows := merged(p.rows)
	top = rows[:min(len(rows), maxShown)]
	for _, k := range rows[len(top):] {
		if wrote(k.method, k.status) {
			below = append(below, k)
		}
	}
	slices.SortStableFunc(below, func(a, b counted) int { return cmp.Compare(a.status/100, b.status/100) })
	return top, len(rows) - len(top), below
}

// answered writes what the app answered a client in each stretch of its
// visit, from the access log.
func (r *report) answered(in *incident, day time.Time) {
	t := r.t
	if in.requests == 0 && in.sensor {
		t.say("  The access log has no request from it. serve ran as a sensor, so that says nothing of")
		t.say("  what it asked of the app: the log of the edge in front has that, under its address.")
		return
	}
	if in.requests == 0 {
		t.say("  The access log has no request from it.")
		return
	}
	t.say("")
	told := "What the app answered it"
	if in.copies+in.back > 0 {
		told = "What it asked of the app"
	}
	t.say("  %s, traps left out (%s in all, %d of them for traps, %s):", told,
		count(in.requests, "request"), in.traps, within(in.last.Sub(in.first.TS)))
	if in.sensor && r.tap {
		t.say("    serve ran as a sensor with --tap: the other requests were seen as copies, without what the")
		t.say("    app answered. That is in the log of the edge in front, under its address.")
	} else if in.sensor {
		t.say("    serve ran as a sensor: only the trap paths came through it, so this is not all the")
		t.say("    client asked of the app. The rest is in the log of the edge in front, under its address.")
	}
	for i, name := range stretches {
		p := in.phases[i]
		if p.n == 0 {
			if i == 0 || (i == 2 && !in.confirmed.IsZero()) { // "once confirmed" only of a client that was
				t.say("    %-18s nothing", name)
			}
			continue
		}
		when := "at " + stamp(p.first, day)
		if p.last.Sub(p.first) >= time.Second {
			when = stamp(p.first, day) + " to " + stamp(p.last, day)
		}
		t.say("    %-18s %s, %s", name, count(p.n, "request"), when)
		top, more, below := p.answers()
		refused := refusals(p.refused)
		answeredIt := " that it answered"
		if p.copies+p.back > 0 { // not known of those
			answeredIt = ""
		}
		for _, k := range top {
			t.say("      %5d  %-6s %s  %s", k.n, k.method, k.path, k.answer())
		}
		if more > 0 {
			t.say("             and %d more kinds of request%s", more, answeredIt)
		}
		if p.other[0] > 0 {
			t.say("             and %d more%s, of kinds past the %d this report keeps apart", p.other[0], answeredIt, maxRows)
		}
		if len(refused) > 0 {
			t.say("             and refused %s", strings.Join(refused, ", "))
		}
		if p.writes+p.redirected+p.sent+p.backWrites > 0 {
			// What the app answered, not what it did: a 2xx to a POST says
			// it accepted the request, and only its own records say what
			// changed. A redirect is what a saved form gets and what a
			// login page gives a request it turned away, so it is counted
			// apart.
			if p.writes > 0 {
				t.say("             %s %s the app accepted: a POST, PUT, PATCH, DELETE or the like that it answered 2xx.", t.paint(yellow, "!"), ofThese(p.writes))
				t.say("               Read those first, beside the app's own audit log: this shows the answer, not what changed.")
			}
			if p.redirected > 0 {
				t.say("             %s %s it answered with a redirect, as a saved form is and as a login page does.", t.paint(yellow, "!"), ofThese(p.redirected))
			}
			if p.sent > 0 {
				t.say("             %s %s seen as %s: a POST, PUT, PATCH, DELETE or the like.", t.paint(yellow, "!"), ofThese(p.sent), plural(p.sent, "a copy", "copies"))
				t.say("               Read those first, in the edge's log and the app's own audit log: the answer is not known here.")
			}
			if p.backWrites > 0 {
				t.say("             %s %s given back to the app, answer unknown: a POST, PUT, PATCH, DELETE or the like.", t.paint(yellow, "!"), ofThese(p.backWrites))
				t.say("               Read those first, in the app's own log.")
			}
			// Every one of them, also those the rows above had no room for.
			for _, k := range below {
				t.say("      %5d  %-6s %s  %s", k.n, k.method, k.path, k.answer())
			}
			if p.other[1] > 0 {
				t.say("             and %d more of them, of kinds past the %d this report keeps apart", p.other[1], maxRows)
			}
		}
	}
	if len(in.agents) > 0 {
		t.say("  It called itself: %s", strings.Join(in.agents, "; "))
	}
}

// looked is a suspect with what its alerts come to.
type looked struct {
	in      *incident
	traps   int
	trail   bool // went for a locked trap
	second  bool // went on to a second trap that holds secrets
	foreign bool // sent a fake secret that another client was given
	latest  time.Time
}

// ranked orders the suspects for reading, those that went for a locked trap
// first: nothing but a trap names that path, so asking for it is the best
// sign short of a secret sent back. Then those that went on from one trap to
// a second, and those whose value another address
// used, as one that changes its address leaves behind.
func (r *report) ranked(suspects []*incident) []looked {
	var ls []looked
	for _, in := range suspects {
		l, seen := looked{in: in}, map[string]bool{}
		for _, e := range in.events {
			if e.Signal == "trap_hit" && !seen[e.Decoy] {
				seen[e.Decoy] = true
				l.traps++
			}
			l.foreign = l.foreign || e.Signal == "foreign_secret"
			l.trail = l.trail || r.locked[e.Decoy]
			l.second = l.second || e.Signal == guard.SignalTrail
			l.latest = e.TS
		}
		ls = append(ls, l)
	}
	slices.SortStableFunc(ls, func(a, b looked) int {
		if a.trail != b.trail {
			if a.trail {
				return -1
			}
			return 1
		}
		if a.second != b.second {
			if a.second {
				return -1
			}
			return 1
		}
		if used := len(b.in.usedBy) > 0; used != (len(a.in.usedBy) > 0) {
			if used {
				return 1
			}
			return -1
		}
		return cmp.Compare(b.traps, a.traps)
	})
	return ls
}

// table lists the suspects in a line each.
func (r *report) table(suspects []*incident) {
	t, ls := r.t, r.ranked(suspects)
	t.say("")
	t.say("%s  read a trap or sent another client's fake secret, and sent none of their own back", t.paint(bold, "Suspects"))
	const shown = 20
	var rows [][2]string
	for _, l := range ls[:min(len(ls), shown)] {
		what := fmt.Sprintf("%d traps, last at %s", l.traps, stamp(l.latest, r.first))
		if l.traps == 1 {
			what = fmt.Sprintf("1 trap, at %s", stamp(l.latest, r.first))
		}
		if l.foreign && l.traps == 0 {
			what = fmt.Sprintf("no trap; sent a fake secret that another client was given, last at %s", stamp(l.latest, r.first))
		} else if l.foreign {
			what += "; also sent a fake secret that another client was given"
		}
		if l.trail {
			what += "; went for the locked trap, which only a trap names: look at it as at a confirmed one"
		} else if l.second {
			what += "; on the trail: it went on from one trap to a second that holds secrets"
		}
		if len(l.in.usedBy) > 0 {
			what += "; " + usedByWords(l.in.usedBy)
		}
		rows = append(rows, [2]string{l.in.client, what})
	}
	t.table("  ", rows)
	if len(ls) > shown {
		t.say("  and %d more", len(ls)-shown)
	}
	t.say("  One in full: baitwire report --client ADDRESS")
}
