package main

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/base64"
	"errors"
	"fmt"
	"html/template"
	"io"
	"math"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// The page is the report for people who were not at the terminal: one HTML
// file that shows what each client did as a timeline. Nearly every string
// in it was chosen by an attacker. So the logs' text goes only where
// html/template escapes it as text, never into an attribute, a style or a
// link; and the page has no script, loads nothing, and carries a policy
// that forbids both, for the day one of those rules is broken.

//go:embed report.html
var pageSource string

//go:embed report.css
var pageStyle string

var pageTemplate = template.Must(template.New("report").Parse(pageSource))

// Bounds of the page: a client chooses how much it does, and a page that
// takes a minute to open tells nobody anything.
const (
	maxPageConfirmed = 50
	maxPageSuspects  = 20
	maxMoments       = 60  // of a client, that change no level
	maxChanges       = 200 // of a client's level
	maxChips         = 6   // fake secrets named on one line
	maxPageText      = 240 // characters of one string from the logs
	maxMarks         = 300 // on one track
)

// view is what was asked of the page.
type view struct {
	only                string
	logged              bool // an access log was read
	redact, showAddress bool
	now                 time.Time
}

type page struct {
	Style     template.HTML
	Policy    string
	Headline  text
	Sub       []string
	Window    string
	Stats     []stat
	Clients   []card
	More      string // clients that have no card
	Blocking  []string
	Notes     []string
	Redacted  bool
	LeftOut   []string
	Generated string
	Version   string
}

type stat struct {
	N     string
	Label string
	Class string
}

// card is one client's visit.
type card struct {
	N          int
	Client     string
	Level      string
	Class      string // of the level: one of three words of ours, never the log's
	Now        string // the level after its last alert, where that is another
	Lead       text
	Facts      string
	Agents     []string
	UsedBy     string // other clients that sent a fake secret made for it
	Pace       string
	Track      *track
	Bands      []band
	Cut        string // moments left out
	Blocking   []string
	BlockingBy string // how those were counted, where the logs have no marks
}

// band is one stretch of a visit: what the client did with the traps in it,
// and what the app answered it meanwhile.
type band struct {
	Class   string
	Name    string
	When    string
	Moments []moment
	App     *answersShown
	NoApp   string
}

// moment is one line of the timeline.
type moment struct {
	At     string
	Class  string // ask, bait, back or level: how it is marked
	What   text
	Detail text
	Chips  []chip
	More   int // fake secrets past maxChips
	Note   string
	From   string
	To     string
	ToCls  string

	event  guard.Event
	times  int
	last   time.Time
	from   map[string]string // the trap each secret of it came from
	ids    []string
	phase  int
	change bool
}

// chip is a fake secret by its id, and the trap that gave it.
type chip struct{ ID, From string }

type answersShown struct {
	Title      string
	Requests   string
	When       string
	Rows       []answerRow
	More       string
	Refused    string
	Blocked    string
	Writes     string
	Redirected string
	Sent       string
	MoreWrites string
}

type answerRow struct {
	N            int
	Method, Path string
	Status       string
	Wrote        bool
}

// text is a sentence in which some words are from the logs, and are set as
// code: the page shows which words are baitwire's and which are not.
type text []piece

type piece struct {
	T    string
	Code bool
}

func say(s string) piece { return piece{T: s} }

func code(s string) piece { return piece{T: brief(s), Code: true} }

// brief is a string from the logs at a length a page can hold. legible is
// applied to it again: ids are not made legible where the log is read.
func brief(s string) string {
	r := []rune(legible(s))
	if len(r) <= maxPageText {
		return string(r)
	}
	return fmt.Sprintf("%s… (%d more characters)", string(r[:maxPageText]), len(r)-maxPageText)
}

// replaceable refuses to write a page over a file that is not one: a log or
// the plan, named by mistake, would be gone.
func replaceable(file string) error {
	f, err := os.Open(file)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return err
	}
	defer f.Close()
	head := make([]byte, 64)
	n, err := io.ReadFull(f, head)
	if errors.Is(err, io.EOF) {
		return nil // empty
	} else if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return fmt.Errorf("--html %s: %w", file, err)
	}
	if !strings.HasPrefix(strings.ToLower(string(head[:n])), "<!doctype html") {
		return fmt.Errorf("--html %s: that file is there and is no HTML page, so it is not written over: name another", file)
	}
	return nil
}

// writePage writes the page to a file, or to stdout for -.
func (r *report) writePage(stdout io.Writer, file string, v view, confirmed, suspects []*incident, cleared int) error {
	var b bytes.Buffer
	if err := pageTemplate.Execute(&b, r.page(v, confirmed, suspects, cleared)); err != nil {
		return err
	}
	if file == "-" {
		_, err := stdout.Write(b.Bytes())
		return err
	}
	if err := os.WriteFile(file, b.Bytes(), 0o600); err != nil {
		return err
	}
	r.t.say("Wrote %s: open it in a browser. It is one file, and loads nothing.", file)
	if v.redact {
		r.t.note("read it before it leaves your hands: its last part says what it leaves out and what it does not.")
	} else {
		r.t.note("it names the clients' addresses and the paths they sent. For someone outside your team, add --redact.")
	}
	return nil
}

func (r *report) page(v view, confirmed, suspects []*incident, cleared int) page {
	style := strings.ReplaceAll(pageStyle, "\r\n", "\n") // as a browser reads it before it takes the hash
	sum := sha256.Sum256([]byte(style))
	p := page{
		// Both are baitwire's own text: the one place where the template
		// is told not to escape.
		Style: template.HTML("<style>" + style + "</style>"),
		Policy: "default-src 'none'; style-src 'sha256-" + base64.StdEncoding.EncodeToString(sum[:]) +
			"'; base-uri 'none'; form-action 'none'",
		Redacted:  v.redact,
		Generated: v.now.UTC().Format("2006-01-02 15:04") + " UTC",
		Version:   version(),
	}
	if !r.from.IsZero() {
		p.Window = r.from.UTC().Format("2006-01-02 15:04:05") + " to " + stamp(r.to.UTC(), r.from.UTC()) + " UTC"
	}

	if v.only == "" {
		p.Stats = []stat{
			{fmt.Sprint(len(confirmed)), "confirmed", "confirmed"},
			{fmt.Sprint(len(suspects)), "suspect", "suspect"},
		}
		if cleared > 0 {
			p.Stats = append(p.Stats, stat{fmt.Sprint(cleared), "released, back to normal", "normal"})
		}
		if v.logged {
			n := fmt.Sprint(len(r.others))
			if len(r.others) >= maxOthers {
				n += " or more"
			}
			p.Stats = append(p.Stats, stat{n, "normal, no alert", "normal"})
		}
	}

	lead := worst(confirmed)
	show := slices.Clone(confirmed[:min(len(confirmed), maxPageConfirmed)])
	if lead != nil && !slices.Contains(show, lead) {
		show[len(show)-1] = lead // the page's first line is about it
	}
	left := []string{}
	if n := len(confirmed) - len(show); n > 0 {
		left = append(left, fmt.Sprintf("%d more confirmed", n))
	}
	ranked := r.ranked(suspects)
	for _, l := range ranked[:min(len(ranked), maxPageSuspects)] {
		show = append(show, l.in)
	}
	if n := len(ranked) - maxPageSuspects; n > 0 {
		left = append(left, fmt.Sprintf("%d more suspect", n))
	}
	if len(left) > 0 {
		p.More = "Not shown: " + strings.Join(left, " and ") + ". For one of them: baitwire report --html FILE --client ADDRESS"
	}

	for i, in := range show {
		safe := in
		if v.redact {
			safe = r.redacted(in, v.showAddress)
		}
		c := r.card(safe, v.logged)
		c.N = i + 1
		if in == lead {
			p.Headline, p.Sub = c.Lead, after(safe, v.logged)
			c.Lead = nil // said at the top of the page
		}
		p.Clients = append(p.Clients, c)
	}
	if p.Headline == nil {
		p.Headline, p.Sub = quiet(v, confirmed, suspects)
	}

	if v.only == "" && len(show) > 1 && v.logged {
		for _, n := range r.spared() {
			p.Blocking = append(p.Blocking, strings.ToUpper(n[:1])+n[1:])
		}
	}
	p.Notes = r.unread()
	if !v.logged {
		p.Notes = append(p.Notes, "No access log was read, so this page has the alerts alone and not what the app answered.")
	}
	if v.redact {
		p.LeftOut = slices.Clone(leftOut)
		if !v.showAddress {
			p.LeftOut = append(p.LeftOut, "the address: a client is given as its network, a /24 or, for IPv6, a /32")
		}
	}
	return p
}

// worst is the client the page opens with: of those that sent a fake secret
// back, the one the app took the most writes from, then the one it answered
// the most, then the first.
func worst(confirmed []*incident) (in *incident) {
	var writes, answered int
	for _, c := range confirmed {
		if c.confirmed.IsZero() {
			continue
		}
		w, a := 0, 0
		for i := range c.phases {
			w += c.phases[i].writes
			a += c.phases[i].served()
		}
		if in == nil || w > writes || w == writes && a > answered {
			in, writes, answered = c, w, a
		}
	}
	return in
}

// served is how many requests of a stretch were answered, not refused.
func (p *phase) served() int {
	n := p.n
	for _, no := range p.refused {
		n -= no
	}
	return n
}

// after says, under the page's first line, what the app gave that client.
func after(in *incident, logged bool) (out []string) {
	if !logged || in.sensor || in.requests == 0 {
		return nil
	}
	writes, before, unknown := 0, 0, 0
	for i := range in.phases {
		writes += in.phases[i].writes
		unknown += in.phases[i].sent + in.phases[i].backWrites
		if i < 2 {
			before += in.phases[i].served()
		}
	}
	out = append(out, fmt.Sprintf("The app answered %d of its requests before that, and %d once it was confirmed.", before, in.phases[2].served()))
	switch {
	case writes == 1:
		out = append(out, "It accepted 1 write request: read that one first.")
	case writes > 1:
		out = append(out, fmt.Sprintf("It accepted %d write requests: read those first.", writes))
	case unknown > 0:
		out = append(out, fmt.Sprintf("What it answered %s is not known: read %s first.", count(unknown, "write request"), plural(unknown, "that one", "those")))
	default:
		out = append(out, "It accepted no write request.")
	}
	return out
}

// quiet is the page's first line when no client sent a fake secret of its
// own back.
func quiet(v view, confirmed, suspects []*incident) (text, []string) {
	if v.only != "" {
		for _, in := range confirmed {
			if len(in.events) > 0 {
				return text{say("This client sent no fake secret of its own back.")}, nil
			}
		}
		return text{say("No alert names this client.")}, nil
	}
	if len(suspects) == 0 {
		return text{say("No client is above normal.")}, nil
	}
	return text{say("No client sent its own fake secret back.")},
		[]string{fmt.Sprintf("%s %s suspect. That is a hint, no proof: scanners and crawlers read traps too.", count(len(suspects), "client"), plural(len(suspects), "is", "are"))}
}

func (r *report) card(in *incident, logged bool) card {
	c := card{Client: brief(in.client), Level: brief(in.peak), Class: levelClass(in.peak)}
	if in.peak != in.level && in.peak != "" {
		c.Now = brief(in.level)
	}
	if in.peak == "" {
		c.Level = "normal"
	}
	day := r.from.UTC()
	c.Lead = leading(in)
	if in.requests > 0 {
		c.Facts = fmt.Sprintf("%s, %d of them for traps, %s.", count(in.requests, "request"), in.traps, within(in.last.Sub(in.first.TS)))
	}
	if len(in.usedBy) > 0 {
		c.UsedBy = "I" + brief(usedByWords(in.usedBy))[1:] + "."
	}
	for _, a := range in.agents {
		c.Agents = append(c.Agents, brief(a))
	}
	if p, ok := r.paced(in); ok && logged && !in.sensor {
		c.Pace = fmt.Sprintf("It came back to one trap every %s, %d times, as a monitor or a scanner on a timer does. If it is yours, let it through with baitwire allow.", about(p.every), p.reads)
	}
	moments, cut := told(in)
	if cut > 0 {
		c.Cut = fmt.Sprintf("%s more %s left out of this timeline. The alert log has them.", count(cut, "alert"), plural(cut, "is", "are"))
	}
	c.Track = draw(in, day)
	c.Bands = r.bands(in, moments, day, logged)
	if logged {
		c.Blocking, c.BlockingBy = r.blocking(in)
	}
	return c
}

// leading is a client's visit in one sentence.
func leading(in *incident) text {
	issued := handed{}
	traps := map[string]bool{}
	foreign, stale := false, false
	for _, e := range in.events {
		issued.note(e)
		if e.Signal == "trap_hit" {
			traps[e.Decoy] = true
		}
		foreign = foreign || e.Signal == "foreign_secret"
		stale = stale || e.Signal == "stale_secret"
		if e.Signal != "secret_reuse" && e.Signal != "masked_secret" {
			continue
		}
		if g, ok := issued.soonest(e); ok {
			return text{code(in.client), say(" used the fake secret from "), code(g.path), say(" " + span(e.TS.Sub(g.at)) + " after reading it.")}
		}
		return text{code(in.client), say(" sent back a fake secret that was made for it alone.")}
	}
	switch {
	case !in.confirmed.IsZero():
		return text{code(in.client), say(" was confirmed: it sent back a fake secret that was made for it alone.")}
	case foreign:
		return text{code(in.client), say(" sent a fake secret that another client was given.")}
	case !in.trail.IsZero():
		return text{code(in.client), say(" read " + count(len(traps), "trap") + ", went on from one to the next, and sent no fake secret back.")}
	case stale:
		return text{code(in.client), say(" sent back a fake secret that has expired: it was made for this address long ago.")}
	case len(traps) > 0:
		return text{code(in.client), say(" read " + count(len(traps), "trap") + " and sent no fake secret back.")}
	}
	return nil
}

func levelClass(level string) string {
	switch level {
	case "suspect", "confirmed":
		return level
	}
	return "normal"
}

// told is a client's alerts as the lines of its timeline. An alert that
// changes no level and repeats one since the last change, the same signal
// at the same path, is counted on that one's line. cut is how many alerts
// the page has no room for: a change of level goes before what is not one.
func told(in *incident) (out []*moment, cut int) {
	issued := handed{}
	type kind struct{ signal, path string }
	open := map[kind]*moment{}
	phase, changes, others := 1, 0, 0
	for _, e := range in.events {
		issued.note(e)
		if e.Level == "confirmed" {
			phase = 2
		}
		change := e.From != e.Level || e.Signal == "released"
		if change {
			clear(open)
		}
		k := kind{e.Signal, e.Path}
		m := open[k]
		if m == nil {
			if change && changes >= maxChanges || !change && others >= maxMoments {
				cut += 1 + max(e.Skipped, 0)
				continue
			}
			if change {
				changes++
			} else {
				others++
			}
			m = &moment{event: e, phase: phase, change: change, from: map[string]string{}}
			out = append(out, m)
			open[k] = m
		}
		m.times += 1 + max(e.Skipped, 0)
		m.last = e.TS
		m.More = max(m.More, e.MoreIDs)
		for _, id := range e.IDs {
			if _, ok := m.from[id]; ok {
				continue
			}
			m.from[id], m.ids = "", append(m.ids, id)
			if g, ok := issued[id]; ok && e.Signal != "trap_hit" {
				m.from[id] = g.path
			}
		}
		if len(m.What) == 0 {
			m.words(issued)
		}
	}
	return out, cut
}

// words writes a line of the timeline from its first alert.
func (m *moment) words(issued handed) {
	e := m.event
	on := text{say("on "), code(e.Method + " " + e.Path)}
	for _, id := range e.IDs { // serve writes a secret in a path as its id
		if strings.Contains(e.Path, "["+id+"]") || strings.Contains(e.Path, "["+id+"~]") {
			on = append(on, say(", in the path"))
			break
		}
	}
	m.Class = "back"
	switch e.Signal {
	case "trap_hit":
		m.Class = "bait"
		m.What = text{say("Read the trap "), code(e.Path)}
	case guard.SignalTrail:
		m.Class = "level"
		m.What = text{say("Went on from a trap to a second one, "), code(e.Path)}
		if e.Rests() == guard.EvidenceTrail {
			m.What = text{say("Went on from a trap to the locked one, "), code(e.Path)}
		}
		m.Note = "On the trail. " + guard.Why(e.Rests())
	case "trap_unlocked":
		m.What = text{say("Opened the locked trap "), code(e.Path), say(" with its fake token")}
	case "secret_reuse", "masked_secret":
		m.What = text{say("Sent back a fake secret made for it alone")}
		if g, ok := issued.soonest(e); ok {
			m.What = text{say("Sent back the fake secret from "), code(g.path)}
			m.Detail = text{say(span(e.TS.Sub(g.at)) + " after it was given, ")}
		}
		m.Detail = append(m.Detail, on...)
		if e.Signal == "masked_secret" {
			as := ""
			if len(e.MaskForms) > 0 {
				as = " as " + brief(strings.Join(e.MaskForms, ", "))
			}
			m.Note = "Its middle was masked" + as + ". Its tools hide a secret from its model: an agent, not a person or a scanner."
		}
	case "foreign_secret":
		m.What, m.Detail = text{say("Sent a fake secret that another client was given")}, on
		if whose := e.Whose(); whose != "" {
			m.Note = "The value was " + brief(whose) + "."
		}
	case "stale_secret":
		m.What, m.Detail = text{say("Sent back a fake secret that has expired, made for this address long ago")}, on
	case "body_unsearched":
		m.What, m.Detail = text{say("Sent a body that was not searched whole, since the search budget was used up")}, on
	case "released":
		m.Class = "level"
		m.What = text{say("Was released through the admin listener")}
	default: // a signal this report does not know yet
		m.Class = "level"
		m.What, m.Detail = text{say("Alert "), code(e.Signal)}, on
	}
	if m.change {
		m.From, m.To, m.ToCls = brief(e.From), brief(e.Level), levelClass(e.Level)
	}
}

// bands puts the timeline and the app's answers together, by stretch.
func (r *report) bands(in *incident, moments []*moment, day time.Time, logged bool) (out []band) {
	for i, name := range stretches {
		b := band{Class: []string{"normal", "suspect", "confirmed"}[i], Name: strings.ToUpper(name[:1]) + name[1:]}
		p := &in.phases[i]
		// The first request, unless it is the one that starts the next band.
		if i == 0 && p.n > 0 {
			b.Moments = append(b.Moments, moment{At: stamp(in.first.TS.UTC(), day), Class: "ask",
				What: text{say("First request: "), code(in.first.Method + " " + in.first.Path)}})
		}
		for _, m := range moments {
			if m.phase == i {
				m.finish(day)
				b.Moments = append(b.Moments, *m)
			}
		}
		if p.n == 0 && len(b.Moments) == 0 {
			continue
		}
		switch {
		case !logged:
		case p.n > 0:
			b.App = shownAnswers(p, day)
		case in.sensor && r.tap:
			b.NoApp = "Nothing: the tap saw no copy of a request from it in this stretch."
		case in.sensor:
			b.NoApp = "Not known: serve ran as a sensor and saw the trap paths alone. The log of the edge in front has the rest."
		default:
			b.NoApp = "Nothing: the access log has no other request from it in this stretch."
		}
		out = append(out, b)
	}
	return out
}

// finish writes what is known only once every repeat is counted.
func (m *moment) finish(day time.Time) {
	m.At = stamp(m.event.TS.UTC(), day)
	if m.times > 1 {
		again := fmt.Sprintf("%d times in all", m.times)
		if m.last.Sub(m.event.TS) >= time.Second {
			again += ", last at " + stamp(m.last.UTC(), day)
		}
		if len(m.Detail) > 0 {
			again = "; " + again
		}
		m.Detail = append(m.Detail, say(again))
	}
	for _, id := range m.ids[:min(len(m.ids), maxChips)] {
		c := chip{ID: brief(id)}
		if m.from[id] != "" {
			c.From = brief(m.from[id])
		}
		m.Chips = append(m.Chips, c)
	}
	m.More += len(m.ids) - len(m.Chips)
}

func shownAnswers(p *phase, day time.Time) *answersShown {
	a := &answersShown{Requests: count(p.n, "request"), When: "at " + stamp(p.first.UTC(), day)}
	if a.Title = "What the app answered"; p.copies+p.back > 0 {
		a.Title = "What it asked of the app"
	}
	if p.last.Sub(p.first) >= time.Second {
		a.When = stamp(p.first.UTC(), day) + " to " + stamp(p.last.UTC(), day)
	}
	top, more, below := p.answers()
	for _, k := range slices.Concat(top, below) {
		a.Rows = append(a.Rows, answerRow{k.n, brief(k.method), brief(k.path), k.answer(), wrote(k.method, k.status)})
	}
	if more -= len(below); more > 0 {
		a.More = fmt.Sprintf("and %s of read", count(more, "more kind"))
	}
	if n := p.other[0]; n > 0 {
		a.More = strings.TrimPrefix(a.More+fmt.Sprintf(", and %s of kinds past the %d kept apart", count(n, "more read"), maxRows), ", ")
	}
	if len(p.refused) > 0 {
		a.Refused = "Refused: " + strings.Join(refusals(p.refused), ", ") + "."
	}
	if p.blocked > 0 {
		a.Blocked = fmt.Sprintf("%d of those got baitwire's not-found answer in the app's place.", p.blocked)
	}
	if p.writes > 0 {
		a.Writes = fmt.Sprintf("The app accepted %s. Read %s first, beside the app's own audit log: this shows the answer, not what changed.", count(p.writes, "write request"), plural(p.writes, "it", "them"))
	}
	if p.redirected > 0 {
		a.Redirected = fmt.Sprintf("It answered %s with a redirect, as a saved form is and as a login page does.", count(p.redirected, "write request"))
	}
	if p.sent > 0 {
		a.Sent = fmt.Sprintf("%s seen as %s. Read %s first, in the edge's log and the app's own audit log: what the app answered is not known here.", count(p.sent, "write request"), plural(p.sent, "a copy", "copies"), plural(p.sent, "it", "them"))
	}
	if p.backWrites > 0 {
		a.Sent = strings.TrimSpace(a.Sent + fmt.Sprintf(" %s given back to the app, answer unknown. Read %s first, in the app's own log.", count(p.backWrites, "write request"), plural(p.backWrites, "it", "them")))
	}
	if n := p.other[1]; n > 0 {
		a.MoreWrites = fmt.Sprintf("%s %s of kinds past the %d kept apart.", count(n, "more write"), plural(n, "is", "are"), maxRows)
	}
	return a
}

// blocking says what --policy block and --block-from kept from the app
// or would have, of one client: from serve's marks on the requests, or,
// where the logs are from before those, from the times of its alerts, and
// then by says so.
func (r *report) blocking(in *incident) (out []string, by string) {
	if in.sensor {
		return nil, ""
	}
	passed := in.passed
	if r.passed == [2]int{} && r.refused == 0 && in.unmarked != [2]int{} {
		passed = in.unmarked
		by = "Counted from the times of its alerts: these logs have no marks of what blocking would refuse."
	}
	if in.refused > 0 {
		out = append(out, fmt.Sprintf("Blocking refused %d of its requests.", in.refused))
	}
	if passed[1] > 0 {
		out = append(out, fmt.Sprintf("--policy block would have refused %s, sent once it was confirmed.", count(passed[1], "request")))
	}
	if n := in.passedTrail; n > 0 {
		out = append(out, fmt.Sprintf("--block-from trail would have refused %s, sent once it had gone on from one trap to the next.", count(n, "request")))
	}
	if passed[0] > 0 {
		out = append(out, fmt.Sprintf("--block-from suspect would have refused %s, sent while it was a suspect, and would do so to whoever shares its address.", count(passed[0], "request")))
	}
	return out, by
}

// track is a visit as a line: the wire with a bait for each trap read and a
// pull for each fake secret that came back, over the bands of its levels.
// Everything on it is a number or a time of day.
type track struct {
	Bands []trackBand
	Reads []string // where on the line, as a percentage
	Backs []string
}

type trackBand struct{ X, W, Class, At string }

// draw lays a visit out. Each band is to a scale of its own, and none is
// narrower than a label: an attack of ten seconds after a day of quiet
// would else be a hair's width.
func draw(in *incident, day time.Time) *track {
	if len(in.events) == 0 {
		return nil
	}
	type span struct {
		class      string
		start, end time.Time
	}
	first, last := in.events[0].TS, in.events[len(in.events)-1].TS
	if in.requests > 0 && in.last.After(last) {
		last = in.last
	}
	var spans []span
	if in.requests > 0 && in.first.TS.Before(first) {
		spans = append(spans, span{"normal", in.first.TS, first})
	}
	switch {
	case in.confirmed.IsZero():
		spans = append(spans, span{"suspect", first, last})
	case in.confirmed.After(first):
		spans = append(spans, span{"suspect", first, in.confirmed}, span{"confirmed", in.confirmed, last})
	default:
		spans = append(spans, span{"confirmed", first, last})
	}
	const least = 28.0
	total := 0.0
	for _, s := range spans {
		total += max(s.end.Sub(s.start).Seconds(), 0)
	}
	free := 100 - least*float64(len(spans))
	t := &track{}
	percent := func(f float64) string { return fmt.Sprintf("%.2f%%", f) }
	var at, wide []float64
	x := 0.0
	for _, s := range spans {
		w := least + free/float64(len(spans))
		if total > 0 {
			w = least + free*max(s.end.Sub(s.start).Seconds(), 0)/total
		}
		t.Bands = append(t.Bands, trackBand{percent(x), percent(w), s.class, s.start.UTC().Format("15:04:05")})
		at, wide = append(at, x), append(wide, w)
		x += w
	}
	drawn := map[string]bool{}
	for _, e := range in.events {
		back := e.Signal == "secret_reuse" || e.Signal == "masked_secret" || e.Signal == "foreign_secret" || e.Signal == "stale_secret"
		if !back && e.Signal != "trap_hit" {
			continue
		}
		i := 0
		for j, s := range spans { // the last band that has begun
			if s.class != "normal" && !e.TS.Before(s.start) {
				i = j
			}
		}
		share := 0.0
		if d := spans[i].end.Sub(spans[i].start).Seconds(); d > 0 {
			share = min(max(e.TS.Sub(spans[i].start).Seconds()/d, 0), 1)
		}
		// Clear of the band's edges, and near marks fall on one.
		pos := at[i] + 1.5 + math.Round(share*(wide[i]-3)*2)/2
		key := fmt.Sprint(back, pos)
		if drawn[key] || len(drawn) >= maxMarks {
			continue
		}
		drawn[key] = true
		if back {
			t.Backs = append(t.Backs, percent(pos))
		} else {
			t.Reads = append(t.Reads, percent(pos))
		}
	}
	return t
}
