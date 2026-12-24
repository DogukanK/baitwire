package main

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// An export is one client's part of the logs, written to be handed on: to
// a colleague, a ticket, the people who run the address. What in a path is
// not plainly a name is cut to its ends, a query string is gone, and the
// address is its network unless asked for.

// exported is an incident as report --export json writes it.
type exported struct {
	Schema    int       `json:"schema"`
	Generated time.Time `json:"generated"`
	Baitwire  string    `json:"baitwire"`
	// Client is the client's network, a /24 or a /48, unless the address
	// was asked for: AddressMasked says which.
	Client        string          `json:"client"`
	AddressMasked bool            `json:"address_masked"`
	Level         string          `json:"level"`         // after its last alert
	HighestLevel  string          `json:"highest_level"` // since it was last released
	FirstAlert    time.Time       `json:"first_alert,omitzero"`
	LastAlert     time.Time       `json:"last_alert,omitzero"`
	Confirmed     time.Time       `json:"confirmed,omitzero"`
	Timeline      []exportedAlert `json:"timeline"`
	// TimelineCut counts the alerts past the first maxExported.
	TimelineCut int `json:"timeline_cut,omitempty"`
	// Requests is what the access log holds of the client; absent when
	// none was read.
	Requests *exportedRequests `json:"requests,omitempty"`
	LeftOut  []string          `json:"left_out"`
}

type exportedAlert struct {
	TS     time.Time `json:"ts"`
	Signal string    `json:"signal"`
	From   string    `json:"from"`
	Level  string    `json:"level"`
	Trap   string    `json:"trap,omitempty"`
	Method string    `json:"method,omitempty"`
	Path   string    `json:"path,omitempty"`
	IDs    []string  `json:"ids,omitempty"`
	Count  int       `json:"count"` // the alerts this line stands for: itself and those serve left out before it
}

type exportedRequests struct {
	Total      int               `json:"total"`
	ForTraps   int               `json:"for_traps"`
	First      time.Time         `json:"first,omitzero"`
	Last       time.Time         `json:"last,omitzero"`
	UserAgents []string          `json:"user_agents,omitempty"`
	Stretches  []exportedStretch `json:"stretches"`
}

type exportedStretch struct {
	Name       string         `json:"name"` // before any signal, as a suspect, once confirmed
	Requests   int            `json:"requests"`
	First      time.Time      `json:"first"`
	Last       time.Time      `json:"last"`
	Answered   []exportedRow  `json:"answered"`
	Refused    map[string]int `json:"refused,omitempty"` // by status
	Writes     int            `json:"writes_accepted"`
	Redirected int            `json:"writes_redirected"`
	Copies     int            `json:"copies,omitempty"` // requests seen as copies alone, by a sensor's tap
	Sent       int            `json:"writes_seen_as_copies,omitempty"`
	Back       int            `json:"given_back,omitempty"` // requests serve gave back to the app: their answers are not known
	BackWrites int            `json:"writes_given_back,omitempty"`
	Uncounted  int            `json:"answered_not_listed,omitempty"` // of kinds past those kept apart
}

type exportedRow struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Status int    `json:"status"`
	Count  int    `json:"count"`
	Copy   bool   `json:"copy,omitempty"`       // seen as a copy: the status is 0, not known
	Back   bool   `json:"given_back,omitempty"` // given back to the app: the same
}

// maxExported is how many alerts an export lists.
const maxExported = 5000

// leftOut is what every export says of itself.
var leftOut = []string{
	"the query strings of its requests: no name and no value of one",
	"secrets: a part of a path that is not plainly a name is cut to its first and last four characters, and so is each id of a fake secret. Plainly a name: at most eight characters, or words of letters joined by - _ and dots",
	"paths the app answered, and the first request, are given by their shape: a part that names one thing, an id, a date or a token, is written *",
	"who else is in its alerts: another client, whose fake secret it sent or who sent one of its own, is given as its network; the host it asked for and the name of the serve that wrote the alerts are gone",
	"not left out: the words of a path, parts of eight characters or fewer, and what the client called itself, whatever it put there. Read the file before you hand it on",
}

// masked is a client's network: the /24 of an IPv4 address and the /32 of
// an IPv6 one. That is about what a registry tells of who holds it: the
// provider. An IPv6 /48 or /56 is often one customer's, so it would name
// the client nearly as its address does.
func masked(client string) string {
	p, err := guard.ParseClient(client)
	if err != nil {
		return "a client" // a name this report cannot read is not passed on
	}
	bits := 24
	if p.Addr().Is6() {
		bits = 32
	}
	if p.Bits() <= bits {
		return p.String()
	}
	wide, _ := p.Addr().Prefix(bits)
	return wide.String()
}

// cut is a value that may be a secret, with its ends alone.
func cut(s string) string {
	r := []rune(s)
	if len(r) <= maxPlain {
		return s
	}
	return string(r[:4]) + "…" + string(r[len(r)-4:])
}

// maxPlain is how long a part of a path may be and stay as it is whatever
// it is made of, and maxWord how long a run of letters may be in a longer
// part that stays: "administration" has fourteen.
const (
	maxPlain = 8
	maxWord  = 14
)

// plain reports whether a piece of a path is plainly a name, and no
// secret: short, or words alone. Words are runs of letters, each of one
// case or capitalised and at most maxWord long, joined by - _ and dots.
// A digit, any other character, a long run or mixed case, and the piece
// is cut: an export does not try to tell a secret from a date or a slug,
// since whoever sends the secret chooses what it looks like.
func plain(piece string) bool {
	if len([]rune(piece)) <= maxPlain {
		return true
	}
	run, upper, lower, firstUpper := 0, 0, 0, false
	ends := func() bool {
		ok := run <= maxWord && (upper == 0 || lower == 0 || upper == 1 && firstUpper)
		run, upper, lower, firstUpper = 0, 0, 0, false
		return ok
	}
	for _, c := range piece {
		switch {
		case c >= 'a' && c <= 'z':
			run++
			lower++
		case c >= 'A' && c <= 'Z':
			firstUpper = firstUpper || run == 0
			run++
			upper++
		case c == '-' || c == '_' || c == '.':
			if !ends() {
				return false
			}
		default:
			return false
		}
	}
	return ends()
}

// anID is the id of a fake secret as serve writes it into an alert's path
// in place of the secret: [id], and [id~] for one that came back masked.
var anID = regexp.MustCompile(`\[([^\[\]/]{1,64}?)(~?)\]`)

// safePath is a path as an export gives it: each part that is not plainly
// a name cut to its ends, and each id of a fake secret in it cut as the
// ids are. The logs hold a path without its query.
func safePath(path string) string {
	parts := strings.Split(path, "/")
	for i, p := range parts {
		var b strings.Builder
		from := 0
		piece := func(s string) {
			if plain(s) {
				b.WriteString(s)
			} else {
				b.WriteString(cut(s))
			}
		}
		for _, m := range anID.FindAllStringSubmatchIndex(p, -1) {
			piece(p[from:m[0]])
			b.WriteString("[" + cut(p[m[2]:m[3]]) + p[m[4]:m[5]] + "]")
			from = m[1]
		}
		piece(p[from:])
		parts[i] = b.String()
	}
	return strings.Join(parts, "/")
}

// safeMethod is a request's method as an export gives it: a method is any
// token the client cares to send, a secret too.
func safeMethod(m string) string {
	for _, c := range m {
		if c < 'A' || c > 'Z' {
			return cut(m)
		}
	}
	if len(m) > 2*maxPlain {
		return cut(m)
	}
	return m
}

// redacted is a copy of an incident with what an export leaves out gone
// from it: every line of the export is written from the copy, so none can
// reach past it. A trap's own path is the operator's bait and stays as the
// plan has it.
func (r *report) redacted(in *incident, show bool) *incident {
	out := *in
	if !show {
		out.client = masked(in.client)
	}
	path := func(p string) string {
		if r.traps[p] {
			return p
		}
		return safePath(p)
	}
	out.events = make([]guard.Event, len(in.events))
	for i, e := range in.events {
		e.Client, e.Path, e.Method = out.client, path(e.Path), safeMethod(e.Method)
		ids := make([]string, len(e.IDs))
		for j, id := range e.IDs {
			ids[j] = cut(id)
		}
		e.IDs = ids
		e.Addr, e.UA, e.Host, e.Instance, e.UnlistedProxy = "", "", "", "", ""
		e.MadeFor = slices.Clone(e.MadeFor)
		for j := range e.MadeFor { // another client, whom nobody asked to show
			m := &e.MadeFor[j]
			m.Client, m.Path = masked(m.Client), path(m.Path)
		}
		out.events[i] = e
	}
	out.usedBy = nil
	for _, c := range in.usedBy {
		out.usedBy = append(out.usedBy, masked(c))
	}
	// The first request is given by its shape, as the rows below it are.
	out.first.Client, out.first.Path, out.first.Method, out.first.Query = out.client, path(shape(in.first.Path)), safeMethod(in.first.Method), ""
	if r.traps[in.first.Path] {
		out.first.Path = in.first.Path
	}
	for i := range out.phases {
		rows := make(map[row]int, len(in.phases[i].rows))
		for k, n := range in.phases[i].rows {
			k.path, k.method = safePath(k.path), safeMethod(k.method)
			rows[k] += n
		}
		out.phases[i].rows = rows
	}
	out.agents = slices.Clone(in.agents)
	return &out
}

// export writes one client's incident in the format asked for.
func (r *report) export(w io.Writer, in *incident, format string, show, logged bool, now time.Time) error {
	safe := r.redacted(in, show)
	if format == "json" {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(r.exported(safe, show, logged, now))
	}
	return r.markdown(w, safe, show, logged, now)
}

func (r *report) exported(in *incident, show, logged bool, now time.Time) exported {
	x := exported{Schema: 1, Generated: now.UTC().Truncate(time.Second), Baitwire: version(), Client: in.client, AddressMasked: !show,
		Level: in.level, HighestLevel: in.peak, Confirmed: in.confirmed, Timeline: []exportedAlert{}, LeftOut: slices.Clone(leftOut)}
	if !show {
		x.LeftOut = append(x.LeftOut, "the address: the client is given as its network, a /24 or, for IPv6, a /32")
	}
	if x.Level == "" {
		x.Level, x.HighestLevel = "normal", "normal"
	}
	for i, e := range in.events {
		if i == 0 {
			x.FirstAlert = e.TS
		}
		x.LastAlert = e.TS
		if i >= maxExported {
			x.TimelineCut++
			continue
		}
		x.Timeline = append(x.Timeline, exportedAlert{TS: e.TS, Signal: e.Signal, From: e.From, Level: e.Level, Trap: e.Decoy, Method: e.Method, Path: e.Path, IDs: e.IDs, Count: 1 + max(e.Skipped, 0)})
	}
	if r.newer > 0 {
		x.LeftOut = append(x.LeftOut, fmt.Sprintf("%s of the logs that a newer baitwire wrote, whatever they hold of this client: this one reads the alert log up to v%d and the access log up to v%d. Export with the baitwire that wrote them",
			count(r.newer, "line"), guard.AlertSchema, proxy.AccessSchema))
	}
	if r.skipped > 0 {
		x.LeftOut = append(x.LeftOut, fmt.Sprintf("%s of the logs that %s not as serve writes them", count(r.skipped, "line"), plural(r.skipped, "is", "are")))
	}
	if in.sensor && r.tap {
		x.LeftOut = append(x.LeftOut, "what the app answered the requests that serve saw as copies: it ran as a sensor with --tap, and the log of the edge in front has the answers, and any request the edge made no copy of")
	} else if in.sensor { // also with no access log: its alerts say so
		x.LeftOut = append(x.LeftOut, "what else the client asked of the app: serve ran as a sensor, and only the trap paths came through it. The log of the edge in front has the rest")
	}
	if !logged {
		x.LeftOut = append(x.LeftOut, "what the app answered: no access log was read")
		return x
	}
	q := &exportedRequests{Total: in.requests, ForTraps: in.traps, First: in.first.TS, Last: in.last, UserAgents: in.agents, Stretches: []exportedStretch{}}
	for i, name := range stretches {
		p := in.phases[i]
		if p.n == 0 {
			continue
		}
		s := exportedStretch{Name: name, Requests: p.n, First: p.first, Last: p.last, Answered: []exportedRow{}, Writes: p.writes, Redirected: p.redirected, Copies: p.copies, Sent: p.sent, Back: p.back, BackWrites: p.backWrites, Uncounted: p.other[0] + p.other[1]}
		for _, k := range merged(p.rows) {
			s.Answered = append(s.Answered, exportedRow{k.method, k.path, max(k.status, 0), k.n, k.status == notSeen, k.status == givenBack})
		}
		for status, n := range p.refused {
			if s.Refused == nil {
				s.Refused = map[string]int{}
			}
			s.Refused[fmt.Sprint(status)] = n
		}
		q.Stretches = append(q.Stretches, s)
	}
	x.Requests = q
	return x
}

// markdown writes the incident as a page: what is known in a few lines,
// then the timeline as report tells it, then what was left out.
func (r *report) markdown(w io.Writer, in *incident, show, logged bool, now time.Time) error {
	x := r.exported(in, show, logged, now)
	var b strings.Builder
	at := func(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05") + " UTC" }
	fmt.Fprintf(&b, "# Incident: %s\n\n", mdText(x.Client))
	fmt.Fprintf(&b, "Written by baitwire %s on %s, from its alert log", mdText(x.Baitwire), at(x.Generated))
	if logged {
		b.WriteString(" and access log")
	}
	b.WriteString(". Times are UTC.\n\n")
	fmt.Fprintf(&b, "- **Client:** %s", mdText(x.Client))
	if !show {
		b.WriteString(" (its network: the address is left out)")
	}
	fmt.Fprintf(&b, "\n- **Level:** %s", mdText(x.HighestLevel))
	if x.Level != x.HighestLevel {
		fmt.Fprintf(&b, ", and %s at its last alert", mdText(x.Level))
	}
	b.WriteString("\n")
	if len(in.events) > 0 {
		n := 0
		for _, e := range in.events {
			if e.Signal != "released" { // a release is in the log, and is no alert
				n += 1 + max(e.Skipped, 0)
			}
		}
		fmt.Fprintf(&b, "- **Alerts:** %d, from %s to %s\n", n, at(x.FirstAlert), at(x.LastAlert))
	} else {
		b.WriteString("- **Alerts:** none names this client\n")
	}
	if !x.Confirmed.IsZero() {
		fmt.Fprintf(&b, "- **Confirmed:** %s, when it sent back a fake secret that only a trap had given it\n", at(x.Confirmed))
	}
	if x.Requests != nil && x.Requests.Total > 0 {
		writes := 0
		for _, s := range x.Requests.Stretches {
			writes += s.Writes
		}
		fmt.Fprintf(&b, "- **Requests:** %d, %d of them for traps; the app accepted %s", x.Requests.Total, x.Requests.ForTraps, count(writes, "write request"))
		if in.copies > 0 {
			fmt.Fprintf(&b, ", and what it answered %s seen as %s is not known", count(in.copies, "request"), plural(in.copies, "a copy", "copies"))
		}
		if in.back > 0 {
			fmt.Fprintf(&b, ", and what it answered %s given back to it is not known", count(in.back, "request"))
		}
		b.WriteString("\n")
	}
	b.WriteString("\n## Timeline\n\n")
	// The report's own words, written from the copy that holds no more
	// than the export may: one telling of an incident, not two.
	var text strings.Builder
	told := &report{t: newTerm(strings.NewReader(""), &text), bits: r.bits, ended: true, first: r.first, locked: r.locked, traps: r.traps, tap: r.tap}
	switch {
	case len(in.events) > 0:
		told.first = in.events[0].TS
	case in.requests > 0:
		told.first = in.first.TS
	}
	told.detail(in, logged)
	// A fence longer than any run of backticks in what it holds: a path
	// cannot end the block and write Markdown after it.
	said, fence, run := strings.TrimLeft(text.String(), "\n"), 3, 0
	for _, c := range said {
		if c != '`' {
			run = 0
			continue
		}
		if run++; run >= fence {
			fence = run + 1
		}
	}
	fmt.Fprintf(&b, "%stext\n%s%s\n\n", strings.Repeat("`", fence), said, strings.Repeat("`", fence))
	if !told.first.IsZero() {
		fmt.Fprintf(&b, "Times without a date are on %s.\n\n", told.first.UTC().Format("2006-01-02"))
	}
	b.WriteString("## What this file leaves out\n\n")
	for _, l := range x.LeftOut {
		fmt.Fprintf(&b, "- %s\n", l)
	}
	b.WriteString("\nThe fake secrets are baitwire's own and open nothing. What the app answered is what it answered, not what changed: read its own audit log for that.\n")
	_, err := io.WriteString(w, b.String())
	return err
}

// mdText is text from a log as Markdown shows it plain: a client cannot
// write a link or a heading into the page.
func mdText(s string) string {
	return strings.NewReplacer("\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "<", "&lt;", ">", "&gt;", "#", "\\#", "|", "\\|").Replace(legible(s))
}

// exportable checks what --export asks for.
func exportable(format, client string) error {
	switch {
	case format != "md" && format != "json":
		return fmt.Errorf("--export is md or json, got %q", format)
	case client == "":
		return fmt.Errorf("--export writes one client's incident, so it needs --client ADDRESS")
	}
	return nil
}
