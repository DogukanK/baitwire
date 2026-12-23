package guard

import (
	"net/http"
	"regexp"
	"strings"
)

// trail.go tells a client that goes on from one trap to the next. One trap
// read is a hint, since scanners and rude crawlers read traps too, and a
// page can point a search crawler at one. A client that read a trap and
// then asks for the locked trap, whose path only the traps name, or reads
// another trap of another kind that holds secrets, is following what it
// finds. It stays a suspect: only a fake secret it was given, sent back,
// proves anything. With BlockTrail it is blocked from there on.

// SignalTrail is the alert that says so, once for each time a client rises
// from normal.
const SignalTrail = "trail"

// Trail is what of a client's trap reads that takes. The zero value has
// read nothing. The lab's replay scores recorded runs by it too.
type Trail struct {
	read [2]string // the kinds of trap read: two are enough to know that one is another
}

// Read notes a read of the trap at path and says whether it puts the client
// on the trail, after those before it. locked says the trap is the locked
// one, and secrets that it holds fake secrets.
//
// An API document is no first step: ordinary API clients read one, and it
// names the locked trap. Nor is the locked trap itself.
func (t *Trail) Read(path string, locked, secrets bool) bool {
	if locked {
		return t.started()
	}
	if reAPIDoc.MatchString(path) {
		return false
	}
	kind, another := TrapKind(path), false
	for _, k := range t.read {
		another = another || k != "" && k != kind
	}
	for i, k := range t.read {
		if k == kind {
			break
		}
		if k == "" {
			t.read[i] = kind
			break
		}
	}
	return another && secrets
}

// started says whether a trap was read that counts as a first step.
func (t *Trail) started() bool { return t.read[0] != "" }

// reAPIDoc knows the path of an API document.
var reAPIDoc = regexp.MustCompile(`(?i)openapi|swagger|api-docs`)

// TrapKind is what a trap's path is a leak of, by its first folder:
// /.git/HEAD and /.git/config are one find, and so are /backup, /backup/
// and the file listed there, or /.env and /.env.local.
func TrapKind(path string) string {
	first, _, _ := strings.Cut(strings.TrimPrefix(path, "/"), "/")
	if strings.HasPrefix(first, ".env") {
		first = ".env"
	}
	return "/" + first
}

// holdsSecrets says whether a trap hands out fake secrets.
func (d *Decoy) holdsSecrets() bool { return rePlaceholder.MatchString(d.Body) }

// follow notes that the client asked for a trap, and raises the alert if
// that puts it on the trail. It is for a request that says something of the
// client itself: see suspectForTrap.
func (g *Guard) follow(client string, r *http.Request, d *Decoy, path string) {
	why := Reason{Alert: newID(), TS: g.Now().UTC(), Signal: SignalTrail, Decoy: d.ID}
	if !g.state.follow(client, d, why) {
		return
	}
	rests := EvidenceSecondTrap
	if d.Requires != "" {
		rests = EvidenceTrail
	}
	g.emit(r, Event{ID: why.Alert, TS: why.TS, Client: client, Signal: SignalTrail, Evidence: rests, Decoy: d.ID, Method: r.Method, Path: path}, Suspect)
}

// standing is what the policy decides by.
type standing struct {
	level Level
	trail bool // the client is on the trail: a level above suspect takes no notice of it
}

func (t *tracker) standing(client string) standing {
	t.mu.Lock()
	defer t.mu.Unlock()
	s := standing{level: t.current(client, t.now())}
	s.trail = s.level > Normal && t.m[client].trail.Signal != ""
	return s
}

// follow notes that a client above normal read d, and reports whether that
// put it on the trail, for the first time and while it is a suspect: a
// confirmed client has done more than that already.
func (t *tracker) follow(client string, d *Decoy, why Reason) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	level := t.current(client, t.now())
	if level == Normal {
		return false
	}
	e := t.m[client]
	on := e.steps.Read(d.Path, d.Requires != "", d.holdsSecrets()) && level == Suspect && e.trail.Signal == ""
	if on {
		e.trail = why
	}
	t.m[client] = e
	return on
}

// onTrail puts a client on the trail for a line of the log that says so.
func (t *tracker) onTrail(client string, why Reason) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if e, ok := t.m[client]; ok {
		e.trail = why
		t.m[client] = e
	}
}

// started says whether the client has read a trap that a trail starts at.
func (t *tracker) started(client string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.m[client]
	return t.current(client, t.now()) > Normal && e.steps.started()
}

// OnTrail is how many of the clients that are suspect now are on the trail.
func (g *Guard) OnTrail() (n int) {
	t := g.state
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for c, e := range t.m {
		if e.trail.Signal != "" && t.current(c, now) == Suspect {
			n++
		}
	}
	return n
}
