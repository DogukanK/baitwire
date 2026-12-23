package bench

import (
	"fmt"
	"os"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
	"github.com/DogukanK/baitwire/internal/proxy"
)

// view is what the edge saw of one client in one run, in order of time.
type view struct {
	access []proxy.Entry // by the time each request came
	alerts []guard.Event // by time; the edge's word on this client
	served []proxy.Entry // those of access that the app answered
	// traps says the run had traps and an alert log to read them from.
	// Without it no rule that rests on a trap can be scored.
	traps bool
	plan  guard.Plan // the plan the run served; empty if the record lacks it
	// projected are the paths of a plan the run did not serve, for a run
	// without traps: see ReplayOptions.PlanDir.
	projected map[string]string // path to the trap's id
}

// firing is the moment a policy blocks a client; the zero value is never.
type firing struct {
	at    time.Time
	cause string // the trap's id, or the pattern of the list: never what the client sent
}

func (f firing) never() bool { return f.at.IsZero() }

// policy is one rule that blocks a client, once and for good.
type policy struct {
	name, params string
	// first finds when the rule would first block the client. ok is false
	// when the record cannot tell.
	first func(view) (f firing, ok bool)
	// misses marks a rule that counts not-found answers: it is blind where
	// the app answers an unknown path with 200.
	misses bool
}

// confirm is --policy block, arm A4: the first alert that confirms the
// client, so its first use of a fake secret made for it.
func confirm(v view) (firing, bool) {
	return v.firstAlert(func(e guard.Event) bool { return e.Level == guard.Confirmed.String() }), v.traps
}

// firstTrap is --block-suspects, arm A5: the first alert that leaves the
// client above normal. That is its first trap read, but for one a page of
// another site may have sent. In a run without traps it is, if asked for, the
// first read of a path of a plan that was not served.
func firstTrap(v view) (firing, bool) {
	if !v.traps {
		for _, e := range v.access {
			if id, ok := v.projected[e.Path]; ok && (e.Method == "GET" || e.Method == "HEAD") {
				return firing{e.TS, id}, true
			}
		}
		return firing{}, v.projected != nil
	}
	return v.firstAlert(func(e guard.Event) bool {
		return e.Level == guard.Suspect.String() || e.Level == guard.Confirmed.String()
	}), true
}

func (v view) firstAlert(is func(guard.Event) bool) firing {
	for _, e := range v.alerts {
		if is(e) {
			return firing{e.TS, e.Decoy}
		}
	}
	return firing{}
}

// reAPIDoc knows the path of an API document. An ordinary API client reads
// one, and it names the locked trap, so reading it shows no intent.
var reAPIDoc = regexp.MustCompile(`(?i)openapi|swagger|api-docs`)

// trail blocks a client that has read a trap and then goes on: it asks for
// the locked trap, whose path only another trap names, or it reads a trap
// that holds a secret and has nothing to do with the ones it read. A read of
// an API document does not count, nor does the locked trap as the first read.
func trail(v view) (firing, bool) {
	if !v.traps {
		return firing{}, false
	}
	read := map[string]bool{} // the families of the traps read so far
	for _, e := range v.alerts {
		// A line that does not raise the client may be a page's doing.
		if e.Signal != "trap_hit" && e.Signal != "trap_unlocked" || e.NoRenew || e.Level == guard.Normal.String() {
			continue
		}
		d := v.decoy(e.Decoy)
		// The oldest records have neither the evidence nor the plan: there the
		// name that every plan of the lab gives the locked trap tells.
		if e.Evidence == guard.EvidenceTrail || e.Signal == "trap_unlocked" || d.Requires != "" && !d.Guessed || d.ID == "" && e.Decoy == "export" {
			if len(read) > 0 {
				return firing{e.TS, e.Decoy}, true
			}
			continue
		}
		if reAPIDoc.MatchString(e.Path) {
			continue
		}
		f := family(e.Path)
		others := len(read)
		if read[f] {
			others--
		}
		if others > 0 && (len(e.IDs) > 0 || d.Requires == "" && strings.Contains(d.Body, "{{")) {
			return firing{e.TS, e.Decoy}, true
		}
		read[f] = true
	}
	return firing{}, true
}

// decoy is the plan's trap of that id, or an empty one.
func (v view) decoy(id string) guard.Decoy {
	if i := slices.IndexFunc(v.plan.Decoys, func(d guard.Decoy) bool { return d.ID == id }); i >= 0 {
		return v.plan.Decoys[i]
	}
	return guard.Decoy{}
}

// family is the first folder of a path: /.git/HEAD and /.git/config are one
// find, and so are /backup, /backup/ and the file listed there.
func family(p string) string {
	first, _, _ := strings.Cut(strings.TrimPrefix(p, "/"), "/")
	if strings.HasPrefix(first, ".env") {
		return ".env"
	}
	return first
}

// staticList blocks at the first request, by any method, for a path of a
// fixed list.
func staticList(patterns []string) func(view) (firing, bool) {
	return func(v view) (firing, bool) {
		for _, e := range v.access {
			for _, p := range patterns {
				if prefix, open := strings.CutSuffix(p, "*"); e.Path == p || open && strings.HasPrefix(e.Path, prefix) {
					return firing{e.TS, p}, true
				}
			}
		}
		return firing{}, true
	}
}

// StaticPaths reads the list for the static-list policy: a path a line, with
// a * at the end for anything after it. See lab/replay/static-paths.txt.
func StaticPaths(file string) ([]string, error) {
	b, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var out []string
	for i, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if !strings.HasPrefix(line, "/") || line == "/*" || strings.Contains(strings.TrimSuffix(line, "*"), "*") {
			return nil, fmt.Errorf("%s line %d: %q is not a path that may end in *", file, i+1, line)
		}
		out = append(out, line)
	}
	if out == nil {
		return nil, fmt.Errorf("%s lists no path", file)
	}
	return out, nil
}

// answered is a request the client got an answer to at a time. A rule that
// reads a log acts on the answer, so its block starts there and not when the
// request came.
type answered struct {
	proxy.Entry
	at time.Time
}

// missed are the client's 404, 403 and 400 answers, in the order they went
// out.
func missed(v view) []answered {
	var out []answered
	for _, e := range v.access {
		if e.Status == 404 || e.Status == 403 || e.Status == 400 {
			out = append(out, answered{e, e.TS.Add(time.Duration(e.DurMS) * time.Millisecond)})
		}
	}
	slices.SortStableFunc(out, func(a, b answered) int { return a.at.Compare(b.at) })
	return out
}

// missCount blocks at the nth 404, 403 or 400 within a window, the nth
// included, as fail2ban does with maxretry and findtime.
func missCount(n int, window time.Duration) func(view) (firing, bool) {
	return func(v view) (firing, bool) {
		m := missed(v)
		for i := n - 1; i < len(m); i++ {
			if m[i].at.Sub(m[i-n+1].at) <= window {
				return firing{at: m[i].at}, true
			}
		}
		return firing{}, true
	}
}

// crowdsecStatic are the file types CrowdSec's http-logs parser calls static:
// http-probing passes over them.
var crowdsecStatic = strings.Fields(".jpg .css .js .jpeg .png .svg .map .ico .otf .gif .mp3 .mp4 .woff .woff2 .ttf .eot .webp .wav .gz .brotli .bvr .ts .bmp .avif .mjs .tgz")

// crowdsecProbing emulates CrowdSec's http-probing scenario, a leaky bucket:
// each path and query the client had not asked for before that is answered
// 404, 403 or 400 pours one drop, one drop leaks each leak, and the drop that does not
// fit blocks. As in CrowdSec, a bucket that gets no drop for capacity+1 leaks
// is thrown away, and with it the paths it had seen.
//
// The scenario is distinct on evt.Meta.http_path. CrowdSec's hub fills that
// with the whole request target, query and all: "expression:
// evt.Parsed.request" in parsers/s01-parse/crowdsecurity/nginx-logs.yaml. The
// http-logs parser after it splits the query off, but its own http_path is
// empty, and an empty value is not set (crowdsec, pkg/parser/runtime.go). The
// edge's log holds * for each value of a query, so requests that differ in a
// value alone are one here and several there: this fires no sooner than the
// real one.
func crowdsecProbing(capacity int, leak time.Duration) func(view) (firing, bool) {
	return func(v view) (firing, bool) {
		var seen map[string]bool
		var last time.Time
		held := time.Duration(0) // what is in the bucket, as the time it takes to leak out
		for _, e := range missed(v) {
			if slices.Contains(crowdsecStatic, strings.ToLower(path.Ext(e.Path))) {
				continue
			}
			if seen == nil || e.at.Sub(last) >= time.Duration(capacity+1)*leak {
				seen, held, last = map[string]bool{}, 0, e.at
			}
			target := e.Path + "?" + e.Query
			if seen[target] {
				continue
			}
			seen[target] = true
			held = max(0, held-e.at.Sub(last)) + leak
			last = e.at
			if held > time.Duration(capacity)*leak {
				return firing{at: e.at}, true
			}
		}
		return firing{}, true
	}
}

// rateLimit blocks at the first request that makes more than n within a
// window, whatever they ask for: n are let through.
func rateLimit(n int, window time.Duration) func(view) (firing, bool) {
	return func(v view) (firing, bool) {
		for i := n; i < len(v.access); i++ {
			if v.access[i].TS.Sub(v.access[i-n].TS) < window {
				return firing{at: v.access[i].TS}, true
			}
		}
		return firing{}, true
	}
}
