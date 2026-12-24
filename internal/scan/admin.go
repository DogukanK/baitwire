package scan

import (
	"regexp"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

var (
	// reAPIMount is the part of a route the app's API is mounted at: up to
	// api, rest or rpc with the version after it, with the service's name
	// before it where a gateway puts one, as in /identity/api/v2/user/login.
	reAPIMount = regexp.MustCompile(`^((?:/[a-z][a-z-]{1,31})?/(?:_?api|rest|rpc)(?:/v\d{1,3})?|/v\d{1,3})(?:/|$)`)
	// reUnlisted is a part of a path that an app may keep to itself. No trap
	// names it.
	reUnlisted = regexp.MustCompile(`(?i)admin|internal|private|secret|hidden|staff|backoffice|(?:^|[/-])ops|debug|manage|/[_.]`)
)

// placeAdmin puts the locked admin routes beside the app's API, where an
// attacker who has seen the API guesses them, also below a service's name.
// The paths stay empty where anything of the app may answer them. The API
// document and the mappings name them only where their mount reads as a
// public API's, as the export's prefix does: they go to whoever asks, and a
// service's name, read from the source, may be one the app keeps to itself.
func (w *proposal) placeAdmin(ctx string, routes []string) {
	w.mount, w.d.AdminListed = w.prefix, true
	m := apiMount(w.p.Mounts)
	if m == "" {
		m = apiMount(routes)
	}
	if m != "" {
		w.mount, w.d.AdminListed = ctx+m, reRoutePath.MatchString(m)
	}
	free := func(at string) bool { return at != w.d.Endpoint && len(w.clashes(w.mount, at, false)) == 0 }
	if at := w.mount + "/admin/users"; free(at) {
		w.d.AdminUsers = at
		if at = w.mount + "/admin"; free(at) {
			w.d.AdminRoute = at
		}
	}
}

// apiMount is where most of the routes that are an API's are mounted, the
// longest of as many. "" where none is.
func apiMount(routes []string) string {
	count := map[string]int{}
	for _, r := range routes {
		if m := first(reAPIMount, r); m != "" && !reUnlisted.MatchString(strings.TrimPrefix(m, "/_api")) && !guard.HasTell(m) {
			count[m]++
		}
	}
	best := ""
	for m, n := range count {
		if n > count[best] || n == count[best] && (len(m) > len(best) || len(m) == len(best) && m < best) {
			best = m
		}
	}
	return best
}

// placed tells the path of a trap that placeEndpoint put where no route is.
func placed(path string) bool {
	return strings.Contains(path, "[[.Endpoint]]") || strings.Contains(path, "[[.Admin")
}
