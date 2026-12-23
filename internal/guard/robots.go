package guard

import (
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/DogukanK/baitwire/internal/canary"
)

var reDisallow = regexp.MustCompile(`(?i)^\s*disallow:\s*/`)

// withEntries is a robots.txt with the plan's entries in it. They go in a
// group every crawler reads, the app's last one for User-agent: *, each at
// a place among its rules drawn from the deployment secret: always last,
// they would tell which lines are not the app's. A file with no such group
// gets one at its end. Each line is written as the app writes its own.
func (g *Guard) withEntries(file string) string {
	lines := strings.Split(strings.TrimSuffix(file, "\n"), "\n")
	places := rulePlaces(lines)
	if places == nil {
		if file = strings.TrimLeft(file, "\n"); file != "" {
			file += "\n"
		}
		lines = strings.Split(file+"User-agent: *", "\n")
		places = []int{len(lines)}
	}
	rule, end := "Disallow: ", ""
	if i := slices.IndexFunc(lines, reDisallow.MatchString); i >= 0 {
		rule = lines[i][:strings.Index(lines[i], "/")]
	}
	if strings.HasSuffix(lines[places[0]-1], "\r") {
		end = "\r"
	}
	at := map[int][]string{}
	for _, p := range g.Plan.RobotsDisallow {
		_, id := g.Minter.Mint(canary.Hex, "", "robots", p)
		n, _ := strconv.ParseUint(id, 16, 64)
		i := places[n%uint64(len(places))]
		at[i] = append(at[i], rule+p+end)
	}
	var out []string
	for i := 0; i <= len(lines); i++ {
		out = append(out, at[i]...)
		if i < len(lines) {
			out = append(out, lines[i])
		}
	}
	return strings.Join(out, "\n") + "\n"
}

// rulePlaces are the lines of a robots.txt before which a rule for every
// crawler may stand: after the user agents of the last group that names *,
// and after each of its rules. None is below an Allow: /, since a crawler
// that takes the first rule that fits would never reach it. nil where no
// group is for every crawler.
func rulePlaces(lines []string) []int {
	var places []int
	all, agents, open := false, false, false
	for i, line := range lines {
		line, _, _ = strings.Cut(line, "#")
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
		if k == "user-agent" {
			all = agents && all || v == "*" // a user agent after a rule starts a new group
			agents = true
			if all {
				places, open = []int{i + 1}, true
			}
			continue
		}
		agents = false
		if all && open && (k == "allow" || k == "disallow") {
			if open = k != "allow" || v != "/"; open {
				places = append(places, i+1)
			}
		}
	}
	return places
}
