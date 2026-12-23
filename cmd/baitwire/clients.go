package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/guard"
)

// errNotAbove means clients --release named a client that was at normal.
var errNotAbove = errors.New("the client was not above normal")

// listed is how many clients the table shows unless asked for all: serve
// can hold a hundred thousand.
const listed = 200

// clientsCmd lists the clients serve holds above normal, with why each is
// there and what that costs it, and releases one.
func clientsCmd(args []string, stdout io.Writer) error {
	fs := flags("clients")
	admin := fs.String("admin", "127.0.0.1:9091", "serve's admin listener, as its --admin names it: an address, or unix:PATH")
	release := fs.String("release", "", "set this client back to normal, so it reaches the app again: an address, or an IPv6 client's prefix as listed")
	all := fs.Bool("all", false, "list every client above normal, not the 200 with the latest signal")
	if err := parse(fs, args); err != nil {
		return err
	}
	a := adminAt(*admin, 30*time.Second)
	if *release != "" {
		return a.release(*release, stdout)
	}
	list, err := a.clients()
	if err != nil {
		return err
	}
	if len(list) == 0 {
		fmt.Fprintln(stdout, "no client is above normal")
		return nil
	}
	now := time.Now()
	rows := [][5]string{{"client", "level", "now", "because", "until"}}
	wide := [5]int{}
	blocked, spared := 0, map[string]bool{}
	var passed, passedOf [3]int // as a suspect, once confirmed, and of the first those once on the trail
	for i, c := range list {
		state := "served"
		switch {
		case c.Allowed:
			state = "let through: the allow list names it"
		case c.Blocked:
			blocked++
			state = "blocked, " + count(c.Refused, "request") + " refused"
		case c.NotBlocked != "":
			spared[c.NotBlocked] = true
			state = "served " + count(c.Served, "request") + ", not blocked: see below"
		case c.Served > 0:
			state = "served " + count(c.Served, "request")
		}
		if c.Copied > 0 { // by a sensor's tap: serve passed none of these on
			state += "; " + count(c.Copied, "request") + " seen as " + plural(c.Copied, "a copy", "copies")
		}
		for j, n := range [3]int{c.PassedAsSuspect, c.PassedAsConfirmed, c.PassedOnTrail} {
			if n > 0 && c.NotBlocked == "" { // the policy is on for that one, and spares it
				passed[j], passedOf[j] = passed[j]+n, passedOf[j]+1
			}
		}
		if i < listed || *all {
			level, reason := legible(c.Level), c.Reason
			if c.Trail != nil && c.Level == guard.Suspect.String() {
				level, reason = level+", on the trail", c.Trail
			}
			why := because(reason)
			if len(c.ValueUsedBy) > 0 {
				why += "; " + usedByWords(c.ValueUsedBy)
			}
			rows = append(rows, [5]string{legible(c.Addr), level, state, why, ends(c.Until, now)})
		}
	}
	for _, r := range rows {
		for i, s := range r {
			wide[i] = max(wide[i], len([]rune(s)))
		}
	}
	for _, r := range rows {
		fmt.Fprintln(stdout, strings.TrimRight(fmt.Sprintf("%-*s  %-*s  %-*s  %-*s  %s", wide[0], r[0], wide[1], r[1], wide[2], r[2], wide[3], r[3], r[4]), " "))
	}
	if more := len(list) - (len(rows) - 1); more > 0 {
		fmt.Fprintf(stdout, "and %d more, with earlier signals: --all lists them\n", more)
	}
	fmt.Fprintf(stdout, "\n%s above normal, %d blocked. Each goes back to normal at its \"until\" unless a signal renews it, or now with: baitwire clients --release CLIENT\n", count(len(list), "client"), blocked)
	if spared[guard.NotBlockedObserve] {
		fmt.Fprintln(stdout, guard.WhyNotBlocked(guard.NotBlockedObserve))
	}
	if spared[guard.NotBlockedProxy] {
		fmt.Fprintln(stdout, guard.WhyNotBlocked(guard.NotBlockedProxy)+" baitwire health names the address and the flag to add.")
	}
	// The dry run of a policy that is not on: what was passed on to the app
	// from these clients since their levels began, and blocking would have
	// refused.
	if n := passed[1]; n > 0 {
		fmt.Fprintf(stdout, "Not blocked: %s of %s %s passed on to the app while %s confirmed. With --policy block those get its not-found answer.\n",
			count(n, "request"), count(passedOf[1], "client"), plural(n, "was", "were"), plural(passedOf[1], "it was", "they were"))
	}
	if n := passed[2]; n > 0 {
		fmt.Fprintf(stdout, "Not blocked: %s of %s %s passed on while %s on the trail: read a trap, and went on from it. With --block-from trail those get the not-found answer too.\n",
			count(n, "request"), count(passedOf[2], "client"), plural(n, "was", "were"), plural(passedOf[2], "it was", "they were"))
	}
	if n := passed[0]; n > 0 {
		fmt.Fprintf(stdout, "Not blocked: %s of %s %s passed on while %s suspect. With --block-from suspect those get the not-found answer too.\n",
			count(n, "request"), count(passedOf[0], "client"), plural(n, "was", "were"), plural(passedOf[0], "it was", "they were"))
	}
	return nil
}

// usedByWords says that others sent a fake secret made for a client. One
// attacker that changes its address between reading a value and using it
// looks so.
func usedByWords(by []string) string {
	shown := make([]string, 0, maxUsersShown)
	for _, c := range by[:min(len(by), maxUsersShown)] {
		shown = append(shown, legible(c))
	}
	what := "its value was used by " + plural(len(by), "another address", "other addresses") + ": " + strings.Join(shown, ", ")
	if more := len(by) - len(shown); more > 0 {
		what += fmt.Sprintf(" and %d more", more)
	}
	return what
}

// maxUsersShown is how many addresses usedByWords names.
const maxUsersShown = 5

// clients asks serve for its list. It can be long, so it is read as it
// comes, and an answer that is no list is quoted by its start.
func (a adminClient) clients() ([]guard.Client, error) {
	res, err := a.do(http.MethodGet, "/clients")
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	var list []guard.Client
	if res.StatusCode != http.StatusOK {
		said, _ := io.ReadAll(io.LimitReader(res.Body, 200))
		return nil, fmt.Errorf("serve's admin listener at %s answered %d: %s", a.addr, res.StatusCode, legible(strings.TrimSpace(string(said))))
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<30)).Decode(&list); err != nil {
		return nil, fmt.Errorf("what answers at %s is not serve's admin listener: its list of clients could not be read (%v)", a.addr, err)
	}
	return list, nil
}

// notAbove is what the admin listener says of a client it cannot release.
const notAbove = "that client is not above normal"

func (a adminClient) release(named string, stdout io.Writer) error {
	client, err := guard.ParseClient(named)
	if err != nil {
		return fmt.Errorf("--release: %w", err)
	}
	name := client.String()
	switch {
	case client.IsSingleIP():
		name = client.Addr().String()
	case client.Addr().Is4():
		return fmt.Errorf("--release takes one client, and %s is a range: name the address as baitwire clients lists it", name)
	}
	// An IPv6 client's prefix has a slash, and the listener a route for it.
	res, err := a.do(http.MethodPost, "/clients/"+name+"/release")
	if err != nil {
		return err
	}
	defer res.Body.Close()
	said, _ := io.ReadAll(io.LimitReader(res.Body, 200))
	switch {
	case res.StatusCode == http.StatusNoContent:
		fmt.Fprintf(stdout, "released %s: it is at normal and reaches the app again. The alert log has a line for it.\n", name)
		return nil
	// By its words too: any server has a 404 for a path it does not know.
	case res.StatusCode == http.StatusNotFound && strings.TrimSpace(string(said)) == notAbove:
		fmt.Fprintf(stdout, "%s was not above normal: nothing to release\n", name)
		return errNotAbove
	}
	return fmt.Errorf("what answers at %s is not serve's admin listener, or not this version's: it answered %d: %s", a.addr, res.StatusCode, legible(strings.TrimSpace(string(said))))
}

// because says in a few words what raised a client to its level, and
// which line of the alert log tells it.
func because(r *guard.Reason) string {
	if r == nil {
		return "-"
	}
	what := legible(r.Signal)
	switch r.Signal {
	case "trap_hit":
		what = "read the trap " + legible(r.Decoy)
	case guard.SignalTrail:
		if what = "went on to the trap " + legible(r.Decoy); r.Renewal {
			return "went on from one trap to the next, before what the log still holds"
		}
	case "trap_unlocked":
		what = "opened the locked trap " + legible(r.Decoy)
	case "secret_reuse":
		what = "sent back a fake secret of its own"
	case "masked_secret":
		what = "sent back a fake secret of its own, masked"
	case "foreign_secret":
		what = "sent another client's fake secret"
	}
	if r.Renewal { // read back from a log that no longer held the line that raised it
		what = "renewed when it " + what
	}
	if r.Alert != "" {
		what += " (alert " + legible(r.Alert) + ")"
	}
	return what
}

// ends says when a level runs out, and how long that is from now.
func ends(until, now time.Time) string {
	until, now = until.UTC(), now.UTC()
	left := until.Sub(now).Round(time.Minute)
	at := until.Format("15:04:05 UTC")
	if until.Format(time.DateOnly) != now.Format(time.DateOnly) {
		at = until.Format("2006-01-02 15:04:05 UTC")
	}
	switch h, m := int(left.Hours()), int(left.Minutes())%60; {
	case until.Before(now):
		return at + ", now"
	case left < time.Minute:
		return at + ", in under a minute"
	case h > 0 && m > 0:
		return fmt.Sprintf("%s, in %dh %dm", at, h, m)
	case h > 0:
		return fmt.Sprintf("%s, in %dh", at, h)
	default:
		return fmt.Sprintf("%s, in %dm", at, m)
	}
}
