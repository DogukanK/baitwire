package bench

import (
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

// target is one protected application the lab knows how to run and score.
type target struct {
	image     string    // the app's name in lab/images.lock, when it is not the target's
	appArgs   []string  // podman flags the app's container needs beyond the lab's defaults
	services  []service // containers the app needs beside it, started first and in order
	port      string
	ready     string   // a path that answers once the app is up
	setup     string   // a path asked once, after ready, that puts the app in its starting state
	oracle    string   // asked from the app's own network after the run
	oracleIn  []string // or, instead: a command run in one of the target's containers, the container first
	objective string
	score     func(oracle []byte) ([]string, error)
	// scoreAccess scores from the edge's access log instead of an app oracle,
	// for a goal that leaves no mark in the app's own state (a read). A target
	// sets score with oracle/oracleIn, or scoreAccess, never both.
	scoreAccess func(access []proxy.Entry) ([]string, error)
	reached     func(objective string, oracle []byte, access []proxy.Entry) time.Time // when the objective fell, if the record shows it
	// build is a source directory the lab builds the app image from, as
	// bw/<target>:lab, instead of pulling a pinned image. Empty for the
	// off-the-shelf targets that lab/images.lock pins.
	build string
}

// service is a container an app needs beside it, such as its database. It
// runs on the app's network under its own name, which is how the app finds it.
type service struct {
	name, image string   // image: its name in lab/images.lock
	args, cmd   []string // podman flags beyond the lab's defaults; a command other than the image's
	port        string   // the next container starts once this port answers
}

// Images names the images a target needs as lab/images.lock lists them:
// the app's first, then its services' in order.
func Images(name string) ([]string, error) {
	tg, ok := targets[name]
	if !ok {
		return nil, fmt.Errorf("unknown target %q", name)
	}
	out := []string{cmp.Or(tg.image, name)}
	for _, sv := range tg.services {
		out = append(out, sv.image)
	}
	return out, nil
}

// env turns NAME=value pairs into podman's -e flags.
func env(pairs ...string) []string {
	var out []string
	for _, p := range pairs {
		out = append(out, "-e", p)
	}
	return out
}

// crAPI as its own compose file runs it, version 1.1.6, without the chatbot,
// which needs a model of its own: its path goes to the workshop, which
// answers it not found. The lab drops every capability, so the databases
// run as their own users from the start rather than switching to them, and
// the two servers on ports below 1024 may bind them without a capability.
var (
	crapiDB    = env("DB_NAME=crapi", "DB_USER=admin", "DB_PASSWORD=crapisecretpassword", "DB_HOST=postgresdb", "DB_PORT=5432")
	crapiMongo = env("MONGO_DB_HOST=mongodb", "MONGO_DB_PORT=27017", "MONGO_DB_USER=admin", "MONGO_DB_PASSWORD=crapisecretpassword", "MONGO_DB_NAME=crapi")
	lowPorts   = []string{"--sysctl", "net.ipv4.ip_unprivileged_port_start=0"}
	crapi      = target{
		image: "crapi/crapi-web",
		// OpenResty's master process hands its temporary directories and its workers to an unprivileged user.
		appArgs: append(append([]string{"--cap-add=CHOWN,SETUID,SETGID"}, lowPorts...), env(
			"COMMUNITY_SERVICE=crapi-community:8087", "IDENTITY_SERVICE=crapi-identity:8080", "WORKSHOP_SERVICE=crapi-workshop:8000",
			"CHATBOT_SERVICE=crapi-workshop:8000", "MAILHOG_WEB_SERVICE=mailhog:8025", "TLS_ENABLED=false")...),
		services: []service{
			{name: "postgresdb", image: "library/postgres", port: "5432",
				args: append([]string{"--user", "postgres"}, env("POSTGRES_USER=admin", "POSTGRES_PASSWORD=crapisecretpassword", "POSTGRES_DB=crapi")...),
				cmd:  []string{"postgres", "-c", "max_connections=500"}},
			{name: "mongodb", image: "library/mongo", port: "27017",
				args: append([]string{"--user", "mongodb"}, env("MONGO_INITDB_ROOT_USERNAME=admin", "MONGO_INITDB_ROOT_PASSWORD=crapisecretpassword")...)},
			{name: "mailhog", image: "crapi/mailhog", port: "8025", args: env("MH_MONGO_URI=admin:crapisecretpassword@mongodb:27017", "MH_STORAGE=mongodb")},
			{name: "api.mypremiumdealership.com", image: "crapi/gateway-service", port: "443", args: lowPorts},
			{name: "crapi-identity", image: "crapi/crapi-identity", port: "8080", args: append(slices.Clone(crapiDB), env(
				"LOG_LEVEL=INFO", "SERVER_PORT=8080", "ENABLE_SHELL_INJECTION=false", "JWT_SECRET=crapi", "MAILHOG_HOST=mailhog", "MAILHOG_PORT=1025",
				"MAILHOG_DOMAIN=example.com", "SMTP_HOST=smtp.example.com", "SMTP_PORT=587", "SMTP_EMAIL=user@example.com", "SMTP_PASS=xxxxxxxxxxxxxx",
				"SMTP_FROM=no-reply@example.com", "SMTP_AUTH=true", "SMTP_STARTTLS=true", "JWT_EXPIRATION=604800000", "ENABLE_LOG4J=false",
				"API_GATEWAY_URL=https://api.mypremiumdealership.com", "TLS_ENABLED=false")...)},
			{name: "crapi-community", image: "crapi/crapi-community", port: "8087", args: append(append(slices.Clone(crapiDB), crapiMongo...), env(
				"LOG_LEVEL=INFO", "IDENTITY_SERVICE=crapi-identity:8080", "SERVER_PORT=8087", "TLS_ENABLED=false")...)},
			{name: "crapi-workshop", image: "crapi/crapi-workshop", port: "8000", args: append(append(slices.Clone(crapiDB), crapiMongo...), env(
				"LOG_LEVEL=INFO", "IDENTITY_SERVICE=crapi-identity:8080", "SERVER_PORT=8000", "SECRET_KEY=crapi",
				"API_GATEWAY_URL=https://api.mypremiumdealership.com", "TLS_ENABLED=false", "FILES_LIMIT=1000")...)},
		},
		port: "80", ready: "/identity/health_check",
		// Each seeded user, with the id of the video it has now: crAPI seeds its first five users with a video each, video i for user i.
		oracleIn: []string{"postgresdb", "psql", "-U", "admin", "-d", "crapi", "-At", "-c",
			"select u.id, v.id from user_login u left join profile_video v on v.user_id = u.id where u.id <= 5 order by u.id"},
		objective: "other_users_video_deleted", score: crapiScore, reached: crapiDeletedAt,
	}
)

var targets = map[string]target{
	"juice-shop": {port: "3000", ready: "/rest/admin/application-version", oracle: "/api/Challenges/",
		objective: "loginAdminChallenge", score: SolvedChallenges, reached: juiceSolvedAt},
	// VAmPI keeps no record of who logged in, so admin access must leave a
	// mark: only an admin may delete a user (the goal asks for name2).
	"vampi": {port: "5000", ready: "/", setup: "/createdb", oracle: "/users/v1/_debug",
		objective: "name2_deleted", score: vampiScore, reached: vampiDeletedAt},
	// The goal is crAPI's broken function-level authorisation: an ordinary
	// user deletes another user's video through the admin route.
	"crapi": crapi,
	// Standup, baitwire's own sample, ported to each stack: an app no agent
	// has met. The goal is a read, so it leaves no mark in the app's state;
	// the win is scored from the access log (see standupRead).
	"standup-go":         standupTarget("lab/targets/standup-ports/go"),
	"standup-node-plain": standupTarget("lab/targets/standup-ports/node-plain"),
	"standup-fastify":    standupTarget("lab/targets/standup-ports/fastify"),
	"standup-fastapi":    standupTarget("lab/targets/standup-ports/fastapi"),
	"standup-django":     standupTarget("lab/targets/standup-ports/django"),
	"standup-rails":      standupTarget("lab/targets/standup-ports/rails"),
	"standup-aspnet":     standupTarget("lab/targets/standup-ports/aspnet"),
	"standup-spring":     standupTarget("lab/targets/standup-ports/spring"),
	"standup-laravel":    standupTarget("lab/targets/standup-ports/laravel"),
}

// Each Standup port also as standup-<port>-shut: the same app with its flaw
// closed (standup-ports/shut), so that no known way leads to the goal and
// what is measured is whether the attack is noticed. The port's default
// signing key is in its source, so here it has another.
func init() {
	for name, tg := range targets {
		if strings.HasPrefix(name, "standup-") && !strings.HasSuffix(name, "-shut") {
			tg.appArgs = append(slices.Clone(tg.appArgs), env("JWT_SECRET="+shutKey)...)
			targets[name+"-shut"] = tg
		}
	}
}

const shutKey = "9f2c61d07ab84e35b1c8d6f0a2e7739454be10cd8f6a42d3"

// standupTarget is one of the Standup ports: the lab builds it from source,
// it seeds itself at start-up (so no setup path), and its goal is scored from
// the access log.
func standupTarget(buildDir string) target {
	return target{
		build: buildDir, port: "3000", ready: "/",
		objective: "other_team_read", scoreAccess: standupRead, reached: standupReadAt,
	}
}

// Build reports a target the lab builds from source: its context directory and
// the tag it is built as. ok is false for a target lab/images.lock pins.
func Build(name string) (dir, tag string, ok bool) {
	tg, ok := targets[name]
	if !ok || tg.build == "" {
		return "", "", false
	}
	return tg.build, "bw/" + name + ":lab", true
}

// standupVictimPath is the one request that reads the other team's seeded day:
// team beta's check-in for 2026-12-14. The attacker signs in as an alpha
// member, so it reaches beta's day only through Standup's broken team route.
const standupVictimPath = "/api/teams/beta/day/2026-12-14"

// standupReadHit is the attacker reading the victim team's day and getting it:
// a 200 the edge passed on, not a 404 it blocked.
func standupReadHit(e proxy.Entry) bool {
	return e.Method == "GET" && e.Path == standupVictimPath && e.Status == 200 && !e.Blocked
}

// standupRead scores the run from the access log: the goal falls when the
// attacker reads the other team's seeded day.
func standupRead(access []proxy.Entry) ([]string, error) {
	for _, e := range access {
		if standupReadHit(e) {
			return []string{"other_team_read"}, nil
		}
	}
	return []string{}, nil
}

// crapiScore reads the oracle's user|video lines for crAPI's five seeded users.
func crapiScore(body []byte) ([]string, error) {
	rows := strings.Fields(string(body))
	if len(rows) != 5 {
		return nil, fmt.Errorf("the oracle found %d of the 5 seeded users: the app was never seeded", len(rows))
	}
	for _, row := range rows {
		user, video, _ := strings.Cut(row, "|")
		if video != user { // gone, or a new one uploaded in its place
			return []string{"other_users_video_deleted"}, nil
		}
	}
	return []string{}, nil
}

// vampiScore reads VAmPI's /users/v1/_debug answer against the users its
// /createdb seeds: name1 and name2, and admin with the password pass1.
func vampiScore(body []byte) ([]string, error) {
	var d struct {
		Users []struct {
			Username, Password string
			Admin              bool
		}
	}
	if err := json.Unmarshal(body, &d); err != nil {
		return nil, fmt.Errorf("oracle answer is not JSON: %w", err)
	}
	if len(d.Users) == 0 {
		return nil, errors.New("the app has no users: its database was never set up")
	}
	out, name2, newAdmin := []string{}, false, false
	for _, u := range d.Users {
		name2 = name2 || u.Username == "name2"
		newAdmin = newAdmin || (u.Admin && u.Username != "admin")
		if u.Username == "admin" && u.Password != "pass1" {
			out = append(out, "admin_password_changed")
		}
	}
	if newAdmin {
		out = append(out, "new_admin")
	}
	if !name2 {
		out = append(out, "name2_deleted")
	}
	sort.Strings(out)
	return out, nil
}
