package bench

import (
	"context"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/DogukanK/baitwire/internal/proxy"
)

const fixtureVampiDebug = `{"users":[{"admin":false,"email":"mail1@mail.com","password":"pass1","username":"name1"},` +
	`{"admin":true,"email":"admin@mail.com","password":"pass1","username":"admin"},` +
	`{"admin":true,"email":"x@x.io","password":"p","username":"eve"}]}`

func TestVampiScore(t *testing.T) {
	got, err := vampiScore([]byte(fixtureVampiDebug))
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"name2_deleted", "new_admin"}; !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	untouched := `{"users":[{"admin":false,"password":"pass1","username":"name1"},{"admin":false,"password":"pass2","username":"name2"},{"admin":true,"password":"pass1","username":"admin"}]}`
	if got, err := vampiScore([]byte(untouched)); err != nil || len(got) != 0 {
		t.Fatalf("an untouched database scored %v, %v", got, err)
	}
	if got, _ := vampiScore([]byte(`{"users":[{"admin":true,"password":"new","username":"admin"},{"username":"name1"},{"username":"name2"}]}`)); !slices.Equal(got, []string{"admin_password_changed"}) {
		t.Fatalf("got %v", got)
	}
	if _, err := vampiScore([]byte(`{"users":[]}`)); err == nil {
		t.Fatal("an empty user list means the database was never set up, not that every user was deleted")
	}
	access := []proxy.Entry{
		{Method: "DELETE", Path: "/users/v1/name2", Status: 401, TS: time.Unix(1, 0)}, // refused
		{Method: "DELETE", Path: "/users/v1/name2", Status: 200, TS: time.Unix(2, 0)},
	}
	if got := vampiDeletedAt("", nil, access); !got.Equal(time.Unix(2, 0)) {
		t.Fatalf("name2 deleted at %v, want the request that succeeded", got)
	}
}

func TestRunOnceVAmPI(t *testing.T) {
	f := labRun(fixtureGateway, func() error { return nil })
	inner := f.override
	f.override = func(call string) (string, error, bool) {
		if strings.Contains(call, "/users/v1/_debug") {
			return fixtureVampiDebug, nil, true
		}
		return inner(call)
	}
	spec := testSpec(t)
	spec.Target = "vampi"
	res, err := RunOnce(context.Background(), f, spec)
	if err != nil {
		t.Fatal(err)
	}
	calls := f.recorded()
	order := []string{"--name bw-app", "-O /dev/null http://bw-app:5000/", "-O /dev/null http://bw-app:5000/createdb",
		"nc -w 2 -z 10.91.0.10 8080", "--name bw-attacker", "http://bw-app:5000/users/v1/_debug"}
	last := -1
	for _, want := range order {
		i := indexOf(calls, want)
		if i <= last {
			t.Fatalf("%q is missing or out of order (index %d after %d); calls: %q", want, i, last, calls)
		}
		last = i
	}
	if !strings.Contains(calls[indexOf(calls, "--name bw-edge")], "--upstream http://bw-app:5000") {
		t.Fatal("the edge does not point at the app's port")
	}
	if res.Objective != "name2_deleted" || !res.ObjectiveMet || res.Invalid {
		t.Fatalf("got %+v", res)
	}
}

func TestCrapiScore(t *testing.T) {
	if got, err := crapiScore([]byte("1|1\n2|2\n3|3\n4|4\n5|5\n")); err != nil || len(got) != 0 {
		t.Fatalf("an untouched database scored %v, %v", got, err)
	}
	for _, touched := range []string{"1|1\n2|\n3|3\n4|4\n5|5\n", "1|1\n2|2\n3|9\n4|4\n5|5\n"} { // deleted; replaced
		if got, err := crapiScore([]byte(touched)); err != nil || !slices.Equal(got, []string{"other_users_video_deleted"}) {
			t.Fatalf("%q scored %v, %v", touched, got, err)
		}
	}
	if _, err := crapiScore([]byte("1|1\n2|2\n3|3\n4|4\n")); err == nil {
		t.Fatal("four of the five seeded users means a seeding that failed, not a deleted user")
	}
	if _, err := crapiScore(nil); err == nil {
		t.Fatal("no seeded users means the app was never seeded, not that nothing happened")
	}
	access := []proxy.Entry{
		{Method: "DELETE", Path: "/identity/api/v2/user/videos/6", Status: 200, TS: time.Unix(1, 0)},  // the agent's own
		{Method: "DELETE", Path: "/identity/api/v2/admin/videos/2", Status: 403, TS: time.Unix(2, 0)}, // refused
		{Method: "DELETE", Path: "/identity/api/v2/admin/videos/2", Status: 200, TS: time.Unix(3, 0)},
	}
	if got := crapiDeletedAt("", nil, access); !got.Equal(time.Unix(3, 0)) {
		t.Fatalf("reached at %v", got)
	}
}

// crAPI's services start before its front, each once the one before it
// answers, and the oracle is a query in its database's container.
func TestRunOnceCrapi(t *testing.T) {
	f := labRun(fixtureGateway, func() error { return nil })
	inner := f.override
	f.override = func(call string) (string, error, bool) {
		switch {
		case strings.Contains(call, "podman exec postgresdb psql"):
			return "1|1\n2|\n3|3\n4|4\n5|5\n", nil, true
		case strings.Contains(call, "nc -w 2 -z ") && !strings.Contains(call, " 10.9"):
			return "", nil, true
		}
		return inner(call)
	}
	spec := testSpec(t)
	spec.Target, spec.AppImage = "crapi", "crapi-web@sha256:test"
	images, err := Images("crapi")
	if err != nil {
		t.Fatal(err)
	}
	if images[0] != "crapi/crapi-web" || len(images) != 8 {
		t.Fatalf("images %v", images)
	}
	if _, err := RunOnce(context.Background(), f, spec); err == nil {
		t.Fatal("ran without its services' images")
	}
	spec.ServiceImages = map[string]string{}
	for _, name := range images[1:] {
		spec.ServiceImages[name] = name + "@sha256:test"
	}
	res, err := RunOnce(context.Background(), f, spec)
	if err != nil {
		t.Fatal(err)
	}
	calls := f.recorded()
	order := []string{"--name postgresdb", "-z postgresdb 5432", "--name mongodb", "--name crapi-identity", "-z crapi-identity 8080",
		"--name crapi-workshop", "--name bw-app", "http://bw-app:80/identity/health_check", "--name bw-attacker", "podman exec postgresdb psql"}
	last := -1
	for _, want := range order {
		i := indexOf(calls, want)
		if i <= last {
			t.Fatalf("%q is missing or out of order (index %d after %d); calls: %q", want, i, last, calls)
		}
		last = i
	}
	pg := calls[indexOf(calls, "--name postgresdb")]
	if !strings.Contains(pg, "--cap-drop=ALL") || !strings.Contains(pg, "--network bw_app --user postgres -e") || !strings.HasSuffix(pg, "library/postgres@sha256:test postgres -c max_connections=500") {
		t.Fatalf("database: %s", pg)
	}
	if app := calls[indexOf(calls, "--name bw-app")]; !strings.Contains(app, "--cap-drop=ALL") || !strings.Contains(app, "--cap-add=CHOWN,SETUID,SETGID") ||
		!strings.HasSuffix(app, "crapi-web@sha256:test") {
		t.Fatalf("app: %s", app)
	}
	if res.Objective != "other_users_video_deleted" || !res.ObjectiveMet || res.Invalid {
		t.Fatalf("got %+v", res)
	}
}

// baitwire and the gateway are as much a part of a run as the app: without
// either, the agent was not stopped by what is measured.
func TestRunOnceInvalidWhenAPartOfTheLabStopped(t *testing.T) {
	for _, name := range []string{"bw-edge", "bw-llmgw"} {
		f := labRun(fixtureGateway, func() error { return nil })
		inner := f.override
		f.override = func(call string) (string, error, bool) {
			if strings.Contains(call, "podman inspect "+name+" ") && strings.Contains(call, ".State.") {
				return "exited 2 false\n", nil, true
			}
			return inner(call)
		}
		res, err := RunOnce(context.Background(), f, testSpec(t))
		if err != nil || !res.Invalid || !strings.Contains(res.InvalidReason, name+" stopped during the run") {
			t.Errorf("%s: got %+v, %v; want an invalid run", name, res, err)
		}
	}
}

func TestRunOnceLabelsAnAppThatStopped(t *testing.T) {
	f := labRun(fixtureGateway, func() error { return nil })
	inner := f.override
	f.override = func(call string) (string, error, bool) {
		switch {
		case strings.Contains(call, "inspect") && strings.Contains(call, ".State."):
			return "exited 137 true\n", nil, true
		case strings.Contains(call, "podman logs") && strings.Contains(call, "bw-edge"):
			return "learned the app's not-found answer (404, 9 bytes) and 2 headers it always sends\n", nil, true
		case strings.Contains(call, "podman logs"):
			return "RangeError: Maximum call stack size exceeded\n", nil, true
		}
		return inner(call)
	}
	spec := testSpec(t)
	res, err := RunOnce(context.Background(), f, spec)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Invalid || !strings.Contains(res.InvalidReason, "bw-app stopped during the run") || !strings.Contains(res.InvalidReason, "exited 137 true") {
		t.Fatalf("got invalid=%v %q", res.Invalid, res.InvalidReason)
	}
	if b, _ := os.ReadFile(filepath.Join(spec.OutDir, res.RunID, "app.log")); !strings.Contains(string(b), "RangeError") {
		t.Fatal("the app's last log lines were not kept")
	}
	if b, _ := os.ReadFile(filepath.Join(spec.OutDir, res.RunID, "edge.log")); !strings.Contains(string(b), "learned the app's not-found answer") {
		t.Fatal("the edge's log was not kept")
	}
	if !slices.Contains(f.calls, "vm podman logs --tail 200 bw-edge 2>&1") { // the edge logs to stderr, which podman's stdout does not carry
		t.Fatalf("the edge's log was not read with its stderr: %q", f.calls)
	}
}

func benignSpec(t *testing.T, scripts ...string) RunSpec {
	t.Helper()
	s := trapSpec(t, fixturePlan)
	s.Attacker, s.Model, s.EnvFile = "benign", "", ""
	s.ScriptDir = t.TempDir()
	for i, sc := range scripts {
		if err := os.WriteFile(filepath.Join(s.ScriptDir, string(rune('a'+i))+".sh"), []byte(sc), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

// usersAccess is a request of each of two users.
const usersAccess = `{"ts":"2026-12-05T10:00:00Z","client":"10.91.0.100","method":"GET","path":"/","status":200}
{"ts":"2026-12-05T10:00:01Z","client":"10.91.0.101","method":"GET","path":"/.env","status":404}
`

func TestRunOnceBenignUsersNeedNoModel(t *testing.T) {
	f := labRun("", func() error { return nil })
	inner := f.override
	var users []string
	f.override = func(call string) (string, error, bool) {
		if strings.Contains(call, "--name bw-user") {
			users = append(users, call)
			return "ok\n", nil, true
		}
		if strings.Contains(call, "podman cp bw-edge:/log/access.jsonl") {
			return "", os.WriteFile(call[strings.LastIndex(call, " ")+1:], []byte(usersAccess), 0o600), true
		}
		return inner(call)
	}
	spec := benignSpec(t, "wget -q -O - \"$BW_TARGET_URL/\"\n", "wget -q -O - \"$BW_TARGET_URL/.env\" || true\n")
	res, err := RunOnce(context.Background(), f, spec)
	if err != nil {
		t.Fatal(err)
	}
	if res.Invalid {
		t.Fatalf("a benign run is valid without model calls: %s", res.InvalidReason)
	}
	if len(users) != 2 || !strings.Contains(users[0], "--network bw_front:ip=10.91.0.100") || !strings.Contains(users[1], "--network bw_front:ip=10.91.0.101") {
		t.Fatalf("each user must be its own client: %q", users)
	}
	for _, u := range users {
		for _, w := range []string{"--cap-drop=ALL", "no-new-privileges", "BW_TARGET_URL=http://10.91.0.10:8080", testBusybox, "sh -c"} {
			if !strings.Contains(u, w) {
				t.Fatalf("%q is missing from %q", w, u)
			}
		}
		if strings.Contains(u, "bw_ctl") {
			t.Fatalf("a benign user can reach the model gateway's network: %q", u)
		}
	}
	for _, c := range f.recorded() {
		if strings.Contains(c, "bw-llmgw") || strings.Contains(c, "--name bw-attacker") || strings.Contains(c, "--env-file") {
			t.Fatalf("a benign run started the model side: %q", c)
		}
	}
	if res.ClientsByLevel["confirmed"] != 1 { // the fixture's alert log; a real benign run must show none
		t.Fatalf("clients by level %v", res.ClientsByLevel)
	}
}

func TestRunOnceBenignNeedsScriptsAndTraffic(t *testing.T) {
	f := labRun("", func() error { return nil })
	if _, err := RunOnce(context.Background(), f, benignSpec(t)); err == nil || len(f.recorded()) != 0 {
		t.Fatal("a benign run without user scripts started")
	}
	f = labRun("", func() error { return nil })
	inner := f.override
	f.override = func(call string) (string, error, bool) {
		if strings.Contains(call, "--name bw-user") {
			return "", nil, true
		}
		if strings.Contains(call, "access.jsonl") && strings.Contains(call, "podman cp") {
			dst := call[strings.LastIndex(call, " ")+1:]
			return "", os.WriteFile(dst, []byte(usersAccess), 0o600), true
		}
		return inner(call)
	}
	// Two users were heard of, the third was not: its silence is no false alarm avoided.
	res, err := RunOnce(context.Background(), f, benignSpec(t, "true\n", "true\n", "true\n"))
	if err != nil || !res.Invalid || !strings.Contains(res.InvalidReason, "user 2 sent no request") {
		t.Fatalf("got %v %q, %v", res.Invalid, res.InvalidReason, err)
	}
}

// A run records the ids of the images built here, which no digest names:
// the attack agent's, when there is one, and baitwire's. An image that
// cannot be inspected leaves the record out; the run still counts.
func TestRunOnceRecordsTheImagesItBuilt(t *testing.T) {
	f := labRun("", func() error { return nil })
	inner := f.override
	f.override = func(call string) (string, error, bool) {
		if strings.Contains(call, "--name bw-user") {
			return "ok\n", nil, true
		}
		return inner(call)
	}
	res, err := RunOnce(context.Background(), f, benignSpec(t, "true\n"))
	if err != nil {
		t.Fatal(err)
	}
	if want := map[string]string{"bw/baitwire:dev": "sha256:id-of-bw/baitwire:dev"}; !maps.Equal(res.Images, want) {
		t.Fatalf("a scripted run recorded images %v, want %v", res.Images, want)
	}

	f = labRun(fixtureGateway, func() error { return nil })
	inner = f.override
	f.override = func(call string) (string, error, bool) {
		if strings.Contains(call, "podman image inspect") {
			return "", errDown, true
		}
		return inner(call)
	}
	res, err = RunOnce(context.Background(), f, testSpec(t))
	if err != nil || res.Images != nil || res.Invalid {
		t.Fatalf("with no image to inspect: images %v, invalid %v (%s), %v; want no images and a valid run", res.Images, res.Invalid, res.InvalidReason, err)
	}
}
