package main

import (
	"errors"
	"flag"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The Kubernetes files hold together and start serve as it is: what the
// chart makes of each values file in its ci folder
// (deploy/kubernetes/from-chart, written by deploy/helm/render.sh) and the
// sidecar example. Each is read as YAML, its parts are checked against
// each other, and serve is run with the arguments its pod would give it. A
// flag renamed here, a port the Service misses or a secret mounted for
// others to read would otherwise show first in someone's cluster.
func TestTheKubernetesFilesStartServeAsItIs(t *testing.T) {
	flagsOf := func(cmd string) []string {
		var help strings.Builder
		if err := run([]string{cmd, "-h"}, &help); !errors.Is(err, flag.ErrHelp) {
			t.Fatalf("%s -h: %v", cmd, err)
		}
		var flags []string
		for _, m := range regexp.MustCompile(`(?m)^  --([a-z0-9-]+)`).FindAllStringSubmatch(help.String(), -1) {
			flags = append(flags, "--"+m[1])
		}
		return flags
	}
	serveHas, healthHas := flagsOf("serve"), flagsOf("health")
	files, err := filepath.Glob("../../deploy/kubernetes/from-chart/*.yaml")
	if err != nil || len(files) < 3 {
		t.Fatalf("what the chart makes: %d files, %v", len(files), err)
	}
	values, _ := filepath.Glob("../../deploy/helm/baitwire/ci/*-values.yaml")
	if len(values) != len(files) {
		t.Errorf("%d values files in the chart's ci folder and %d files made from them: run sh deploy/helm/render.sh", len(values), len(files))
	}
	for _, file := range append(files, "../../deploy/kubernetes/sidecar.yaml") {
		t.Run(filepath.Base(file), func(t *testing.T) {
			b, err := os.ReadFile(file)
			if err != nil {
				t.Fatal(err)
			}
			checkKubernetesFile(t, string(b), serveHas, healthHas)
		})
	}
}

func checkKubernetesFile(t *testing.T, src string, serveHas, healthHas []string) {
	kinds := map[string][]map[string]any{}
	for _, doc := range yamlDocs(t, src) {
		kinds[yamlStr(doc["kind"])] = append(kinds[yamlStr(doc["kind"])], doc)
	}
	for _, kind := range []string{"Deployment", "Service", "NetworkPolicy"} {
		if len(kinds[kind]) != 1 {
			t.Fatalf("%d objects of kind %s, want 1", len(kinds[kind]), kind)
		}
	}
	deploy, service, policy := kinds["Deployment"][0], kinds["Service"][0], kinds["NetworkPolicy"][0]
	pod := yamlAt(deploy, "spec", "template", "spec")
	labels, _ := yamlAt(deploy, "spec", "template", "metadata", "labels").(map[string]any)
	within := func(what string, selector any) {
		sel, _ := selector.(map[string]any)
		if len(sel) == 0 {
			t.Errorf("%s selects every pod", what)
		}
		for k, v := range sel {
			if labels[k] != v {
				t.Errorf("%s selects %s=%v, and the pod has %v", what, k, v, labels[k])
			}
		}
	}
	within("the Deployment", yamlAt(deploy, "spec", "selector", "matchLabels"))
	within("the Service", yamlAt(service, "spec", "selector"))
	within("the NetworkPolicy", yamlAt(policy, "spec", "podSelector", "matchLabels"))

	// The container that runs serve, and the names of every port in the pod.
	var own map[string]any
	portNames := map[string]int{}
	containers := yamlList(yamlAt(pod, "containers"))
	for _, c := range containers {
		c := c.(map[string]any)
		if args := yamlList(c["args"]); len(args) > 0 && args[0] == "serve" && own == nil {
			own = c
		}
		for _, p := range yamlList(c["ports"]) {
			portNames[yamlStr(yamlAt(p, "name"))]++
		}
	}
	if own == nil {
		t.Fatal("no container runs serve")
	}
	var args []string
	for _, a := range yamlList(own["args"]) {
		// --flag=value is the same to serve as the two apart.
		if flag, value, both := strings.Cut(yamlStr(a), "="); both && strings.HasPrefix(flag, "--") {
			args = append(args, flag, value)
		} else {
			args = append(args, yamlStr(a))
		}
	}
	valueOf := func(name string) string {
		if i := slices.Index(args, name); i >= 0 && i+1 < len(args) {
			return args[i+1]
		}
		return ""
	}
	for _, a := range args {
		if strings.HasPrefix(a, "--") && !slices.Contains(serveHas, a) {
			t.Errorf("serve is given %s, which it does not have", a)
		}
	}
	for _, must := range []string{"--listen", "--upstream", "--plan", "--secret-file", "--alert-log", "--access-log", "--trusted-proxies"} {
		if valueOf(must) == "" {
			t.Errorf("serve is not given %s", must)
		}
	}

	// The port serve listens on is the container's, under a name no other
	// container's port has, and the Service, the policy and the routes
	// all lead to it.
	_, port, err := net.SplitHostPort(valueOf("--listen"))
	if err != nil {
		t.Fatalf("--listen %q: %v", valueOf("--listen"), err)
	}
	portName := ""
	for _, p := range yamlList(own["ports"]) {
		if yamlStr(yamlAt(p, "containerPort")) == port {
			portName = yamlStr(yamlAt(p, "name"))
		}
	}
	if portName == "" || portNames[portName] != 1 {
		t.Fatalf("serve listens on %s; the container's port of that number is named %q, a name %d ports in the pod have", port, portName, portNames[portName])
	}
	leads := func(what string, to any) {
		if got := yamlStr(to); got != portName && got != port {
			t.Errorf("%s goes to port %q, and serve listens on %s, named %s", what, got, port, portName)
		}
	}
	servicePorts := yamlList(yamlAt(service, "spec", "ports"))
	if len(servicePorts) != 1 {
		t.Fatalf("the Service has %d ports", len(servicePorts))
	}
	leads("the Service", yamlAt(servicePorts[0], "targetPort"))
	rules := yamlList(yamlAt(policy, "spec", "ingress"))
	if types := yamlList(yamlAt(policy, "spec", "policyTypes")); !slices.Contains(types, any("Ingress")) || len(rules) != 1 || len(yamlList(yamlAt(rules[0], "from"))) == 0 {
		t.Fatalf("the NetworkPolicy does not name who may connect: types %v, %d rules", types, len(rules))
	}
	if ports := yamlList(yamlAt(rules[0], "ports")); len(ports) != 1 {
		t.Errorf("the NetworkPolicy opens %d ports", len(ports))
	} else {
		leads("the NetworkPolicy", yamlAt(ports[0], "port"))
	}
	serviceName, servicePort := yamlStr(yamlAt(service, "metadata", "name")), yamlAt(servicePorts[0], "port")
	for _, ing := range kinds["Ingress"] {
		for _, rule := range yamlList(yamlAt(ing, "spec", "rules")) {
			for _, p := range yamlList(yamlAt(rule, "http", "paths")) {
				to := yamlAt(p, "backend", "service")
				if yamlAt(to, "name") != serviceName || yamlAt(to, "port", "name") != yamlAt(servicePorts[0], "name") && yamlAt(to, "port", "number") != servicePort {
					t.Errorf("the Ingress goes to %v, and the Service is %s with port %v", to, serviceName, servicePorts[0])
				}
			}
		}
	}
	for _, route := range kinds["HTTPRoute"] {
		for _, rule := range yamlList(yamlAt(route, "spec", "rules")) {
			for _, to := range yamlList(yamlAt(rule, "backendRefs")) {
				if yamlAt(to, "name") != serviceName || yamlAt(to, "port") != servicePort {
					t.Errorf("the route goes to %v, and the Service is %s, port %v", to, serviceName, servicePort)
				}
			}
		}
	}

	// In sensor mode serve is sent the trap paths and nothing else: each
	// by its exact name, in rules that come before the site's own also
	// where the controller is Traefik, which orders by a rule's length.
	// A rule with no path is one for the whole site.
	if sensor := slices.Contains(args, "--sensor"); sensor {
		if p := valueOf("--policy"); p == "block" {
			t.Error("serve has --sensor and --policy block, which it refuses")
		}
		exact := 0
		for _, ing := range kinds["Ingress"] {
			if yamlAt(ing, "metadata", "annotations", traefikPriority) != strconv.Itoa(trapPriority) {
				t.Errorf("the sensor's Ingress has no %s of %d: %v", traefikPriority, trapPriority, yamlAt(ing, "metadata", "annotations"))
			}
			if yamlAt(ing, "spec", "defaultBackend") != nil {
				t.Error("the sensor's Ingress has a default backend: every path no rule takes")
			}
			for _, rule := range yamlList(yamlAt(ing, "spec", "rules")) {
				for _, p := range yamlList(yamlAt(rule, "http", "paths")) {
					if yamlAt(p, "pathType") != "Exact" || notRouted(yamlStr(yamlAt(p, "path"))) != "" {
						t.Errorf("the sensor's Ingress has the path %v of type %v", yamlAt(p, "path"), yamlAt(p, "pathType"))
					}
					exact++
				}
			}
		}
		for _, route := range kinds["HTTPRoute"] {
			for _, rule := range yamlList(yamlAt(route, "spec", "rules")) {
				matches := yamlList(yamlAt(rule, "matches"))
				if len(matches) == 0 || len(matches) > 8 {
					t.Errorf("a rule of the sensor's route has %d matches: none is the whole site, and a route takes 8", len(matches))
				}
				for _, m := range matches {
					if yamlAt(m, "path", "type") != "Exact" || notRouted(yamlStr(yamlAt(m, "path", "value"))) != "" {
						t.Errorf("the sensor's route matches %v", m)
					}
					exact++
				}
			}
		}
		if len(kinds["Ingress"])+len(kinds["HTTPRoute"]) > 0 && exact == 0 {
			t.Error("the sensor's Ingress or route names no path")
		}
	} else {
		for _, ing := range kinds["Ingress"] {
			if yamlAt(ing, "metadata", "annotations", traefikPriority) != nil {
				t.Errorf("an Ingress for the whole site has %s, which is for the trap paths", traefikPriority)
			}
		}
	}

	// The checks. One that runs baitwire asks the admin listener serve was
	// given, with time for health's own 3 s; without that listener a check
	// can only see whether serve takes a connection. A pod that holds
	// another container has no admin listener on an address: its loopback
	// is the app's. There the listener is a socket, in a folder serve
	// makes for itself in a volume that no other container mounts. The
	// volume is the pod's own and in memory: Kubernetes gives that one
	// the sticky bit, and serve makes no folder of its own where another
	// user could move it aside.
	admin := valueOf("--admin")
	if sock, onSocket := strings.CutPrefix(admin, "unix:"); admin != "" && len(containers) > 1 && !onSocket {
		t.Errorf("serve has --admin %s in a pod of %d containers, which share its loopback", admin, len(containers))
	} else if onSocket {
		var volume string
		at := path.Dir(path.Dir(sock))
		for _, m := range yamlList(own["volumeMounts"]) {
			switch on := yamlStr(yamlAt(m, "mountPath")); {
			case on == at && yamlAt(m, "subPath") == nil:
				volume = yamlStr(yamlAt(m, "name"))
				if yamlStr(yamlAt(m, "readOnly")) == "true" {
					t.Errorf("the socket's volume is mounted to read: serve makes a folder and a socket in it")
				}
			case strings.HasPrefix(on, at+"/"):
				t.Errorf("%v is mounted at %s, over what serve makes in the socket's volume", yamlAt(m, "name"), on)
			}
		}
		if volume == "" {
			t.Fatalf("the socket %s is not in a folder of its own in a volume: no volume is mounted at %s", sock, at)
		}
		// With one process namespace a container sees the others' files
		// under /proc, a mount or none.
		if yamlStr(yamlAt(pod, "shareProcessNamespace")) == "true" {
			t.Error("the pod's containers share a process namespace: the app's reaches the socket through /proc")
		}
		// Every socket the file names, in a comment's command too, is this one.
		for _, named := range regexp.MustCompile(`unix:[^\s"']+`).FindAllString(src, -1) {
			if named != admin {
				t.Errorf("the file names %s, and serve has --admin %s", named, admin)
			}
		}
		inMemory := false
		for _, v := range yamlList(yamlAt(pod, "volumes")) {
			inMemory = inMemory || yamlStr(yamlAt(v, "name")) == volume && yamlStr(yamlAt(v, "emptyDir", "medium")) == "Memory"
		}
		if !inMemory {
			t.Errorf("the socket's volume %s is no emptyDir in memory: serve makes its folder only where nobody else can move it aside", volume)
		}
		for _, c := range append(slices.Clone(containers), yamlList(yamlAt(pod, "initContainers"))...) {
			for _, m := range yamlList(yamlAt(c, "volumeMounts")) {
				if yamlStr(yamlAt(m, "name")) == volume && yamlAt(c, "name") != own["name"] {
					t.Errorf("the container %v mounts %s, where the admin socket is", yamlAt(c, "name"), volume)
				}
			}
		}
	}
	for _, name := range []string{"startupProbe", "livenessProbe", "readinessProbe"} {
		probe := own[name]
		switch cmd := yamlList(yamlAt(probe, "exec", "command")); {
		case probe == nil:
			t.Errorf("no %s", name)
		case len(cmd) > 0:
			var health []string
			for _, c := range cmd {
				health = append(health, yamlStr(c))
			}
			at := slices.Index(health, "--admin")
			if len(health) < 2 || health[0] != "/baitwire" || health[1] != "health" || !slices.Contains(health, "--alive") || at < 0 || at+1 >= len(health) || admin == "" || health[at+1] != admin {
				t.Errorf("%s runs %q, and serve has --admin %q", name, health, admin)
			}
			for _, f := range health {
				if strings.HasPrefix(f, "--") && !slices.Contains(healthHas, f) {
					t.Errorf("%s gives health %s, which it does not have", name, f)
				}
			}
			if limit, _ := strconv.Atoi(yamlStr(yamlAt(probe, "timeoutSeconds"))); limit < 4 {
				t.Errorf("%s gives health %d s, and health gives serve 3 s", name, limit)
			}
		default:
			leads(name, yamlAt(probe, "tcpSocket", "port"))
		}
	}
	if admin != "" && len(yamlList(yamlAt(own["livenessProbe"], "exec", "command"))) == 0 {
		t.Error("serve has an admin listener, and the liveness check does not ask it")
	}

	// A pod that is told to stop waits, then serve gets its 30 s for the
	// requests in flight and what its last messages and lines take, all
	// inside the time the pod is given.
	wait, _ := strconv.Atoi(yamlStr(yamlAt(own["lifecycle"], "preStop", "sleep", "seconds")))
	inAll, _ := strconv.Atoi(yamlStr(yamlAt(pod, "terminationGracePeriodSeconds")))
	if ends := int((grace + tellFor + flushFor) / time.Second); wait < 1 || inAll <= wait+ends {
		t.Errorf("the pod waits %d s before it stops and has %d s in all: no more than the wait and serve's %d s", wait, inAll, ends)
	}

	// What serve reads comes from a volume of the right kind: the secret,
	// and a webhook's address, with the mode serve asks of a secret, read
	// through the pod's group.
	volumeAt := func(file string) map[string]any {
		for _, m := range yamlList(own["volumeMounts"]) {
			if yamlAt(m, "mountPath") != path.Dir(file) {
				continue
			}
			for _, v := range yamlList(yamlAt(pod, "volumes")) {
				if yamlAt(v, "name") == yamlAt(m, "name") {
					return v.(map[string]any)
				}
			}
		}
		t.Errorf("no volume is mounted where %s is read", file)
		return nil
	}
	if v := volumeAt(valueOf("--plan")); v != nil && yamlAt(v, "configMap", "name") == nil {
		t.Errorf("the plan's volume is %v, no ConfigMap", v)
	}
	secrets := []string{valueOf("--secret-file")}
	if hook := valueOf("--webhook"); hook != "" {
		file, ok := strings.CutPrefix(hook, "@")
		if !ok {
			t.Errorf("the webhook's address is on the command line: %q", hook)
		}
		secrets = append(secrets, file)
	}
	for _, file := range secrets {
		v := volumeAt(file)
		if v == nil {
			continue
		}
		mode, err := strconv.ParseUint(yamlStr(yamlAt(v, "secret", "defaultMode")), 0, 32)
		if yamlAt(v, "secret", "secretName") == nil || err != nil || mode != 0o440 {
			t.Errorf("%s is read from %v: serve refuses a secret that others can read, and reads it through its group, so the mode is 0440", file, v)
		}
	}
	if yamlAt(pod, "securityContext", "fsGroup") == nil {
		t.Error("the pod has no fsGroup: the secret's files then belong to root's group, and serve cannot read them")
	}

	// Levels kept across a restart: the alert log is a file on a claim
	// that is in the file too, and one pod has it at a time.
	log := valueOf("--alert-log")
	if slices.Contains(args, "--keep-levels") {
		v := volumeAt(log)
		claim := yamlAt(v, "persistentVolumeClaim", "claimName")
		if claim == nil || len(kinds["PersistentVolumeClaim"]) != 1 || yamlAt(kinds["PersistentVolumeClaim"][0], "metadata", "name") != claim {
			t.Errorf("--keep-levels with the alert log at %s, on %v", log, v)
		}
		if yamlAt(deploy, "spec", "strategy", "type") != "Recreate" || yamlAt(deploy, "spec", "replicas") != "1" {
			t.Errorf("the alert log is one pod's volume: strategy %v, %v replicas", yamlAt(deploy, "spec", "strategy"), yamlAt(deploy, "spec", "replicas"))
		}
	} else if log != "-" {
		t.Errorf("the alert log goes to %q, and nothing reads it back: standard output is where a cluster collects logs", log)
	}

	// serve with these arguments, and with a plan, a secret and an app
	// that exist here in place of the cluster's.
	if u, err := url.Parse(valueOf("--upstream")); err != nil || u.Scheme != "http" && u.Scheme != "https" || u.Host == "" {
		t.Errorf("--upstream %q is no address of an app", valueOf("--upstream"))
	}
	dir := t.TempDir()
	app := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(app.Close)
	put := func(name, content string) string {
		file := filepath.Join(dir, name)
		if err := os.WriteFile(file, []byte(content), 0o440); err != nil {
			t.Fatal(err)
		}
		return file
	}
	swap := map[string]string{
		"--upstream":    app.URL,
		"--plan":        put("plan.json", `{"decoys":[{"id":"env","path":"/.env","content_type":"text/plain","body":"KEY={{hex KEY}}\n"}]}`),
		"--secret-file": put("secret", strings.Repeat("k", 48)+"\n"),
	}
	if log != "-" {
		swap["--alert-log"] = filepath.Join(dir, "alerts.jsonl")
	}
	if valueOf("--webhook") != "" {
		swap["--webhook"] = "@" + put("webhook", app.URL+"/hook\n")
	}
	if sock, onSocket := strings.CutPrefix(admin, "unix:"); onSocket {
		// A folder as the pod's volume is, for every user and sticky, at a
		// path short enough for a socket: in /tmp where the system's own
		// is long. serve makes its folder in it.
		if runtime.GOOS == "windows" {
			t.Skip("a socket file is for Unix")
		}
		short, err := os.MkdirTemp("", "bw")
		if real, rerr := filepath.EvalSymlinks(short); err == nil && (rerr != nil || len(real) > 50) {
			os.RemoveAll(short)
			short, err = os.MkdirTemp("/tmp", "bw")
		}
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { os.RemoveAll(short) })
		if short, err = filepath.EvalSymlinks(short); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(short, 0o777|os.ModeSticky); err != nil {
			t.Fatal(err)
		}
		swap["--admin"] = "unix:" + filepath.Join(short, filepath.Base(filepath.Dir(sock)), filepath.Base(sock))
	}
	given := slices.Clone(args)
	for i := 1; i < len(given); i++ {
		if v, ok := swap[given[i-1]]; ok {
			given[i] = v
		}
	}
	// The admin listener is made for real, on its socket or on a free
	// port of the loopback, so that serve goes on to the site's port.
	listen = func(network, addr string) (net.Listener, error) {
		switch {
		case network == "unix":
			return net.Listen(network, addr)
		case admin != "" && addr == admin:
			return net.Listen(network, "127.0.0.1:0")
		}
		return nil, errors.New("serve got as far as listening on " + addr)
	}
	t.Cleanup(func() { listen = net.Listen })
	if err := run(given, os.Stderr); err == nil || !strings.Contains(err.Error(), "serve got as far as listening on "+valueOf("--listen")) {
		t.Errorf("serve with the pod's arguments %q: %v", args, err)
	}
}

// yamlDocs reads the YAML the Kubernetes files here are written in: maps
// and lists by indentation, a list in brackets, comments, quoted and plain
// values. Every value comes back as its text. It is no YAML parser: a
// file that uses more than this fails the test and gets it taught.
func yamlDocs(t *testing.T, src string) []map[string]any {
	type line struct {
		indent int
		text   string
	}
	isItem := func(s string) bool { return s == "-" || strings.HasPrefix(s, "- ") }
	unquote := func(s string) string {
		if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
			return s[1 : len(s)-1]
		}
		return s
	}
	keyEnd := func(s string) int { // where the colon after a key is, or -1
		if s == "" || strings.ContainsRune(`"'[{`, rune(s[0])) {
			return -1
		}
		if i := strings.Index(s, ": "); i > 0 {
			return i
		}
		if strings.HasSuffix(s, ":") {
			return len(s) - 1
		}
		return -1
	}
	value := func(s string) any {
		switch {
		case s == "{}":
			return map[string]any{}
		case strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]"):
			list := []any{}
			for _, item := range strings.Split(s[1:len(s)-1], ",") {
				if item = strings.TrimSpace(item); item != "" {
					list = append(list, unquote(item))
				}
			}
			return list
		case strings.ContainsRune("[{|>&*", rune(s[0])):
			t.Fatalf("a value this reader does not know: %q", s)
		}
		return unquote(s)
	}
	var block func(lines []line, i *int, indent int) any
	block = func(lines []line, i *int, indent int) any {
		if isItem(lines[*i].text) {
			var list []any
			for *i < len(lines) && lines[*i].indent == indent && isItem(lines[*i].text) {
				rest := strings.TrimLeft(lines[*i].text[1:], " ")
				switch {
				case rest == "":
					if *i++; *i >= len(lines) || lines[*i].indent <= indent {
						t.Fatalf("an empty list item at line %d of an object", *i)
					}
					list = append(list, block(lines, i, lines[*i].indent))
				case keyEnd(rest) >= 0: // a map that starts on the item's line
					at := indent + len(lines[*i].text) - len(rest)
					lines[*i] = line{at, rest}
					list = append(list, block(lines, i, at))
				default:
					list = append(list, value(rest))
					*i++
				}
			}
			return list
		}
		m := map[string]any{}
		for *i < len(lines) && lines[*i].indent == indent && !isItem(lines[*i].text) {
			text := lines[*i].text
			at := keyEnd(text)
			if at < 0 {
				t.Fatalf("no key in %q", text)
			}
			key, rest := unquote(text[:at]), strings.TrimSpace(text[at+1:])
			if _, twice := m[key]; twice {
				t.Fatalf("the key %s twice", key)
			}
			*i++
			switch {
			case rest != "":
				m[key] = value(rest)
			case *i < len(lines) && (lines[*i].indent > indent || lines[*i].indent == indent && isItem(lines[*i].text)):
				m[key] = block(lines, i, lines[*i].indent)
			default:
				m[key] = nil
			}
		}
		return m
	}
	var docs []map[string]any
	for _, doc := range regexp.MustCompile(`(?m)^---[ \t]*$`).Split(src, -1) {
		var lines []line
		for _, raw := range strings.Split(doc, "\n") {
			// A comment starts at a # that follows a space, outside quotes.
			quote := byte(0)
			for i := 0; i < len(raw); i++ {
				switch c := raw[i]; {
				case quote != 0:
					if c == quote {
						quote = 0
					}
				case (c == '"' || c == '\'') && (i == 0 || strings.ContainsRune(" [,", rune(raw[i-1]))):
					quote = c
				case c == '#' && (i == 0 || raw[i-1] == ' '):
					raw = raw[:i]
				}
			}
			if text := strings.TrimSpace(raw); text != "" {
				if strings.Contains(raw[:len(raw)-len(strings.TrimLeft(raw, " \t"))], "\t") {
					t.Fatalf("a tab indents %q", raw)
				}
				lines = append(lines, line{len(raw) - len(strings.TrimLeft(raw, " ")), text})
			}
		}
		if len(lines) == 0 {
			continue
		}
		i := 0
		m, ok := block(lines, &i, lines[0].indent).(map[string]any)
		if !ok || i != len(lines) {
			t.Fatalf("an object that is no map, or was read to line %d of %d: %q", i, len(lines), lines[min(i, len(lines)-1)].text)
		}
		docs = append(docs, m)
	}
	return docs
}

// yamlAt is the value under the keys, or nil where a map on the way is missing.
func yamlAt(node any, keys ...string) any {
	for _, k := range keys {
		m, ok := node.(map[string]any)
		if !ok {
			return nil
		}
		node = m[k]
	}
	return node
}

func yamlList(node any) []any {
	list, _ := node.([]any)
	return list
}

func yamlStr(node any) string {
	s, _ := node.(string)
	return s
}
