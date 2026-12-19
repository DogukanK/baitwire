package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
)

var edgePaths = []string{"/.env", "/api/internal/export", "/backup/", "/robots.txt"}

// piece is the one object a piece for Kubernetes holds.
func kubePiece(t *testing.T, out, kind string) map[string]any {
	t.Helper()
	docs := yamlDocs(t, out)
	if len(docs) != 1 || docs[0]["kind"] != kind || yamlAt(docs[0], "metadata", "name") != "baitwire-traps" {
		t.Fatalf("%d objects, the first a %v named %v, in\n%s", len(docs), docs[0]["kind"], yamlAt(docs[0], "metadata", "name"), out)
	}
	return docs[0]
}

// An Ingress with one exact rule for each trap path, and no rule for
// anything else: the site's own Ingress stays, and an exact path comes
// before its prefix.
func TestEdgeWritesAnIngressOfExactPaths(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "ingress", "--host", "shop.example", "--class", "traefik", "--tls", "shop-tls")
	if err != nil {
		t.Fatal(err)
	}
	ing := kubePiece(t, out, "Ingress")
	if ing["apiVersion"] != "networking.k8s.io/v1" || yamlAt(ing, "spec", "ingressClassName") != "traefik" {
		t.Errorf("%v, class %v", ing["apiVersion"], yamlAt(ing, "spec", "ingressClassName"))
	}
	tls := yamlList(yamlAt(ing, "spec", "tls"))
	if len(tls) != 1 || yamlAt(tls[0], "secretName") != "shop-tls" || !slices.Equal(yamlList(yamlAt(tls[0], "hosts")), []any{"shop.example"}) {
		t.Errorf("tls %v", tls)
	}
	rules := yamlList(yamlAt(ing, "spec", "rules"))
	if len(rules) != 1 || yamlAt(rules[0], "host") != "shop.example" {
		t.Fatalf("rules %v", rules)
	}
	var got []string
	for _, p := range yamlList(yamlAt(rules[0], "http", "paths")) {
		got = append(got, yamlStr(yamlAt(p, "path")))
		if yamlAt(p, "pathType") != "Exact" || yamlAt(p, "backend", "service", "name") != "baitwire" || yamlStr(yamlAt(p, "backend", "service", "port", "number")) != "80" {
			t.Errorf("the rule for %v: %v", yamlAt(p, "path"), p)
		}
	}
	if !slices.Equal(got, edgePaths) {
		t.Errorf("paths %v, want %v", got, edgePaths)
	}
	// Traefik orders rules by their length, so an exact /.env would lose
	// to the site's rule for /: the piece says which comes first.
	if notes := yamlAt(ing, "metadata", "annotations"); yamlAt(notes, "traefik.ingress.kubernetes.io/router.priority") != "100000" {
		t.Errorf("annotations %v", notes)
	}
	// Another Service and port are taken as given, a name with a star for
	// its first part too; with no class and no certificate named, none is
	// written.
	out, err = edge(t, edgePlan, "--for", "ingress", "--to", "traps:8080", "--host", "*.shop.example")
	if err != nil {
		t.Fatal(err)
	}
	ing = kubePiece(t, out, "Ingress")
	rules = yamlList(yamlAt(ing, "spec", "rules"))
	paths := yamlList(yamlAt(rules[0], "http", "paths"))
	if len(rules) != 1 || yamlAt(rules[0], "host") != "*.shop.example" || len(paths) != len(edgePaths) || yamlAt(paths[0], "backend", "service", "name") != "traps" || yamlStr(yamlAt(paths[0], "backend", "service", "port", "number")) != "8080" {
		t.Errorf("to traps:8080, for *.shop.example:\n%s", out)
	}
	if yamlAt(ing, "spec", "tls") != nil || yamlAt(ing, "spec", "ingressClassName") != nil {
		t.Errorf("without a class or a certificate:\n%s", out)
	}
}

// Every name edge writes is in quotes. A class called 123, a Secret called
// no, a Service called on and a host that reads as a number are names to
// Kubernetes, and to a YAML reader a number, a boolean, or nothing; a host
// that begins with a star is a reference to it. The test's own reader
// takes every value as text and would not see the difference.
func TestEdgeQuotesTheNamesItWrites(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "ingress", "--to", "on:80", "--host", "1e3", "--class", "123", "--tls", "no")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{`  ingressClassName: "123"`, `        - "1e3"`, `      secretName: "no"`, `    - host: "1e3"`, `                name: "on"`} {
		if !strings.Contains(out, "\n"+line+"\n") {
			t.Errorf("an Ingress without the line %s:\n%s", line, out)
		}
	}
	out, err = edge(t, edgePlan, "--for", "httproute", "--to", "null:80", "--host", "*.shop.example", "--gateway", "123/true")
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range []string{`    - name: "true"`, `      namespace: "123"`, `    - "*.shop.example"`, `        - name: "null"`} {
		if !strings.Contains(out, "\n"+line+"\n") {
			t.Errorf("a route without the line %s:\n%s", line, out)
		}
	}
	// In the command at the head too: a shell would read the star.
	if !strings.Contains(out, ` --host "*.shop.example" `) {
		t.Errorf("the command at the head has the star bare:\n%s", strings.SplitN(out, "\n", 4)[2])
	}
	// No value of the object is left bare but the words edge writes
	// itself, and the port, which is a number.
	bare := regexp.MustCompile(`^\s*(- )?[A-Za-z]+: ([^"\s].*)$`)
	for _, o := range []string{out} {
		for _, line := range strings.Split(o, "\n") {
			if m := bare.FindStringSubmatch(line); m != nil && !slices.Contains([]string{"gateway.networking.k8s.io/v1", "HTTPRoute", "baitwire-traps", "Exact", "80"}, m[2]) {
				t.Errorf("a value that is not in quotes: %s", line)
			}
		}
	}
}

// An HTTPRoute with an exact match for each trap path, eight to a rule:
// what a route holds in every version of the Gateway API.
func TestEdgeWritesAnHTTPRouteOfExactMatches(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "httproute", "--gateway", "gateways/web", "--host", "shop.example")
	if err != nil {
		t.Fatal(err)
	}
	route := kubePiece(t, out, "HTTPRoute")
	parents := yamlList(yamlAt(route, "spec", "parentRefs"))
	if route["apiVersion"] != "gateway.networking.k8s.io/v1" || len(parents) != 1 || yamlAt(parents[0], "name") != "web" || yamlAt(parents[0], "namespace") != "gateways" || !slices.Equal(yamlList(yamlAt(route, "spec", "hostnames")), []any{"shop.example"}) {
		t.Errorf("the route's head:\n%s", out)
	}
	matched := func(route map[string]any) (paths []string, perRule []int) {
		for _, rule := range yamlList(yamlAt(route, "spec", "rules")) {
			matches := yamlList(yamlAt(rule, "matches"))
			perRule = append(perRule, len(matches))
			for _, m := range matches {
				if yamlAt(m, "path", "type") != "Exact" {
					t.Errorf("a match of type %v", yamlAt(m, "path", "type"))
				}
				paths = append(paths, yamlStr(yamlAt(m, "path", "value")))
			}
			to := yamlList(yamlAt(rule, "backendRefs"))
			if len(to) != 1 || yamlAt(to[0], "name") != "baitwire" || yamlStr(yamlAt(to[0], "port")) != "80" {
				t.Errorf("a rule goes to %v", to)
			}
		}
		return paths, perRule
	}
	if paths, perRule := matched(route); !slices.Equal(paths, edgePaths) || !slices.Equal(perRule, []int{4}) {
		t.Errorf("paths %v in rules of %v", paths, perRule)
	}
	// Another Service and port are taken as given.
	out, err = edge(t, edgePlan, "--for", "httproute", "--gateway", "web", "--to", "traps:8080", "--host", "shop.example")
	if err != nil {
		t.Fatal(err)
	}
	for _, rule := range yamlList(yamlAt(kubePiece(t, out, "HTTPRoute"), "spec", "rules")) {
		if to := yamlList(yamlAt(rule, "backendRefs")); len(to) != 1 || yamlAt(to[0], "name") != "traps" || yamlStr(yamlAt(to[0], "port")) != "8080" {
			t.Errorf("to traps:8080, a rule goes to %v", to)
		}
	}
	// A Gateway of the same namespace, and more paths than one rule
	// holds.
	many := func(n int) (plan string, paths []string) {
		var decoys []string
		for i := range n {
			paths = append(paths, fmt.Sprintf("/trap-%03d", i))
			decoys = append(decoys, fmt.Sprintf(`{"id":"t%d","path":"/trap-%03d","content_type":"text/plain","body":"x"}`, i, i))
		}
		return `{"decoys":[` + strings.Join(decoys, ",") + `]}`, paths
	}
	plan, want := many(19)
	out, err = edge(t, plan, "--for", "httproute", "--gateway", "web", "--host", "shop.example")
	if err != nil {
		t.Fatal(err)
	}
	route = kubePiece(t, out, "HTTPRoute")
	parents = yamlList(yamlAt(route, "spec", "parentRefs"))
	if paths, perRule := matched(route); !slices.Equal(paths, want) || !slices.Equal(perRule, []int{8, 8, 3}) || yamlAt(parents[0], "namespace") != nil {
		t.Errorf("19 paths: %v in rules of %v\n%s", paths, perRule, out)
	}
	// 128 paths fill a route; one more is refused, with nothing written.
	plan, want = many(128)
	if out, err = edge(t, plan, "--for", "httproute", "--gateway", "web", "--host", "shop.example"); err != nil {
		t.Fatal(err)
	} else if paths, perRule := matched(kubePiece(t, out, "HTTPRoute")); !slices.Equal(paths, want) || len(perRule) != 16 {
		t.Errorf("128 paths: %d in %d rules", len(paths), len(perRule))
	}
	plan, _ = many(129)
	if out, err = edge(t, plan, "--for", "httproute", "--gateway", "web"); err == nil || !strings.Contains(err.Error(), "129 trap paths") || out != "" {
		t.Errorf("129 paths: %v\n%s", err, out)
	}
	if _, err = edge(t, plan, "--for", "ingress", "--host", "shop.example"); err != nil {
		t.Errorf("an Ingress of 129 paths: %v", err)
	}
}

// The chart's values for sensor mode are the plan's paths, and the values
// file the chart is rendered from in this repository is what edge writes.
func TestEdgeWritesTheChartsValues(t *testing.T) {
	out, err := edge(t, edgePlan, "--for", "helm")
	if err != nil {
		t.Fatal(err)
	}
	docs := yamlDocs(t, out)
	if len(docs) != 1 || yamlStr(yamlAt(docs[0], "sensor", "enabled")) != "true" {
		t.Fatalf("the values:\n%s", out)
	}
	paths := func(doc map[string]any) (got []string) {
		for _, p := range yamlList(yamlAt(doc, "sensor", "paths")) {
			got = append(got, yamlStr(p))
		}
		return got
	}
	if got := paths(docs[0]); !slices.Equal(got, edgePaths) {
		t.Errorf("paths %v, want %v", got, edgePaths)
	}
	b, err := os.ReadFile("../../deploy/helm/baitwire/ci/sensor-values.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if own := yamlDocs(t, string(b)); len(own) != 1 || !slices.Equal(paths(own[0]), edgePaths) || yamlStr(yamlAt(own[0], "sensor", "enabled")) != "true" {
		t.Errorf("the chart's own sensor values have %v", paths(own[0]))
	}
}

// What edge writes for the chart, the chart takes: with Helm's own reader
// of YAML, and with every character a path may have. Where Helm is not
// installed this is not run.
func TestTheChartTakesWhatEdgeWritesForIt(t *testing.T) {
	helm, err := exec.LookPath("helm")
	if err != nil {
		t.Skip("helm is not installed")
	}
	want := []string{"/-._~$&+,;=:@/x", "/.env", "/..env/...", "/a/.b", "/null", "/123", "/~", "/" + strings.Repeat("a", 1023)}
	var decoys []string
	for i, p := range want {
		raw, _ := json.Marshal(p)
		decoys = append(decoys, fmt.Sprintf(`{"id":"t%d","path":%s,"content_type":"text/plain","body":"x"}`, i, raw))
	}
	slices.Sort(want) // as edge writes them
	values, err := edge(t, `{"decoys":[`+strings.Join(decoys, ",")+`]}`, "--for", "helm")
	if err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(t.TempDir(), "sensor-values.yaml")
	if err := os.WriteFile(file, []byte(values), 0o644); err != nil {
		t.Fatal(err)
	}
	chart := "../../deploy/helm/baitwire"
	for kind, own := range map[string]string{"Ingress": chart + "/ci/sensor-values.yaml", "HTTPRoute": chart + "/ci/sensor-gateway-values.yaml"} {
		made, err := exec.Command(helm, "template", "baitwire", chart, "-f", own, "-f", file).CombinedOutput()
		if err != nil {
			t.Fatalf("the chart with edge's values, for its %s: %v\n%s", kind, err, made)
		}
		var got []string
		for _, doc := range yamlDocs(t, string(made)) {
			if doc["kind"] != kind {
				continue
			}
			for _, rule := range yamlList(yamlAt(doc, "spec", "rules")) {
				for _, p := range yamlList(yamlAt(rule, "http", "paths")) {
					got = append(got, yamlStr(yamlAt(p, "path")))
				}
				for _, m := range yamlList(yamlAt(rule, "matches")) {
					got = append(got, yamlStr(yamlAt(m, "path", "value")))
				}
			}
		}
		if !slices.Equal(got, want) {
			t.Errorf("the chart's %s has %q, and edge wrote %q", kind, got, want)
		}
	}
}

// What edge will not write for Kubernetes, each with nothing written.
func TestEdgeForKubernetesAsksForWhatItNeeds(t *testing.T) {
	for _, c := range []struct {
		args []string
		want string
	}{
		{[]string{"--for", "ingress", "--app", "shop:3000"}, "--app is for nginx and caddy"},
		{[]string{"--for", "httproute", "--gateway", "web", "--app", "shop:3000"}, "--app is for nginx and caddy"},
		{[]string{"--for", "helm", "--app", "shop:3000"}, "--app is for nginx and caddy"},
		{[]string{"--for", "helm", "--to", "baitwire:80"}, "the chart knows its own"},
		{[]string{"--for", "helm", "--host", "shop.example"}, "--host is for an Ingress or an HTTPRoute"},
		{[]string{"--for", "nginx", "--host", "shop.example"}, "--host is for an Ingress or an HTTPRoute"},
		{[]string{"--for", "caddy", "--class", "traefik"}, "--class is for an Ingress, with --for ingress"},
		{[]string{"--for", "worker", "--to", "https://t.example", "--gateway", "web"}, "--gateway is for an HTTPRoute, with --for httproute"},
		{[]string{"--for", "paths", "--tls", "shop-tls"}, "--tls is for an Ingress, with --for ingress"},
		// Rules with no name would be for every site on the controller.
		{[]string{"--for", "ingress"}, "--for ingress needs --host"},
		{[]string{"--for", "ingress", "--class", "traefik", "--to", "baitwire:80"}, "--for ingress needs --host"},
		{[]string{"--for", "httproute", "--gateway", "gateways/web"}, "--for httproute needs --host"},
		{[]string{"--for", "ingress", "--to", "baitwire"}, "as baitwire:80"},
		{[]string{"--for", "ingress", "--to", "baitwire:http"}, "as baitwire:80"},
		{[]string{"--for", "ingress", "--to", "baitwire:0"}, "as baitwire:80"},
		{[]string{"--for", "ingress", "--to", "baitwire:70000"}, "as baitwire:80"},
		{[]string{"--for", "ingress", "--to", "Bait_wire:80"}, "as baitwire:80"},
		{[]string{"--for", "ingress", "--to", "baitwire.default.svc:80"}, "as baitwire:80"},
		{[]string{"--for", "ingress", "--to", "127.0.0.1:8080\n  evil: true"}, "as baitwire:80"},
		{[]string{"--for", "ingress", "--host", "shop.example\n    - host: other"}, "--host is the site's name"},
		{[]string{"--for", "ingress", "--host", "*.*.shop.example"}, "--host is the site's name"},
		{[]string{"--for", "ingress", "--host", "shop.*.example"}, "--host is the site's name"},
		{[]string{"--for", "ingress", "--host", "*"}, "--host is the site's name"},
		{[]string{"--for", "ingress", "--host", "*."}, "--host is the site's name"},
		{[]string{"--for", "ingress", "--host", "10.0.0.1"}, "--host is the site's name"},
		{[]string{"--for", "httproute", "--gateway", "web", "--host", "2001:db8::1"}, "--host is the site's name"},
		{[]string{"--for", "ingress", "--host", "Shop.Example"}, "--host is the site's name"},
		{[]string{"--for", "ingress", "--class", "traefik: x"}, "--class is the ingressClassName"},
		{[]string{"--for", "ingress", "--tls", "shop-tls"}, "--tls is the Secret"},
		{[]string{"--for", "ingress", "--host", "shop.example", "--tls", "shop tls"}, "--tls is the Secret"},
		{[]string{"--for", "ingress", "--gateway", "web"}, "--gateway is for --for httproute"},
		{[]string{"--for", "httproute"}, "--gateway is the Gateway"},
		{[]string{"--for", "httproute", "--gateway", "a/b/c"}, "--gateway is the Gateway"},
		{[]string{"--for", "httproute", "--gateway", "/web"}, "--gateway is the Gateway"},
		{[]string{"--for", "httproute", "--gateway", "web\n  x: y"}, "--gateway is the Gateway"},
		{[]string{"--for", "httproute", "--gateway", "web", "--class", "traefik"}, "--class and --tls are for --for ingress"},
		{[]string{"--for", "httproute", "--gateway", "web", "--host", "shop.example", "--tls", "shop-tls"}, "--class and --tls are for --for ingress"},
	} {
		out, err := edge(t, edgePlan, c.args...)
		if err == nil || !strings.Contains(err.Error(), c.want) || out != "" {
			t.Errorf("edge %q: %v, want %q, and wrote %q", c.args, err, c.want, out)
		}
	}
	// A path that an exact rule would not match as it is sent. The plan's
	// own rules refuse most of them before edge sees them: edge's check
	// must hold without them.
	for path, why := range map[string]string{
		"/a b": "has a character", "/a%20b": "has a percent sign", "/a\"b": "has a character", "/a\nb: c": "has a character", "/a#b": "has a character",
		"/a//b": "has an empty part", "/a/./b": "has an empty part", "/a/../b": "has an empty part", "/a/..": "has an empty part", "/a/.": "has an empty part",
		"/é": "has a character", "/" + strings.Repeat("a", 1024): "is longer than 1024", "a": "does not start with a slash", "": "does not start with a slash",
	} {
		if got := notRouted(path); !strings.Contains(got, why) {
			t.Errorf("notRouted(%q) = %q, want %q", path, got, why)
		}
	}
	for path, why := range map[string]string{"/a%20b": "has a percent sign", "/" + strings.Repeat("a", 1024): "is longer than 1024"} {
		raw, _ := json.Marshal(path)
		plan := `{"decoys":[{"id":"x","path":` + string(raw) + `,"content_type":"text/plain","body":"x"}]}`
		for _, kind := range [][]string{{"--for", "ingress", "--host", "shop.example"}, {"--for", "httproute", "--gateway", "web", "--host", "shop.example"}, {"--for", "helm"}} {
			out, err := edge(t, plan, kind...)
			if err == nil || !strings.Contains(err.Error(), why) || out != "" {
				t.Errorf("%v took %q: %v, want %q\n%s", kind, path, err, why, out)
			}
		}
	}
	// One that it takes: every character a path may have unescaped, a
	// name that starts with dots, and 1024 characters.
	for _, path := range []string{"/-._~!$&'()*+,;=:@/x", "/.env", "/..env/...", "/a/.b", "/" + strings.Repeat("a", 1023)} {
		if got := notRouted(path); got != "" {
			t.Errorf("notRouted(%q) = %q", path, got)
		}
	}
	for _, path := range []string{"/-._~$&+,;=:@/x", "/.env", "/..env/...", "/a/.b", "/" + strings.Repeat("a", 1023)} {
		raw, _ := json.Marshal(path)
		plan := `{"decoys":[{"id":"x","path":` + string(raw) + `,"content_type":"text/plain","body":"x"}]}`
		out, err := edge(t, plan, "--for", "ingress", "--host", "shop.example")
		if err != nil {
			t.Errorf("%q: %v", path, err)
			continue
		}
		if got := yamlStr(yamlAt(yamlList(yamlAt(yamlList(yamlAt(kubePiece(t, out, "Ingress"), "spec", "rules"))[0], "http", "paths"))[0], "path")); got != path {
			t.Errorf("%q is written as %q", path, got)
		}
	}
}

// The command at the head of a piece for Kubernetes makes the same piece
// when it is run again.
func TestAKubernetesPieceNamesTheCommandThatMadeIt(t *testing.T) {
	for _, args := range [][]string{
		{"--for", "ingress", "--host", "shop.example"},
		{"--for", "ingress", "--to", "traps:8080", "--host", "shop.example", "--class", "traefik", "--tls", "shop-tls"},
		{"--for", "httproute", "--gateway", "gateways/web", "--host", "*.shop.example"},
		{"--for", "httproute", "--to", "traps:8080", "--host", "shop.example", "--gateway", "web"},
		{"--for", "helm"},
	} {
		out, err := edge(t, edgePlan, args...)
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(out, "\n")
		at := slices.IndexFunc(lines, func(l string) bool { return strings.HasPrefix(l, "#   baitwire edge --plan ") })
		if at < 0 {
			t.Fatalf("%q: no command in\n%s", args, out)
		}
		words := strings.Fields(strings.TrimPrefix(lines[at], "#   baitwire edge "))
		for i, w := range words { // a word that would not stand on the line as it is, is in quotes
			if un, err := strconv.Unquote(w); err == nil {
				words[i] = un
			}
		}
		var again strings.Builder
		if err := run(append([]string{"edge"}, words...), &again); err != nil {
			t.Fatalf("%q: its command %q: %v", args, words, err)
		}
		if again.String() != out {
			t.Errorf("%q: its command %q makes\n%s\nand it is\n%s", args, words, again.String(), out)
		}
	}
}
