package scan

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// recorded is an answer of a real app's actuator: Standup's Spring Boot
// port with env, info and mappings exposed, on 3.5.16 and 4.2.1.
func recorded(t *testing.T, major int, name string) string {
	t.Helper()
	b, err := os.ReadFile(fmt.Sprintf("testdata/actuator/boot%d/%s.json", major, name))
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(b))
}

// keysOf are the keys of a JSON object in the order they are written.
func keysOf(t *testing.T, raw json.RawMessage) string {
	t.Helper()
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	if tok, err := dec.Token(); err != nil || tok != json.Delim('{') {
		t.Fatalf("no object: %.60s", raw)
	}
	var keys []string
	for dec.More() {
		k, err := dec.Token()
		var v json.RawMessage
		if err != nil || dec.Decode(&v) != nil {
			t.Fatalf("not JSON: %.60s", raw)
		}
		keys = append(keys, k.(string))
	}
	return strings.Join(keys, " ")
}

type listing struct {
	Contexts map[string]struct {
		Mappings json.RawMessage
	}
}

// parts are a mappings document's: the order of its keys, its filters and
// servlets as written, and each handler that is not the app's own by name.
func parts(t *testing.T, body string) (order, filters, servlets string, handlers map[string]string) {
	t.Helper()
	var l listing
	if err := json.Unmarshal([]byte(body), &l); err != nil || len(l.Contexts) != 1 {
		t.Fatalf("%v: %.200s", err, body)
	}
	handlers = map[string]string{}
	for _, c := range l.Contexts {
		var m struct {
			DispatcherServlets struct{ DispatcherServlet []json.RawMessage }
			ServletFilters     json.RawMessage
			Servlets           json.RawMessage
		}
		if err := json.Unmarshal(c.Mappings, &m); err != nil {
			t.Fatal(err)
		}
		order, filters, servlets = keysOf(t, c.Mappings), string(m.ServletFilters), string(m.Servlets)
		for _, h := range m.DispatcherServlets.DispatcherServlet {
			var name struct{ Handler string }
			json.Unmarshal(h, &name)
			if !strings.HasPrefix(name.Handler, "com.") {
				handlers[name.Handler] = string(h)
			}
		}
	}
	return order, filters, servlets, handlers
}

func handlerNames(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}

// The actuator's documents are those of the Spring Boot the app is on, byte
// for byte where nothing is the app's own: which class handles each, the
// filters, the links and their order, and the order of every object's keys.
func TestTheActuatorIsOfTheAppsSpringBoot(t *testing.T) {
	for _, c := range []struct{ says, shape int }{{3, 3}, {4, 4}, {0, 3}, {2, 3}, {5, 4}} {
		t.Run(fmt.Sprint(c.says), func(t *testing.T) {
			plan := must(t, &Project{Stack: "java-spring", Org: "example", Repo: "standup", SpringBoot: c.says, Env: []Var{{"PORT", "3110"}}})
			body := func(at string) string { return decoy(plan, at).Body }
			for at, name := range map[string]string{"/actuator": "index", "/actuator/health": "health"} {
				if got, want := body(at), recorded(t, c.shape, name); got != want {
					t.Errorf("%s:\n got %s\nwant %s", at, got, want)
				}
			}

			var headers map[string]map[string]string
			if err := json.Unmarshal([]byte(recorded(t, c.shape, "headers")), &headers); err != nil {
				t.Fatal(err)
			}
			for _, at := range []string{"/actuator", "/actuator/health", "/actuator/env", "/actuator/mappings"} {
				d, h := decoy(plan, at), headers[at]
				if d.ContentType != h["Content-Type"] || d.Chunked != (h["Transfer-Encoding"] == "chunked") {
					t.Errorf("%s is sent as %s, chunked %v; a real one with %v", at, d.ContentType, d.Chunked, h)
				}
			}

			order, filters, servlets, handlers := parts(t, body("/actuator/mappings"))
			rOrder, rFilters, rServlets, rHandlers := parts(t, recorded(t, c.shape, "mappings"))
			if order != rOrder || filters != rFilters || servlets != rServlets {
				t.Errorf("mappings:\n got %s %s %s\nwant %s %s %s", order, filters, servlets, rOrder, rFilters, rServlets)
			}
			if !slices.Equal(handlerNames(handlers), handlerNames(rHandlers)) {
				t.Fatalf("handlers:\n got %q\nwant %q", handlerNames(handlers), handlerNames(rHandlers))
			}
			for name, want := range rHandlers {
				got := handlers[name]
				if c.shape == 3 { // Spring Boot 3 writes these keys in an order that differs from run to run
					var g, w any
					json.Unmarshal([]byte(got), &g)
					json.Unmarshal([]byte(want), &w)
					a, _ := json.Marshal(g)
					b, _ := json.Marshal(w)
					got, want = string(a), string(b)
				}
				if got != want {
					t.Errorf("%s:\n got %s\nwant %s", name, got, want)
				}
			}

			type env struct {
				PropertySources []struct {
					Name       string
					Properties map[string]json.RawMessage
				}
			}
			var got, want env
			fake, real := body("/actuator/env"), recorded(t, c.shape, "env")
			if json.Unmarshal([]byte(fake), &got) != nil || json.Unmarshal([]byte(real), &want) != nil || len(got.PropertySources) != len(want.PropertySources) {
				t.Fatalf("env:\n got %s\nwant %s", fake, real)
			}
			if a, b := keysOf(t, json.RawMessage(fake)), keysOf(t, json.RawMessage(real)); a != b {
				t.Errorf("env has %s, a real one %s", a, b)
			}
			for i, s := range want.PropertySources {
				if got.PropertySources[i].Name != s.Name {
					t.Errorf("source %d is %q, a real one's %q", i, got.PropertySources[i].Name, s.Name)
				}
				for k, v := range got.PropertySources[i].Properties {
					if r, ok := s.Properties[k]; ok && (keysOf(t, v) != keysOf(t, r) || strings.Contains(string(v), `:"`) != strings.Contains(string(r), `:"`)) {
						t.Errorf("%s: %s, a real one's is %s", k, v, r)
					}
				}
			}
		})
	}
}

// Spring Boot's major version is read where a build may write it, itself or
// by a name, and the build at the top speaks for the modules below it.
func TestTheSpringBootVersionIsRead(t *testing.T) {
	parent := func(v string) string {
		return "<project><parent><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-parent</artifactId><version>" + v + "</version></parent><artifactId>shop</artifactId><version>9.0.0</version></project>"
	}
	bom := func(v, props string) string {
		return "<project><parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>7.1.0</version></parent><artifactId>shop</artifactId><properties>" + props +
			"</properties><dependencyManagement><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-dependencies</artifactId><version>" + v +
			"</version><type>pom</type><scope>import</scope></dependency></dependencies></dependencyManagement></project>"
	}
	for name, c := range map[string]struct {
		files map[string]string
		want  int
	}{
		"the parent, 3":          {map[string]string{"pom.xml": parent("3.5.8")}, 3},
		"the parent, 4":          {map[string]string{"pom.xml": parent("4.2.1")}, 4},
		"the parent, 2":          {map[string]string{"pom.xml": parent("2.7.18")}, 2},
		"a milestone":            {map[string]string{"pom.xml": parent("4.0.0-RC1")}, 4},
		"the BOM":                {map[string]string{"pom.xml": bom("4.0.1", "")}, 4},
		"the BOM by a property":  {map[string]string{"pom.xml": bom("${spring-boot.version}", "<java.version>21</java.version><spring-boot.version>4.0.1</spring-boot.version>")}, 4},
		"a company's own parent": {map[string]string{"pom.xml": "<project><parent><groupId>com.acme</groupId><artifactId>parent</artifactId><version>4.1.0</version></parent><artifactId>shop</artifactId><dependencies><dependency><groupId>org.springframework.boot</groupId><artifactId>spring-boot-starter-web</artifactId></dependency></dependencies></project>"}, 0},
		"one in a comment":       {map[string]string{"pom.xml": "<!-- " + parent("4.0.0") + " -->\n" + parent("3.4.1")}, 3},
		"a module's differs":     {map[string]string{"app/pom.xml": parent("3.1.0"), "pom.xml": parent("4.2.1")}, 4},
		"a module alone":         {map[string]string{"app/pom.xml": parent("4.1.0"), "pom.xml": "<project><artifactId>shop</artifactId><modules><module>app</module></modules></project>"}, 4},
		"Gradle":                 {map[string]string{"build.gradle": "plugins {\n  id 'java'\n  // id 'org.springframework.boot' version '3.1.0'\n  id 'org.springframework.boot' version '4.0.1'\n  id 'io.spring.dependency-management' version '1.1.7'\n}\n"}, 4},
		"Gradle's Kotlin":        {map[string]string{"build.gradle.kts": "plugins {\n  kotlin(\"jvm\") version \"2.2.0\"\n  id(\"org.springframework.boot\") version \"3.5.8\" apply false\n}\n"}, 3},
		"a buildscript":          {map[string]string{"build.gradle": "buildscript {\n  ext {\n    springBootVersion = '4.0.1'\n  }\n  dependencies { classpath(\"org.springframework.boot:spring-boot-gradle-plugin:${springBootVersion}\") }\n}\napply plugin: 'org.springframework.boot'\n"}, 4},
		"gradle.properties": {map[string]string{"gradle.properties": "springBootVersion=4.0.1\n", "settings.gradle": "pluginManagement { plugins { id 'org.springframework.boot' version \"${springBootVersion}\" } }\n",
			"build.gradle": "plugins { id 'org.springframework.boot' }\n"}, 4},
		"a catalog": {map[string]string{"build.gradle.kts": "plugins { alias(libs.plugins.spring.boot) }\n",
			"gradle/libs.versions.toml": "[versions]\nkotlin = \"2.2.0\"\nspring-boot = \"4.0.1\"\n\n[plugins]\nkotlin = { id = \"org.jetbrains.kotlin.jvm\", version.ref = \"kotlin\" }\nspring-boot = { id = \"org.springframework.boot\", version.ref = \"spring-boot\" }\n"}, 4},
		"a catalog named in the build": {map[string]string{"build.gradle.kts": "plugins { id(\"org.springframework.boot\") version libs.versions.spring.boot.get() }\n",
			"gradle/libs.versions.toml": "[versions]\nspring-boot = \"3.5.8\"\n"}, 3},
		"no version": {map[string]string{"build.gradle": "plugins { id 'org.springframework.boot' }\ndependencies { implementation 'com.acme:thing:4.0.0' }\n"}, 0},
	} {
		dir := t.TempDir()
		for f, text := range c.files {
			os.MkdirAll(filepath.Dir(filepath.Join(dir, f)), 0o755)
			os.WriteFile(filepath.Join(dir, f), []byte(text), 0o644)
		}
		p, err := Inspect(dir, "java-spring")
		if err != nil {
			t.Fatal(err)
		}
		if p.SpringBoot != c.want {
			t.Errorf("%s: %d, want %d", name, p.SpringBoot, c.want)
		}
		if at := decoy(must(t, p), "/actuator/mappings"); strings.Contains(at.Body, "org.springframework.boot.webmvc.") != (c.want == 4) {
			t.Errorf("%s: the mappings are not of version %d", name, c.want)
		}
	}
}

// An app with the actuator keeps its index and its health, which monitors
// ask for, whatever its version: no trap stands there, though the index of a
// default Spring Boot lists health alone. The traps at env and mappings stay,
// and neither names info, which such an app does not expose.
func TestTheAppsOwnActuatorIndexIsLeftToIt(t *testing.T) {
	for _, major := range []int{0, 3, 4} {
		plan := must(t, &Project{Stack: "java-spring", Org: "acme", Repo: "shop", SpringBoot: major, ContextPath: "/shop", HasActuator: true})
		for _, d := range plan.Decoys {
			for _, at := range []string{"/shop/actuator", "/shop/actuator/", "/shop/actuator/health", "/shop/actuator/health/liveness", "/shop/actuator/info"} {
				if d.Serves(at) {
					t.Errorf("version %d: the trap %s answers %s, which is the app's", major, d.ID, at)
				}
			}
		}
		for _, at := range []string{"/shop/actuator/env", "/shop/actuator/mappings"} {
			if d := decoy(plan, at); d == nil {
				t.Errorf("version %d: no trap at %s", major, at)
			} else if strings.Contains(d.Body, "/actuator/info") || strings.Contains(d.Body, "health,info") {
				t.Errorf("version %d: %s names info", major, at)
			}
		}
	}
}
