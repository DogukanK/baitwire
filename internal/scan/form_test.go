package scan

import (
	"os"
	"strings"
	"testing"
)

// The issue form "I ran it" asks for the app's stack from a list, and
// docs/research/wanted.md names the stacks no agent has met. A profile
// that is added gets a line in the form, so a run on it can be reported
// by its name.
func TestTheRunFormListsEveryStack(t *testing.T) {
	form, err := os.ReadFile("../../.github/ISSUE_TEMPLATE/run.yml")
	if err != nil {
		t.Fatal(err)
	}
	said := map[string]string{
		"dotnet-aspnet": "ASP.NET Core", "go-http": "Go", "java-spring": "Spring Boot",
		"node-express": "Express", "node-fastify": "Fastify", "node-nextjs": "Next.js", "php-laravel": "Laravel",
		"python-django": "Django", "python-fastapi": "FastAPI", "python-flask": "Flask",
		"ruby-rails": "Rails", "generic": "Something else",
	}
	files, err := profiles.ReadDir("profiles")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		stack := strings.TrimSuffix(f.Name(), ".json")
		name, ok := said[stack]
		if !ok {
			t.Errorf("the profile %s has no name in this test: give it one, and a line under the form's stack", stack)
			continue
		}
		if !strings.Contains(string(form), "\n        - "+name+"\n") {
			t.Errorf("the form does not offer %q, the stack of the profile %s", name, stack)
		}
	}
	// The form asks for the command that writes the export, as it is.
	for _, want := range []string{"baitwire report --client ADDRESS --export md", "labels: [field report]"} {
		if !strings.Contains(string(form), want) {
			t.Errorf("the form lacks %q", want)
		}
	}
}
