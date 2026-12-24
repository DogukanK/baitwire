package scan

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// Marks that nothing closes are looked for once.
func TestAPythonFileIsReadOnce(t *testing.T) {
	at := time.Now()
	for _, s := range []string{`\"""` + "\n", `"""` + "\n", `'''"""` + "\n", `"\`, `'a'\"`, `f"""{`, "{ #\n", "{ ", `\'`, `"'a'\`} {
		text := strings.Repeat(s, 1<<20/len(s))
		for _, x := range []string{text, `f"""x"""` + "\n" + text, `f"""` + text + `"""`} {
			pythonComments(x)
			pyArguments(x)
		}
	}
	if took := time.Since(at); took > 60*time.Second {
		t.Error(took)
	}
}

// What has the marks of strings in it, and is code or none.
func TestPythonsStringsAndComments(t *testing.T) {
	for text, want := range map[string]string{
		`x("a # b", c)  # "d"`: `x("     ", c)       `,
		`r'\'' + "'"`:          `r'  ' + " "`,
		`'it"s' + "it's"`:      `'    ' + "    "`,
		"'a\nb' c":             "'a\nb' c",
		`"" + ''`:              `"" + ''`,
		`"""a"b"""c`:           `"""   """c`,
	} {
		if got := pyArguments(text); got != want {
			t.Errorf("%s:\n%s, want\n%s", text, got, want)
		}
	}
}

// Settings of two sites in one project may each name a root.
func TestEachRootOfAProjectIsOne(t *testing.T) {
	for _, own := range []string{"config", "example"} {
		p := inspectDir(t, app(t, map[string]string{"requirements.txt": "django\n", "config/settings.py": "ROOT_URLCONF = 'config.urls'\n", "example/settings.py": "ROOT_URLCONF = 'example.urls'\n",
			own + "/urls.py": "urlpatterns = [path('<slug:username>/', show)]\n"}))
		if p.Names != "/{username}" {
			t.Errorf("%s: %q", own, p.Names)
		}
	}
}

// A chain of includes is walked once, not for each of its files.
func TestALongChainOfIncludes(t *testing.T) {
	d := djangoApp{roots: []string{"a0/urls.py"}}
	const n = 20_000
	for i := range n {
		d.mounts = append(d.mounts, djangoMount{fmt.Sprintf("a%d/urls.py", i), "/", fmt.Sprintf("a%d/urls.py", i+1)})
	}
	at := time.Now()
	served := d.atRoot(false)
	for i := range n + 1 {
		if !served(fmt.Sprintf("a%d/urls.py", i)) {
			t.Fatal(i)
		}
	}
	if took := time.Since(at); served("b/urls.py") || took > 30*time.Second {
		t.Error(took)
	}
}

// A driver's name after the database's is served only where it is a known one.
func TestADriverOfTheProjectsOwnIsNotServed(t *testing.T) {
	for takes, want := range map[string]string{`"postgresql+globex"`: "", `"postgresql+globex", "postgresql+asyncpg"`: "postgresql+asyncpg", `"mysql+pymysql"`: "mysql+pymysql"} {
		_, body := pyApp(t, "fastapi\npydantic-settings\n", "app/config.py", "class Settings(BaseSettings):\n    db_type: Literal["+takes+"]\n    api_token: str\n")
		if got := lines(body)["DB_TYPE"]; got != want || strings.Contains(body, "globex") {
			t.Errorf("%s: %q in\n%s", takes, got, body)
		}
	}
	_, body := pyApp(t, "fastapi\n", ".env.example", "DATABASE_URL=postgresql+globex://u:p@localhost/shop\n")
	if !strings.Contains(body, "\nDATABASE_URL=postgresql://") {
		t.Errorf("%s", body)
	}
}

// A file of many such routes is not read again for each, and a constraint
// that is a word is a column's or a converter's name.
func TestRoutesOfAnyNameByOtherWords(t *testing.T) {
	at := time.Now()
	in := &inspection{}
	in.rootNames("main.go", "package main\nfunc main() {\n"+strings.Repeat("r.Get(\"/{username}\", h)\n", 40_000))
	if took := time.Since(at); len(in.names) == 0 || took > 30*time.Second {
		t.Error(len(in.names), took)
	}
	for _, c := range []struct {
		constraint, ext string
		want            bool
	}{
		{"username", ".php", true}, {"[0-9]+", ".php", false}, {"str", ".py", true}, {"int", ".py", false}, {"uuid", ".py", false}, {"path", ".py", false}, {`\w+`, ".java", true},
	} {
		if got := takesAName(c.constraint, c.ext); got != c.want {
			t.Errorf("%s in %s: %v", c.constraint, c.ext, got)
		}
	}
}
