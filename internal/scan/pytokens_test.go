package scan

import (
	"fmt"
	"path/filepath"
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
	for file, line := range map[string]string{
		"main.go": "r.Get(\"/{item}\", h)\n", "a.go": "func a() { r.Route(\"/x\", func() { r.Get(\"/{item}\", h) }) }\n", "b.go": "r.Route(\"/x\", r.Get(\"/{item}\", h)\n",
		"app.js": "items.get('/:item', h)\n", "web.php": "Route::prefix('r')->group(function () { Route::get('/{item}', 'x'); });\n", "app.py": "@items.get('/{item}')\n",
	} {
		last := map[string]string{".go": "\nfunc last() { r.Get(\"/{username}\", h) }", ".js": "app.get('/:username', h)", ".php": "Route::get('/{username}', 'y');", ".py": "@app.get('/{username}')"}[filepath.Ext(file)]
		in := &inspection{}
		in.rootNames(file, strings.Repeat(line, 20_000)+last)
		n := len(in.names)
		if file == "b.go" { // in a call that never ends
			if n != 0 {
				t.Errorf("%s: %d", file, n)
			}
			continue
		}
		if n == 0 || in.names[n-1].name != "username" || !in.names[n-1].onApp || file != "main.go" && file != "app.js" && file != "app.py" && n != 1 || filepath.Ext(file) == ".go" && in.names[n-1].fn != "last" {
			t.Errorf("%s: %d", file, n)
		}
	}
	var many strings.Builder // each on a router of its own, and each held to a pattern of its own
	for i := range 20_000 {
		fmt.Fprintf(&many, "r%d = APIRouter(prefix='/x')\n@r%d.get('/{item}')\n", i, i)
	}
	in := &inspection{}
	in.rootNames("app.py", "main: FastAPI = FastAPI()\n"+many.String()+"@main.get('/{username}')\n")
	if len(in.names) != 1 || !in.names[0].onApp {
		t.Errorf("%d names", len(in.names))
	}
	many.Reset()
	for i := range 20_000 {
		fmt.Fprintf(&many, "r.Get(\"/{item:[a-z]{%d}}\", h)\n", 900+i%100)
	}
	in.rootNames("main.go", many.String())
	if took := time.Since(at); took > 30*time.Second {
		t.Error(took)
	}
	for _, c := range []struct {
		constraint, ext string
		want            bool
	}{
		{"username", ".php", true}, {"[0-9]+", ".php", false}, {"str", ".py", true}, {"int", ".py", false}, {"uuid", ".py", false}, {"path", ".py", false}, {`\w+`, ".java", true}, {"admin", ".go", false}, {"path", ".js", false},
	} {
		if got := takesAName(c.constraint, c.ext); got != c.want {
			t.Errorf("%s in %s: %v", c.constraint, c.ext, got)
		}
	}
}
