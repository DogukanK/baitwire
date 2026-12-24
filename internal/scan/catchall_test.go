package scan

import (
	"slices"
	"strings"
	"testing"
)

// aspCtl is an ASP.NET app of one controller with one action.
func aspCtl(attribute string) map[string]string {
	return map[string]string{"Shop.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
		"PeopleController.cs": "[ApiController]\npublic class PeopleController : ControllerBase\n{\n    " + attribute + "\n    public IActionResult Show(string username) => Ok();\n}\n"}
}

// The route that answers any one word is told from one written the same way
// on a router that is mounted elsewhere, from one a constraint keeps to other
// words, and from one whose word no user picks.
func TestTheRouteThatAnswersAnyName(t *testing.T) {
	const express, fastapi, django = `{"dependencies":{"express":"^5"}}`, "fastapi\n", "django\n"
	for name, c := range map[string]struct {
		files map[string]string
		want  string
	}{
		"FastAPI, a router with a prefix": {map[string]string{"requirements.txt": fastapi,
			"app/main.py":  "app = FastAPI()\napp.include_router(api_router, prefix=\"/api/v1\")\n",
			"app/items.py": "router = APIRouter(prefix=\"/items\")\n@router.get(\"/{item}\")\ndef read(): ...\n"}, ""},
		"FastAPI, an id":                      {map[string]string{"requirements.txt": fastapi, "main.py": "app = FastAPI()\n@app.get(\"/{id}\")\ndef read(): ...\n"}, ""},
		"FastAPI, the app's own":              {map[string]string{"requirements.txt": fastapi, "main.py": "api = FastAPI()\napi.include_router(x, prefix=\"/api\")\n@api.get(\"/{username}\")\ndef read(): ...\n"}, "/{username}"},
		"Express, on the app":                 {map[string]string{"package.json": express, "app.js": "app.use('/api', api)\napp.get('/:username', show)\n"}, "/{username}"},
		"Express, commented out":              {map[string]string{"package.json": express, "app.js": "// app.get('/:username', show)\napp.get('/x', show)\n"}, ""},
		"Express, on a mounted router":        {map[string]string{"package.json": express, "app.js": "app.use('/users', users)\n", "users.js": "router.get('/:username', show)\n"}, ""},
		"Express, on a router with no mount":  {map[string]string{"package.json": express, "users.js": "router.get('/:username', show)\n"}, "/{username}"},
		"Express, on a router at the root":    {map[string]string{"package.json": express, "app.js": "app.use('/', users)\napp.use('/api', api)\n", "users.js": "router.get('/:username', show)\n"}, "/{username}"},
		"Django, in the root's":               {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n", "shop/urls.py": "urlpatterns = [path('api/', include('api.urls')), path('<slug:username>/', show)]\n"}, "/{username}"},
		"Django, in an app's":                 {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n", "shop/urls.py": "urlpatterns = [path('blog/', include('blog.urls'))]\n", "blog/urls.py": "urlpatterns = [path('<slug:post>/', show)]\n"}, ""},
		"Laravel":                             {map[string]string{"composer.json": `{"require":{"laravel/framework":"^12"}}`, "routes/web.php": "Route::prefix('blog')->group(function () {\n  Route::get('/{post}', X::class);\n});\nRoute::get('{user}', X::class);\n"}, "/{user}"},
		"Laravel, in groups":                  {map[string]string{"composer.json": `{"require":{"laravel/framework":"^12"}}`, "routes/web.php": "Route::prefix('blog')->group(function () {\n  Route::get('/{post}', X::class);\n});\n", "routes/api.php": "Route::get('/{user}', X::class);\n"}, ""},
		"Rails":                               {map[string]string{"Gemfile": "gem 'rails'\n", "config/routes.rb": "Rails.application.routes.draw do\n  get '/:username', to: 'users#show'\nend\n"}, "/{username}"},
		"Rails, kept to other words":          {map[string]string{"Gemfile": "gem 'rails'\n", "config/routes.rb": "Rails.application.routes.draw do\n  constraints(encoded_path: /%40.*/) do\n    get '/:encoded_path', to: 'x#y'\n  end\nend\n"}, ""},
		"Spring":                              {map[string]string{"pom.xml": springPom, "src/main/java/A.java": "@RestController class A {\n@GetMapping(\"/{username}\") String x() { return null; }\n}\n"}, "/{username}"},
		"Next.js":                             {map[string]string{"package.json": `{"dependencies":{"next":"16"}}`, "app/(site)/[user]/page.tsx": ""}, "/{user}"},
		"Go, in a group and on the mux":       {map[string]string{"go.mod": "module shop\n\nrequire github.com/go-chi/chi/v5 v5.2.0\n", "main.go": "package main\nfunc routes(m chi.Router) {\n m.Group(\"/{owner}/{repo}\", func() { // don't\n  m.Post(\"/{action:(pin|unpin)}\", pin)\n  m.Get(\"/{branch}\", show)\n }, auth)\n m.Group(\"\", func() {\n  m.Get(\"/{username}\", show)\n })\n}\n"}, "/{username}"},
		"Go, kept to other words":             {map[string]string{"go.mod": "module shop\n", "main.go": "package main\nfunc routes(m chi.Router) {\n m.Post(\"/{action:(pin|unpin)}\", pin)\n}\n"}, ""},
		"Go, in a function given to a prefix": {map[string]string{"go.mod": "module shop\n", "main.go": "package main\nfunc routes(m chi.Router) {\n m.Route(\"/users\", users)\n}\nfunc users(m chi.Router) {\n m.Get(\"/{username}\", show)\n}\n"}, ""},
		"Flask, a number":                     {map[string]string{"requirements.txt": "flask\n", "app.py": "app = Flask(__name__)\n@app.route(\"/<int:username>\")\ndef show(username): ...\n"}, ""},
		"Flask, a string":                     {map[string]string{"requirements.txt": "flask\n", "app.py": "app = Flask(__name__)\n@app.route(\"/<string:username>\")\ndef show(username): ...\n"}, "/{username}"},
		"Flask, a converter of its own":       {map[string]string{"requirements.txt": "flask\n", "app.py": "app = Flask(__name__)\n@app.route(\"/<handle:username>\")\ndef show(username): ...\n"}, "/{username}"},
		"Django, a number":                    {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n", "shop/urls.py": "urlpatterns = [path('<int:username>/', show)]\n"}, ""},
		"Django, any string":                  {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n", "shop/urls.py": "urlpatterns = [path('<username>/', show)]\n"}, "/{username}"},
		"Django, in an app's beside one at the root": {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n",
			"shop/urls.py": "urlpatterns = [path('', include('home.urls')), path('blog/', include('blog.urls'))]\n", "blog/urls.py": "urlpatterns = [path('<slug:username>/', show)]\n"}, ""},
		"Django, in an app's at the root": {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n",
			"shop/urls.py": "urlpatterns = [path('api/', include('api.urls')), path('', include(('home.urls', 'home')))]\n", "home/urls.py": "urlpatterns = [path('', include('people.urls'))]\n", "people/urls.py": "urlpatterns = [path('<slug:username>/', show)]\n"}, "/{username}"},
		"Django, at the root of an app's": {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n",
			"shop/urls.py": "urlpatterns = [path('blog/', include('blog.urls'))]\n", "blog/urls.py": "urlpatterns = [path('', include('people.urls'))]\n", "people/urls.py": "urlpatterns = [path('<slug:username>/', show)]\n"}, ""},
		"Django, by a name scan cannot follow": {map[string]string{"requirements.txt": django, "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n",
			"shop/urls.py": "from people import urls as people\nurlpatterns = [path('', include(people))]\n", "people/urls.py": "urlpatterns = [path('<slug:username>/', show)]\n"}, "/{username}"},
		"Django, with no ROOT_URLCONF":   {map[string]string{"requirements.txt": django, "shop/urls.py": "urlpatterns = [path('<slug:username>/', show)]\n"}, "/{username}"},
		"Go, a method before the path":   {map[string]string{"go.mod": "module shop\n", "main.go": "package main\nfunc main() {\n mux.HandleFunc(\"GET /{username}\", show)\n}\n"}, "/{username}"},
		"Go, a method before the root":   {map[string]string{"go.mod": "module shop\n", "main.go": "package main\nfunc main() {\n mux.HandleFunc(\"GET /{$}\", home)\n mux.HandleFunc(\"GET /{id}\", show)\n}\n"}, ""},
		"Spring, a number":               {map[string]string{"pom.xml": springPom, "src/main/java/A.java": "@RestController class A {\n@GetMapping(\"/{username:[0-9]+}\") String x() { return null; }\n}\n"}, ""},
		"Spring, word characters":        {map[string]string{"pom.xml": springPom, "src/main/java/A.java": "@RestController class A {\n@GetMapping(\"/{username:\\\\w+}\") String x() { return null; }\n}\n"}, "/{username}"},
		"Spring, a number and any word":  {map[string]string{"pom.xml": springPom, "src/main/java/A.java": "@RestController class A {\n@GetMapping(\"/{username:[0-9]+}\") String x() { return null; }\n@PutMapping(\"/{username}\") String y() { return null; }\n}\n"}, "/{username}"},
		"ASP.NET, a number":              {aspCtl("[HttpGet(\"/{username:int}\")]"), ""},
		"ASP.NET, a pattern of digits":   {aspCtl("[HttpGet(\"/{username:regex(^\\\\d+$)}\")]"), ""},
		"ASP.NET, letters":               {aspCtl("[HttpGet(\"/{username:alpha:minlength(3)}\")]"), "/{username}"},
		"ASP.NET, any word":              {aspCtl("[HttpGet(\"/{username}\")]"), "/{username}"},
		"ASP.NET, digits after a length": {aspCtl("[HttpGet(\"/{username:minlength(1):regex(^[0-9]+$)}\")]"), ""},
		"ASP.NET, a colon in a pattern":  {aspCtl("[HttpGet(\"/{username:regex(^(?:[a-z]+)$):minlength(1)}\")]"), "/{username}"},
		"ASP.NET, a minimal API":         {map[string]string{"Shop.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`, "Program.cs": "app.MapGet(\"/{username:alpha}\", Show);\n"}, "/{username}"},
	} {
		if p := inspectDir(t, app(t, c.files)); p.Names != c.want {
			t.Errorf("%s: %q, want %q (routes %v, mounts %v)", name, p.Names, c.want, p.Routes, p.Mounts)
		}
	}
}

// Where such a route is, the backup's folder has a name no user has, and
// what is left at a word is told.
func TestTheBackupKeepsOffUserNames(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"package.json": `{"dependencies":{"express":"^5"}}`, "app.js": "app.get('/:username', show)\n"}))
	plan := must(t, p)
	if decoy(plan, "/backup/") != nil || decoy(plan, "/.backup/") == nil || !slices.Contains(plan.RobotsDisallow, "/.backup/") || len(p.Shadows) != 0 {
		t.Errorf("robots.txt %v, traps a user may have the name of %v", plan.RobotsDisallow, p.Shadows)
	}
	for _, at := range []string{"/console", "/console/", "/console?preview=1", "/console/logs", "/console.txt"} {
		must(t, p, []byte(`{"decoys":[{"id":"own","path":"`+at+`","content_type":"text/plain","body":"x"}]}`))
		if word := !strings.HasPrefix(at, "/console/l") && !strings.Contains(at, "."); word != slices.Equal(p.Shadows, []string{at}) || !word && len(p.Shadows) > 0 {
			t.Errorf("%s: %v", at, p.Shadows)
		}
	}
}

// A constraint in a route is no part of its name.
func TestARoutesConstraintIsLeftOut(t *testing.T) {
	for r, want := range map[string]string{"/{action:(pin|unpin)}": "/{action}", "/{id:[0-9]{4}}/x": "/{id}/x", "/files/{rest:.*}": "/files/*", "/f/{x:path}": "/f/*", "/{id:int}": "/{id}", "/<int:id>": "/{id}"} {
		if got := normalize(r); got != want {
			t.Errorf("%s: %s, want %s", r, got, want)
		}
	}
	if !strings.HasPrefix(normalize("/a/:id"), "/a/{") {
		t.Error("a colon alone")
	}
}

// The root's own routes stay its own where another file includes it too.
func TestAnIncludedRootIsStillTheRoot(t *testing.T) {
	p := inspectDir(t, app(t, map[string]string{"requirements.txt": "django\n", "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n",
		"shop/urls.py": "urlpatterns = [path('<slug:username>/', show)]\n", "archive/urls.py": "urlpatterns = [path('legacy/', include('shop.urls'))]\n"}))
	if p.Names != "/{username}" {
		t.Errorf("%q", p.Names)
	}
}

// A urls.py that includes itself, or others that include it, ends.
func TestIncludesThatGoRoundEnd(t *testing.T) {
	round := strings.Repeat("path('', include('a.urls')), path('', include('b.urls')), ", 200)
	p := inspectDir(t, app(t, map[string]string{"requirements.txt": "django\n", "shop/settings.py": "ROOT_URLCONF = 'shop.urls'\n", "shop/urls.py": "urlpatterns = []\n",
		"a/urls.py": "urlpatterns = [" + round + "path('<slug:username>/', show)]\n", "b/urls.py": "urlpatterns = [" + round + "]\n"}))
	if p.Names != "" {
		t.Errorf("%q, of URLs the root does not include", p.Names)
	}
}
