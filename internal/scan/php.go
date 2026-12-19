package scan

import (
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	// Laravel: Route::get('/path', ...), ->post(...) after middleware() and the like, Route::match([...], 'path', ...).
	// A route always has an action after its path, which $request->get('q') does not.
	reLaravelRoute    = regexp.MustCompile(`(?:\bRoute::|->)(?:get|post|put|patch|delete|options|any|view|redirect|permanentRedirect)\(\s*['"]([^'"]*)['"]\s*,|\bRoute::match\(\s*\[[^\]]*\]\s*,\s*['"]([^'"]*)['"]`)
	reLaravelResource = regexp.MustCompile(`(?:\bRoute::|->)(apiResource|resource)\(\s*['"]([\w/.-]+)['"]`)
	reLaravelPrefix   = regexp.MustCompile(`(?:\bprefix\(\s*|['"]prefix['"]\s*=>\s*)['"]/?([^'"]+?)/?['"]`)
	reLaravelAPI      = regexp.MustCompile(`\bapiPrefix\s*:\s*['"]/?([^'"]*?)/?['"]`) // bootstrap/app.php, Laravel 11 and later
)

// laravelApp is what Laravel's routes files say. routes/api.php is served
// under the API prefix, so its routes wait for it.
type laravelApp struct {
	api      string   // bootstrap/app.php's apiPrefix, or Laravel's own
	prefixes []string // of groups in routes/api.php
	routes   []laravelRoute
}

type laravelRoute struct {
	api  bool // in routes/api.php
	path string
}

func (in *inspection) laravelSource(path, text string) {
	if m := reLaravelAPI.FindStringSubmatch(text); m != nil {
		in.laravel.api = m[1]
	}
	if filepath.Ext(path) != ".php" || filepath.Base(filepath.Dir(path)) != "routes" {
		return
	}
	api := filepath.Base(path) == "api.php"
	add := func(r string) { in.laravel.routes = append(in.laravel.routes, laravelRoute{api, r}) }
	for _, m := range reLaravelRoute.FindAllStringSubmatch(text, -1) {
		add(m[1] + m[2])
	}
	for _, m := range reLaravelResource.FindAllStringSubmatch(text, -1) {
		r := strings.ReplaceAll(m[2], ".", "/{id}/") // photos.comments is nested under one photo
		add(r)
		add(r + "/{id}")
		if m[1] == "resource" { // the HTML forms
			add(r + "/create")
			add(r + "/{id}/edit")
		}
	}
	for _, m := range reLaravelPrefix.FindAllStringSubmatch(text, -1) {
		if api {
			in.laravel.prefixes = append(in.laravel.prefixes, m[1])
		} else if x := strings.Trim(m[1], "/"); x != "" { // a web group's pages: all under it is the app's
			in.routes[normalize("/"+x)+"/*"] = true
		}
	}
}

// resolveLaravel puts the API's routes under its prefix. A group prefix
// there is one section of it.
func (in *inspection) resolveLaravel() {
	api := strings.TrimSuffix("/"+in.laravel.api, "/")
	for _, r := range in.laravel.routes {
		base := ""
		if r.api {
			base = api
			if !slices.Contains(in.outer, base) && len(in.laravel.prefixes) == 0 && base != "" {
				in.outer = append(in.outer, base)
			}
		}
		in.route(base + "/" + strings.ReplaceAll(strings.Trim(r.path, "/"), "?}", "}")) // {id?} is optional
	}
	for _, x := range in.laravel.prefixes {
		in.outer = append(in.outer, api+"/"+x)
	}
}
