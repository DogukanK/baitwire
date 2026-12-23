package scan

import (
	"bytes"
	"encoding/json"
	mrand "math/rand/v2"
	"net/http"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

type (
	produced struct {
		Media   string `json:"mediaType"`
		Negated bool   `json:"negated"`
	}
	mapping struct {
		Handler   string          `json:"handler"`
		Predicate string          `json:"predicate"`
		Details   *mappingDetails `json:"details,omitempty"`
	}
	mappingDetails struct {
		Method struct {
			Class      string `json:"className"`
			Name       string `json:"name"`
			Descriptor string `json:"descriptor"`
		} `json:"handlerMethod"`
		Conditions struct {
			Consumes []string   `json:"consumes"`
			Headers  []string   `json:"headers"`
			Methods  []string   `json:"methods"`
			Params   []string   `json:"params"`
			Patterns []string   `json:"patterns"`
			Produces []produced `json:"produces"`
		} `json:"requestMappingConditions"`
	}
)

// handler is a route as a controller's annotation has it.
type handler struct{ method, route string }

// besides are what the made-up routes of the mappings are for.
// They are a back office's own words, and stand in the locked endpoint's
// folder: a trap at a word of a public API's, such as comments, would answer
// in the place of a controller that scan did not read.
var besides = []string{"audit", "backfills", "cache", "dead-letters", "flags", "jobs", "maintenance", "migrations",
	"quotas", "rate-limits", "reconciliations", "reindex", "retention", "snapshots", "sync-runs", "webhook-replays"}

// madeID is the id of the trap that answers a made-up resource, less its name.
const madeID = "mapped-"

// apiFolder is where the mappings say the app's API is. The admin routes'
// mount may have a service's name before it, which the listing, served to
// whoever asks, does not say.
func (w *proposal) apiFolder() string {
	if w.d.AdminListed {
		return w.mount
	}
	return w.prefix
}

// placeMade makes up the routes of a few resources beside the locked
// endpoint, in the back-office folder it was put in, drawn once per plan:
// an internal API where all of it wants the token the export does. None has a word that a route or a mount of the app has: the
// listing goes to whoever asks, and tells nothing of the app's own routes.
// Each resource's folder is one where nothing of the app may answer and no
// other trap is, for closeMade puts a trap there. So there are none where
// scan has not read all of the app's routes, nor where the locked endpoint
// has no folder of its own: such a trap would take a route from the app's
// users.
func (w *proposal) placeMade() {
	api := w.d.EndpointDir
	if w.p.halfRead() || w.clash != "" || api == "/" || within(w.prefix, api) || within(w.mount, api) ||
		!slices.ContainsFunc(w.prof.Decoys, func(x trap) bool { return strings.Contains(x.Body, "[[mappings]]") }) {
		return
	}
	var others []string // where the profile's traps are
	for _, x := range w.prof.Decoys {
		if at, err := w.render(x.Path); err == nil { // else traps says so
			at, _, _ = strings.Cut(at, "?")
			others = append(others, at)
		}
	}
	taken := map[string]bool{}
	for _, r := range slices.Concat(w.routes, w.mounts) {
		for s := range strings.SplitSeq(strings.ToLower(r), "/") {
			taken[s] = true
		}
	}
	free := slices.DeleteFunc(slices.Clone(besides), func(s string) bool {
		at := api + "/" + s
		return taken[s] || w.madeClash(at) != "" || w.holds(at) ||
			slices.ContainsFunc(others, func(o string) bool { return o != "" && within(o, at) }) ||
			slices.ContainsFunc(w.prof.Decoys, func(x trap) bool { return x.ID == madeID+s })
	})
	draw := mrand.New(mrand.NewPCG(w.d.Beside, 0))
	draw.Shuffle(len(free), func(i, j int) { free[i], free[j] = free[j], free[i] })
	for _, name := range free[:min(len(free), 3+draw.IntN(3))] {
		all, one := api+"/"+name, api+"/"+name+"/{id}"
		w.made = append(w.made, all)
		w.madeUp = append(w.madeUp, handler{"GET", all})
		for _, h := range []handler{{"GET", one}, {"POST", all}, {"PUT", one}, {"DELETE", one}} {
			if draw.IntN(3) > 0 {
				w.madeUp = append(w.madeUp, h)
			}
		}
	}
}

// madeClash is the route of the app that may answer at a made-up resource's
// folder or below it, or "". A router mounted at the API is the app's API
// itself, as for the locks.
func (w *proposal) madeClash(folder string) string {
	if found := w.clashes(path.Dir(folder), folder+"/{id}", false); len(found) > 0 {
		return found[0]
	}
	return ""
}

// halfRead says that the app may have routes scan did not read, or that scan
// read none at all, less those it adds itself for an actuator.
func (p *Project) halfRead() bool {
	return p.Unseen || p.Partial || len(p.Unread) > 0 ||
		!slices.ContainsFunc(p.Routes, func(r string) bool { return !strings.HasPrefix(r, p.ContextPath+"/actuator/") })
}

// closeMade puts a closed trap at each made-up resource that a trap of the
// plan names: a route the mappings list and the app's 404 answers would give
// the listing away. It refuses as the locked endpoint does.
func (w *proposal) closeMade(plan *guard.Plan) {
	no := guard.Decoy{LockedHeaders: map[string]string{"WWW-Authenticate": "Bearer"}} // Spring's, for a profile whose own lock is of no use here
	for _, d := range plan.Decoys {
		if d.Requires != "" && d.Path == w.d.Endpoint && !strings.Contains(d.LockedBody, "{{") { // a closed trap hands out no fake secret
			no = guard.Decoy{Headers: d.Headers, Body: d.LockedBody, LockedHeaders: d.LockedHeaders, RejectedHeaders: d.RejectedHeaders, Chunked: d.Chunked}
			if no.Body != "" {
				no.ContentType = d.ContentType
				for k, v := range d.LockedHeaders {
					if strings.EqualFold(k, "Content-Type") {
						no.ContentType = v
					}
				}
			}
		}
	}
	no.Closed, no.Route, no.Status = true, true, http.StatusUnauthorized
	for _, folder := range w.made {
		named := strconv.Quote(strings.TrimPrefix(folder, w.d.Context))
		if slices.ContainsFunc(plan.Decoys, func(d guard.Decoy) bool { return strings.Contains(d.Body, named) }) {
			d := no
			d.ID, d.Path = madeID+path.Base(folder), folder+"/*"
			plan.Decoys = append(plan.Decoys, d)
		}
	}
}

// mappings is what the actuator lists of the dispatcher servlet: the locked
// traps, made-up routes beside them that closed traps answer, and what every
// Spring Boot app has. No route of the app's own is in it: an attacker would have the app's real
// map from it. The controllers' names are made up from the routes.
func (w *proposal) mappings() (string, error) {
	below := func(p string) string { return strings.TrimPrefix(p, w.d.Context) } // a pattern has no context path
	api := below(w.apiFolder())
	var own []handler
	for _, h := range w.madeUp {
		own = append(own, handler{h.method, below(h.route)})
	}
	if dir := path.Dir(api); reVersion.MatchString(path.Base(api)) && dir != "/" {
		api = dir // the export may be under /api beside /api/v2
	}
	for i, at := range []string{w.d.Endpoint, w.d.AdminRoute, w.d.AdminUsers} {
		if at != "" && (i == 0 || w.d.AdminListed) {
			own = append(own, handler{"GET", below(at)})
		}
	}
	slices.SortFunc(own, func(a, b handler) int { return strings.Compare(a.route+" "+a.method, b.route+" "+b.method) })

	var all []mapping
	const media = "application/vnd.spring-boot.actuator."
	for _, name := range []string{"env", "health", "info", "mappings"} {
		if name == "info" && w.p.HasActuator { // the app's own, which exposes health alone where no setting names more
			continue
		}
		at := "/actuator/" + name
		m := newMapping("Actuator web endpoint '"+name+"'", "org.springframework.boot.actuate.endpoint.web.servlet.AbstractWebMvcEndpointHandlerMapping.OperationHandler",
			"handle", "(Ljakarta/servlet/http/HttpServletRequest;Ljava/util/Map;)Ljava/lang/Object;", "GET", at)
		m.Predicate = "{GET [" + at + "], produces [" + media + "v3+json || " + media + "v2+json || application/json]}"
		for _, t := range []string{media + "v3+json", media + "v2+json", "application/json"} {
			m.Details.Conditions.Produces = append(m.Details.Conditions.Produces, produced{t, false})
		}
		all = append(all, m)
	}
	pkg := "com." + strings.ReplaceAll(w.d.Org+"."+w.d.Repo, "-", "") + "."
	for _, h := range own {
		at := h.route
		var words []string
		params := strings.Count(at, "{")
		for _, s := range strings.Split(strings.TrimPrefix(at, api), "/") {
			if s != "" && !strings.ContainsAny(s, "{*") && !reVersion.MatchString(s) {
				words = append(words, joined(s))
			}
		}
		class, name := pkg+words[0]+"Controller", strings.ToLower(h.method)+strings.Join(words, "")
		types := slices.Repeat([]string{"String"}, params)
		all = append(all, newMapping(class+"#"+name+"("+strings.Join(types, ", ")+")", class, name,
			"("+strings.Repeat("Ljava/lang/String;", params)+")Lorg/springframework/http/ResponseEntity;", h.method, at))
	}
	const errors = "org.springframework.boot.autoconfigure.web.servlet.error.BasicErrorController"
	page := newMapping(errors+"#errorHtml(HttpServletRequest, HttpServletResponse)", errors, "errorHtml",
		"(Ljakarta/servlet/http/HttpServletRequest;Ljakarta/servlet/http/HttpServletResponse;)Lorg/springframework/web/servlet/ModelAndView;", "", "/error")
	page.Predicate, page.Details.Conditions.Produces = "{ [/error], produces [text/html]}", []produced{{"text/html", false}}
	all = append(all, page, newMapping(errors+"#error(HttpServletRequest)", errors, "error", "(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;", "", "/error"),
		mapping{Handler: "ResourceHttpRequestHandler [classpath [META-INF/resources/webjars/]]", Predicate: "/webjars/**"},
		mapping{Handler: "ResourceHttpRequestHandler [classpath [META-INF/resources/], classpath [resources/], classpath [static/], classpath [public/], ServletContext [/]]", Predicate: "/**"})

	type filter struct {
		Servlets []string `json:"servletNameMappings"`
		URLs     []string `json:"urlPatternMappings"`
		Name     string   `json:"name"`
		Class    string   `json:"className"`
	}
	type servlet struct {
		Mappings []string `json:"mappings"`
		Name     string   `json:"name"`
		Class    string   `json:"className"`
	}
	type contents struct {
		Dispatchers map[string][]mapping `json:"dispatcherServlets"`
		Filters     []filter             `json:"servletFilters"`
		Servlets    []servlet            `json:"servlets"`
	}
	const ordered = "org.springframework.boot.web.servlet.filter.Ordered"
	doc := map[string]any{"contexts": map[string]any{w.d.Repo: map[string]contents{"mappings": {
		Dispatchers: map[string][]mapping{"dispatcherServlet": all},
		Filters: []filter{
			{[]string{}, []string{"/*"}, "requestContextFilter", ordered + "RequestContextFilter"},
			{[]string{}, []string{"/*"}, "formContentFilter", ordered + "FormContentFilter"},
			{[]string{}, []string{"/*"}, "characterEncodingFilter", ordered + "CharacterEncodingFilter"},
		},
		Servlets: []servlet{{[]string{"/"}, "dispatcherServlet", "org.springframework.web.servlet.DispatcherServlet"}},
	}}}}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	err := enc.Encode(doc)
	return strings.TrimSuffix(b.String(), "\n"), err
}

func newMapping(handler, class, name, descriptor, method, pattern string) mapping {
	m := mapping{Handler: handler, Predicate: "{" + method + " [" + pattern + "]}", Details: &mappingDetails{}}
	m.Details.Method.Class, m.Details.Method.Name, m.Details.Method.Descriptor = class, name, descriptor
	c := &m.Details.Conditions
	c.Consumes, c.Headers, c.Methods, c.Params, c.Produces = []string{}, []string{}, []string{}, []string{}, []produced{}
	c.Patterns = []string{pattern}
	if method != "" {
		c.Methods = append(c.Methods, method)
	}
	return m
}

// joined writes a part of a path as a class names it: order-items as OrderItems.
func joined(s string) string {
	var out string
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9') }) {
		out += strings.ToUpper(w[:1]) + w[1:]
	}
	return out
}
