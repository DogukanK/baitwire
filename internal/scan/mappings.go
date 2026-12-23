package scan

import (
	"bytes"
	"encoding/json"
	"path"
	"slices"
	"strings"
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

// mappings is what the actuator lists of the dispatcher servlet: the locked
// traps and what every Spring Boot app has. No route of the app's own is in
// it: an attacker would have the app's real map from it. Nor is one made up:
// the app's 404 there would give the listing away, and a trap there could
// stand on a route that scan did not read. The controllers' names are made up
// from the routes.
func (w *proposal) mappings() (string, error) {
	below := func(p string) string { return strings.TrimPrefix(p, w.d.Context) } // a pattern has no context path
	// The admin routes' mount may have a service's name before it, which
	// this listing, served to whoever asks, does not say.
	api := below(w.prefix)
	if w.d.AdminListed {
		api = below(w.mount)
	}
	var own []handler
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
