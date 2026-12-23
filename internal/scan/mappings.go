package scan

import (
	"bytes"
	"encoding/json"
	"fmt"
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
	mappingNulls struct {
		Handler   string          `json:"handler"`
		Predicate string          `json:"predicate"`
		Details   *mappingDetails `json:"details"`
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

// bootClasses are where Spring Boot keeps the classes that its actuator
// names, and filters its web server's. Both are as a real app of that major
// version answered, 2.7.18, 3.5.16 and 4.2.1: see testdata/actuator.
// The filter that times requests is another in 2, before Spring's own had one.
type bootClasses struct{ endpoints, errors, filters string }

// bootShape is the version whose actuator an app on this major version gets:
// 3's where no build file says it.
func bootShape(major int) int {
	if major == 0 {
		return 3
	}
	return min(max(major, 2), 4)
}

func (w *proposal) bootClasses() bootClasses {
	if w.d.Boot == 4 {
		return bootClasses{"org.springframework.boot.webmvc.actuate.endpoint.web.", "org.springframework.boot.webmvc.autoconfigure.error.", "org.springframework.boot.servlet.filter."}
	}
	return bootClasses{"org.springframework.boot.actuate.endpoint.web.servlet.", "org.springframework.boot.autoconfigure.web.servlet.error.", "org.springframework.boot.web.servlet.filter."}
}

// actuator is its index, for an app that has none: the links in the order
// Spring Boot lists them.
func (w *proposal) actuator() string {
	health := [][2]string{{"health", "/health"}, {"health-path", "/health/{*path}"}}
	env := [][2]string{{"env", "/env"}, {"env-toMatch", "/env/{toMatch}"}}
	info, mappings := [2]string{"info", "/info"}, [2]string{"mappings", "/mappings"}
	links := append(append(append([][2]string{{"self", ""}}, health...), info), append(env, mappings)...)
	if w.d.Boot == 4 {
		links = append(append(append([][2]string{{"self", ""}}, env...), info, mappings), health...)
	}
	var out []string
	for _, l := range links {
		out = append(out, fmt.Sprintf(`"%s":{"href":%s,"templated":%t}`, l[0], quoted("http://"+w.d.Repo+":8080"+w.d.Actuator+l[1]), strings.Contains(l[1], "{")))
	}
	return `{"_links":{` + strings.Join(out, ",") + "}}"
}

// property is a value of the actuator's env and where Spring Boot has it
// from. A placeholder in the value stays as it is.
func (w *proposal) property(value, origin string) string {
	value, origin = quoted(value), quoted(origin)
	if w.d.Boot == 4 {
		return `{"origin":` + origin + `,"value":` + value + `}`
	}
	return `{"value":` + value + `,"origin":` + origin + `}`
}

// quoted is s as a JSON string, with <, > and & as they are, as Jackson
// writes them.
func quoted(s string) string {
	var b strings.Builder
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.Encode(s) // a string always encodes
	return strings.TrimSuffix(b.String(), "\n")
}

// sorted is v with the keys of every object in alphabetical order, as
// Jackson 3, which Spring Boot 4 has, writes them.
func sorted(v any) (any, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	var out any
	err = json.Unmarshal(raw, &out)
	return out, err
}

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
	boot := w.bootClasses()
	const media = "application/vnd.spring-boot.actuator."
	for _, e := range [][2]string{{"env", "/env"}, {"env-toMatch", "/env/{toMatch}"}, {"health", "/health"}, {"health-path", "/health/**"}, {"info", "/info"}, {"mappings", "/mappings"}, {"", ""}} {
		if e[0] == "info" && w.p.HasActuator { // the app's own, which exposes health alone where no setting names more
			continue
		}
		at := "/actuator" + e[1]
		m := newMapping("Actuator web endpoint '"+e[0]+"'", boot.endpoints+"AbstractWebMvcEndpointHandlerMapping.OperationHandler",
			"handle", "(Ljakarta/servlet/http/HttpServletRequest;Ljava/util/Map;)Ljava/lang/Object;", "GET", at)
		if e[0] == "" {
			m = newMapping("Actuator root web endpoint", boot.endpoints+"WebMvcEndpointHandlerMapping.WebMvcLinksHandler",
				"links", "(Ljakarta/servlet/http/HttpServletRequest;Ljakarta/servlet/http/HttpServletResponse;)Ljava/util/Map;", "GET", at)
		}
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
	errors := boot.errors + "BasicErrorController"
	page := newMapping(errors+"#errorHtml(HttpServletRequest, HttpServletResponse)", errors, "errorHtml",
		"(Ljakarta/servlet/http/HttpServletRequest;Ljakarta/servlet/http/HttpServletResponse;)Lorg/springframework/web/servlet/ModelAndView;", "", "/error")
	page.Predicate, page.Details.Conditions.Produces = "{ [/error], produces [text/html]}", []produced{{"text/html", false}}
	all = append(all, page, newMapping(errors+"#error(HttpServletRequest)", errors, "error", "(Ljakarta/servlet/http/HttpServletRequest;)Lorg/springframework/http/ResponseEntity;", "", "/error"),
		mapping{Handler: "ResourceHttpRequestHandler [classpath [META-INF/resources/webjars/]]", Predicate: "/webjars/**"},
		mapping{Handler: "ResourceHttpRequestHandler [classpath [META-INF/resources/], classpath [resources/], classpath [static/], classpath [public/], ServletContext [/]]", Predicate: "/**"})

	if w.d.Boot == 2 { // on Java EE's servlets
		for _, m := range all {
			if m.Details != nil {
				m.Details.Method.Descriptor = strings.ReplaceAll(m.Details.Method.Descriptor, "Ljakarta/", "Ljavax/")
			}
		}
	}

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
	every := []string{"/*"}
	filters := []filter{
		{[]string{}, every, "requestContextFilter", boot.filters + "OrderedRequestContextFilter"},
		{[]string{}, every, "webMvcObservationFilter", "org.springframework.web.filter.ServerHttpObservationFilter"},
		{[]string{}, every, "Tomcat WebSocket (JSR356) Filter", "org.apache.tomcat.websocket.server.WsFilter"},
		{[]string{}, every, "characterEncodingFilter", boot.filters + "OrderedCharacterEncodingFilter"},
		{[]string{}, every, "formContentFilter", boot.filters + "OrderedFormContentFilter"},
	}
	if w.d.Boot == 2 {
		filters[0], filters[1] = filter{[]string{}, every, "webMvcMetricsFilter", "org.springframework.boot.actuate.metrics.web.servlet.WebMvcMetricsFilter"}, filters[0]
	}
	dispatchers := map[string]any{"dispatcherServlet": all}
	servlets := []servlet{{[]string{"/"}, "dispatcherServlet", "org.springframework.web.servlet.DispatcherServlet"}}
	var contents any = struct {
		Dispatchers any `json:"dispatcherServlets"`
		Filters     any `json:"servletFilters"`
		Servlets    any `json:"servlets"`
	}{dispatchers, filters, servlets}
	if w.d.Boot == 4 { // the three are a map's there, in the order the app's context has them
		var three [3]any
		for i, v := range []any{filters, dispatchers, servlets} {
			var err error
			if three[i], err = sorted(v); err != nil {
				return "", err
			}
		}
		contents = struct {
			Filters     any `json:"servletFilters"`
			Dispatchers any `json:"dispatcherServlets"`
			Servlets    any `json:"servlets"`
		}{three[0], three[1], three[2]}
	}
	context := any(map[string]any{"mappings": contents})
	if w.d.Boot == 2 { // it writes what is not there as null
		withNulls := make([]mappingNulls, len(all))
		for i, m := range all {
			withNulls[i] = mappingNulls(m)
		}
		dispatchers["dispatcherServlet"] = withNulls
		context = struct {
			Mappings any     `json:"mappings"`
			Parent   *string `json:"parentId"`
		}{contents, nil}
	}
	doc := map[string]any{"contexts": map[string]any{w.d.Repo: context}}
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
