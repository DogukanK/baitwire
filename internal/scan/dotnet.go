package scan

import (
	"encoding/json"
	"fmt"
	"maps"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

var (
	// ASP.NET Core: attribute routes under the controller's own [Route],
	// minimal APIs and their groups, configuration keys read in C# and
	// appsettings.json, all named as .NET reads them from the environment
	// (Jwt:Key as Jwt__Key).
	reAspAttr         = regexp.MustCompile(`[\[,]\s*(Http(?:Get|Post|Put|Patch|Delete)|Route)\b(?:\(\s*"([^"]*)")?`) // [Route("x")], or [ApiController, Route("x")]
	reAspMap          = regexp.MustCompile(`\.Map(?:Get|Post|Put|Patch|Delete)\(\s*"(/?[^"]*)"`)
	reAspGroup        = regexp.MustCompile(`\.MapGroup\(\s*"(/?[^"]*)"`)
	reAspConfig       = regexp.MustCompile(`\b_?[Cc]onfig(?:uration)?\[\s*"([\w:]+)"\s*\]|\bGetValue(?:<[^>]+>)?\(\s*"([\w:]+)"|\bGetConnectionString\(\s*"(\w+)"|\bGetEnvironmentVariable\(\s*"(\w+)"`)
	reAspDefault      = regexp.MustCompile(`(?:\b_?[Cc]onfig(?:uration)?\[\s*"([\w:]+)"\s*\]\s*\?\?|\bGetValue(?:<[^>]+>)?\(\s*"([\w:]+)"\s*,)\s*(?:"([^"]*)"|(true|false|\d[\d.]*)\b)`) // Configuration["X"] ?? "y", GetValue("X", true)
	reAspKey          = regexp.MustCompile(`\bconst\s+string\s+(\w+)\s*=\s*"([\w:]+)"`)                                                                                                  // const string UrlKey = "PublishedServerUrl"
	reAspKeyRead      = regexp.MustCompile(`\b\w*[cC]onfig(?:uration)?\[\s*(?:\w+\.)*(\w+)\s*\]|\bGetValue(?:<[^>]+>)?\(\s*(?:\w+\.)*([A-Z]\w*)\s*[,)]`)                                 // config[UrlKey], GetValue<bool>(UrlKey)
	reAspKeyDefault   = regexp.MustCompile(`\{\s*(?:\w+\.)*([A-Z]\w*)\s*,\s*(?:"([^"]*)"|bool\.(True|False)String)\s*\}`)                                                                // { UrlKey, "web/" } in a dictionary of defaults
	reAspPrefix       = regexp.MustCompile(`\bAddEnvironmentVariables\(\s*(?:prefix:\s*)?(?:"(\w+)")?`)
	reAppSettings     = regexp.MustCompile(`^appsettings(\.[\w-]+)?\.json$`)
	reCsTests         = regexp.MustCompile(`(?i)\.(?:unit|integration|functional|acceptance|component|e2e|api)?tests?$`)
	reCsParent        = regexp.MustCompile(`^[^{]*?\bclass\s+\w+(?:<[^>]*>)?\s*(?:\([^)]*\))?\s*:\s*(?:[\w]+\.)*(\w+)`)                                                // class OrdersController(IMediator m) : Acme.ApiControllerBase
	reAspPrefixed     = regexp.MustCompile(`Conventions\.(?:Add|Insert)\(\s*(?:\d+\s*,\s*)?new\s+(\w+)\(\s*(?:new\s+RouteAttribute\(\s*)?(?:[^;]*?\?\?\s*)?"([^"]*)"`) // Conventions.Add(new RoutePrefix("api")), or Configuration["ApiPrefix"] ?? "api"
	reAspConventional = regexp.MustCompile(`\.Map(?:Default)?ControllerRoute\(|\bUseMvcWithDefaultRoute\(|\.MapRoute\(`)
	reAspWeb          = regexp.MustCompile(`Microsoft\.NET\.Sdk\.Web`)
)

// aspApp is what ASP.NET's classes say of its routes. A controller may take
// its route from a base class or a convention in another file.
type aspApp struct {
	controllers    map[string][]controller // by class name
	listed         map[string]bool         // settings an appsettings file names
	keys, defaults map[string]string       // the settings' names the source has as constants, and what a dictionary gives them
	reads          []string                // the constants a configuration is asked for
	named          map[string]bool         // the settings read from a configuration, not from the environment itself
	direct         map[string]bool         // and those read from the environment itself
	prefix         string                  // what a configuration's variables start with, JELLYFIN_
	plain          bool                    // one is read without a prefix too
	conventional   bool                    // MapControllerRoute: a controller without [Route] answers under its name
	prefixers      map[string]bool         // conventions that put a route before every controller's
	prefixedBy     [][]string              // and the conventions added, by class and route
}

// controller is an ASP.NET class: its own [Route], if it has one, and the
// class it derives from.
type controller struct {
	class
	parent, route string
	routed        bool
}

// aspName names the project after its web project, Acme.Orders.Api.csproj.
func (in *inspection) aspName() {
	for _, f := range csprojs(in.dir) {
		full := strings.TrimSuffix(filepath.Base(f), ".csproj")
		if !reAspWeb.MatchString(in.read(f)) || reCsTests.MatchString(full) {
			continue
		}
		org, name, _ := strings.Cut(full, ".")
		if !strings.Contains(name, ".") { // Ordering.API is one name, not an organisation's
			org, name = "", strings.Trim(org+"."+name, ".")
		}
		in.Repo = words(strings.ReplaceAll(name, ".", "-"))
		if org != "" {
			in.Repo = org + "/" + in.Repo
		}
		return
	}
}

func (in *inspection) appSettings(path, text string) {
	real := deployed(reAppSettings.FindStringSubmatch(filepath.Base(path))[1])
	var doc map[string]any
	if json.Unmarshal([]byte(text), &doc) == nil {
		for _, v := range flatten("", doc) {
			if in.asp.listed == nil {
				in.asp.listed = map[string]bool{}
			}
			in.asp.listed[v.Name] = true
			in.addVar(v.Name, unless(real, v.Example))
		}
	}
}

func (in *inspection) csSource(text string) {
	for _, m := range reAspConfig.FindAllStringSubmatch(text, -1) {
		n := strings.ReplaceAll(m[1]+m[2], ":", "__") + m[4]
		if m[3] != "" {
			n = "ConnectionStrings__" + m[3]
		}
		in.fromSource = append(in.fromSource, n)
		if m[4] == "" {
			in.asp.named[n] = true
		} else {
			in.asp.direct[n] = true
		}
	}
	in.aspConstants(text)
	for _, m := range reAspDefault.FindAllStringSubmatch(text, -1) {
		in.settings = append(in.settings, Var{strings.ReplaceAll(m[1]+m[2], ":", "__"), m[3] + m[4]})
	}
	in.asp.prefixedBy = append(in.asp.prefixedBy, reAspPrefixed.FindAllStringSubmatch(text, -1)...)
	for _, c := range classes(text, ".cs") {
		in.asp.prefixers[c.name] = in.asp.prefixers[c.name] || strings.Contains(c.body, "CombineAttributeRouteModel")
		x := controller{class: c, parent: first(reCsParent, c.body)}
		for _, m := range reAspAttr.FindAllStringSubmatch(c.above, -1) {
			if m[1] == "Route" {
				x.route, x.routed = m[2], true // the controller's own [Route]
			}
		}
		in.asp.controllers[c.name] = append(in.asp.controllers[c.name], x)
	}
	in.asp.conventional = in.asp.conventional || reAspConventional.MatchString(text)
	for _, m := range reAspMap.FindAllStringSubmatch(text, -1) {
		in.route("/" + strings.TrimPrefix(m[1], "/"))
	}
	for _, m := range reAspGroup.FindAllStringSubmatch(text, -1) {
		in.mount("/" + strings.TrimPrefix(m[1], "/"))
	}
}

// aspConstants keeps the settings an app names by constants, and the prefix
// of their environment variables.
func (in *inspection) aspConstants(text string) {
	if has(text, "const string") {
		for _, m := range reAspKey.FindAllStringSubmatch(text, -1) {
			in.asp.keys[m[1]] = m[2]
		}
	}
	if has(text, "onfig") {
		for _, m := range reAspKeyRead.FindAllStringSubmatch(text, -1) {
			in.asp.reads = append(in.asp.reads, m[1]+m[2])
		}
	}
	if has(text, "Dictionary<string") {
		for _, m := range reAspKeyDefault.FindAllStringSubmatch(text, -1) {
			in.asp.defaults[m[1]] = m[2] + m[3]
		}
	}
	for _, m := range reAspPrefix.FindAllStringSubmatch(text, -1) {
		switch m[1] {
		case "DOTNET_", "ASPNETCORE_": // the host's own
		case "":
			in.asp.plain = true
		default:
			in.asp.prefix = m[1]
		}
	}
	in.asp.plain = in.asp.plain || has(text, "WebApplication.CreateBuilder(", "WebApplication.CreateSlimBuilder(")
}

// aspKeys gives the settings read by a constant their names, and all those
// of an app that reads its environment under a prefix alone that prefix.
// Such an app, where it has no appsettings.json, reads none.
func (in *inspection) aspKeys() {
	if in.Stack != "dotnet-aspnet" {
		return
	}
	if in.asp.prefix != "" && !in.asp.plain && in.asp.listed == nil {
		in.envPrefix, in.noSettings = in.asp.prefix, true
	}
	for i, v := range in.settings {
		if in.asp.named[v.Name] {
			in.settings[i].Name = in.envPrefix + v.Name
		}
	}
	for i, n := range in.fromSource {
		if in.asp.named[n] {
			in.fromSource[i] = in.envPrefix + n
			if in.envPrefix != "" && in.asp.direct[n] { // read both ways, it is two variables
				in.fromSource = append(in.fromSource, n)
			}
		}
	}
	for _, r := range in.asp.reads {
		key, ok := in.asp.keys[r]
		if !ok {
			continue
		}
		name := in.envPrefix + strings.ReplaceAll(key, ":", "__")
		if v := in.asp.defaults[r]; v != "" {
			in.settings = append(in.settings, Var{name, v})
		} else {
			in.fromSource = append(in.fromSource, name)
		}
		if in.envPrefix != "" { // documented settings of the app's, as an example file's are
			if in.asp.listed == nil {
				in.asp.listed = map[string]bool{}
			}
			in.asp.listed[name] = true
		}
	}
}

func (in *inspection) resolveAsp() {
	prefix := ""
	for _, m := range in.asp.prefixedBy {
		if in.asp.prefixers[m[1]] {
			prefix = m[2]
		}
	}
	for _, xs := range in.asp.controllers {
		for _, x := range xs {
			in.aspController(x, prefix)
		}
	}
}

// aspController adds a controller's routes: its methods' under its own or
// an inherited [Route], with a convention's prefix before that.
func (in *inspection) aspController(x controller, prefix string) {
	base, routed := x.route, x.routed
	for y, n := x, 0; !y.routed && n < 8; n++ { // [Route] is inherited from a base controller, maybe in another file
		parents := in.asp.controllers[y.parent]
		if len(parents) == 0 {
			break
		}
		y, base, routed = parents[0], parents[0].route, parents[0].routed
	}
	name := strings.ToLower(strings.TrimSuffix(x.name, "Controller"))
	if decl, _, _ := strings.Cut(x.body, "\n"); in.asp.conventional && !routed && strings.HasSuffix(x.name, "Controller") && !strings.Contains(decl, "abstract") {
		in.annotated = append(in.annotated, "/"+name, "/"+name+"/{action}", "/"+name+"/{action}/{id}") // {controller}/{action}/{id?}
	}
	for _, m := range reAspAttr.FindAllStringSubmatch(x.body, -1) {
		r := m[2]
		if !strings.HasPrefix(r, "/") && !strings.HasPrefix(r, "~/") { // "/x" and "~/x" ignore the controller's route
			r = base + "/" + r
			if !strings.HasPrefix(base, "/") && !strings.HasPrefix(base, "~/") { // and a convention's prefix, as a controller's "/x" does
				r = prefix + "/" + r
			}
		}
		in.annotated = append(in.annotated, strings.NewReplacer("~/", "/", "[controller]", name, "[action]", "{action}").Replace(r))
	}
}

// flatten names an appsettings.json's settings as .NET reads them from the
// environment, Jwt:Key as Jwt__Key, with their values as examples. Logging
// and hosting sections are left out: they hold no secret worth serving.
func flatten(prefix string, doc map[string]any) []Var {
	var out []Var
	keys := slices.Sorted(maps.Keys(doc))
	for _, k := range keys {
		if prefix == "" && (k == "Logging" || k == "AllowedHosts" || k == "Kestrel") {
			continue
		}
		switch v := doc[k].(type) {
		case map[string]any:
			if !dictionary(v) {
				out = append(out, flatten(prefix+k+"__", v)...)
			}
		case string:
			out = append(out, Var{prefix + k, v})
		case float64, bool:
			out = append(out, Var{prefix + k, fmt.Sprint(v)})
		}
	}
	return out
}

// dictionary tells a section keyed by data, as Tenants with an entry per
// customer, from one of the app's own: every entry is an object of the
// same keys. Its keys may name a customer, so none becomes a setting. One
// whose every key names a public service, as Authentication with Google and
// Microsoft, names no customer, and is the app's own.
func dictionary(section map[string]any) bool {
	var keys []string
	services := 0
	for k := range section {
		if knownService[strings.ToLower(k)] {
			services++
		}
	}
	if services == len(section) {
		return false
	}
	for _, v := range section {
		entry, ok := v.(map[string]any)
		if !ok {
			return false
		}
		k := slices.Sorted(maps.Keys(entry))
		if keys != nil && !slices.Equal(k, keys) {
			return false
		}
		keys = k
	}
	return keys != nil
}

// knownService names the providers an app's settings group keys under:
// sign-in, payments, mail, messaging, storage and AI. A key outside it may
// be a customer's name.
var knownService = map[string]bool{
	"google": true, "microsoft": true, "azuread": true, "azureadb2c": true, "entraid": true, "facebook": true, "github": true,
	"gitlab": true, "twitter": true, "x": true, "apple": true, "linkedin": true, "okta": true, "auth0": true, "keycloak": true,
	"discord": true, "slack": true, "stripe": true, "paypal": true, "braintree": true, "adyen": true, "sendgrid": true,
	"mailgun": true, "mailchimp": true, "postmark": true, "smtp": true, "twilio": true, "aws": true, "azure": true,
	"gcp": true, "s3": true, "openai": true, "anthropic": true, "sentry": true, "redis": true, "rabbitmq": true, "kafka": true,
}
