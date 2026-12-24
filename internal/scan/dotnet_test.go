package scan

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestInspectDotnet(t *testing.T) {
	p := inspect(t, "dotnet-app")
	if p.Stack != "dotnet-aspnet" || p.Org != "acme" || p.Repo != "orders-api" {
		t.Fatalf("got %+v", p)
	}
	for _, n := range []string{"ConnectionStrings__Default", "Jwt__Issuer", "Jwt__Key", "Jwt__ExpiryMinutes", "Stripe__SecretKey",
		"Payments__WebhookSecret", "FEATURE_FLAGS_TOKEN", "ConnectionStrings__Reporting"} {
		if !slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("setting %s not found: %+v", n, p.Env)
		}
	}
	// Configuration["X"] ?? default and GetValue("X", default) give the default.
	for _, e := range []Var{{"Database__Provider", "sqlserver"}, {"Database__ApplyMigrations", "true"}, {"Paging__PageSize", "20"}} {
		if !slices.Contains(p.Env, e) {
			t.Errorf("setting %+v not found: %+v", e, p.Env)
		}
	}
	for _, n := range []string{"Logging__LogLevel__Default", "AllowedHosts", "BuildOutputOnly", "TEST_ONLY_SETTING"} {
		if slices.ContainsFunc(p.Env, func(e Var) bool { return e.Name == n }) {
			t.Errorf("%s should not be read: %+v", n, p.Env)
		}
	}
	want := []string{"/api/v1/orders", "/api/v1/orders/files/*", "/api/v1/orders/{id}", "/api/v1/orders/{id}/refund", "/customers/{id}", "/healthz", "/internal/ping"}
	if !slices.Equal(p.Routes, want) || !slices.Equal(p.Mounts, []string{"/api/v2"}) {
		t.Errorf("routes under each controller's own [Route], and minimal APIs:\n got %v %v\nwant %v [/api/v2]", p.Routes, p.Mounts, want)
	}
}

func TestProposeFitsADotnetProject(t *testing.T) {
	p, raw := propose(t, "dotnet-app")
	for _, bad := range []string{"real_value_never_read", "acme-corp.example", "dev-key-not-secret"} {
		if bytes.Contains(raw, []byte(bad)) {
			t.Fatalf("%s was copied:\n%s", bad, raw)
		}
	}
	env := decoy(p, "/.env")
	for _, want := range []string{"ASPNETCORE_ENVIRONMENT=Production\n", "Jwt__Key={{hex Jwt__Key}}\n", "Jwt__ExpiryMinutes=60\n",
		"ConnectionStrings__Default=Host=db;Port=5432;Database=orders-api;Username=orders-api;Password={{hex ConnectionStrings__Default}}\n",
		"ConnectionStrings__Reporting=Host=db;", "Admin__ExportPath=/api/v2/internal/export?tenant={{hex ADMIN_EXPORT_PATH}}\n"} {
		if env == nil || !strings.Contains(env.Body, want) {
			t.Fatalf("/.env lacks %q:\n%s", want, raw)
		}
	}
	var settings struct {
		ConnectionStrings map[string]string
		Jwt               struct {
			Key           string
			ExpiryMinutes int
		}
		Admin struct{ ApiToken, ExportPath string }
	}
	a := decoy(p, "/appsettings.Production.json")
	if a == nil || json.Unmarshal([]byte(a.Body), &settings) != nil || settings.Jwt.Key != "{{hex Jwt__Key}}" || settings.Jwt.ExpiryMinutes != 60 ||
		settings.Admin.ApiToken != "{{hex Admin__ApiToken}}" || strings.Contains(a.Body, "ASPNETCORE_ENVIRONMENT") {
		t.Fatalf("appsettings nests the settings by section:\n%s", raw)
	}
	if ep := decoy(p, "/api/v2/internal/export"); ep == nil || ep.Requires != "Admin__ApiToken" || ep.LockedBody != "" || ep.LockedHeaders["Www-Authenticate"] != "Bearer" {
		t.Fatalf("the export goes under the mapped group:\n%s", raw)
	}
}

// An ASP.NET controller inherits [Route] from its base controller, which
// may be in another file; [controller] is still the derived one's name.
func TestAControllerInheritsItsBaseRoute(t *testing.T) {
	dir := t.TempDir()
	for name, body := range map[string]string{
		"Api.csproj":                       `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`,
		"Controllers/ApiControllerBase.cs": "namespace Acme;\n\n[ApiController]\n[Route(\"api/v2/[controller]\")]\npublic abstract class ApiControllerBase : ControllerBase\n{\n}\n",
		"Controllers/OrdersController.cs":  "namespace Acme;\n\npublic class OrdersController(IMediator mediator) : Acme.ApiControllerBase\n{\n    [HttpGet(\"{id}\")]\n    public IActionResult Get(int id) => Ok();\n}\n",
		"Controllers/HealthController.cs":  "namespace Acme;\n\n[Route(\"health\")]\npublic class HealthController : ApiControllerBase\n{\n    [HttpGet]\n    public IActionResult Get() => Ok();\n}\n",
	} {
		os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o755)
		os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644)
	}
	p, err := Inspect(dir, "dotnet-aspnet")
	if err != nil || !slices.Equal(p.Routes, []string{"/api/v2/orders/{id}", "/health"}) {
		t.Fatalf("routes %v %v", p.Routes, err)
	}
}

// appsettings nests the settings by section, keys in any case being one
// key as .NET reads them, and a section wins over a value of its name. A
// setting with no value is left out, of the .env too: .NET reads "" as set,
// past the default of configuration["X"] ?? "y".
func TestAppsettingsMergesSections(t *testing.T) {
	out, err := appsettings([]setting{{Name: "Jwt__Key", Value: "{{hex Jwt__Key}}"}, {Name: "Jwt", Value: "x"}, {Name: "jwt__Issuer", Value: "acme"}, {Name: "Jwt__ExpiryMinutes", Value: "60"}, {Name: "ApiPrefix", Value: ""}, {Name: "Database__Provider", Value: ""}})
	var got map[string]map[string]any
	if err != nil || json.Unmarshal([]byte(out), &got) != nil || len(got) != 1 || got["Jwt"]["Key"] != "{{hex Jwt__Key}}" || got["Jwt"]["Issuer"] != "acme" || got["Jwt"]["ExpiryMinutes"] != 60.0 {
		t.Fatalf("got\n%s", out)
	}
	p := must(t, &Project{Stack: "dotnet-aspnet", Org: "acme", Repo: "shop", Env: []Var{{"Database__Provider", ""}, {"Jwt__ExpiryMinutes", "60"}}})
	if b := decoy(p, "/.env").Body; strings.Contains(b, "Database__Provider") || !strings.Contains(b, "Jwt__ExpiryMinutes=60\n") {
		t.Errorf(".env:\n%s", b)
	}
}

// An ASP.NET convention that puts a route before every controller's, as
// the RealWorld app's and the common RouteConvention do, prefixes its
// attribute routes; a "/x" route, on an action or a controller, and a
// convention that routes nothing do not.
func TestAspNetRoutePrefixConvention(t *testing.T) {
	convention := "public class RoutePrefix(string p) : IApplicationModelConvention\n{\n    public void Apply(ApplicationModel a)\n    {\n        s.AttributeRouteModel = AttributeRouteModel.CombineAttributeRouteModel(new AttributeRouteModel(new RouteAttribute(p)), s.AttributeRouteModel);\n    }\n}\n"
	controller := "[ApiController]\n[Route(\"orders\")]\npublic class OrdersController : ControllerBase\n{\n    [HttpGet(\"{id}\")]\n    public IActionResult Get(int id) => Ok();\n    [HttpGet(\"/health\")]\n    public IActionResult Health() => Ok();\n}\n[Route(\"/status\")]\npublic class StatusController : ControllerBase\n{\n    [HttpGet(\"ping\")]\n    public IActionResult Ping() => Ok();\n}\n"
	for program, want := range map[string][]string{
		"builder.Services.AddControllers(o =>\n{\n    o.Conventions.Add(new Grouping());\n    o.Conventions.Add(\n        new RoutePrefix(builder.Configuration[\"ApiPrefix\"] ?? \"api\")\n    );\n});\n": {"/api/orders/{id}", "/health", "/status/ping"},
		"services.AddMvc(o => o.Conventions.Insert(0, new RoutePrefix(new RouteAttribute(\"api/v1\"))));\n":                                                                                                {"/api/v1/orders/{id}", "/health", "/status/ping"},
		"services.AddMvc(o => o.Conventions.Add(new Grouping(\"api\")));\n":                                                                                                                                {"/health", "/orders/{id}", "/status/ping"},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, "Api.csproj"), []byte(`<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`), 0o644)
		os.WriteFile(filepath.Join(dir, "Program.cs"), []byte(program), 0o644)
		os.WriteFile(filepath.Join(dir, "RoutePrefix.cs"), []byte(convention+"public class Grouping(string g = \"\") : IControllerModelConvention { }\n"), 0o644)
		os.WriteFile(filepath.Join(dir, "OrdersController.cs"), []byte(controller), 0o644)
		p, err := Inspect(dir, "dotnet-aspnet")
		if err != nil || !slices.Equal(p.Routes, want) {
			t.Errorf("%s: got %v, want %v (%v)", program, p.Routes, want, err)
		}
	}
}

// A provider setting that names PostgreSQL or MySQL picks the form of the
// made-up connection string and URL, as sqlite picks SQL Server's.
func TestTheProviderPicksTheConnectionString(t *testing.T) {
	for _, c := range []struct {
		env  []Var
		want []string
	}{
		{[]Var{{"Database__Provider", "postgres"}, {"ConnectionStrings__Db", ""}},
			[]string{`Database__Provider=postgres\n`, `ConnectionStrings__Db=Host=db;Port=5432;Database=shop;`}},
		{[]Var{{"DbProvider", "MySQL"}, {"ConnectionStrings__Db", ""}},
			[]string{`DbProvider=MySQL\n`, `ConnectionStrings__Db=Server=db;Port=3306;Database=shop;`}},
		{[]Var{{"DATABASE_PROVIDER", "mysql"}, {"DATABASE_URL", ""}},
			[]string{`DATABASE_URL=mysql://shop:`}},
		{[]Var{{"DATABASE_PROVIDER", "mysql"}, {"DATABASE_URL", "postgres://u:p@localhost/x"}}, // the app's own example says which
			[]string{`DATABASE_URL=postgres://shop:`}},
		{[]Var{{"Cache__Provider", "postgres"}, {"ConnectionStrings__Db", ""}}, // a cache's provider is no database's
			[]string{`ConnectionStrings__Db=\"Server=db,1433;`}}, // quoted: User Id has a space
	} {
		raw, err := Propose(&Project{Stack: "dotnet-aspnet", Org: "acme", Repo: "shop", Env: c.env})
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range c.want {
			if !bytes.Contains(raw, []byte(want)) {
				t.Errorf("%v: want %s in the .env", c.env, want)
			}
		}
	}
}

// A section whose entries are objects of the same keys is keyed by data,
// as a customer's name: none of its keys becomes a setting.
func TestFlattenLeavesOutADictionary(t *testing.T) {
	for doc, want := range map[string][]string{
		`{"Tenants":{"AcmeBank":{"Enabled":true,"MaxUsers":500},"GlobexCorp":{"Enabled":false,"MaxUsers":50}}}`:             nil,
		`{"Customers":{"Initech":{"SsoEnabled":true}}}`:                                                                     nil,
		`{"Jwt":{"Key":"k","Issuer":"i"},"Email":{"Smtp":{"Host":"h"},"From":"a"}}`:                                         {"Email__From", "Email__Smtp__Host", "Jwt__Issuer", "Jwt__Key"},
		`{"Auth":{"Google":{"ClientId":"x"},"Microsoft":{"Tenant":"y"}}}`:                                                   {"Auth__Google__ClientId", "Auth__Microsoft__Tenant"},
		`{"Authentication":{"Google":{"ClientId":"x","ClientSecret":"s"},"Microsoft":{"ClientId":"y","ClientSecret":"t"}}}`: {"Authentication__Google__ClientId", "Authentication__Google__ClientSecret", "Authentication__Microsoft__ClientId", "Authentication__Microsoft__ClientSecret"},
		`{"Sso":{"Google":{"ClientId":"x"},"AcmeBank":{"ClientId":"y"}}}`:                                                   nil,
	} {
		var m map[string]any
		if err := json.Unmarshal([]byte(doc), &m); err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, v := range flatten("", m) {
			got = append(got, v.Name)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: got %v, want %v", doc, got, want)
		}
	}
}

// A variable read from the environment itself has its own name, also where
// the configuration has a setting of that name under the app's prefix.
func TestAVariableReadDirectlyTakesNoPrefix(t *testing.T) {
	const direct, config = "var a = Environment.GetEnvironmentVariable(\"API_TOKEN\");\n", "var b = configuration[\"API_TOKEN\"];\n"
	for src, want := range map[string][]string{direct + config: {"API_TOKEN", "MEDIA_API_TOKEN"}, config + direct: {"API_TOKEN", "MEDIA_API_TOKEN"}, direct: {"API_TOKEN"}, config: {"MEDIA_API_TOKEN"}} {
		p := inspectDir(t, app(t, map[string]string{"Media.csproj": `<Project Sdk="Microsoft.NET.Sdk.Web"></Project>`, "Program.cs": "builder.AddEnvironmentVariables(\"MEDIA_\");\n" + src}))
		var got []string
		for _, v := range p.Env {
			got = append(got, v.Name)
		}
		if slices.Sort(got); !slices.Equal(got, want) {
			t.Errorf("%s: %v, want %v", src, got, want)
		}
	}
}
