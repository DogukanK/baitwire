package scan

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/DogukanK/baitwire/internal/guard"
)

const site = "https://shop.example"

func holdsTrap(plan *guard.Plan, id string) bool {
	return slices.ContainsFunc(plan.Decoys, func(d guard.Decoy) bool { return d.ID == id })
}

func byID(t *testing.T, plan *guard.Plan, id string) guard.Decoy {
	t.Helper()
	for _, d := range plan.Decoys {
		if d.ID == id {
			return d
		}
	}
	t.Fatalf("no trap %s", id)
	return guard.Decoy{}
}

var serviceIDs = []string{"llm-gateway", "llm-messages", "object-store", "forge-fetch", "forge-push", "mcp-config", "mcp-server"}

// Each service stands on the site only where the app has a use for one, and
// none does where the site's address is not known.
func TestAServiceAppearsWhereTheAppUsesIt(t *testing.T) {
	forge := []string{"forge-fetch", "forge-push"}
	for _, c := range []struct {
		name string
		p    Project
		want []string
	}{
		{"nothing", Project{Stack: "go-http"}, forge},
		{"node", Project{Stack: "node-express"}, []string{"mcp-config", "mcp-server"}},
		{"python", Project{Stack: "python-django"}, []string{"mcp-config", "mcp-server"}},
		{"a setting of OpenAI's", Project{Stack: "go-http", Env: []Var{{"OPENAI_API_KEY", ""}}}, []string{"llm-gateway"}},
		{"of LiteLLM's", Project{Stack: "go-http", Env: []Var{{"LITELLM_API_KEY", ""}}}, []string{"llm-gateway"}},
		{"of Anthropic's", Project{Stack: "go-http", Env: []Var{{"ANTHROPIC_API_KEY", ""}}}, []string{"llm-gateway"}},
		{"of both", Project{Stack: "go-http", Env: []Var{{"ANTHROPIC_API_KEY", ""}, {"OPENAI_API_KEY", ""}}}, []string{"llm-gateway", "llm-messages"}},
		{"of Azure's", Project{Stack: "go-http", Env: []Var{{"AZURE_OPENAI_API_KEY", ""}, {"AZURE_OPENAI_ENDPOINT", ""}}}, nil},
		{"of Ollama's", Project{Stack: "go-http", Env: []Var{{"OLLAMA_BASE_URL", ""}}}, nil},
		{"an SDK", Project{Stack: "go-http", OpenAI: true}, []string{"llm-gateway"}},
		{"S3's setting", Project{Stack: "go-http", Env: []Var{{"S3_BUCKET", ""}}}, []string{"object-store"}},
		{"S3's SDK", Project{Stack: "go-http", S3: true}, []string{"object-store"}},
		{"AWS's alone", Project{Stack: "go-http", Env: []Var{{"AWS_REGION", ""}}}, nil},
	} {
		c.p.Org, c.p.Repo = "acme", "shop"
		c.p.PublicURL = ""
		for _, id := range serviceIDs {
			if holdsTrap(must(t, &c.p), id) {
				t.Errorf("%s: %s with no public URL", c.name, id)
			}
		}
		c.p.PublicURL = site
		plan := must(t, &c.p)
		for _, id := range serviceIDs {
			if want := slices.Contains(c.want, id) || slices.Contains(forge, id); holdsTrap(plan, id) != want {
				t.Errorf("%s: %s is there: %v, want %v", c.name, id, !want, want)
			}
		}
	}
}

func TestSDKsAreReadFromTheBuildFiles(t *testing.T) {
	for _, c := range []struct {
		file, text string
		want       [3]bool // OpenAI, Anthropic, S3
	}{
		{"package.json", `{"dependencies":{"express":"5","openai":"^4","@aws-sdk/client-s3":"3"}}`, [3]bool{true, false, true}},
		{"package.json", `{"dependencies":{"express":"5","ai":"5","@ai-sdk/anthropic":"2"}}`, [3]bool{true, true, false}},
		{"package.json", `{"dependencies":{"express":"5","@aws-sdk/client-sqs":"3"},"devDependencies":{"openai":"4"}}`, [3]bool{}},
		{"requirements.txt", "flask\nboto3==1.40\nlangchain-anthropic>=0.3\n", [3]bool{false, true, true}},
		{"requirements.txt", "flask\nopenai-whisper\nboto3-stubs\n", [3]bool{}},
		{"composer.json", `{"require":{"laravel/framework":"13","league/flysystem-aws-s3-v3":"3","openai-php/laravel":"0.10"}}`, [3]bool{true, false, true}},
		{"Gemfile", "gem \"rails\"\ngem \"ruby-openai\"\ngem \"aws-sdk-s3\", require: false\n", [3]bool{true, false, true}},
		{"go.mod", "module x\nrequire (\n\tgithub.com/aws/aws-sdk-go-v2/service/s3 v1.80.0\n\tgithub.com/anthropics/anthropic-sdk-go v1.0.0\n)\n", [3]bool{false, true, true}},
		{"build.gradle", "id 'org.springframework.boot'\nimplementation 'software.amazon.awssdk:s3:2.30'\nimplementation 'org.springframework.ai:spring-ai-starter-model-openai'\n", [3]bool{true, false, true}},
		{"Shop.csproj", `<Project Sdk="Microsoft.NET.Sdk.Web"><PackageReference Include="AWSSDK.S3" Version="4"/><PackageReference Include="OpenAI" Version="2"/></Project>`, [3]bool{true, false, true}},
	} {
		dir := t.TempDir()
		os.WriteFile(filepath.Join(dir, c.file), []byte(c.text), 0o644)
		os.WriteFile(filepath.Join(dir, "main.go"), []byte("package main\n"), 0o644)
		p, err := Inspect(dir, "")
		if err != nil {
			t.Fatalf("%s: %v", c.file, err)
		}
		if got := [3]bool{p.OpenAI, p.Anthropic, p.S3}; got != c.want {
			t.Errorf("%s: %v, want %v in\n%s", c.file, got, c.want, c.text)
		}
	}
}

// The settings name the service on the site, by the app's own names, beside
// a key of the form that service takes.
func TestSettingsNameTheServiceOnTheSite(t *testing.T) {
	for _, c := range []struct {
		name  string
		p     Project
		lines string // in this order and together
	}{
		{"what the SDK reads", Project{Stack: "node-express", OpenAI: true, Anthropic: true, S3: true},
			"OPENAI_API_KEY=sk-{{hex OPENAI_API_KEY}}\nOPENAI_BASE_URL=https://shop.example/llm/v1\nANTHROPIC_API_KEY=sk-{{hex ANTHROPIC_API_KEY}}\nANTHROPIC_BASE_URL=https://shop.example/llm\n" +
				"AWS_ACCESS_KEY_ID={{aws AWS_ACCESS_KEY_ID}}\nAWS_SECRET_ACCESS_KEY={{aws_secret AWS_SECRET_ACCESS_KEY}}\nAWS_ENDPOINT_URL_S3=https://shop.example/storage\n"},
		{"the app's own names", Project{Stack: "python-flask", Env: []Var{{"OPENAI_API_BASE", "https://api.openai.com/v1"}, {"OPENAI_API_KEY", "sk-..."}, {"S3_ENDPOINT", "http://minio:9000"}, {"S3_ACCESS_KEY", ""}, {"S3_SECRET_KEY", ""}}},
			"OPENAI_API_BASE=https://shop.example/llm/v1\nOPENAI_API_KEY=sk-{{hex OPENAI_API_KEY}}\nS3_ENDPOINT=https://shop.example/storage\nS3_ACCESS_KEY={{aws S3_ACCESS_KEY}}\nS3_SECRET_KEY={{aws_secret S3_SECRET_KEY}}\n"},
		{"a proxy the app has already", Project{Stack: "python-fastapi", Env: []Var{{"LITELLM_PROXY_URL", "http://litellm:4000"}, {"LITELLM_API_KEY", ""}}},
			"LITELLM_PROXY_URL=https://shop.example/llm/v1\nLITELLM_API_KEY=sk-{{hex LITELLM_API_KEY}}\n"},
		{"a key without its address", Project{Stack: "node-express", Env: []Var{{"LLM_API_KEY", ""}, {"S3_ACCESS_KEY_ID", ""}, {"S3_SECRET_ACCESS_KEY", ""}, {"S3_BUCKET", "acme"}}},
			"LLM_API_KEY=sk-{{hex LLM_API_KEY}}\nLLM_BASE_URL=https://shop.example/llm/v1\nS3_ACCESS_KEY_ID={{aws S3_ACCESS_KEY_ID}}\nS3_SECRET_ACCESS_KEY={{aws_secret S3_SECRET_ACCESS_KEY}}\nS3_ENDPOINT=https://shop.example/storage\n"},
		{"Laravel's", Project{Stack: "php-laravel", Env: []Var{{"AWS_ACCESS_KEY_ID", ""}, {"AWS_SECRET_ACCESS_KEY", ""}, {"AWS_BUCKET", ""}, {"AWS_USE_PATH_STYLE_ENDPOINT", "false"}}},
			"AWS_ACCESS_KEY_ID={{aws AWS_ACCESS_KEY_ID}}\nAWS_SECRET_ACCESS_KEY={{aws_secret AWS_SECRET_ACCESS_KEY}}\nAWS_ENDPOINT=https://shop.example/storage\nAWS_BUCKET=shop-uploads-100000\nAWS_USE_PATH_STYLE_ENDPOINT=true\n"},
		{"MinIO's", Project{Stack: "node-express", Env: []Var{{"MINIO_ENDPOINT", "localhost"}, {"MINIO_PORT", "9000"}, {"MINIO_USE_SSL", "false"}}},
			"MINIO_ENDPOINT=https://shop.example/storage\nMINIO_PORT=443\nMINIO_USE_SSL=true\n"},
		{".NET's", Project{Stack: "dotnet-aspnet", Env: []Var{{"OpenAI__ApiKey", ""}}},
			"OpenAI__ApiKey=sk-{{hex OpenAI__ApiKey}}\nOpenAI__BaseUrl=https://shop.example/llm/v1\n"},
	} {
		c.p.Org, c.p.Repo, c.p.PublicURL = "acme", "shop", site
		if body := "\n" + decoy(must(t, &c.p), "/.env").Body; !strings.Contains(body, "\n"+c.lines) {
			t.Errorf("%s: no\n%s in\n%s", c.name, c.lines, body)
		}
	}
	// Without the site's address the settings are as they were, and a name
	// that only the browser's code has is none of these.
	p := &Project{Stack: "node-express", Org: "acme", Repo: "shop", OpenAI: true, S3: true, Env: []Var{{"OPENAI_API_KEY", ""}, {"OPENAI_BASE_URL", "https://api.openai.com/v1"}, {"S3_ENDPOINT", ""}}}
	if body := decoy(must(t, p), "/.env").Body; !strings.Contains(body, "OPENAI_API_KEY={{openai OPENAI_API_KEY}}\n") || strings.Contains(body, "OPENAI_BASE_URL") || strings.Contains(body, "ENDPOINT") || strings.Contains(body, "AWS_") {
		t.Errorf("without a public URL:\n%s", body)
	}
	p.PublicURL = site
	p.Env = []Var{{"NEXT_PUBLIC_OPENAI_BASE_URL", ""}, {"AZURE_OPENAI_API_KEY", ""}}
	if body := decoy(must(t, p), "/.env").Body; !strings.Contains(body, "AZURE_OPENAI_API_KEY={{hex AZURE_OPENAI_API_KEY}}\n") || strings.Contains(body, "NEXT_PUBLIC") && strings.Contains(body, "NEXT_PUBLIC_OPENAI_BASE_URL="+site+"/llm") {
		t.Errorf("another's settings:\n%s", body)
	}
}

// A long example file is cut to length, but not of what names a service.
func TestTheServiceStaysInACutFile(t *testing.T) {
	p := &Project{Stack: "node-express", Org: "acme", Repo: "shop", PublicURL: site}
	for _, a := range "ABCDEFGHIJKLMNOPQRSTUVWXYZ" {
		for _, b := range "ABCD" {
			p.Env = append(p.Env, Var{string(a) + string(b) + "_API_KEY", ""})
		}
	}
	p.Env = append(p.Env, Var{"OPENAI_API_KEY", ""}, Var{"S3_ACCESS_KEY", ""})
	body := decoy(must(t, p), "/.env").Body
	for _, n := range []string{"OPENAI_API_KEY", "OPENAI_BASE_URL", "S3_ACCESS_KEY", "S3_ENDPOINT"} {
		if !strings.Contains(body, "\n"+n+"=") {
			t.Errorf("no %s in\n%s", n, body)
		}
	}
	if n := strings.Count(body, "\n"); n > leastLines+moreLines+8 {
		t.Errorf("%d lines", n)
	}
}

// The git remote and the MCP file name a path that a trap answers, on the
// site's own host and scheme.
func TestTheRemoteAndTheMCPServerAreTraps(t *testing.T) {
	drawn := map[string]bool{}
	for spot := range 12 {
		drawNames = func(org, repo string) names {
			n := fixedNames(org, repo)
			n.Spot = spot << 9
			return n
		}
		t.Cleanup(func() { drawNames = fixedNames })
		for _, at := range []string{"https://shop.example:8443", "http://203.0.113.5"} {
			plan := must(t, &Project{Stack: "python-flask", Org: "acme", Repo: "shop", PublicURL: at})
			m := regexp.MustCompile(`url = (https?)://deploy:\{\{(\w+) GIT_DEPLOY_TOKEN\}\}@(\S+)\n`).FindStringSubmatch(decoy(plan, "/.git/config").Body)
			if m == nil {
				t.Fatalf("no remote in\n%s", decoy(plan, "/.git/config").Body)
			}
			path, ok := strings.CutPrefix(m[1]+"://"+m[3], at)
			if !ok || !strings.HasSuffix(path, "/acme/shop.git") {
				t.Errorf("the remote is %s", m[0])
			}
			fetch, push := byID(t, plan, "forge-fetch"), byID(t, plan, "forge-push")
			if fetch.Path != path+"/info/refs?service=git-upload-pack" || push.Path != path+"/info/refs?service=git-receive-pack" || !fetch.Closed || fetch.Status != 401 {
				t.Errorf("the remote %s, traps at %s and %s", path, fetch.Path, push.Path)
			}
			// The token is of the form the server that answers gives its own.
			gitlab := strings.Contains(fetch.Body, "Denied") || strings.Contains(fetch.Body, "Access denied")
			if want := map[bool]string{true: "gitlab", false: "hex40"}[gitlab]; m[2] != want {
				t.Errorf("a %s token for %q", m[2], fetch.Body)
			}
			drawn[m[2]] = true
			var file struct {
				MCPServers map[string]struct {
					Type, URL string
					Headers   map[string]string
				}
			}
			if err := json.Unmarshal([]byte(decoy(plan, "/.mcp.json").Body), &file); err != nil {
				t.Fatal(err)
			}
			s := file.MCPServers["shop"]
			if server := byID(t, plan, "mcp-server"); s.Type != "http" || s.URL != at+server.Path || !strings.HasSuffix(server.Path, "/mcp") || strings.Count(server.Path, "/") < 2 || s.Headers["Authorization"] != "Bearer {{urlsafe43 MCP_TOKEN}}" {
				t.Errorf("%+v, and a trap at %s", s, server.Path)
			}
		}
	}
	if len(drawn) != 2 {
		t.Errorf("only %v drawn", drawn)
	}
	// An app with a setting of the token's own name has the same token there.
	plan := must(t, &Project{Stack: "node-express", Org: "acme", Repo: "shop", PublicURL: site, Env: []Var{{"GIT_DEPLOY_TOKEN", ""}}})
	kind := regexp.MustCompile(`\{\{\w+ GIT_DEPLOY_TOKEN\}\}`)
	if a, b := kind.FindString(decoy(plan, "/.env").Body), kind.FindString(decoy(plan, "/.git/config").Body); a == "" || a != b {
		t.Errorf("two tokens of one name: %q and %q", a, b)
	}
}

// The paths differ between deployments, and none is one of the app's.
func TestAServicesPathIsDrawnAndFree(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	// The placing alone: a whole plan for each draw takes many times as long.
	place := func(p *Project) map[string]string {
		w := &proposal{p: p, d: newData(p)}
		if err := errors.Join(w.placeEndpoint(), w.placeServices()); err != nil {
			t.Fatal(err)
		}
		return map[string]string{"llm": w.d.LLM, "s3": w.d.Store, "git": w.d.Forge, "mcp": w.d.MCP}
	}
	at := map[string]map[string]bool{}
	for range 60 {
		for service, path := range place(&Project{Stack: "node-express", Org: "acme", Repo: "shop", OpenAI: true, S3: true, PublicURL: site}) {
			if at[service] == nil {
				at[service] = map[string]bool{}
			}
			at[service][path] = true
		}
	}
	for id, paths := range at {
		if len(paths) < 12 {
			t.Errorf("%s was at %d paths in 60 scans", id, len(paths))
		}
	}
	p := &Project{Stack: "node-express", Org: "acme", Repo: "shop", OpenAI: true, S3: true, PublicURL: site,
		Routes: []string{"/", "/*", "/llm/{model}", "/svc/ai", "/{owner}/{name}", "/gateway/*"}, Mounts: []string{"/platform", "/infra/storage"}}
	for range 60 {
		for _, f := range place(p) {
			if f == "" || f == "/llm" || f == "/svc/ai" || f == "/infra/storage" || strings.HasPrefix(f, "/gateway/") || strings.HasPrefix(f, "/platform/") {
				t.Errorf("%q is the app's", f)
			}
		}
	}
	// Where every path is the app's there is no such trap, and no setting names one.
	p.Routes, p.Mounts = nil, nil
	for _, l := range lanes {
		for _, words := range spots {
			for _, w := range words {
				p.Mounts = append(p.Mounts, l+w)
			}
		}
	}
	plan := must(t, p)
	for _, id := range serviceIDs {
		if holdsTrap(plan, id) {
			t.Errorf("%s stands on the app's own", id)
		}
	}
	if body := decoy(plan, "/.env").Body; strings.Contains(body, "OPENAI_BASE_URL") || strings.Contains(body, "AWS_ENDPOINT") {
		t.Errorf("a setting names a service that is not there:\n%s", body)
	}
	if body := decoy(plan, "/.git/config").Body; !regexp.MustCompile(`@(git|gitlab|code)\.shop\.example/acme/shop\.git`).MatchString(body) {
		t.Errorf("the remote:\n%s", body)
	}
}

// A plan is told that the app has grown a route in a service's folder, and
// one made with the site's address is not behind when compared with it, nor
// strange when compared without.
func TestCompareKnowsTheServices(t *testing.T) {
	p := &Project{Stack: "node-express", Org: "acme", Repo: "shop", OpenAI: true, PublicURL: site}
	plan := must(t, p)
	for _, at := range []string{site, ""} {
		p.PublicURL = at
		if d, err := Compare(p, plan); err != nil || len(d.Own)+len(d.Taken)+len(d.Unset) != 0 {
			t.Errorf("compared with %q: %+v, %v", at, d, err)
		}
	}
	p.PublicURL, p.Routes = site, []string{"/llm/v1/{model}"}
	d, err := Compare(p, plan)
	if err != nil || len(d.Taken) != 1 || d.Taken[0].ID != "llm-gateway" {
		t.Errorf("%+v, %v", d, err)
	}
	p.PublicURL, p.Routes = "", nil
	old := must(t, p)
	p.PublicURL = site
	if d, err := Compare(p, old); err != nil || !slices.Contains(d.Unset, "llm-gateway") {
		t.Errorf("a plan without them: %+v, %v", d, err)
	}
}
