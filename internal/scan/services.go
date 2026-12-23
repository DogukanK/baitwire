package scan

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
)

// Whoever finds a key tests it with one cheap call first. A key of OpenAI's
// or AWS's is tested there, where nobody here sees it. So where the site's
// own address is known, the settings an SDK takes its address from name a
// path of that site: a company's own LLM gateway, object store, git server or
// MCP server. The test then comes here, with the key in it.

// servicesJSON are the traps at those addresses. Each answers as the real
// service answers a key it does not know, copied from:
//
//   - OpenAI: api.openai.com/v1/models, asked with a made-up key and with
//     none, 2026-12-23;
//   - Anthropic: api.anthropic.com/v1/models and /v1/messages, the same day;
//   - S3: s3.amazonaws.com, a signed request with a made-up key id, and an
//     unsigned one for an object, the same day;
//   - Gitea and GitLab: gitea.com and gitlab.com, info/refs of a repository
//     that is not there, with a made-up token and with none, the same day;
//   - MCP: mcp/server/auth/middleware/bearer_auth.py of the Python SDK 2.4.1,
//     and src/server/auth/middleware/bearerAuth.ts of the TypeScript SDK,
//     whose words for a wrong token are the app's own.
//
//go:embed services.json
var servicesJSON []byte

type serviceTrap struct {
	For string `json:"for"`
	trap
}

// serviceTraps are the traps of servicesJSON, read once.
var serviceTraps = func() []serviceTrap {
	var out []serviceTrap
	if err := json.Unmarshal(servicesJSON, &out); err != nil {
		panic(err)
	}
	return out
}()

// sdks tell from the build files what the app talks to.
var sdks = []struct {
	set      func(*Project)
	npm, php []string
	python   *regexp.Regexp
	other    *regexp.Regexp // in go.mod, a Gemfile, a Maven or Gradle build and a .csproj
}{
	{func(p *Project) { p.OpenAI = true },
		[]string{"openai", "ai", "langchain", "litellm", "llamaindex", "@ai-sdk/openai", "@ai-sdk/openai-compatible", "@langchain/openai"},
		[]string{"openai-php/client", "openai-php/laravel"},
		python(`(?:openai|litellm|langchain|langchain-openai|llama-index)`),
		regexp.MustCompile(`github\.com/(?:openai/openai-go|sashabaranov/go-openai|tmc/langchaingo)|gem\s+['"](?:ruby-openai|openai|langchainrb)['"]|com\.openai|spring-ai[\w-]*-openai|langchain4j-open-ai|Include="(?:OpenAI|LangChain)"`)},
	{func(p *Project) { p.Anthropic = true },
		[]string{"@anthropic-ai/sdk", "@ai-sdk/anthropic", "@langchain/anthropic"}, nil,
		python(`(?:anthropic|langchain-anthropic)`),
		regexp.MustCompile(`github\.com/anthropics/anthropic-sdk-go|gem\s+['"](?:anthropic|ruby-anthropic)['"]|com\.anthropic|spring-ai[\w-]*-anthropic|langchain4j-anthropic|Include="Anthropic(?:\.SDK)?"`)},
	{func(p *Project) { p.S3 = true },
		[]string{"aws-sdk", "@aws-sdk/client-s3", "@aws-sdk/lib-storage", "multer-s3", "minio"},
		[]string{"aws/aws-sdk-php", "aws/aws-sdk-php-laravel", "league/flysystem-aws-s3-v3"},
		python(`(?:boto3|aioboto3|s3fs|minio)`),
		regexp.MustCompile(`github\.com/(?:aws/aws-sdk-go-v2/service/s3|aws/aws-sdk-go\s|minio/minio-go)|gem\s+['"]aws-sdk(?:-s3)?['"]|aws-java-sdk-s3|<artifactId>s3</artifactId>|software\.amazon\.awssdk:s3|spring-cloud-aws-starter-s3|io\.minio|Include="(?:AWSSDK\.S3|Minio)"`)},
}

// talksTo notes the services whose SDKs the build files list.
func (p *Project) talksTo(b *build) {
	other := strings.Join([]string{b.goMod, b.gemfile, b.java, b.csproj}, "\n")
	for _, s := range sdks {
		if slices.ContainsFunc(s.npm, func(n string) bool { return b.npm[n] }) || slices.ContainsFunc(s.php, func(n string) bool { return b.composer[n] }) ||
			s.python.MatchString(b.python) || s.other.MatchString(other) {
			s.set(p)
		}
	}
}

// The settings of those services, by the words of their names. Azure's
// OpenAI has addresses and keys of its own form.
var (
	reAzure        = regexp.MustCompile(`(^|_)AZURE(_|$)`)
	reOpenAIName   = regexp.MustCompile(`(^|_)(OPEN_?AI|LITE_?LLM|LLM)_`)
	reClaudeName   = regexp.MustCompile(`(^|_)(ANTHROPIC|CLAUDE)_`)
	reStoreName    = regexp.MustCompile(`(^|_)S3(_|$)|^MINIO_|^AWS_(BUCKET|STORAGE_BUCKET_NAME|ENDPOINT)`)
	reOpenAIBase   = regexp.MustCompile(`(^|_)(OPEN_?AI|LITE_?LLM|LLM)(_PROXY|_GATEWAY|_API)*_(BASE_URL|BASE|URL|ENDPOINT)$`)
	reClaudeBase   = regexp.MustCompile(`(^|_)(ANTHROPIC|CLAUDE)(_API)*_(BASE_URL|BASE|URL|ENDPOINT)$`)
	reStoreBase    = regexp.MustCompile(`^AWS_ENDPOINT(_URL)?(_S3)?$|(^|_)(S3|MINIO|SPACES|R2)(_[A-Z0-9]+)*_ENDPOINT(_URL|_URI)?$|^(S3|MINIO)(_SERVER|_API)?_URL$|^(AWS|S3)_SERVICE_URL$`)
	reOpenAIKey    = regexp.MustCompile(`(^|_)(OPEN_?AI|LITE_?LLM|LLM)(_PROXY|_GATEWAY|_API|_MASTER|_SECRET)*_?(KEY|TOKEN)$`)
	reClaudeKey    = regexp.MustCompile(`(^|_)(ANTHROPIC|CLAUDE)(_API|_AUTH)*_?(KEY|TOKEN)$`)
	reStoreKey     = regexp.MustCompile(`ACCESS_KEY_ID$|^(AWS|S3)_(ACCESS_)?KEY$|^(MINIO|SPACES|R2)_(ACCESS_)?KEY$`)
	reStoreSecret  = regexp.MustCompile(`SECRET_ACCESS_KEY$|^(AWS|S3|MINIO|SPACES|R2)_SECRET(_KEY)?$`)
	reServiceWord  = regexp.MustCompile(`^(?:\w+_)?(?:OPEN_?AI|LITE_?LLM|LLM|ANTHROPIC|CLAUDE)(?:_|$)`)
	reStorePort    = regexp.MustCompile(`^(S3|MINIO)_PORT$`)
	reStoreTLS     = regexp.MustCompile(`^(AWS_)?(S3|MINIO)_(USE_)?(SSL|TLS|HTTPS|SECURE)$`)
	reStoreInPaths = regexp.MustCompile(`(PATH_STYLE|PATHSTYLE)`)
)

// endpoint is the address a setting's SDK is sent to on the site itself, by
// the setting's name, or "" where it holds none of these.
func (m maker) endpoint(key string) string {
	switch {
	case rePublicName.MatchString(key) || reAzure.MatchString(key):
	case m.llm != "" && reOpenAIBase.MatchString(key):
		return m.llm + "/v1" // OpenAI's SDKs add /models and the rest to it
	case m.llm != "" && reClaudeBase.MatchString(key):
		return m.llm // Anthropic's add /v1/messages
	case m.store != "" && reStoreBase.MatchString(key):
		return m.store
	}
	return ""
}

// provided is a service's own form of key: LiteLLM's, sk- and random
// characters, where the app's LLM is behind the site's own gateway.
func (m maker) provided(name, key string) string {
	if m.llm != "" && !reAzure.MatchString(key) && !rePublicName.MatchString(key) && (reOpenAIKey.MatchString(key) || reClaudeKey.MatchString(key)) {
		return "sk-{{hex " + name + "}}"
	}
	return providerValue(name, key, m.repo)
}

// The words the services' paths are made of: a folder that a company's
// proxy may put its tools under, or none, and the service's name.
var (
	lanes = []string{"", "/svc", "/services", "/platform", "/infra", "/gateway", "/proxy", "/internal", "/apps"}
	spots = map[string][]string{
		"llm":    {"/llm", "/ai", "/llm-proxy", "/llm-gateway", "/ai-gateway", "/ai-proxy", "/litellm", "/genai", "/inference"},
		"s3":     {"/storage", "/s3", "/objects", "/object-storage", "/object-store", "/minio", "/blobs", "/s3-proxy"},
		"gitea":  {"/git", "/gitea", "/code", "/forge", "/scm", "/repos"},
		"gitlab": {"/gitlab", "/git", "/code", "/scm"},
		"mcp":    {"/agents/mcp", "/tools/mcp", "/assistant/mcp", "/agent-tools/mcp", "/ai-tools/mcp", "/copilot/mcp"},
	}
)

// siteOf reads the public URL, nil where none was given.
func siteOf(p *Project) (*url.URL, error) {
	if p.PublicURL == "" {
		return nil, nil
	}
	u, err := url.Parse(p.PublicURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return nil, fmt.Errorf("the public URL must be one such as https://shop.example, got %q", p.PublicURL)
	}
	return u, nil
}

// placeServices puts the services on the site's own host: the git server
// always, the others where the app has a use for one. Without the public URL
// there is no such address to name, and there are none.
func (w *proposal) placeServices() error {
	w.d.GitScheme, w.d.GitKind = "https", "hex"
	u, err := siteOf(w.p)
	if u == nil {
		return err
	}
	w.d.Site = u.Scheme + "://" + u.Host
	names := func(re *regexp.Regexp) bool {
		return slices.ContainsFunc(w.p.Env, func(v Var) bool {
			key := upperSnake(v.Name)
			return re.MatchString(key) && !reAzure.MatchString(key) && !rePublicName.MatchString(key)
		})
	}
	w.openAI, w.claude = w.p.OpenAI || names(reOpenAIName), w.p.Anthropic || names(reClaudeName)
	var set []string
	if w.openAI || w.claude {
		if w.d.LLM = w.spot("llm", 0); w.d.LLM != "" {
			switch {
			case !w.openAI:
				set = append(set, "anthropic-only")
			case w.claude:
				set = append(set, "openai", "anthropic")
			default:
				set = append(set, "openai")
			}
		}
	}
	if w.p.S3 || names(reStoreName) {
		if w.d.Store = w.spot("s3", 1); w.d.Store != "" {
			set = append(set, "s3")
		}
	}
	forge := "gitea"
	if w.d.Spot>>9%3 == 0 {
		forge = "gitlab"
	}
	if w.d.Forge = w.spot(forge, 2); w.d.Forge != "" {
		set = append(set, forge)
		w.d.GitScheme, w.d.GitKind = u.Scheme, map[string]string{"gitea": "hex40", "gitlab": "gitlab"}[forge]
	}
	// Editors and agents write the file into the projects they work on, and
	// the two SDKs an MCP server is most often made with are these languages'.
	lang, _, _ := strings.Cut(w.p.Stack, "-")
	if lang == "node" || lang == "python" {
		if w.d.MCP = w.spot("mcp", 3); w.d.MCP != "" {
			set = append(set, "mcp-"+lang)
		}
	}
	for _, x := range serviceTraps {
		if slices.Contains(set, x.For) && !slices.ContainsFunc(w.prof.Decoys, func(y trap) bool { return y.ID == x.ID }) { // the operator's own stays
			w.prof.Decoys = append(w.prof.Decoys, x.trap)
		}
	}
	return nil
}

// spot is a path for a service, drawn for this plan, where nothing of the
// app answers, at it or below it, or "". A route that starts with a
// parameter counts first, and only where no path is free of those does not:
// see pickEndpoint. All services are under one folder where they can be.
func (w *proposal) spot(service string, nth int) string {
	words := spots[service]
	for _, firm := range []bool{false, true} {
		for l := range lanes {
			for i := range words {
				at := lanes[(w.d.Spot+l)%len(lanes)] + words[(w.d.Spot>>(12+3*nth)+i)%len(words)]
				if w.taker(at, firm) == "" {
					return at
				}
			}
		}
	}
	return ""
}

// taker is the route of the app at a folder or below it, or the one that
// answers all of a folder it is in; "" where there is none.
func (w *proposal) taker(folder string, firm bool) string {
	at := strings.Split(strings.Trim(folder, "/"), "/")
	for _, r := range w.routes {
		if r != "/*" && !(firm && w.loose[r]) && crosses(at, r) {
			return r
		}
	}
	for _, m := range w.mounts {
		if strings.Trim(m, "/") != "" && !(firm && w.loose[m]) && crosses(at, strings.TrimSuffix(m, "/")+"/*") {
			return strings.TrimSuffix(m, "/") + "/*"
		}
	}
	return ""
}

func crosses(folder []string, pattern string) bool {
	parts := strings.Split(strings.Trim(pattern, "/"), "/")
	for i, seg := range folder {
		switch {
		case i == len(parts):
			return false
		case parts[i] == "*":
			return true
		case !strings.HasPrefix(parts[i], "{") && !strings.EqualFold(parts[i], seg):
			return false
		}
	}
	return true
}

// serviceSettings adds to the settings what names a service placed on the
// site: its address beside its key, by the names the app gives them, else by
// those the SDKs read. Both stay in a file that is cut to length.
func (w *proposal) serviceSettings(vars []Var, added map[string]bool) []Var {
	pair := func(key, base *regexp.Regexp, defaults []string, baseOf func(key string) string) {
		find := func(re *regexp.Regexp) (at int) {
			at = -1
			for i, v := range vars {
				if k := upperSnake(v.Name); re.MatchString(k) && !reAzure.MatchString(k) && !rePublicName.MatchString(k) {
					if added[v.Name] = true; at < 0 {
						at = i
					}
				}
			}
			return at
		}
		put := func(at int, name string) {
			added[name] = true
			vars = slices.Insert(vars, at, Var{Name: name})
		}
		k, b := find(key), find(base)
		if k < 0 {
			if k = b; b < 0 {
				k = len(vars)
			}
			for i, name := range defaults {
				put(k+i, name)
			}
		}
		if b >= 0 {
			return
		}
		name := baseOf(vars[k].Name)
		for k+1 < len(vars) && reStoreSecret.MatchString(upperSnake(vars[k+1].Name)) { // after both halves of an AWS key
			k++
		}
		put(k+1, name)
	}
	llm := func(name string) func(string) string {
		return func(key string) string {
			if i := strings.LastIndex(key, "__"); i > 0 { // .NET's OpenAI__ApiKey
				return key[:i] + "__BaseUrl"
			}
			if m := reServiceWord.FindString(key); m != "" {
				return strings.TrimSuffix(m, "_") + "_BASE_URL"
			}
			return name
		}
	}
	if w.d.LLM != "" && w.openAI {
		pair(reOpenAIKey, reOpenAIBase, []string{"OPENAI_API_KEY"}, llm("OPENAI_BASE_URL"))
	}
	if w.d.LLM != "" && w.claude {
		pair(reClaudeKey, reClaudeBase, []string{"ANTHROPIC_API_KEY"}, llm("ANTHROPIC_BASE_URL"))
	}
	if w.d.Store != "" {
		pair(reStoreKey, reStoreBase, []string{"AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"}, func(key string) string {
			if i := strings.LastIndex(key, "__"); i > 0 { // as .NET's AWS SDK calls it
				return key[:i] + "__ServiceURL"
			}
			for _, own := range []string{"S3", "MINIO", "SPACES", "R2"} {
				if strings.HasPrefix(key, own+"_") {
					return own + "_ENDPOINT"
				}
			}
			if w.p.Stack == "php-laravel" { // its config/filesystems.php reads this one
				return "AWS_ENDPOINT"
			}
			return "AWS_ENDPOINT_URL_S3"
		})
	}
	return vars
}

// agreeOnStore has what stands beside the object store's address fit it: a
// store under a path of the site is asked for buckets by path, at the
// site's port.
func (w *proposal) agreeOnStore() {
	if w.d.Store == "" {
		return
	}
	u, err := siteOf(w.p)
	if err != nil {
		return
	}
	tls := u.Scheme == "https"
	for i, s := range w.d.Env {
		switch key := upperSnake(s.Name); {
		case s.Value == "":
		case reStorePort.MatchString(key):
			port := u.Port()
			if port == "" {
				port = map[bool]string{true: "443", false: "80"}[tls]
			}
			w.d.Env[i].Value = port
		case reStoreTLS.MatchString(key) && reSwitch.MatchString(s.Value):
			w.d.Env[i].Value = fmt.Sprint(tls)
		case reStoreInPaths.MatchString(key) && reStoreName.MatchString(key+"_S3") && reSwitch.MatchString(s.Value):
			w.d.Env[i].Value = "true"
		}
	}
}
