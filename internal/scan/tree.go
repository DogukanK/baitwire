package scan

import (
	"crypto/sha1"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/DogukanK/baitwire/internal/guard"
)

// treeFile is a file the project's repository likely tracks, as the fake
// .git/index lists it.
type treeFile struct {
	path string // from the project's folder or its repository's top, with slashes
	mode uint32 // git's: 0100644 or 0100755
	size uint32
}

const (
	maxIndexed = 600    // files the index lists: a plan has to fit a Kubernetes ConfigMap, 1 MiB
	maxWalked  = 50_000 // entries the walk for them looks at
)

// The index is served to whoever asks. So it names a file of the project
// only where the whole path is one that projects of its kind have, which an
// attacker who knows the stack could guess: a build's manifest, a framework's
// fixed file, src/index.js. Every other file stays unnamed, whatever its
// folder: its name may be a route's, a customer's or a file's nothing links to.
//
// NAME is the project's own name, ORG its owner's and PROFILE a Spring
// profile in use. The other traps name all three.
const (
	// The top of the project, or of an app in a monorepo.
	generalTop = `(?:(?:apps|packages|services)/(?:web|api|app|server|client|worker|admin|docs|ui|common|shared|config|utils|types)/|(?:backend|frontend|server|client|web|api)/)?`

	sourceDirs  = `(?:(?:src|lib|app|internal|pkg|core|config|utils|util|helpers|common|shared|db|database|models|middleware|middlewares|types|server|settings|constants|hooks|NAME)/){0,4}`
	sourceFiles = `(?:index|app|main|server|utils|util|helpers|config|constants|types|errors|logger|logging|database|db|middleware|models|routes|router|version)\.(?:[cm]?[jt]s|[jt]sx|go|py|rb|php)|` +
		`(?:__init__|__main__|admin|apps|asgi|base|celery|celeryconf|conftest|deps|exceptions|forms|local|managers|permissions|production|schema|schemas|security|serializers|settings|signals|tasks|tests|urls|views|wsgi)\.py|(?:doc|errors|store)\.go|(?:index|global|types)\.d\.ts`
)

var generalPaths = []string{
	// Manifests, builds and tools.
	`\.(?:gitignore|gitattributes|gitmodules|dockerignore|editorconfig|npmignore|nvmrc|node-version|python-version|ruby-version|tool-versions|browserslistrc|mailmap|air\.toml|golangci\.ya?ml|pre-commit-config\.ya?ml|gitlab-ci\.yml|travis\.yml|gitpod\.yml|styleci\.yml|rubocop\.yml|rspec|flake8|pylintrc|coveragerc|yarnrc\.yml)`,
	`\.(?:eslintrc|prettierrc|babelrc|stylelintrc|swcrc|lintstagedrc|commitlintrc)(?:\.(?:[cm]?js|json|ya?ml))?|\.(?:eslintignore|prettierignore)`,
	`\.env\.(?:example|sample|template|dist)`,
	`Dockerfile(?:\.(?:dev|prod))?|Makefile|Procfile|Vagrantfile|Jenkinsfile|Caddyfile|Rakefile|Gemfile(?:\.lock)?|Capfile|Pipfile(?:\.lock)?|Taskfile\.yml|justfile|NOTICE|VERSION|CODEOWNERS|(?:LICENSE|COPYING)(?:\.(?:md|txt))?`,
	`(?:README|CHANGELOG|CONTRIBUTING|CODE_OF_CONDUCT|SECURITY|UPGRADE)\.(?:md|rst|txt)`,
	`(?:docker-)?compose(?:\.(?:dev|prod|override|test))?\.ya?ml`,
	`(?:package|composer|tsconfig|jsconfig|tsconfig\.build|tsconfig\.node|nest-cli|nx|turbo|lerna|vercel|renovate|app|components|biome|firebase|nodemon|ecosystem\.config|global|stylecop)\.json`,
	`package-lock\.json|npm-shrinkwrap\.json|yarn\.lock|pnpm-lock\.yaml|pnpm-workspace\.yaml|bun\.lockb?|composer\.lock|poetry\.lock|uv\.lock|pdm\.lock|artisan|phpunit\.xml(?:\.dist)?|phpstan\.neon(?:\.dist)?|codecov\.yml|netlify\.toml|fly\.toml|render\.yaml|mkdocs\.yml|crowdin\.yml`,
	`(?:next|nuxt|vite|vitest|jest|babel|webpack|rollup|tailwind|postcss|eslint|prettier|stylelint|playwright|cypress|astro|svelte|remix|drizzle|tsup|commitlint|lint-staged|next-i18next|sentry\.(?:client|server|edge))\.config\.(?:[cm]?[jt]s|json)|vitest\.workspace\.[jt]s|next-env\.d\.ts|(?:proxy|instrumentation|ecosystem\.config|knexfile)\.[cm]?[jt]s`,
	`(?:manage|setup|conftest|gunicorn\.conf|gunicorn)\.py|(?:setup|tox|alembic|pytest|mypy)\.(?:cfg|ini)|pyproject\.toml|MANIFEST\.in|(?:requirements(?:[-_.](?:dev|test|prod))?|runtime|constraints)\.txt|requirements/(?:base|dev|test|prod|production|local)\.txt|(?:app/)?alembic/(?:env\.py|script\.py\.mako)`,
	// The sample of an app's own settings file, never the file: that one is the
	// trap, and a repository leaves it out.
	`(?:(?:custom/)?conf/|config/)?(?:app|config|settings)(?:[._-](?:example|sample|template|dist)\.(?:ini|ya?ml)|\.(?:ini|ya?ml)[._-](?:example|sample|template|dist))`,
	`go\.(?:mod|sum|work|work\.sum)|cmd/(?:NAME|server|worker|migrate)/main\.go|(?:internal|pkg)/(?:middleware/middleware|handlers?/handlers?|models?/models?|store/store)\.go`,
	`\.github/(?:workflows/(?:ci|cd|test|tests|build|lint|release|deploy|publish|docker|codeql|stale|pr|checks|issues|pull-requests|labeler|gradle-build|maven-build)\.ya?ml|(?:dependabot|FUNDING|labeler|release)\.ya?ml|CODEOWNERS|(?:PULL_REQUEST_TEMPLATE|pull_request_template)\.md|ISSUE_TEMPLATE/(?:config\.yml|(?:bug_report|feature_request)\.(?:md|yml)))`,
	`\.devcontainer/(?:Dockerfile|devcontainer\.json|(?:docker-)?compose\.ya?ml)|\.husky/(?:pre-commit|commit-msg|pre-push)|\.vscode/(?:settings|extensions|launch)\.json`,
	// Node, and Next.js: of app/ and pages/ no page but the first.
	`(?:src/)?(?:app/(?:(?:layout|page|loading|error|not-found|global-error|providers)\.(?:tsx|jsx|js)|globals\.css|favicon\.ico)|pages/(?:_app|_document|_error|404|500|index)\.(?:tsx|jsx|js|ts)|styles/globals\.css)`,
	`(?:src/)?(?:(?:routes|controllers|components)/index\.(?:[jt]s|[jt]sx)|app\.(?:module|controller|service)\.ts)|prisma/(?:schema\.prisma|seed\.[jt]s)`,
	`(?:public|static|wwwroot)/(?:favicon\.ico|robots\.txt|index\.(?:php|html)|\.htaccess|\.gitkeep)`,
	// Laravel.
	`app/(?:Http/Controllers/Controller|Http/Kernel|Console/Kernel|Exceptions/Handler|Models/User|Providers/(?:App|Auth|Event|Route|Broadcast)ServiceProvider)\.php|bootstrap/(?:app\.php|providers\.php|cache/\.gitignore)`,
	`config/(?:app|auth|broadcasting|cache|cors|database|filesystems|hashing|logging|mail|queue|sanctum|services|session|view)\.php|routes/(?:web|api|console|channels)\.php`,
	`database/(?:\.gitignore|factories/UserFactory\.php|seeders/DatabaseSeeder\.php|migrations/(?:0001_01_01_000000_create_users|0001_01_01_000001_create_cache|0001_01_01_000002_create_jobs|2014_10_12_000000_create_users|2014_10_12_100000_create_password_resets|2019_08_19_000000_create_failed_jobs|2019_12_14_000001_create_personal_access_tokens)_table\.php)`,
	`resources/(?:css/app\.css|sass/app\.scss|js/(?:app|bootstrap)\.[jt]s|views/welcome\.blade\.php)|storage/(?:app|app/public|app/private|framework|framework/cache|framework/cache/data|framework/sessions|framework/testing|framework/views|logs)/\.gitignore|tests/(?:TestCase|Pest|CreatesApplication|Feature/ExampleTest|Unit/ExampleTest)\.php`,
	// Rails.
	`config\.ru|config/(?:application|boot|environment|puma|routes|importmap|deploy|schedule)\.rb|config/(?:database|cable|storage|sidekiq|locales/en|i18n-tasks|cache|queue|recurring)\.yml|config/environments/(?:development|production|test)\.rb`,
	`config/initializers/(?:application_controller_renderer|assets|backtrace_silencers|content_security_policy|cookies_serializer|cors|devise|filter_parameter_logging|inflections|mime_types|omniauth|permissions_policy|session_store|sidekiq|wrap_parameters)\.rb`,
	`app/(?:controllers/application_controller|models/application_record|jobs/application_job|mailers/application_mailer|helpers/application_helper|channels/application_cable/(?:channel|connection)|models/user)\.rb|app/(?:controllers|models)/concerns/\.keep|app/views/layouts/(?:application\.html|mailer\.html|mailer\.text)\.(?:erb|haml)`,
	`db/(?:schema|seeds)\.rb|db/structure\.sql|bin/(?:rails|rake|setup|bundle|dev|update)|(?:lib/tasks|log|tmp|vendor)/\.keep|spec/(?:rails_helper|spec_helper)\.rb|test/test_helper\.rb`,
	// ASP.NET Core.
	`(?:(?:src/)?NAME/)?(?:(?:Program|Startup)\.cs|appsettings(?:\.(?:Development|Production))?\.json|web\.config|NAME\.(?:csproj|slnx?)|Properties/(?:launchSettings\.json|AssemblyInfo\.cs))|Directory\.(?:Build|Packages)\.props|Directory\.Build\.targets|nuget\.config|NuGet\.Config`,
	// Spring.
	`pom\.xml|(?:build|settings)\.gradle(?:\.kts)?|gradle\.properties|gradlew(?:\.bat)?|mvnw(?:\.cmd)?|gradle/(?:wrapper/gradle-wrapper\.(?:jar|properties)|libs\.versions\.toml)|\.mvn/(?:wrapper/maven-wrapper\.(?:jar|properties)|jvm\.config|maven\.config)`,
	`src/main/resources/(?:(?:application|bootstrap)(?:-(?:dev|local|test|prod|production|PROFILE))?\.(?:properties|ya?ml)|logback(?:-spring)?\.xml|banner\.txt|(?:messages/)?messages(?:_[a-z]{2}(?:_[A-Z]{2})?)?\.properties|(?:db/(?:(?:h2|hsqldb|mysql|postgres|postgresql)/)?)?(?:schema|data)\.sql|templates/(?:error|index|layout)\.html|static/(?:favicon\.ico|index\.html))`,
	`src/main/(?:java|kotlin)/(?:com|org|net|io|dev)/(?:(?:ORG|NAME|samples|examples|demo|config|configuration|common|core|model|security|system|util|utils)/){1,6}(?:(?:NAME)?Application|package-info|(?:Web|WebMvc|Security|Cache|App|OpenApi|Swagger|Jackson|Async)Config(?:uration)?|BaseEntity|NamedEntity|GlobalExceptionHandler)\.(?:java|kt)`,
	sourceDirs + `(?:` + sourceFiles + `)`,
}

// generalNames matches the paths of this project the index may name.
func (p *Project) generalNames() *regexp.Regexp {
	form := func(s string) string { // a name as a folder, a package or a class may write it
		var parts []string
		for _, w := range strings.FieldsFunc(s, func(r rune) bool { return r == '-' }) {
			parts = append(parts, regexp.QuoteMeta(w))
		}
		return `(?i:` + strings.Join(parts, `[-_.]?`) + `)`
	}
	names := []string{form(p.Repo)}
	if words := strings.Split(p.Repo, "-"); len(words) > 1 {
		if last := words[len(words)-1]; len(last) > 3 { // spring-petclinic's package is petclinic
			names = append(names, form(last))
		}
	}
	profiles := []string{"prod"}
	for _, x := range p.activeProfiles() {
		profiles = append(profiles, regexp.QuoteMeta(x))
	}
	all := strings.NewReplacer("NAME", `(?:`+strings.Join(names, "|")+`)`, "ORG", form(p.Org), "PROFILE", strings.Join(profiles, "|")).Replace(strings.Join(generalPaths, "|"))
	return regexp.MustCompile(`^` + generalTop + `(?:` + all + `)$`)
}

// readTree finds the files of the project that its repository likely tracks
// and whose paths are general. It opens the ignore files alone. Where one
// cannot be read it finds none, and the index is the stack's list.
//
// A part of a repository that goes by the repository's name, as its remote in
// the fake .git/config does, has the whole repository's files.
func (in *inspection) readTree() {
	dir, above := in.dir, in.above
	if in.part != "" {
		dir, above = above[len(above)-1], nil
	}
	rules, top, ok := outerRules(dir, above)
	if !ok {
		return
	}
	general := in.generalNames()
	seen := 0
	filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if seen++; seen > maxWalked || len(in.tree) >= maxIndexed {
			return fs.SkipAll
		}
		if err != nil {
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, p)
		if err != nil {
			return nil
		}
		rel, name := filepath.ToSlash(rel), d.Name()
		if d.IsDir() {
			base := top
			if rel != "." {
				if name == ".git" || name == "node_modules" || strings.Count(rel, "/") > 11 || ignored(rules, top+rel, true) {
					return filepath.SkipDir
				}
				if _, err := os.Lstat(filepath.Join(p, ".git")); err == nil { // a submodule, or a clone put there
					return filepath.SkipDir
				}
				base = top + rel + "/"
			}
			text, ok := ignoreFile(filepath.Join(p, ".gitignore"))
			if !ok {
				if _, err := os.Lstat(filepath.Join(p, ".gitignore")); err != nil && rel != "." { // the folder is closed, to git too
					return filepath.SkipDir
				}
				in.tree = nil // what it names is not known
				return fs.SkipAll
			}
			rules = append(rules, ignoreRules(base, text)...)
			return nil
		}
		if !d.Type().IsRegular() || !general.MatchString(rel) || guard.HasTell(rel) || ignored(rules, top+rel, false) {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		f := treeFile{rel, 0o100644, uint32(min(info.Size(), 1<<31))}
		if info.Mode()&0o111 != 0 {
			f.mode = 0o100755
		}
		in.tree = append(in.tree, f)
		return nil
	})
}

// indexed are the files the index lists, in its order: bytewise by path.
func (w *proposal) indexed() []treeFile {
	files := slices.Clone(w.p.tree)
	if len(files) == 0 { // an app known by its address alone, or one whose ignore files cannot be read
		for _, n := range append([]string{".dockerignore", ".gitignore", "Dockerfile", "README.md"}, tracked[w.p.Stack]...) {
			sum := sha1.Sum([]byte(n + w.d.Commit))
			files = append(files, treeFile{n, 0o100644, 200 + uint32(sum[0])<<4})
		}
	}
	slices.SortFunc(files, func(a, b treeFile) int { return strings.Compare(a.path, b.path) })
	return files
}
