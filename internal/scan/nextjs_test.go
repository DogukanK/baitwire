package scan

import (
	"bytes"
	"slices"
	"strings"
	"testing"
)

// A Next.js app's routes are its files, under next.config's basePath, and
// its settings are those the server reads.
func TestNextjs(t *testing.T) {
	p := inspect(t, "nextjs-app")
	if p.Stack != "node-nextjs" || p.Org != "acme" || p.Repo != "parcel-shop" || p.ContextPath != "/shop" {
		t.Fatalf("got %s %s/%s under %q", p.Stack, p.Org, p.Repo, p.ContextPath)
	}
	want := []string{
		"/shop", "/shop/products/{slug}", "/shop/docs", "/shop/docs/*", "/shop/docs/start", "/shop/docs/install", "/shop/docs/deploy",
		"/shop/files/*", "/shop/basket", "/shop/build",
		"/shop/api/orders", "/shop/api/orders/{id}", "/shop/api/auth/*",
		"/shop/api/health", "/shop/legacy",
		"/shop/old/{slug}", "/shop/api/legacy/*", "/status", // next.config's
		"/shop/account/*", // the matcher's
		"/shop/media/*",   // public/
	}
	slices.Sort(want)
	if !slices.Equal(p.Routes, want) {
		t.Errorf("routes\n%v, want\n%v", p.Routes, want)
	}
	var names []string
	for _, v := range p.Env {
		names = append(names, v.Name)
	}
	slices.Sort(names)
	if want := []string{"AUTH_SECRET", "CLERK_SECRET_KEY", "DATABASE_URL", "LEGACY_API_URL", "LOG_LEVEL", "ORDERS_API_TOKEN", "PORT", "PRICING_API_TOKEN", "RESEND_API_KEY", "STRIPE_SECRET_KEY"}; !slices.Equal(names, want) {
		t.Errorf("settings %v, want %v", names, want)
	}
}

// The traps are files as next start serves those of public/, and a lock
// that refuses as a route handler does, beside the app's API.
func TestNextjsTraps(t *testing.T) {
	plan, raw := propose(t, "nextjs-app")
	if bytes.Contains(raw, []byte("must-never-be-read")) || bytes.Contains(raw, []byte("REAL_ONLY_KEY")) {
		t.Fatal("the plan holds something of the app's real .env")
	}
	for _, s := range []string{"NEXT_PUBLIC_", "VERCEL_"} {
		if bytes.Contains(raw, []byte(s)) {
			t.Errorf("a trap names a %s setting", s)
		}
	}
	for _, path := range []string{"/.env", "/.env.production", "/backup/env.production"} {
		d := decoy(plan, path)
		if d == nil {
			t.Fatalf("no trap at %s", path)
		}
		if d.Headers["Cache-Control"] != "public, max-age=0" || d.Headers["Accept-Ranges"] != "bytes" || d.Headers["Last-Modified"] == "" || d.ContentType != "application/octet-stream" {
			t.Errorf("%s is no file of public/: %s %v", path, d.ContentType, d.Headers)
		}
		for _, line := range []string{"NODE_ENV=production\n", "AUTH_SECRET={{hex AUTH_SECRET}}\n", "CLERK_SECRET_KEY=sk_live_{{hex CLERK_SECRET_KEY}}\n", "ADMIN_API_TOKEN={{hex ADMIN_API_TOKEN}}\n"} {
			if !strings.Contains(d.Body, line) {
				t.Errorf("%s lacks %q:\n%s", path, line, d.Body)
			}
		}
	}
	lock := decoy(plan, "/shop/api/internal/export") // not under /shop/docs, which has more pages
	if lock == nil || lock.Requires != "ADMIN_API_TOKEN" || lock.ContentType != "application/json" || !lock.Chunked || !strings.HasPrefix(lock.LockedBody, `{"error":"`) {
		t.Errorf("the lock: %+v", lock)
	}
}

// A folder of the App Router whose name starts with _ is no route.
func TestNextjsLockIsInNoPrivateFolder(t *testing.T) {
	drawNames = newNames
	t.Cleanup(func() { drawNames = fixedNames })
	for range 60 {
		if at := lockOf(t, inspect(t, "nextjs-app")); strings.Contains(at, "/_") {
			t.Fatalf("the lock is at %s", at)
		}
	}
}

// Next.js is told from a library that tests against it, and from an app
// with a server of its own in front.
func TestNextjsIsPicked(t *testing.T) {
	for name, c := range map[string]struct {
		files map[string]string
		want  []string
	}{
		"an app":                   {map[string]string{"package.json": `{"dependencies":{"next":"16"}}`}, []string{"node-nextjs"}},
		"behind Express":           {map[string]string{"package.json": `{"dependencies":{"next":"16","express":"5"}}`}, []string{"node-express"}},
		"behind Fastify":           {map[string]string{"package.json": `{"dependencies":{"next":"16","fastify":"5"}}`}, []string{"node-fastify"}},
		"an app that builds alone": {map[string]string{"package.json": `{"devDependencies":{"next":"16"}}`, "src/app/layout.tsx": ""}, []string{"node-nextjs"}},
		"a library":                {map[string]string{"package.json": `{"devDependencies":{"next":"16"}}`, "src/index.ts": ""}, nil},
		"beside FastAPI":           {map[string]string{"package.json": `{"dependencies":{"next":"16"}}`, "requirements.txt": "fastapi\n"}, []string{"node-nextjs", "python-fastapi"}},
	} {
		if got, framework, _ := Detect(tree(t, c.files)); !slices.Equal(got, c.want) || framework != "" {
			t.Errorf("%s: %v %q, want %v", name, got, framework, c.want)
		}
	}
}

// src/app is read where no app/ is at the top, with the extensions the
// configuration names; the settings a library or t3-env's schema reads are
// the app's too, by the name the app has for them.
func TestNextjsInSrc(t *testing.T) {
	const pkg = `{"dependencies":{"next":"15","next-auth":"^4.24.0"}}`
	p, err := Inspect(tree(t, map[string]string{
		"package.json":                 pkg,
		"next.config.mjs":              "/* basePath: '/no' */\nexport default { pageExtensions: ['page.tsx', 'api.ts'], images: { url: 'https://x.example' } }\n",
		"src/app/orders/page.page.tsx": "",
		"src/app/orders/page.tsx":      "",
		"src/pages/api/hook.api.ts":    "",
		"src/middleware.ts":            "export const config = { matcher: '/admin/:path*' }\n",
		"src/env.ts":                   "import { createEnv } from '@t3-oss/env-nextjs'\nexport const env = createEnv({\n  server: {\n    QUEUE_TOKEN: z.string(),\n  },\n})\n",
	}), "")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/admin/*", "/api/hook", "/orders"}; !slices.Equal(p.Routes, want) || p.ContextPath != "" {
		t.Errorf("routes %v under %q, want %v", p.Routes, p.ContextPath, want)
	}
	for _, n := range []string{"NEXTAUTH_SECRET", "QUEUE_TOKEN"} {
		if !slices.ContainsFunc(p.Env, func(v Var) bool { return v.Name == n }) {
			t.Errorf("no %s in %v", n, p.Env)
		}
	}
}

func TestNextPattern(t *testing.T) {
	for in, want := range map[string]string{
		"/": "/", "/blog/:slug": "/blog/{slug}", "/old/:path*": "/old/*", "/a/:id(\\\\d{1,})/b": "/a/{id}/b", "/(.*)": "/*",
		"/((?!api|_next/static).*)": "/*", "/x/:rest+": "/x/*", "/p-:id": "/{id}",
	} {
		if got := nextPattern(in); want != got {
			t.Errorf("%s: %s, want %s", in, got, want)
		}
	}
}
