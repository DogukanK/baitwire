// Gives each built page a CSP meta tag that allows only its own inline
// scripts, by hash. The response header (vercel.json) must allow inline
// scripts for these pages; a browser enforces both, so only the hashed ones run.
import { createHash } from 'node:crypto';
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

export function withCsp(html) {
	const hashes = new Set();
	for (const [, attrs, body] of html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)) {
		if (/\bsrc=/.test(attrs) || /type="application\/(ld\+)?json"/.test(attrs)) continue;
		hashes.add(`'sha256-${createHash('sha256').update(body).digest('base64')}'`);
	}
	// Cloudflare Web Analytics: the zone adds its beacon to every page. GA and PostHog: /analytics.js loads them.
	const policy = ["script-src 'self' 'wasm-unsafe-eval' https://static.cloudflareinsights.com https://www.googletagmanager.com https://eu-assets.i.posthog.com", ...hashes].join(' ');
	if (!/<head>/.test(html)) throw new Error('no <head> to put the policy in');
	return html.replace('<head>', `<head><meta http-equiv="Content-Security-Policy" content="${policy}">`);
}

function walk(dir) {
	for (const f of readdirSync(dir)) {
		const p = join(dir, f);
		if (statSync(p).isDirectory()) walk(p);
		else if (f.endsWith('.html')) writeFileSync(p, withCsp(readFileSync(p, 'utf8')));
	}
}

if (process.argv[1] === fileURLToPath(import.meta.url)) walk(process.argv[2] ?? 'dist');
