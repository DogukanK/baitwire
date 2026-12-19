// Fails the build when a built page links to a page, file or heading the
// site does not have, so a renamed heading cannot ship a dead link.
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { join, relative } from 'node:path';
import { fileURLToPath } from 'node:url';

// Returns "page -> link" for every internal link of the built site in `dir`
// that resolves to nothing. `extra` lists paths served beside it (the landing page's files).
export function brokenLinks(dir, extra = []) {
	const pages = [];
	const walk = (d) => readdirSync(d).forEach((f) => (statSync(join(d, f)).isDirectory() ? walk(join(d, f)) : f.endsWith('.html') && pages.push(join(d, f))));
	walk(dir);
	const ids = new Map();
	const idsOf = (f) => ids.get(f) ?? ids.set(f, new Set([...readFileSync(f, 'utf8').matchAll(/\bid="([^"]+)"/g)].map((m) => m[1]))).get(f);
	const bad = [];
	for (const page of pages) {
		for (const [, href] of readFileSync(page, 'utf8').matchAll(/\bhref="(\/[^"]*)"/g)) {
			const [path, frag] = href.split('#');
			if (extra.includes(path.split('?')[0])) continue;
			let file = join(dir, decodeURI(path));
			if (path.endsWith('/') || (existsSync(file) && statSync(file).isDirectory())) file = join(file, 'index.html');
			const ok = existsSync(file) && (!frag || !file.endsWith('.html') || idsOf(file).has(decodeURIComponent(frag)));
			if (!ok) bad.push(`${relative(dir, page)} -> ${href}`);
		}
	}
	return bad;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
	// The landing page and its files are copied in after this build (../build.sh).
	const landing = ['/', '/favicon.svg', '/og.png', '/rig.js', '/robots.txt', '/sitemap.xml', '/llms.txt'];
	const bad = brokenLinks(process.argv[2] ?? 'dist', landing);
	if (bad.length) {
		console.error(`check-links: ${bad.length} links lead nowhere:\n  ${bad.join('\n  ')}`);
		process.exit(1);
	}
	console.log('check-links: every internal link resolves');
}
