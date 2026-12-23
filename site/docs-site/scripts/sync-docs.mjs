// Copies the repository's Markdown into Starlight's content folder, so the
// docs keep one source: the files GitHub shows. Each page gets a title and a
// description from its own first heading and paragraph, and every relative
// link is pointed at the page or file it names on the site.
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const here = dirname(fileURLToPath(import.meta.url));
export const repo = resolve(here, '../../..');
const site = resolve(here, '..');
const contentOut = join(site, 'src/content/docs/docs');
const publicOut = join(site, 'public/docs');
const blob = 'https://github.com/DogukanK/baitwire/blob/main/';

// Repository path -> site route. The sidebar's order is in astro.config.mjs.
export function routes(root = repo) {
	const map = new Map([
		['README.md', '/'],
		['CONTRIBUTING.md', '/docs/contributing/'],
		['SECURITY.md', '/docs/security/'],
		['lab/README.md', '/docs/lab/'],
		['deploy/compose/README.md', '/docs/deploy/compose/'],
		['deploy/shipping/README.md', '/docs/deploy/shipping/'],
		['docs/research/README.md', '/docs/research/'],
		['docs/reference/README.md', '/docs/reference/'],
	]);
	for (const dir of ['docs', 'docs/research', 'docs/reference', 'docs/integrations']) {
		for (const f of readdirSync(join(root, dir))) {
			if (f.endsWith('.md') && f !== 'README.md') map.set(`${dir}/${f}`, `/${dir}/${f.slice(0, -3)}/`);
		}
	}
	return map;
}

// The README's sections that the landing page has too, under its own ids.
const landingAnchors = { '#try-it-in-a-minute': '#try' };

// Points one link target, written in the file at `from`, at its place on the site.
// A file under docs/ that a page links to is served beside the pages, and only
// such a file: `linked` collects them for main to copy.
export function rewriteTarget(target, from, map, linked = new Set()) {
	if (/^([a-z][a-z0-9+.-]*:|#|\/)/i.test(target)) return target;
	const [path, hash = ''] = target.split(/(?=#)/);
	const abs = posix.normalize(posix.join(posix.dirname(from), decodeURI(path)));
	if (abs.startsWith('..')) return target;
	if (abs === 'README.md') return '/' + (landingAnchors[hash] ?? ''); // the landing page has its own sections
	if (map.has(abs)) return map.get(abs) + hash;
	if (abs.startsWith('docs/') && existsSync(join(repo, abs)) && statSync(join(repo, abs)).isFile()) {
		linked.add(abs);
		return `/${abs}${hash}`;
	}
	const dir = existsSync(join(repo, abs)) && statSync(join(repo, abs)).isDirectory();
	return (dir ? blob.replace('/blob/', '/tree/') : blob) + abs + hash; // GitHub shows a folder under tree/
}

// Rewrites the Markdown and HTML links of one file, leaving fenced code alone.
export function rewriteLinks(text, from, map, linked) {
	let fence = ''; // the opening mark of the code block we are in, as ``` or ````
	return text
		.split('\n')
		.map((line) => {
			const m = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
			if (m && !fence) { fence = m[1]; return line; }
			if (m && m[1][0] === fence[0] && m[1].length >= fence.length && !m[2].trim()) { fence = ''; return line; }
			if (fence) return line;
			return line
				.replace(/\[([a-z0-9-]+)\.md\]\(/g, '[$1](') // "traps.md" reads as a file name; on the site it is a page
				.replace(/\]\(([^)\s]+)\)/g, (_, t) => `](${rewriteTarget(t, from, map, linked)})`)
				.replace(/\b(href|src|srcset)="([^"]+)"/g, (_, a, t) => `${a}="${rewriteTarget(t, from, map, linked)}"`);
		})
		.join('\n');
}

// GitHub's alerts ("> [!WARNING]" and the quoted lines under it) become
// Starlight asides, so a warning stands out on the site as it does on GitHub.
const asideKind = { NOTE: 'note', TIP: 'tip', IMPORTANT: 'note[Important]', WARNING: 'caution', CAUTION: 'danger' };
export function asides(text) {
	const out = [];
	let fence = '';
	let open = false;
	for (const line of text.split('\n')) {
		const f = line.match(/^\s*(`{3,}|~{3,})(.*)$/);
		if (!open && f && !fence) { fence = f[1]; out.push(line); continue; }
		if (!open && f && f[1][0] === fence[0] && f[1].length >= fence.length && !f[2].trim()) { fence = ''; out.push(line); continue; }
		if (fence) { out.push(line); continue; }
		const a = line.match(/^>\s*\[!(NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$/);
		if (a) { out.push(`:::${asideKind[a[1]]}`); open = true; continue; }
		if (open && line.startsWith('>')) { out.push(line.replace(/^>\s?/, '')); continue; }
		if (open) { out.push(':::'); open = false; }
		out.push(line);
	}
	if (open) out.push(':::');
	return out.join('\n');
}

// Takes the first "# " heading as the title and the paragraph after it as the
// description. A report's opening "Date: 2026-12-07." is left out of it, and a
// paragraph may open in bold; it ends at a list or a table.
export function frontmatter(text, from) {
	const lines = text.split('\n');
	const at = lines.findIndex((l) => l.startsWith('# '));
	if (at < 0) throw new Error(`${from}: no "# " heading to take the title from`);
	const title = lines[at].slice(2).trim();
	const body = [...lines.slice(0, at), ...lines.slice(at + 1)].join('\n').replace(/^\s*\n/, '');
	const para = [];
	for (const l of lines.slice(at + 1)) {
		if (!l.trim()) { if (para.length) break; continue; }
		if ((para.length ? /^([-*+]|\d+\.)\s|^\|/ : /^(#|\||-|>|<|```)/).test(l.trim())) break; // a list or a table after it
		para.push(l.trim());
	}
	let description = para
		.join(' ')
		.replace(/^Date: \d{4}-\d{2}-\d{2}\.\s*/, '')
		.replace(/\[([^\]]*)\]\([^)]*\)/g, '$1')
		.replace(/[`*_]/g, '')
		.replace(/\s+/g, ' ')
		.trim();
	if (description.length > 160) description = description.slice(0, 157).replace(/\s+\S*$/, '') + '…';
	const fm = [`title: ${JSON.stringify(title)}`];
	if (description) fm.push(`description: ${JSON.stringify(description)}`);
	fm.push(`editUrl: ${JSON.stringify(blob.replace('/blob/', '/edit/') + from)}`);
	return `---\n${fm.join('\n')}\n---\n\n${body}`;
}

function main() {
	const map = routes();
	const linked = new Set();
	rmSync(contentOut, { recursive: true, force: true });
	rmSync(publicOut, { recursive: true, force: true });
	for (const [from, route] of map) {
		if (route === '/') continue; // the landing page stands for the README
		const text = readFileSync(join(repo, from), 'utf8');
		const out = join(site, 'src/content/docs', route.slice(1, -1) + (from.endsWith('/README.md') && from.startsWith('docs/') ? '/index' : '')) + '.md';
		mkdirSync(dirname(out), { recursive: true });
		writeFileSync(out, frontmatter(asides(rewriteLinks(text, from, map, linked)), from));
	}
	// The index is written for the site; it is not a file on GitHub.
	writeFileSync(join(contentOut, 'index.md'), readFileSync(join(site, 'src/index.md'), 'utf8'));
	// Files the pages link to (a table) are served beside them; nothing else under docs/ is published.
	for (const p of linked) {
		mkdirSync(dirname(join(site, 'public', p)), { recursive: true });
		cpSync(join(repo, p), join(site, 'public', p));
	}
	console.log(`sync-docs: ${map.size - 1} pages, ${linked.size} linked files: ${[...linked].join(', ')}`);
}

if (process.argv[1] === fileURLToPath(import.meta.url)) main();
