import { test } from 'node:test';
import assert from 'node:assert/strict';
import { frontmatter, rewriteLinks, rewriteTarget, routes } from './sync-docs.mjs';

const map = routes();

test('links between pages go to their routes, anchors kept', () => {
	assert.equal(rewriteTarget('reference/signals.md#signals-and-levels', 'docs/alerts.md', map), '/docs/reference/signals/#signals-and-levels');
	assert.equal(rewriteTarget('../README.md#try-it-in-a-minute', 'docs/getting-started.md', map), '/#try');
	assert.equal(rewriteTarget('../README.md#status', 'docs/faq.md', map), '/');
	assert.equal(rewriteTarget('../../docs/deploy.md', 'deploy/compose/README.md', map), '/docs/deploy/');
	assert.equal(rewriteTarget('README.md#results', 'docs/research/field-reports.md', map), '/docs/research/#results');
	assert.equal(rewriteTarget('docs/research/wanted.md', 'CONTRIBUTING.md', map), '/docs/research/wanted/');
});

test('other files: beside the pages under docs/, on GitHub elsewhere, external untouched', () => {
	assert.equal(rewriteTarget('runs.csv', 'docs/research/README.md', map), '/docs/research/runs.csv');
	assert.equal(rewriteTarget('../go.mod', 'docs/design.md', map), 'https://github.com/DogukanK/baitwire/blob/main/go.mod');
	assert.equal(rewriteTarget('https://vector.dev', 'deploy/shipping/README.md', map), 'https://vector.dev');
	assert.equal(rewriteTarget('#serve', 'docs/reference/commands.md', map), '#serve');
	assert.equal(rewriteTarget('../internal/guard', 'docs/design.md', map), 'https://github.com/DogukanK/baitwire/tree/main/internal/guard');
});

test('only linked files under docs/ are collected, and only ones that exist', () => {
	const linked = new Set();
	assert.equal(rewriteTarget('research/runs.csv', 'docs/alerts.md', map, linked), '/docs/research/runs.csv');
	assert.equal(rewriteTarget('nope.csv', 'docs/alerts.md', map, linked), 'https://github.com/DogukanK/baitwire/blob/main/docs/nope.csv');
	assert.deepEqual([...linked], ['docs/research/runs.csv']);
});

test('a longer fence is closed only by one at least as long', () => {
	const md = '````md\n```\n[a](traps.md)\n```\n````\n[b](traps.md)';
	assert.equal(rewriteLinks(md, 'docs/faq.md', map), '````md\n```\n[a](traps.md)\n```\n````\n[b](/docs/traps/)');
});

test('fenced code is left alone', () => {
	const md = 'see [traps.md](traps.md)\n```\n[y](traps.md)\n```\n<a href="limits.md">l</a>';
	assert.equal(rewriteLinks(md, 'docs/faq.md', map), 'see [traps](/docs/traps/)\n```\n[y](traps.md)\n```\n<a href="/docs/limits/">l</a>');
});

test('a picture source is rewritten like an image', () => {
	const md = '<picture><source media="(max-width: 600px)" srcset="assets/how-narrow.svg"><img src="assets/how.svg" alt=""></picture>';
	assert.equal(rewriteLinks(md, 'docs/faq.md', map), '<picture><source media="(max-width: 600px)" srcset="/docs/assets/how-narrow.svg"><img src="/docs/assets/how.svg" alt=""></picture>');
});

test('title and description come from the first heading and paragraph', () => {
	const out = frontmatter('# Traps\n\nA trap is a [path](x.md) your app\n`does not` serve.\n\n## More', 'docs/traps.md');
	assert.match(out, /^---\ntitle: "Traps"\ndescription: "A trap is a path your app does not serve."\neditUrl: "https:\/\/github.com\/DogukanK\/baitwire\/edit\/main\/docs\/traps.md"\n---\n\nA trap/);
	assert.doesNotMatch(out, /# Traps/);
	assert.throws(() => frontmatter('no heading', 'x.md'));
});

test('a report\'s Date is left out of the description, and a paragraph may open in bold', () => {
	const date = frontmatter('# Arm A4\n\nDate: 2026-12-07. Follows [the results](r.md). The question: does it block?\n\n**Short answer:**\n- yes', 'docs/research/a4-block.md');
	assert.match(date, /\ndescription: "Follows the results. The question: does it block\?"\n/);
	const bold = frontmatter('# Pilot\n\n**Short answer:** yes, for detection.\n- a list after it\n', 'docs/research/phase1-pilot.md');
	assert.match(bold, /\ndescription: "Short answer: yes, for detection."\n/);
	assert.doesNotMatch(frontmatter('# Q\n\n## Running it\n\ntext', 'docs/faq.md'), /description:/);
});

import { withCsp } from './csp.mjs';
import { createHash } from 'node:crypto';

test('csp: inline scripts hashed, external and JSON ones not', () => {
	const h = (s) => createHash('sha256').update(s).digest('base64');
	const out = withCsp('<html><head><script>a()</script><script type="module" src="/x.js"></script><script type="application/ld+json">{}</script></head><body><script aria-hidden="true">b()</script></body></html>');
	assert.ok(out.startsWith(`<html><head><meta http-equiv="Content-Security-Policy" content="script-src 'self' 'wasm-unsafe-eval' https://static.cloudflareinsights.com https://www.googletagmanager.com https://eu-assets.i.posthog.com 'sha256-${h('a()')}' 'sha256-${h('b()')}'">`));
	assert.throws(() => withCsp('<p>no head</p>'));
});

import sidebar from '../sidebar.mjs';
import { brokenLinks } from './check-links.mjs';
import { mkdtempSync, mkdirSync as mk, writeFileSync as wf } from 'node:fs';
import { tmpdir } from 'node:os';
import { join as pj } from 'node:path';

test('every page sync-docs writes is in the sidebar', () => {
	const slugs = new Set();
	const walk = (items) => items.forEach((i) => (typeof i === 'string' ? slugs.add(i) : i.slug ? slugs.add(i.slug) : i.items && walk(i.items)));
	walk(sidebar);
	const missing = [...routes().values()].filter((r) => r !== '/').map((r) => r.slice(1, -1)).filter((s) => !slugs.has(s));
	assert.deepEqual(missing, [], 'add these to sidebar.mjs');
});

test('check-links: a missing page or heading is reported, a present one is not', () => {
	const d = mkdtempSync(pj(tmpdir(), 'links-'));
	mk(pj(d, 'docs/a'), { recursive: true });
	wf(pj(d, 'docs/a/index.html'), '<h2 id="x">x</h2><a href="/docs/a/#x">ok</a><a href="/docs/a/#y">bad anchor</a><a href="/docs/b/">bad page</a><a href="/">landing</a>');
	assert.deepEqual(brokenLinks(d, ['/']), ['docs/a/index.html -> /docs/a/#y', 'docs/a/index.html -> /docs/b/']);
});

import { asides } from './sync-docs.mjs';

test('asides: a GitHub alert becomes a Starlight aside, not inside a code block', () => {
	const md = '> [!WARNING]\n> Keep it private.\n> Really.\n\nafter\n\n```md\n> [!NOTE]\n> example\n```';
	assert.equal(asides(md), ':::caution\nKeep it private.\nReally.\n:::\n\nafter\n\n```md\n> [!NOTE]\n> example\n```');
});
