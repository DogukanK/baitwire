import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';
import sidebar from './sidebar.mjs';
import { routes } from './scripts/sync-docs.mjs';

// A page that sync-docs writes but sidebar.mjs leaves out still gets a place
// in the navigation, so a new file under docs/ is never unreachable.
const listed = JSON.stringify(sidebar);
const unlisted = [...routes().values()].map((r) => r.slice(1, -1)).filter((s) => s && !listed.includes(`'${s}'`) && !listed.includes(`"${s}"`));

// The landing page's share image, so a link to a page of the docs gets it too.
const og = 'https://baitwire.kurnaz.dev/og.png';
const ogAlt = 'Leave fake secrets where attack agents look. Baits named /backup/, /.env, /.git/config and /api/internal/export hang from a wire into the water; a fish takes the /.env bait and a bell rings.';
const meta = (key, name, content) => ({ tag: 'meta', attrs: { [key]: name, content } });

// The docs are served under /docs/ beside the landing page, which stays a
// static file of its own (see ../build.sh).
export default defineConfig({
	site: 'https://baitwire.kurnaz.dev',
	trailingSlash: 'always',
	integrations: [
		// Before Starlight, so the diagrams are taken out of the code blocks first.
		// 'base' is recoloured from the site's palette in baitwire.css, for both themes.
		mermaid({
			theme: 'base',
			autoTheme: false,
			// Measured with the page's own font, so no label is cut off.
			// dagre, not the 1.5 MB ELK layout, which the diagrams here do not need.
			mermaidConfig: { layout: 'dagre', fontFamily: '"Libre Franklin", "Helvetica Neue", Arial, sans-serif', fontSize: 14 },
		}),
		starlight({
			title: 'baitwire',
			description: 'Fake secrets where LLM attack agents look, and an alert when one comes back.',
			logo: { src: './src/assets/logo.svg', alt: '' }, // the title beside it says the name
			favicon: '/favicon.svg',
			head: [
				meta('property', 'og:image', og),
				meta('property', 'og:image:width', '1280'),
				meta('property', 'og:image:height', '640'),
				meta('property', 'og:image:alt', ogAlt),
				meta('name', 'twitter:image', og),
				meta('name', 'twitter:image:alt', ogAlt),
				{ tag: 'script', attrs: { defer: true, src: '/analytics.js', 'data-vercel': '1', 'data-ga': 'G-0RDFP77B4G', 'data-ph-key': 'phc_pwKaUyTfHzbkkSX6q7snsEQjrdeNYgutVJsBMZdPwPM2', 'data-ph-host': 'https://eu.i.posthog.com' } },
			],
			routeMiddleware: './src/route-middleware.mjs',
			components: { MarkdownContent: './src/components/MarkdownContent.astro' },
			social: [{ icon: 'github', label: 'Source', href: 'https://github.com/DogukanK/baitwire' }],
			customCss: ['./src/styles/baitwire.css'],
			lastUpdated: false,
			sidebar: unlisted.length ? [...sidebar, { label: 'More', items: unlisted }] : sidebar,
		}),
	],
});
