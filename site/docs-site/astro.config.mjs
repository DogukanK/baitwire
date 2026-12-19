import { defineConfig } from 'astro/config';
import starlight from '@astrojs/starlight';
import mermaid from 'astro-mermaid';
import sidebar from './sidebar.mjs';
import { routes } from './scripts/sync-docs.mjs';

// A page that sync-docs writes but sidebar.mjs leaves out still gets a place
// in the navigation, so a new file under docs/ is never unreachable.
const listed = JSON.stringify(sidebar);
const unlisted = [...routes().values()].map((r) => r.slice(1, -1)).filter((s) => s && !listed.includes(`'${s}'`) && !listed.includes(`"${s}"`));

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
			logo: { src: './src/assets/logo.svg', alt: 'baitwire' },
			favicon: '/favicon.svg',
			social: [{ icon: 'github', label: 'Source', href: 'https://github.com/DogukanK/baitwire' }],
			customCss: ['./src/styles/baitwire.css'],
			lastUpdated: false,
			sidebar: unlisted.length ? [...sidebar, { label: 'More', items: unlisted }] : sidebar,
		}),
	],
});
