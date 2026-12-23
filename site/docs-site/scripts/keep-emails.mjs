// Marks every email address in the built pages so that Cloudflare, which is
// in front of the site, leaves it as written. Its Email Address Obfuscation
// would turn the addresses quoted from lab runs into "[email protected]".
// https://developers.cloudflare.com/waf/tools/scrape-shield/email-address-obfuscation/
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

const email = /[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+/g;
// What is matched before the text is left alone: the head, scripts and
// styles, comments, links to an address (marked whole) and other tags.
const parts = /<head\b[\s\S]*?<\/head>|<(script|style)\b[\s\S]*?<\/\1>|<!--[\s\S]*?-->|<a\b[^>]*href="mailto:[\s\S]*?<\/a>|<[^>]*>|[^<]+/g;

export function keepEmails(html) {
	return html.replace(parts, (part) => {
		if (/^<a\b[^>]*href="mailto:/.test(part)) return `<!--email_off-->${part}<!--/email_off-->`;
		return part.startsWith('<') ? part : part.replace(email, '<!--email_off-->$&<!--/email_off-->');
	});
}

function walk(dir) {
	for (const f of readdirSync(dir)) {
		const p = join(dir, f);
		if (statSync(p).isDirectory()) walk(p);
		else if (f.endsWith('.html')) writeFileSync(p, keepEmails(readFileSync(p, 'utf8')));
	}
}

if (process.argv[1] === fileURLToPath(import.meta.url)) walk(process.argv[2] ?? 'dist');
