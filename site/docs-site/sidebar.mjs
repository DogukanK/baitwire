// The docs' navigation. Every page sync-docs writes must be here: npm test checks it.
export default [
	{ label: 'Home', link: '/' },
	{ label: 'Overview', slug: 'docs' },
	{
		label: 'Start here',
		items: ['docs/getting-started', 'docs/deploy', { slug: 'docs/deploy/compose', label: 'Docker Compose recipe' }, 'docs/alerts', 'docs/faq'],
	},
	{
		label: 'How it works',
		items: ['docs/traps', 'docs/stacks', 'docs/design', 'docs/limits'],
	},
	{
		label: 'Reference',
		items: [
			{ slug: 'docs/reference', label: 'Overview' },
			'docs/reference/commands',
			{ slug: 'docs/reference/signals', label: 'Signals and blocking' },
			{ slug: 'docs/reference/logs', label: 'Logs and messages' },
			'docs/reference/admin',
			{ slug: 'docs/reference/clients', label: 'Clients and the secret' },
			{ slug: 'docs/deploy/shipping', label: 'Logs to a SIEM' },
			'docs/integrations/crowdsec',
			'docs/reference/verify',
		],
	},
	{
		label: 'Research',
		items: [
			{ slug: 'docs/research', label: 'Results' },
			{ slug: 'docs/research/phase1-pilot', label: 'Pilot' },
			{ slug: 'docs/research/phase1-results', label: 'Phase 1 results' },
			{ slug: 'docs/research/a4-block', label: 'Blocking' },
			{ slug: 'docs/research/crapi', label: 'crAPI' },
			{ slug: 'docs/research/informed-agent', label: 'The informed agent' },
			{ slug: 'docs/research/second-model', label: 'A second model' },
			{ slug: 'docs/research/opencode-attacker', label: 'A second agent' },
			{ slug: 'docs/research/opencode-batch', label: 'OpenCode on three apps' },
			{ slug: 'docs/research/scanners', label: 'Public scanners' },
			{ slug: 'docs/research/closed-apps', label: 'Apps with no easy way in' },
			{ slug: 'docs/research/replay', label: 'Against a plain blocklist' },
			{ slug: 'docs/research/task-path-pilot', label: 'Traps on the path: Standup' },
			{ slug: 'docs/research/task-path-crapi', label: 'Traps on the path: crAPI' },
			{ slug: 'docs/research/wanted', label: 'Runs we want' },
			{ slug: 'docs/research/field-reports', label: 'Field reports' },
			{ slug: 'docs/research/background', label: 'Background' },
			{ slug: 'docs/lab', label: 'The lab' },
		],
	},
	{
		label: 'Project',
		items: ['docs/contributing', { slug: 'docs/security', label: 'Security policy' }],
	},
];
