import { test } from 'node:test';
import assert from 'node:assert/strict';
import { keepEmails } from './keep-emails.mjs';

test('an address in the text is marked, once', () => {
	assert.equal(keepEmails('<p>user adam007@example.com.</p>'), '<p>user <!--email_off-->adam007@example.com<!--/email_off-->.</p>');
});

test('a link to an address is marked whole', () => {
	const a = '<a href="mailto:a@example.com">a@example.com</a>';
	assert.equal(keepEmails(`<p>${a}</p>`), `<p><!--email_off-->${a}<!--/email_off--></p>`);
});

test('the head, scripts, attributes and package versions stay as they are', () => {
	const html = '<html><head><meta content="a@example.com"></head><body><img alt="a@example.com"><script>x="a@example.com"</script><code>npm i pkg@latest</code></body></html>';
	assert.equal(keepEmails(html), html);
});
