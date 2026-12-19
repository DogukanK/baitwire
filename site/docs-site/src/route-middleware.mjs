import { defineRouteMiddleware } from '@astrojs/starlight/route-data';

// The not-found page is served at any missing address, so it names no
// address of its own: its canonical /404/ would be a page that is not there.
export const onRequest = defineRouteMiddleware(({ locals }) => {
	const route = locals.starlightRoute;
	if (route.id !== '404') return;
	route.head = route.head.filter(({ tag, attrs }) => !(tag === 'link' && attrs?.rel === 'canonical') && attrs?.property !== 'og:url');
});
