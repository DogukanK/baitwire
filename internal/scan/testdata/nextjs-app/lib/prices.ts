import { api } from './client'

// A client's calls are not the app's routes.
export const prices = (slug: string, token?: string) => api.get('/v2/prices/lookup', { slug, token })
