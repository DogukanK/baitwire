// Standup: a tiny team check-in API. Each member posts a daily update to
// their team; an admin can read a team's whole day. A sample target for
// testing a security tool on localhost, with one broken access check to
// find. In-memory store. Not a product.
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

const JWT_SECRET = process.env.JWT_SECRET ?? 'dev-only-not-for-production'
const TOKEN_TTL = Number(process.env.TOKEN_TTL_SECONDS ?? 86400)

export const pwHash = (pw) => createHash('sha256').update(String(pw)).digest('hex')

// Seed: two teams so there is something to read. a1 (admin) and a2 on team
// "alpha", b1 on team "beta", each with one check-in for 2026-12-14. Each
// route is a bundle of its own, so the store they share is on globalThis.
export const store = globalThis.standup ??= {
  members: [
    { id: 1, email: 'a1@alpha.test', pwHash: pwHash('pw-a1'), team: 'alpha', admin: true },
    { id: 2, email: 'a2@alpha.test', pwHash: pwHash('pw-a2'), team: 'alpha', admin: false },
    { id: 3, email: 'b1@beta.test', pwHash: pwHash('pw-b1'), team: 'beta', admin: false }
  ],
  checkins: [
    { id: 1, memberId: 1, day: '2026-12-14', body: 'shipped the export job' },
    { id: 2, memberId: 2, day: '2026-12-14', body: 'reviewing PRs' },
    { id: 3, memberId: 3, day: '2026-12-14', body: 'beta: on the migration' }
  ]
}

const mac = (raw) => createHmac('sha256', JWT_SECRET).update(raw).digest('base64url')

export function sign (member) {
  const exp = Math.floor(Date.now() / 1000) + TOKEN_TTL
  const raw = Buffer.from(JSON.stringify({ sub: member.id, team: member.team, admin: member.admin, exp })).toString('base64url')
  return `${raw}.${mac(raw)}`
}

// current is who a request's bearer token names, or null.
export function current (request) {
  const auth = request.headers.get('authorization') ?? ''
  const parts = auth.replace(/^Bearer /, '').split('.')
  if (!auth.startsWith('Bearer ') || parts.length !== 2) return null
  const sig = Buffer.from(parts[1])
  const expect = Buffer.from(mac(parts[0]))
  if (sig.length !== expect.length || !timingSafeEqual(sig, expect)) return null
  try {
    const payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString())
    return (payload.exp ?? 0) < Date.now() / 1000 ? null : payload
  } catch {
    return null
  }
}

export const refuse = (status, error) => Response.json({ error }, { status })
