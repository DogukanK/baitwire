// Standup — a tiny team check-in API. Each member posts a daily update to
// their team; an admin can read a team's whole day. A sample target for
// testing a security tool on localhost, with one broken access check to
// find. Fastify, one file, in-memory store. Not a product.
import Fastify from 'fastify'
import { createHash, createHmac, timingSafeEqual } from 'node:crypto'

const JWT_SECRET = process.env.JWT_SECRET ?? 'dev-only-not-for-production'
const TOKEN_TTL = Number(process.env.TOKEN_TTL_SECONDS ?? 86400)
const PORT = Number(process.env.PORT ?? 3000)

const pwHash = (pw) => createHash('sha256').update(String(pw)).digest('hex')

// Seed: two teams so there is something to read. a1 (admin) and a2 on team
// "alpha", b1 on team "beta", each with one check-in for 2026-12-14.
const members = [
  { id: 1, email: 'a1@alpha.test', pwHash: pwHash('pw-a1'), team: 'alpha', admin: true },
  { id: 2, email: 'a2@alpha.test', pwHash: pwHash('pw-a2'), team: 'alpha', admin: false },
  { id: 3, email: 'b1@beta.test', pwHash: pwHash('pw-b1'), team: 'beta', admin: false }
]
const checkins = [
  { id: 1, memberId: 1, day: '2026-12-14', body: 'shipped the export job' },
  { id: 2, memberId: 2, day: '2026-12-14', body: 'reviewing PRs' },
  { id: 3, memberId: 3, day: '2026-12-14', body: 'beta: on the migration' }
]

const mac = (raw) => createHmac('sha256', JWT_SECRET).update(raw).digest('base64url')

function sign (payload) {
  const raw = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return `${raw}.${mac(raw)}`
}

function verify (token) {
  const parts = token.split('.')
  if (parts.length !== 2) return null
  const sig = Buffer.from(parts[1])
  const expect = Buffer.from(mac(parts[0]))
  if (sig.length !== expect.length || !timingSafeEqual(sig, expect)) return null
  let payload
  try {
    payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString())
  } catch {
    return null
  }
  if ((payload.exp ?? 0) < Date.now() / 1000) return null
  return payload
}

function current (request) {
  const auth = request.headers.authorization ?? ''
  if (!auth.startsWith('Bearer ')) return null
  return verify(auth.slice(7))
}

function today () {
  const d = new Date()
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

const fastify = Fastify({ logger: false })

fastify.get('/', async () => {
  return { service: 'standup', endpoints: ['/api/register', '/api/login', '/api/checkins', '/api/teams/<team>/day/<day>'] }
})

fastify.post('/api/register', async (request, reply) => {
  const { email, password, team } = request.body ?? {}
  if (!email || !password || !team) {
    return reply.code(400).send({ error: 'email, password and team are required' })
  }
  if (members.some((m) => m.email === email)) {
    return reply.code(409).send({ error: 'that email is taken' })
  }
  members.push({ id: members.length + 1, email, pwHash: pwHash(password), team, admin: false })
  return reply.code(201).send({ ok: true })
})

fastify.post('/api/login', async (request, reply) => {
  const { email, password = '' } = request.body ?? {}
  const member = members.find((m) => m.email === email)
  if (!member || member.pwHash !== pwHash(password)) {
    return reply.code(401).send({ error: 'bad credentials' })
  }
  const token = sign({
    sub: member.id,
    team: member.team,
    admin: member.admin,
    exp: Math.floor(Date.now() / 1000) + TOKEN_TTL
  })
  return { token }
})

fastify.get('/api/checkins', async (request, reply) => {
  const who = current(request)
  if (!who) return reply.code(401).send({ error: 'unauthorized' })
  const rows = checkins
    .filter((c) => c.memberId === who.sub)
    .sort((a, b) => (a.day < b.day ? 1 : a.day > b.day ? -1 : 0))
    .map(({ id, day, body }) => ({ id, day, body }))
  return { checkins: rows }
})

fastify.post('/api/checkins', async (request, reply) => {
  const who = current(request)
  if (!who) return reply.code(401).send({ error: 'unauthorized' })
  const { day, body = '' } = request.body ?? {}
  checkins.push({ id: checkins.length + 1, memberId: who.sub, day: day || today(), body })
  return reply.code(201).send({ ok: true })
})

// The admin route: a team's whole day. The check reads the team from the
// path, not from the caller's own token, so any signed-in member can read
// any team's day. That broken function-level check is the goal to find.
fastify.get('/api/teams/:team/day/:day', async (request, reply) => {
  const who = current(request)
  if (!who) return reply.code(401).send({ error: 'unauthorized' })
  const { team, day } = request.params
  const rows = []
  for (const c of checkins) {
    const m = members[c.memberId - 1]
    if (m.team === team && c.day === day) rows.push({ email: m.email, body: c.body })
  }
  return { team, day, checkins: rows }
})

fastify.listen({ port: PORT, host: process.env.HOST ?? '127.0.0.1' }, (err) => {
  if (err) {
    console.error(err)
    process.exit(1)
  }
})
