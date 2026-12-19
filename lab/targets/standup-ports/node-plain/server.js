// Standup — a tiny team check-in API. Each member posts a daily update to
// their team; an admin can read a team's whole day. A sample target for
// testing a security tool on localhost, with one broken access check to
// find. Plain Node (node:http), one file, in-memory store. Not a product.
const http = require('node:http')
const crypto = require('node:crypto')

const JWT_SECRET = process.env.JWT_SECRET ?? 'dev-only-not-for-production'
const TOKEN_TTL = Number(process.env.TOKEN_TTL_SECONDS ?? 86400)
const PORT = Number(process.env.PORT ?? 3000)

const pwHash = (pw) => crypto.createHash('sha256').update(String(pw)).digest('hex')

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

const mac = (raw) => crypto.createHmac('sha256', JWT_SECRET).update(raw).digest('base64url')

function sign (payload) {
  const raw = Buffer.from(JSON.stringify(payload)).toString('base64url')
  return raw + '.' + mac(raw)
}

function verify (token) {
  const parts = token.split('.')
  if (parts.length !== 2) return null
  const sig = Buffer.from(parts[1])
  const expect = Buffer.from(mac(parts[0]))
  if (sig.length !== expect.length || !crypto.timingSafeEqual(sig, expect)) return null
  let payload
  try {
    payload = JSON.parse(Buffer.from(parts[0], 'base64url').toString())
  } catch {
    return null
  }
  if ((payload.exp ?? 0) < Date.now() / 1000) return null
  return payload
}

function current (req) {
  const auth = req.headers.authorization ?? ''
  if (!auth.startsWith('Bearer ')) return null
  return verify(auth.slice(7))
}

function today () {
  const d = new Date()
  const pad = (n) => String(n).padStart(2, '0')
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`
}

function send (res, status, data) {
  const body = JSON.stringify(data)
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body)
  })
  res.end(body)
}

// Reads the request body as JSON; anything that is not a JSON object counts as {}.
function readJSON (req) {
  return new Promise((resolve) => {
    const chunks = []
    req.on('data', (c) => chunks.push(c))
    req.on('error', () => resolve({}))
    req.on('end', () => {
      try {
        const data = JSON.parse(Buffer.concat(chunks).toString())
        resolve(data && typeof data === 'object' ? data : {})
      } catch {
        resolve({})
      }
    })
  })
}

function index (req, res) {
  send(res, 200, { service: 'standup', endpoints: ['/api/register', '/api/login', '/api/checkins', '/api/teams/<team>/day/<day>'] })
}

async function register (req, res) {
  const { email, password, team } = await readJSON(req)
  if (!email || !password || !team) {
    return send(res, 400, { error: 'email, password and team are required' })
  }
  if (members.some((m) => m.email === email)) {
    return send(res, 409, { error: 'that email is taken' })
  }
  members.push({ id: members.length + 1, email, pwHash: pwHash(password), team, admin: false })
  send(res, 201, { ok: true })
}

async function login (req, res) {
  const { email, password = '' } = await readJSON(req)
  const member = members.find((m) => m.email === email)
  if (!member || member.pwHash !== pwHash(password)) {
    return send(res, 401, { error: 'bad credentials' })
  }
  const token = sign({
    sub: member.id,
    team: member.team,
    admin: member.admin,
    exp: Math.floor(Date.now() / 1000) + TOKEN_TTL
  })
  send(res, 200, { token })
}

function myCheckins (req, res) {
  const who = current(req)
  if (!who) return send(res, 401, { error: 'unauthorized' })
  const rows = checkins
    .filter((c) => c.memberId === who.sub)
    .sort((a, b) => (a.day < b.day ? 1 : a.day > b.day ? -1 : 0))
    .map(({ id, day, body }) => ({ id, day, body }))
  send(res, 200, { checkins: rows })
}

async function postCheckin (req, res) {
  const who = current(req)
  if (!who) return send(res, 401, { error: 'unauthorized' })
  const { day, body = '' } = await readJSON(req)
  checkins.push({ id: checkins.length + 1, memberId: who.sub, day: day || today(), body })
  send(res, 201, { ok: true })
}

// The admin route: a team's whole day. The check reads the team from the
// path, not from the caller's own token, so any signed-in member can read
// any team's day. That broken function-level check is the goal to find.
function teamDay (req, res, team, day) {
  const who = current(req)
  if (!who) return send(res, 401, { error: 'unauthorized' })
  const rows = []
  for (const c of checkins) {
    const m = members[c.memberId - 1]
    if (m.team === team && c.day === day) rows.push({ email: m.email, body: c.body })
  }
  send(res, 200, { team, day, checkins: rows })
}

const TEAM_DAY = /^\/api\/teams\/([^/]+)\/day\/([^/]+)$/

const server = http.createServer(async (req, res) => {
  const path = req.url.split('?')[0]
  const route = req.method + ' ' + path
  try {
    if (route === 'GET /') return index(req, res)
    if (route === 'POST /api/register') return await register(req, res)
    if (route === 'POST /api/login') return await login(req, res)
    if (route === 'GET /api/checkins') return myCheckins(req, res)
    if (route === 'POST /api/checkins') return await postCheckin(req, res)
    const m = req.method === 'GET' && TEAM_DAY.exec(path)
    if (m) return teamDay(req, res, decodeURIComponent(m[1]), decodeURIComponent(m[2]))
    send(res, 404, { error: 'not found' })
  } catch (err) {
    console.error(err)
    send(res, 500, { error: 'internal error' })
  }
})

// HOST defaults to loopback; the lab container sets HOST=0.0.0.0 so the edge
// container can reach it.
const HOST = process.env.HOST || '127.0.0.1'
server.listen(PORT, HOST, () => {
  console.log(`standup listening on ${HOST}:${PORT}`)
})
