import { pwHash, refuse, store } from '../../../lib/standup.js'

export async function POST (request) {
  const { email, password, team } = await request.json().catch(() => ({}))
  if (!email || !password || !team) return refuse(400, 'email, password and team are required')
  if (store.members.some((m) => m.email === email)) return refuse(409, 'that email is taken')
  store.members.push({ id: store.members.length + 1, email, pwHash: pwHash(password), team, admin: false })
  return Response.json({ ok: true }, { status: 201 })
}
