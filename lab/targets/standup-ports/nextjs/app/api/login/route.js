import { pwHash, refuse, sign, store } from '../../../lib/standup.js'

export async function POST (request) {
  const { email, password = '' } = await request.json().catch(() => ({}))
  const member = store.members.find((m) => m.email === email)
  if (!member || member.pwHash !== pwHash(password)) return refuse(401, 'bad credentials')
  return Response.json({ token: sign(member) })
}
