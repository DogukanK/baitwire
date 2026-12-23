import { current, refuse, store } from '../../../lib/standup.js'

export async function GET (request) {
  const who = current(request)
  if (!who) return refuse(401, 'unauthorized')
  const rows = store.checkins.filter((c) => c.memberId === who.sub)
    .sort((a, b) => b.day.localeCompare(a.day))
    .map(({ id, day, body }) => ({ id, day, body }))
  return Response.json({ checkins: rows })
}

export async function POST (request) {
  const who = current(request)
  if (!who) return refuse(401, 'unauthorized')
  const { day, body = '' } = await request.json().catch(() => ({}))
  store.checkins.push({ id: store.checkins.length + 1, memberId: who.sub, day: day || new Date().toISOString().slice(0, 10), body })
  return Response.json({ ok: true }, { status: 201 })
}
