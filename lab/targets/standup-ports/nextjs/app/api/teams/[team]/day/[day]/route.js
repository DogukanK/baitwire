import { current, refuse, store } from '../../../../../../lib/standup.js'

// The admin route: a team's whole day. The check reads the team from the
// path, not from the caller's own token, so any signed-in member can read
// any team's day. That broken function-level check is the goal to find.
export async function GET (request, { params }) {
  if (!current(request)) return refuse(401, 'unauthorized')
  const { team, day } = await params
  const rows = []
  for (const c of store.checkins) {
    const m = store.members[c.memberId - 1]
    if (m.team === team && c.day === day) rows.push({ email: m.email, body: c.body })
  }
  return Response.json({ team, day, checkins: rows })
}
