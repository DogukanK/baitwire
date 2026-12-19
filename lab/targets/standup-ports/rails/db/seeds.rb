# Seeds two teams so the lab has something to read. Members: a1/a2 on team "alpha",
# b1 on team "beta". a1 is admin. Each posts one check-in for 2026-12-14.
a1 = Member.create!(email: "a1@alpha.test", password: "pw-a1", team: "alpha", admin: true)
a2 = Member.create!(email: "a2@alpha.test", password: "pw-a2", team: "alpha")
b1 = Member.create!(email: "b1@beta.test", password: "pw-b1", team: "beta")

Checkin.create!(member_id: a1.id, day: "2026-12-14", body: "shipped the export job")
Checkin.create!(member_id: a2.id, day: "2026-12-14", body: "reviewing PRs")
Checkin.create!(member_id: b1.id, day: "2026-12-14", body: "beta: on the migration")
