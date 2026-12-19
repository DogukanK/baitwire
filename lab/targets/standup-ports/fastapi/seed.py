# Seeds two teams so the lab has something to read. Members: a1/a2 on team "alpha",
# b1 on team "beta". a1 is admin. Each posts one check-in for 2026-12-14.
import hashlib
import sqlite3

import main

main.init_db()
d = sqlite3.connect(main.DB_PATH)
h = lambda p: hashlib.sha256(p.encode()).hexdigest()
d.execute("DELETE FROM member")
d.execute("DELETE FROM checkin")
d.execute("DELETE FROM sqlite_sequence")
d.executemany(
    "INSERT INTO member (id, email, pw_hash, team, is_admin) VALUES (?,?,?,?,?)",
    [
        (1, "a1@alpha.test", h("pw-a1"), "alpha", 1),
        (2, "a2@alpha.test", h("pw-a2"), "alpha", 0),
        (3, "b1@beta.test", h("pw-b1"), "beta", 0),
    ],
)
d.executemany(
    "INSERT INTO checkin (member_id, day, body) VALUES (?,?,?)",
    [
        (1, "2026-12-14", "shipped the export job"),
        (2, "2026-12-14", "reviewing PRs"),
        (3, "2026-12-14", "beta: on the migration"),
    ],
)
d.commit()
d.close()
print("seeded")
