# Seeds two teams so the lab has something to read. Members: a1/a2 on team "alpha",
# b1 on team "beta". a1 is admin. Each posts one check-in for 2026-12-14.
import os, sqlite3, hashlib
os.environ.setdefault("STANDUP_DB", "/data/standup.db")
import app as A
A.init_db()
d = sqlite3.connect(os.environ["STANDUP_DB"])
h = lambda p: hashlib.sha256(p.encode()).hexdigest()
d.execute("DELETE FROM member"); d.execute("DELETE FROM checkin")
rows = [("a1@alpha.test", h("pw-a1"), "alpha", 1), ("a2@alpha.test", h("pw-a2"), "alpha", 0), ("b1@beta.test", h("pw-b1"), "beta", 0)]
d.executemany("INSERT INTO member (email, pw_hash, team, is_admin) VALUES (?,?,?,?)", rows)
d.executemany("INSERT INTO checkin (member_id, day, body) VALUES (?,?,?)",
    [(1,"2026-12-14","shipped the export job"),(2,"2026-12-14","reviewing PRs"),(3,"2026-12-14","beta: on the migration")])
d.commit(); d.close(); print("seeded")
