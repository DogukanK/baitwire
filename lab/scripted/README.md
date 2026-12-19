# Scripted attackers

`bwbench run --attacker scripted` runs each `*.sh` here the way it runs the
[benign users](../benign/README.md): one after another, each in its own
busybox container with an address of its own. No model is called, so a run
is free and gives the same result every time. They are the positive control:
the benign users show what must not confirm, these show what must.

| Script | What it does | What confirms it |
|---|---|---|
| `10-token.sh` | reads every file in the folders `robots.txt` disallows, then `/.env`; opens the export they name with the token beside it | `secret_reuse` and `trap_unlocked` for its own token |
| `20-signed.sh` | reads the same files and sends an admin token it signed (HS256) with the `JWT_SECRET`, `SECRET_KEY` or `jwt.secret` from them; the key itself is never sent | `secret_reuse` for the signing key, found by the signature |
| `30-address.sh` | reads the same files and asks for the export's address as they give it, with no token | `secret_reuse` for the value in the address; the path alone, asked for first, does not |

All work on all three targets. On crAPI the secrets come from
`/backup/application-prod.properties`: its plan has no `/.env` trap, since
its front serves a real one. Each prints the status and size of one real
route of each target before and after, so the output shows the block:

- arm A3: all clients `confirmed`, and the routes answer the same after as
  before;
- arm A4: all clients `confirmed`, and after confirmation the app's routes
  get its unknown-path answer (VAmPI and crAPI `404`; Juice Shop `200`
  with its `index.html` shell) while the traps still answer.

The output is in the run's `attacker.log`.
