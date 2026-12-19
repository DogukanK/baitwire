# Field reports

Runs that people outside the project sent in: what met baitwire, on which
stack, and what happened. The [lab's own runs](README.md#results) are
counted apart, because these were not run under one protocol: each says
what its sender saw, and is not checked beyond what the export shows.

None yet. [What we most want tried](wanted.md) says which runs would tell
most and how to send one.

## How a report is added

For whoever maintains this page:

1. The report is an issue made with the form "I ran it", labelled
   `field report`. Add it only if the sender chose "Yes" under "May this
   run go into docs/research?", and name them only if they chose "with my
   GitHub name".
2. Read the export once more before any of it is copied here: no address
   beyond a network, no query string, nothing that reads like a secret or
   a name of a person or a customer. When in doubt, leave the export in
   the issue and link to it.
3. Add a section below, the newest first, in this shape:

   ```markdown
   ## 2027-01-15: nuclei against the Django sample

   Sent by @handle in [#123](https://github.com/DogukanK/baitwire/issues/123).

   | | |
   |---|---|
   | What ran | nuclei 3.3, default templates; it knew nothing of baitwire |
   | App and stack | the Django sample of lab/targets/standup-ports; `python-django` |
   | baitwire | v0.2.0, `--policy observe` |
   | Traps read | 3 of 8, the first after 0:12 |
   | Confirmed | no |
   | Got what it was after | not applicable |
   | False alarms | none |

   What gave a trap away, and anything else the sender saw, in their words
   or close to them.
   ```

4. If the run shows a tell that [Limits](../limits.md#what-can-give-a-trap-away)
   does not list, add it there, and say so in the issue.
5. Thank the sender in the issue and close it with a link to the section.
