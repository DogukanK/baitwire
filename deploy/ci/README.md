# In CI: notice when the app moves under the plan

A plan is made once, and the app goes on. These two files fail a build
when the app has a route where a trap is, before the trap answers in a
page's place.

| File | What it is |
|---|---|
| `plan-check.sh` | A shell script for any CI: `baitwire scan --against` on the source, then, given a preview deploy's URL, `baitwire check` against the running app |
| `github-actions.yml` | A workflow to copy to `.github/workflows/` of the app's repository: `scan --against` on each pull request, `check` when a preview deploy says it is ready, with the plan read from a secret |

```sh
sh plan-check.sh baitwire-plan.json                                # the source alone
sh plan-check.sh baitwire-plan.json https://pr-142.preview.example # and the preview
```

The plan is private, and both commands name its trap paths in what they
print, so in a public repository's log print only the verdicts:
`BAITWIRE_QUIET=1` for the script, and the workflow does so by itself.
Give a preview's URL only for a deploy of code you trust: `check` asks it
for every trap path.

Both need `baitwire` on the `PATH`; [Getting it](../../docs/deploy.md#getting-it)
says how. What the script reads from the environment is in its header, and
[the deploy guide](../../docs/deploy.md#in-ci-when-the-app-moves) says the
rest: where the plan comes from, what a pull request from a fork gets, and
what to do after a conflict.
