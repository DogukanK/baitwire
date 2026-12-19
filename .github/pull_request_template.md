<!-- What changes for an attacker, a benign user or an operator? -->

- [ ] `go test -race ./...`, `gofmt -l .` and `go vet ./...` are clean (`.githooks/pre-push` runs them)
- [ ] A test fails without this change (for behaviour changes)
- [ ] Docs updated if a flag, a plan field or a log line changed
