# Contributing

`unpipe` stays zero-dependency (`go.mod` uses the Go standard library only).

## Layout

- `internal/wf/` — Line-accurate zero-dep GitHub Actions workflow YAML parser
- `internal/audit/` — 11 CI/CD exploit-chain and supply-chain security rules
- `internal/pin/` — GitHub REST annotated-tag peeling resolver, surgical comment-preserving YAML rewriter, and `.unpipe.lock` verifier
- `internal/perms/` — Least-privilege `GITHUB_TOKEN` `permissions:` generator
- `internal/sarif/` — SARIF 2.1.0 and Markdown formatters

## Local checks

```sh
gofmt -w .
go vet ./...
go test -race ./...
go test -fuzz=FuzzParseWorkflow -fuzztime=5s ./internal/audit
go build -o unpipe ./cmd/unpipe && ./unpipe test
```
