## Summary

<!-- Describe what changed and why. -->

## Verification

- [ ] `gofmt -l .` is clean and `go vet ./...` passes
- [ ] `go test -race ./...` and `./unpipe test` pass
- [ ] Zero external dependencies preserved (`go.mod` stdlib-only)
