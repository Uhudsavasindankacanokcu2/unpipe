# unpipe CI/CD security gate

Before committing changes to `.github/workflows/*.yml` or `.gitlab-ci.yml`:

1. Run `unpipe audit --fail-on medium .` to catch `pull_request_target` checkouts, expression/script injection, `GITHUB_ENV` injection, unpinned actions, and GitLab CI variable/image risks.
2. Pin mutable action tags to 40-character commit SHAs via `unpipe pin --include-official --write .` and check for stale pins with `unpipe pin --check-updates .`.
3. Verify minimal `permissions:` blocks with `unpipe perms .`.
