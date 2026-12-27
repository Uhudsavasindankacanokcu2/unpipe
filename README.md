<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/logo-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="assets/logo-light.svg">
  <img alt="unpipe" src="assets/logo-light.svg" width="460">
</picture>

Zero-dependency GitHub Actions, GitLab CI & Azure Pipelines supply-chain auditor, least-privilege `permissions:` generator, and surgical commit-SHA pinner. Single Go stdlib binary.

[![CI](https://github.com/Uhudsavasindankacanokcu2/unpipe/actions/workflows/ci.yml/badge.svg)](https://github.com/Uhudsavasindankacanokcu2/unpipe/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/Uhudsavasindankacanokcu2/unpipe?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unpipe/releases)
[![Downloads](https://img.shields.io/github/downloads/Uhudsavasindankacanokcu2/unpipe/total?style=flat)](https://github.com/Uhudsavasindankacanokcu2/unpipe/releases)
[![Go](https://img.shields.io/badge/go-1.22%2B-00ADD8?logo=go&logoColor=white)](go.mod)
[![License](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

[Security advisories](https://github.com/Uhudsavasindankacanokcu2/unpipe/security/advisories/new) · [Contributing](CONTRIBUTING.md) · [Changelog](CHANGELOG.md) · [Sponsor](https://github.com/sponsors/Uhudsavasindankacanokcu2)

<p align="center">
  <img src="assets/terminal.svg" alt="Verbatim unpipe test, audit, and perms output" width="880">
</p>

## What it catches and fixes

Mutable action tags (`@v4`, `@main`), `pull_request_target` checkouts, and `${{ github.event.* }}` shell interpolation remain the fastest path to CI token theft and release tampering. `unpipe` audits `.github/workflows/*.yml` offline and pins mutable refs in place:

1. **Exploit-chain & supply-chain audit (`unpipe audit`):** 11 GitHub Actions rules plus GitLab CI (`.gitlab-ci.yml`) checks covering `pull_request_target` / `workflow_run` pwn-request checkouts, `${{ github.event.* }}` and `$CI_MERGE_REQUEST_*` script injection, self-hosted runners on public PRs, mutable action branches/tags, `write-all` or missing `permissions:`, `$GITHUB_ENV` / `$GITHUB_PATH` injection, untrusted `workflow_run` artifacts, `curl | sh`, unpinned container images, sensitive dotenv artifacts, external `secrets: inherit`, and missing `timeout-minutes:`. Azure Pipelines (`azure-pipelines.yml` / `.yaml`) additionally checks direct `script`, `bash`, `pwsh`, and `powershell` steps for branch metadata interpolated into script source. This static rule does not expand templates or arbitrary task inputs.
2. **Surgical comment-preserving SHA pinner & update checker (`unpipe pin`):** resolves `owner/repo@ref` via GitHub's git-ref API, peels annotated tag objects cleanly to their underlying 40-char commit SHA, rewrites only the `uses:` line (`uses: softprops/action-gh-release@<sha> # v3`), and checks existing SHA pins for newer tag commits via `unpipe pin --check-updates`.
3. **Offline action lockfile (`unpipe lock` / `unpipe verify`):** writes `.unpipe.lock` and verifies every workflow action against pinned SHAs offline in CI.
4. **Least-privilege permissions (`unpipe perms`):** inspects each job's `uses:` and `run:` commands to print minimal `GITHUB_TOKEN` `permissions:` YAML blocks.

<p align="center">
  <img src="assets/console.svg" alt="unpipe workflow audit and SHA pinning pipeline diagram" width="880">
</p>

## Install

```sh
brew install Uhudsavasindankacanokcu2/tap/unpipe
```

```sh
curl -fsSL https://raw.githubusercontent.com/Uhudsavasindankacanokcu2/unpipe/main/scripts/install.sh | sh
```

```sh
go install github.com/Uhudsavasindankacanokcu2/unpipe/cmd/unpipe@latest
```

## Quick usage

```sh
# Audit GitHub Actions, .gitlab-ci.yml, and azure-pipelines.yml in the current repository
unpipe audit --fail-on high .
unpipe audit --github --fail-on medium .

# Export SARIF 2.1.0 for GitHub Code Scanning
unpipe audit --sarif . > unpipe.sarif

# Preview, write, or check commit-SHA pins against their commented upstream tag
unpipe pin --dry-run .
unpipe pin --write --lockfile .unpipe.lock .
unpipe pin --check-updates .

# Start stdio JSON-RPC 2.0 MCP server for AI coding agents
unpipe mcp --dir .

# Verify all workflow actions offline against .unpipe.lock
unpipe verify --lockfile .unpipe.lock .

# Suggest minimal least-privilege permissions: blocks
unpipe perms .

# Offline self-verification suite
unpipe test
```

## GitHub Action & pre-commit

```yaml
- uses: Uhudsavasindankacanokcu2/unpipe@v1.0.0
  with:
    path: .
    fail-on: high
    sarif-out: unpipe.sarif
```

```yaml
repos:
  - repo: https://github.com/Uhudsavasindankacanokcu2/unpipe
    rev: v1.0.0
    hooks:
      - id: unpipe-audit
```

## Scope & non-goals

Tools like `actionlint` check full GitHub Actions schema/expression syntax and `zizmor` provides deeper symbolic graph analysis with Rust dependencies. `unpipe` focuses on being a single stdlib-only binary that combines the highest-signal CI exploit rules with surgical comment-preserving SHA pinning (`unpipe pin`) and offline `.unpipe.lock` verification.

## License

[MIT](LICENSE) · More zero-dependency CLI tools in [homebrew-tap](https://github.com/Uhudsavasindankacanokcu2/homebrew-tap).
