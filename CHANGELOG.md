# Changelog

## 1.2.0 - 2026-12-27

- Added zero-dependency Azure Pipelines (`azure-pipelines.yml`, `azure-pipelines.yaml`, `.azure-pipelines/*.yml`) security auditing (`internal/azure`): detects untrusted macro script injection (`AZP-SCRIPT-INJECTION`), unpinned third-party tasks/repository refs (`AZP-UNPINNED-TASK`), and unfiltered PR secret exposure (`AZP-PR-SECRETS`) (`Closes #3`).
- Added `unpipe pin --upgrade [--write]` (`pin.UpgradeOutdatedPins`) to rewrite outdated 40-char commit SHA pins in place to the latest resolved commit for their `# <tag>` comment (`Closes #4`).

## 1.1.0 - 2026-12-26

- Added GitLab CI (`.gitlab-ci.yml`) exploit-chain auditing (`unpipe/gitlab-script-injection`, `unpipe/gitlab-curl-pipe-shell`, `unpipe/gitlab-unpinned-image`, `unpipe/gitlab-unprotected-secret-artifact`).
- Added `unpipe pin --check-updates [--json]` to compare 40-char pinned action SHAs with `# <tag>` comments against current upstream tag SHAs.
- Added stdio JSON-RPC 2.0 MCP server (`unpipe mcp`), `--github` workflow annotations, `.github/FUNDING.yml`, and multi-agent plugin manifests (`plugin.json`, `.claude-plugin`, `.codex-plugin`, `gemini-extension.json`, `plugin.yaml`, `skills/unpipe/SKILL.md`).

## 1.0.0 - 2026-12-26

Initial release:
- Pure-Go line-accurate GitHub Actions workflow YAML parser (`internal/wf`) with zero external dependencies.
- 11 static CI/CD security rules catching `pull_request_target`/`workflow_run` pwn-requests, `${{ github.event.* }}` expression injection, self-hosted runners on public PRs, mutable action tags/branches, `permissions: write-all` / missing `permissions:`, `$GITHUB_ENV`/`$GITHUB_PATH` injection, untrusted `workflow_run` artifact downloads, `curl | sh`, unpinned container images, `secrets: inherit` on external reusable workflows, and missing `timeout-minutes:`.
- `unpipe pin [--write|--dry-run]` peeling annotated git tag objects cleanly to 40-character commit SHAs and rewriting `uses:` lines surgically while preserving YAML formatting and `# vX` comments.
- Offline `.unpipe.lock` generation and verification (`unpipe lock` / `unpipe verify`), least-privilege `permissions:` suggestion (`unpipe perms`), SARIF 2.1.0 / JSON / Markdown output, GitHub Action, pre-commit hook, Dockerfile, and Homebrew formula.
