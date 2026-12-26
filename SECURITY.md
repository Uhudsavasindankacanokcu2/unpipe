# Security Policy

## Reporting a vulnerability

If you find a missed GitHub Actions exploit chain, YAML parser bypass, SHA-pinning tag-peeling bug, or crash in `unpipe`, submit a private report via GitHub Security Advisories:

<https://github.com/Uhudsavasindankacanokcu2/unpipe/security/advisories/new>

Include your `unpipe version`, a minimal workflow YAML reproduction, and expected vs actual behavior.

## Guarantees

I aim to acknowledge reports within 72 hours. `unpipe audit`, `unpipe perms`, `unpipe lock`, and `unpipe verify` run 100% offline. Only `unpipe pin` contacts the GitHub REST API to peel mutable refs to commit SHAs.
