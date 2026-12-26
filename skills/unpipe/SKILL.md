---
name: unpipe
description: >
  Audit GitHub Actions workflows and .gitlab-ci.yml pipelines for exploit chains
  and supply-chain risks, generate minimal permissions blocks, pin action commit
  SHAs, and check pinned SHAs for upstream updates.
---

# unpipe

Harden CI/CD pipelines before merging workflow edits.

## Usage

```sh
# Audit GitHub Actions and .gitlab-ci.yml
unpipe audit --fail-on medium .

# Pin mutable tags to 40-char commit SHAs preserving comments
unpipe pin --include-official --write .

# Check existing SHA pins against their commented upstream tag
unpipe pin --check-updates .

# Generate least-privilege permissions blocks
unpipe perms .
```
