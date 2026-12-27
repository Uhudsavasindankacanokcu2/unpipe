package audit

import (
	"strings"
	"testing"

	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/wf"
)

func TestAuditRulesAndHardenedWorkflow(t *testing.T) {
	vuln := `name: Unsafe
on:
  workflow_run:
    workflows: ["CI"]
    types: [completed]
jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/download-artifact@v4
      - uses: actions/github-script@v7
        with:
          script: |
            const msg = "${{ github.event.issue.title }}";
            console.log(msg);
      - uses: docker://alpine:latest
      - run: echo "hi"
  reuse:
    uses: other-org/shared/.github/workflows/deploy.yml@v1
    secrets: inherit
`
	parsed := wf.Parse(".github/workflows/unsafe.yml", vuln)
	findings, _ := AuditWorkflow(parsed, Options{})
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{
		"unpipe/untrusted-artifact-download",
		"unpipe/expression-injection",
		"unpipe/unpinned-container-image",
		"unpipe/secret-inherit-external",
		"unpipe/excessive-permissions",
		"unpipe/missing-timeout",
	} {
		if !seen[want] {
			t.Errorf("missing expected rule %s (got %+v)", want, findings)
		}
	}

	// Hardened workflow produces zero findings.
	const sha = "0123456789abcdef0123456789abcdef01234567"
	hardened := `name: CI
on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@` + sha + ` # v7
      - run: go test -race ./...
`
	hf, _ := AuditWorkflow(wf.Parse(".github/workflows/ci.yml", hardened), Options{})
	if len(hf) != 0 {
		t.Fatalf("expected 0 findings on hardened workflow, got %+v", hf)
	}
}

func FuzzParseWorkflow(f *testing.F) {
	f.Add("name: CI\non: [push]\npermissions:\n  contents: read\njobs:\n  t:\n    runs-on: ubuntu-latest\n    steps:\n      - uses: actions/checkout@v7\n")
	f.Fuzz(func(t *testing.T, data string) {
		w := wf.Parse("fuzz.yml", data)
		_, _ = AuditWorkflow(w, Options{})
		_, _ = auditAzurePipeline("azure-pipelines.yml", data)
	})
}

func BenchmarkAuditWorkflow(b *testing.B) {
	sample := "name: CI\non:\n  push:\npermissions:\n  contents: read\njobs:\n  test:\n    runs-on: ubuntu-latest\n    timeout-minutes: 10\n    steps:\n" +
		strings.Repeat("      - uses: actions/checkout@v7\n      - run: go test ./...\n", 15)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		w := wf.Parse(".github/workflows/ci.yml", sample)
		_, _ = AuditWorkflow(w, Options{})
	}
}
