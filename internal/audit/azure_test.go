package audit

import (
	"os"
	"path/filepath"
	"testing"
)

func TestAuditPathAzureScriptInjection(t *testing.T) {
	dir := t.TempDir()
	yml := `trigger: none
variables:
  branch: $(Build.SourceBranch)
jobs:
  - job: test
    steps:
      - script: echo "$(Build.SourceBranch)"
        displayName: "Build $(Build.SourceBranch)"
      - bash: |
          echo "hello"
          echo "$(System.PullRequest.SourceBranch)"
        env:
          BRANCH: $(Build.SourceBranch)
      - pwsh: Write-Output "$(build.sourcebranch)"
      - powershell: >
          Write-Output "${{ variables['Build.SourceBranch'] }}"
      - script: echo "$(Build.SourceBranchName)"
      - bash: echo "$BUILD_SOURCEBRANCH"
      - script: echo done # $(Build.SourceBranch)
`
	if err := os.WriteFile(filepath.Join(dir, "azure-pipelines.yml"), []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	// Discovery must include Azure even when a conventional GitHub workflow exists.
	wf := filepath.Join(dir, ".github", "workflows")
	if err := os.MkdirAll(wf, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(wf, "ci.yml"), []byte("name: CI\non: push\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := AuditPath(dir, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.WorkflowsScanned != 2 || rep.JobsScanned != 1 {
		t.Fatalf("scanned %d workflows, %d jobs; want 2 workflows, 1 job", rep.WorkflowsScanned, rep.JobsScanned)
	}
	want := map[int]bool{7: true, 11: true, 14: true, 16: true}
	for _, f := range rep.Findings {
		if f.RuleID != "unpipe/azure-script-injection" {
			continue
		}
		if f.File != "azure-pipelines.yml" || f.Job != "test" || !want[f.Line] {
			t.Fatalf("unexpected Azure finding: %+v", f)
		}
		delete(want, f.Line)
	}
	if len(want) != 0 {
		t.Fatalf("missing findings at lines %v; got %+v", want, rep.Findings)
	}
}

func TestAuditAzureImplicitJobAndRuleSuppression(t *testing.T) {
	dir := t.TempDir()
	yml := `steps:
- script: echo $(Build.SourceBranch) # unpipe:ignore unpipe/azure-script-injection
- script: echo $(Build.SourceBranch) # unpipe:ignore another-rule
- bash: |-
    echo "$BUILD_SOURCEBRANCH"
    echo "$(System.PullRequest.SourceBranch)"
  env:
    BRANCH: $(Build.SourceBranch)
  displayName: "Branch $(Build.SourceBranch)"
- script: 'echo "# $(Build.SourceBranch)"'
- script: echo "ordinary"
  condition: eq(variables['Build.SourceBranch'], 'refs/heads/main')
`
	p := filepath.Join(dir, "azure-pipelines.yaml")
	if err := os.WriteFile(p, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	rep, err := AuditPath(p, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if rep.WorkflowsScanned != 1 || rep.JobsScanned != 1 {
		t.Fatalf("unexpected implicit job counts: %+v", rep)
	}
	want := map[int]bool{3: true, 6: true, 10: true}
	if len(rep.Findings) != len(want) || !rep.ExceedsThreshold("high") {
		t.Fatalf("unexpected Azure findings: %+v", rep.Findings)
	}
	for _, f := range rep.Findings {
		if f.RuleID != azureScriptRule || f.File != "azure-pipelines.yaml" || f.Job != "" || !want[f.Line] {
			t.Fatalf("unexpected Azure finding: %+v", f)
		}
		delete(want, f.Line)
	}
	if len(want) > 0 {
		t.Fatalf("missing Azure findings at %v", want)
	}
}
