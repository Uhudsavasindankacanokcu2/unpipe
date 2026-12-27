package azure

import "testing"

func TestAuditAzurePipelinesRules(t *testing.T) {
	yml := `pr:
  - "*"

resources:
  repositories:
    - repository: templates
      type: github
      name: org/templates
      ref: refs/heads/main

jobs:
  - job: Build
    steps:
      - task: ExternalVendor.DeployTask@2
      - bash: |
          echo "Building $(Build.SourceBranchName)"
        env:
          DEPLOY_TOKEN: $(PROD_SECRET_TOKEN)
`
	findings, jobs := AuditAzurePipelines("azure-pipelines.yml", yml)
	if jobs != 1 {
		t.Fatalf("expected 1 job, got %d", jobs)
	}
	seen := make(map[string]bool)
	for _, f := range findings {
		seen[f.RuleID] = true
	}
	for _, want := range []string{"AZP-SCRIPT-INJECTION", "AZP-UNPINNED-TASK", "AZP-PR-SECRETS"} {
		if !seen[want] {
			t.Fatalf("expected %s in findings, got %+v", want, findings)
		}
	}
}
