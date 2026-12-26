package perms

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/wf"
)

// InferJobPermissions determines the minimal GITHUB_TOKEN scopes needed by job
// based on its `uses:` actions and `run:` commands.
func InferJobPermissions(job wf.Job) map[string]string {
	scopes := map[string]string{
		"contents": "read",
	}
	for _, st := range job.Steps {
		u := strings.ToLower(st.Uses)
		r := strings.ToLower(st.Run)
		switch {
		case strings.Contains(u, "action-gh-release") || strings.Contains(u, "actions/create-release") || strings.Contains(r, "gh release create") || strings.Contains(r, "gh release upload"):
			scopes["contents"] = "write"
		case strings.Contains(u, "codeql-action/upload-sarif") || strings.Contains(u, "upload-sarif"):
			scopes["security-events"] = "write"
		case strings.Contains(u, "attest-build-provenance") || strings.Contains(u, "attest-sbom"):
			scopes["id-token"] = "write"
			scopes["attestations"] = "write"
		case strings.Contains(u, "deploy-pages"):
			scopes["pages"] = "write"
			scopes["id-token"] = "write"
		case strings.Contains(u, "docker/login-action") && strings.Contains(st.With["registry"], "ghcr.io"):
			scopes["packages"] = "write"
		case strings.Contains(r, "gh pr comment") || strings.Contains(r, "gh pr edit"):
			scopes["pull-requests"] = "write"
		case strings.Contains(r, "gh issue comment") || strings.Contains(r, "gh issue create"):
			scopes["issues"] = "write"
		}
	}
	return scopes
}

// RenderSuggestedPermissions formats least-privilege YAML permission snippets
// for every job in w.
func RenderSuggestedPermissions(w wf.Workflow) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Suggested least-privilege permissions for %s\n", w.Path)
	b.WriteString("permissions:\n  contents: read\n")
	for _, job := range w.Jobs {
		scopes := InferJobPermissions(job)
		if len(scopes) == 1 && scopes["contents"] == "read" {
			continue
		}
		fmt.Fprintf(&b, "\n# jobs.%s:\n", job.ID)
		b.WriteString("    permissions:\n")
		keys := make([]string, 0, len(scopes))
		for k := range scopes {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&b, "      %s: %s\n", k, scopes[k])
		}
	}
	return b.String()
}
