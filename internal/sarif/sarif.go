package sarif

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/audit"
)

// RenderSARIF renders rep as a SARIF 2.1.0 JSON report.
func RenderSARIF(rep audit.Report, version string) (string, error) {
	if version == "" {
		version = "dev"
	}
	results := make([]map[string]any, 0, len(rep.Findings))
	for _, f := range rep.Findings {
		level := "note"
		switch strings.ToLower(f.Severity) {
		case "critical", "high":
			level = "error"
		case "medium":
			level = "warning"
		}
		line := f.Line
		if line < 1 {
			line = 1
		}
		results = append(results, map[string]any{
			"ruleId": f.RuleID,
			"level":  level,
			"message": map[string]any{
				"text": fmt.Sprintf("[%s] %s (%s)", strings.ToUpper(f.Severity), f.Title, f.Evidence),
			},
			"locations": []map[string]any{
				{
					"physicalLocation": map[string]any{
						"artifactLocation": map[string]any{"uri": f.File},
						"region":           map[string]any{"startLine": line},
					},
				},
			},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []map[string]any{
			{
				"tool": map[string]any{
					"driver": map[string]any{
						"name":           "unpipe",
						"version":        version,
						"informationUri": "https://github.com/Uhudsavasindankacanokcu2/unpipe",
					},
				},
				"results": results,
			},
		},
	}
	buf, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", err
	}
	return string(buf) + "\n", nil
}

// RenderMarkdown formats rep as a Markdown summary table.
func RenderMarkdown(rep audit.Report) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# unpipe workflow audit\n\n")
	fmt.Fprintf(&b, "- Target: `%s`\n- Workflows: %d (%d jobs, %d actions checked)\n",
		rep.Target, rep.WorkflowsScanned, rep.JobsScanned, rep.ActionsChecked)
	fmt.Fprintf(&b, "- Findings: %d critical, %d high, %d medium, %d low\n\n",
		rep.Summary["critical"], rep.Summary["high"], rep.Summary["medium"], rep.Summary["low"])
	if len(rep.Findings) == 0 {
		b.WriteString("No findings detected.\n")
		return b.String()
	}
	b.WriteString("| Severity | Rule | Location | Title |\n")
	b.WriteString("| --- | --- | --- | --- |\n")
	for _, f := range rep.Findings {
		fmt.Fprintf(&b, "| %s | `%s` | `%s:%d` | %s |\n", strings.ToUpper(f.Severity), f.RuleID, f.File, f.Line, f.Title)
	}
	return b.String()
}
