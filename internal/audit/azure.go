package audit

import (
	"regexp"
	"strings"
)

const azureScriptRule = "unpipe/azure-script-injection"

// Azure expands macro references before passing the resulting script to the
// shell. Template variable references with dotted names use index notation.
var azureBranchInterpolation = regexp.MustCompile(`(?i)\$\((?:Build\.SourceBranch|System\.PullRequest\.SourceBranch)\)|\$\{\{\s*variables\s*\[\s*'(?:Build\.SourceBranch|System\.PullRequest\.SourceBranch)'\s*\]\s*\}\}`)

func isAzurePipeline(name string) bool {
	return name == "azure-pipelines.yml" || name == "azure-pipelines.yaml"
}

// auditAzurePipeline recognizes Azure's script/bash/pwsh/powershell step
// shorthand, including block scalars. It does not try to expand YAML templates
// or arbitrary task inputs, keeping this an offline, dependency-free rule.
func auditAzurePipeline(path, content string) ([]Finding, int) {
	var findings []Finding
	job, jobIndent, stepsIndent, blockIndent := "", -1, -1, -1
	jobs := 0
	implicitJob := false

	add := func(line int, raw, script string) {
		if hasIgnore(raw, azureScriptRule) {
			return
		}
		match := azureBranchInterpolation.FindString(script)
		if match == "" {
			return
		}
		findings = append(findings, Finding{
			RuleID: azureScriptRule, Severity: "critical", File: path, Line: line, Job: job,
			Title:       "Untrusted Azure Pipelines branch metadata is interpolated into script source",
			Evidence:    match,
			Remediation: "Pass branch metadata via step env: and use a quoted environment variable in the script, rather than expanding a pipeline variable into the script text.",
		})
	}

	for i, raw := range strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n") {
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		indent := len(raw) - len(strings.TrimLeft(raw, " "))
		if blockIndent >= 0 {
			if indent > blockIndent {
				add(i+1, raw, trimmed)
				continue
			}
			blockIndent = -1
		}

		if jobIndent >= 0 && indent <= jobIndent {
			job, jobIndent = "", -1
		}
		if stepsIndent >= 0 && (indent < stepsIndent || (indent == stepsIndent && !strings.HasPrefix(trimmed, "- "))) {
			stepsIndent = -1
		}
		key, value, hasColon := strings.Cut(trimmed, ":")
		if !hasColon {
			continue
		}
		value = azureScalar(value)
		if key == "- job" || key == "- deployment" {
			job, jobIndent = strings.Trim(value, "\"'"), indent
			jobs++
			continue
		}
		if key == "steps" && value == "" {
			if job == "" {
				implicitJob = true
			}
			stepsIndent = indent
			continue
		}
		if stepsIndent < 0 {
			continue
		}
		switch key {
		case "- script", "- bash", "- pwsh", "- powershell":
			// A sequence item's mapping key starts two columns after the
			// dash. Sibling keys such as env: / displayName: are not script.
			if strings.HasPrefix(value, "|") || strings.HasPrefix(value, ">") {
				blockIndent = indent + 2
				continue
			}
			add(i+1, raw, value)
		}
	}
	if implicitJob {
		jobs++
	}
	return findings, jobs
}

// azureScalar discards YAML comments outside an inline scalar's outer quotes.
// Literal/folded block bodies are handled separately.
func azureScalar(value string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	var quote byte
	if value[0] == '\'' || value[0] == '"' {
		quote = value[0]
	}
	for i := 0; i < len(value); i++ {
		c := value[i]
		if quote != 0 {
			if i == 0 {
				continue
			}
			if quote == '"' && c == '\\' {
				i++
				continue
			}
			if c == quote {
				if quote == '\'' && i+1 < len(value) && value[i+1] == '\'' {
					i++
					continue
				}
				quote = 0
			}
			continue
		}
		if c == '#' && (i == 0 || value[i-1] == ' ' || value[i-1] == '\t') {
			return strings.TrimSpace(value[:i])
		}
	}
	return value
}
