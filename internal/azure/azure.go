package azure

import (
	"regexp"
	"strings"
)

// Finding mirrors audit.Finding fields without introducing an import cycle.
type Finding struct {
	RuleID      string
	Severity    string
	File        string
	Line        int
	Job         string
	Title       string
	Evidence    string
	Remediation string
}

var (
	untrustedAzpMacros = []string{
		"$(Build.SourceBranchName)",
		"$(Build.SourceBranch)",
		"$(Build.SourceVersionMessage)",
		"$(System.PullRequest.SourceBranch)",
		"$(System.PullRequest.SourceRepositoryURI)",
		"$(Build.QueuedBy)",
		"$(Build.RequestedFor)",
	}
	taskMajorOnlyRe = regexp.MustCompile(`(?i)^\s*(?:-\s+)?task:\s*([A-Za-z0-9_.-]+)@(\d+)\s*(?:#.*)?$`)
	secretVarRe     = regexp.MustCompile(`(?i)(?:secret|token|api[_-]?key|password|passwd|credential)`)
	sha40Re         = regexp.MustCompile(`^[0-9a-f]{40}$`)
)

// IsAzurePipelineFile reports whether a filename matches Azure Pipelines conventions.
func IsAzurePipelineFile(relPath string) bool {
	norm := strings.ToLower(strings.ReplaceAll(relPath, "\\", "/"))
	base := norm
	if idx := strings.LastIndexByte(norm, '/'); idx >= 0 {
		base = norm[idx+1:]
	}
	return base == "azure-pipelines.yml" ||
		base == "azure-pipelines.yaml" ||
		strings.Contains(norm, ".azure-pipelines/")
}

// AuditAzurePipelines scans an azure-pipelines.yml file for untrusted macro script injection,
// unpinned third-party tasks or external repository refs, and unfiltered PR secret exposure.
func AuditAzurePipelines(relPath, content string) ([]Finding, int) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var findings []Finding
	jobs := 0

	hasPRTrigger := false
	prHasBranchFilter := false
	inPRBlock := false
	prIndent := 0

	inScriptBlock := false
	scriptIndent := 0
	inResourcesRepo := false
	repoIndent := 0
	curJob := ""

	// Pass 1: detect whether pr: trigger has a branch filter
	for _, raw := range lines {
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := leadingSpaces(raw)
		if indent == 0 {
			inPRBlock = false
			if strings.HasPrefix(trim, "pr:") {
				val := strings.TrimSpace(strings.TrimPrefix(trim, "pr:"))
				if !strings.EqualFold(val, "none") {
					hasPRTrigger = true
					inPRBlock = true
					prIndent = indent
					if strings.HasPrefix(val, "[") && val != "[*]" && val != "['*']" && val != `["*"]` {
						prHasBranchFilter = true
					}
				}
			}
			continue
		}
		if inPRBlock && indent > prIndent {
			if strings.HasPrefix(trim, "branches:") || strings.HasPrefix(trim, "include:") {
				prHasBranchFilter = true
			}
		} else if inPRBlock && indent <= prIndent {
			inPRBlock = false
		}
	}

	// Pass 2: line-by-line rule inspection
	for i, raw := range lines {
		ln := i + 1
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := leadingSpaces(raw)

		if strings.HasPrefix(trim, "- job:") || strings.HasPrefix(trim, "job:") {
			jobs++
			curJob = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(trim, "- "), "job:"))
		}

		// Track resources.repositories block
		if trim == "repositories:" {
			inResourcesRepo = true
			repoIndent = indent
		} else if inResourcesRepo && indent <= repoIndent && !strings.HasPrefix(trim, "-") {
			inResourcesRepo = false
		}

		// Close multiline script block if indentation returned
		if inScriptBlock && indent <= scriptIndent {
			inScriptBlock = false
		}

		// Check inline or block script steps: script:, bash:, pwsh:, powershell:
		isScriptKey := false
		inlineScript := ""
		for _, kw := range []string{"script:", "bash:", "pwsh:", "powershell:"} {
			clean := strings.TrimPrefix(trim, "- ")
			if strings.HasPrefix(clean, kw) {
				isScriptKey = true
				rest := strings.TrimSpace(strings.TrimPrefix(clean, kw))
				if rest == "|" || rest == ">" || rest == "|-" || rest == ">-" {
					inScriptBlock = true
					scriptIndent = indent
				} else {
					inlineScript = rest
				}
				break
			}
		}

		if isScriptKey && inlineScript != "" {
			if macro := findUntrustedMacro(inlineScript); macro != "" {
				findings = append(findings, Finding{
					RuleID:      "AZP-SCRIPT-INJECTION",
					Severity:    "critical",
					File:        relPath,
					Line:        ln,
					Job:         curJob,
					Title:       "Untrusted Azure Pipelines macro interpolated directly in inline script",
					Evidence:    macro,
					Remediation: "Pass the variable through step env: and quote the environment variable in shell instead of interpolating " + macro + ".",
				})
			}
		} else if inScriptBlock && !isScriptKey {
			if macro := findUntrustedMacro(trim); macro != "" {
				findings = append(findings, Finding{
					RuleID:      "AZP-SCRIPT-INJECTION",
					Severity:    "critical",
					File:        relPath,
					Line:        ln,
					Job:         curJob,
					Title:       "Untrusted Azure Pipelines macro interpolated directly in script block",
					Evidence:    macro,
					Remediation: "Map " + macro + " via env: and reference the quoted environment variable inside the script.",
				})
			}
		}

		// Unpinned third-party Azure task (Publisher.Task@Major instead of Major.Minor.Patch)
		if m := taskMajorOnlyRe.FindStringSubmatch(raw); len(m) == 3 {
			taskName := m[1]
			if strings.Contains(taskName, ".") {
				findings = append(findings, Finding{
					RuleID:      "AZP-UNPINNED-TASK",
					Severity:    "medium",
					File:        relPath,
					Line:        ln,
					Job:         curJob,
					Title:       "Third-party Azure Pipelines task pinned only to major version",
					Evidence:    taskName + "@" + m[2],
					Remediation: "Pin third-party tasks to an immutable full version (Major.Minor.Patch).",
				})
			}
		}

		// Unpinned external resources.repositories ref
		if inResourcesRepo && strings.HasPrefix(trim, "ref:") {
			refVal := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trim, "ref:")), `"'`)
			lowRef := strings.ToLower(refVal)
			if refVal != "" && !strings.HasPrefix(lowRef, "refs/tags/") && !sha40Re.MatchString(lowRef) {
				findings = append(findings, Finding{
					RuleID:      "AZP-UNPINNED-TASK",
					Severity:    "medium",
					File:        relPath,
					Line:        ln,
					Job:         curJob,
					Title:       "External Azure Pipelines repository resource pinned to mutable branch ref",
					Evidence:    "ref: " + refVal,
					Remediation: "Pin resources.repositories ref to an immutable tag (refs/tags/...) or 40-char commit SHA.",
				})
			}
		}

		// PR trigger exposing secret variables without branch protection filter
		if hasPRTrigger && !prHasBranchFilter && strings.Contains(trim, "$(") && secretVarRe.MatchString(trim) && !strings.HasPrefix(trim, "#") {
			findings = append(findings, Finding{
				RuleID:      "AZP-PR-SECRETS",
				Severity:    "high",
				File:        relPath,
				Line:        ln,
				Job:         curJob,
				Title:       "Unfiltered pull-request trigger references secret variable",
				Evidence:    trim,
				Remediation: "Restrict pr: triggers with explicit branches.include filters or isolate secret deployment steps to protected main-branch stages.",
			})
		}
	}

	if jobs == 0 {
		jobs = 1
	}
	return findings, jobs
}

func findUntrustedMacro(line string) string {
	low := strings.ToLower(line)
	for _, m := range untrustedAzpMacros {
		if strings.Contains(low, strings.ToLower(m)) {
			return m
		}
	}
	return ""
}

func leadingSpaces(s string) int {
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			n++
		} else if s[i] == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}
