package gitlab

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
	untrustedGitLabVars = []string{
		"CI_MERGE_REQUEST_TITLE",
		"CI_MERGE_REQUEST_DESCRIPTION",
		"CI_MERGE_REQUEST_SOURCE_BRANCH_NAME",
		"CI_COMMIT_MESSAGE",
		"CI_COMMIT_TITLE",
		"CI_COMMIT_BRANCH",
		"CI_COMMIT_REF_NAME",
		"CI_EXTERNAL_PULL_REQUEST_SOURCE_BRANCH_NAME",
	}
	curlPipeShRe = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]*https?://[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b`)
	secretArtRe  = regexp.MustCompile(`(?i)(?:\.env\b|\.pem\b|\.key\b|id_rsa|credentials\.json|secrets?\.(?:json|ya?ml))`)
)

// AuditGitLabCI scans a .gitlab-ci.yml file for script injection, unpinned images,
// remote pipe-to-shell downloads, and sensitive artifact exposure.
func AuditGitLabCI(relPath, content string) ([]Finding, int) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	var findings []Finding
	jobs := 0

	curJob := ""
	inScript := false
	scriptIndent := 0
	inArtifacts := false
	artIndent := 0

	for i, raw := range lines {
		ln := i + 1
		trim := strings.TrimSpace(raw)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		indent := leadingSpaces(raw)

		if indent == 0 {
			inScript = false
			inArtifacts = false
			if strings.HasSuffix(trim, ":") && !strings.HasPrefix(trim, ".") {
				key := strings.TrimSuffix(trim, ":")
				switch key {
				case "stages", "variables", "default", "include", "workflow", "image", "services", "cache", "before_script", "after_script":
					curJob = ""
					if key == "before_script" || key == "after_script" {
						inScript = true
						scriptIndent = 0
					}
				default:
					curJob = key
					jobs++
				}
			} else if strings.HasPrefix(trim, "image:") {
				checkImageLine(relPath, curJob, ln, strings.TrimSpace(strings.TrimPrefix(trim, "image:")), &findings)
			}
			continue
		}

		if inScript && indent <= scriptIndent && !strings.HasPrefix(trim, "-") {
			inScript = false
		}
		if inArtifacts && indent <= artIndent && !strings.HasPrefix(trim, "-") {
			inArtifacts = false
		}

		if strings.HasPrefix(trim, "image:") {
			val := strings.TrimSpace(strings.TrimPrefix(trim, "image:"))
			checkImageLine(relPath, curJob, ln, val, &findings)
			continue
		}
		if strings.HasPrefix(trim, "name:") && curJob != "" && !inScript && !inArtifacts {
			// Handles `image:\n  name: repo:tag`
			val := strings.TrimSpace(strings.TrimPrefix(trim, "name:"))
			if strings.Contains(val, ":") && !strings.Contains(val, " ") {
				checkImageLine(relPath, curJob, ln, val, &findings)
			}
		}
		if trim == "script:" || trim == "before_script:" || trim == "after_script:" {
			inScript = true
			scriptIndent = indent
			inArtifacts = false
			continue
		}
		if trim == "artifacts:" {
			inArtifacts = true
			artIndent = indent
			inScript = false
			continue
		}

		if inScript {
			cmd := strings.TrimSpace(strings.TrimPrefix(trim, "-"))
			if v := findUntrustedVar(cmd); v != "" && !strings.Contains(raw, "unpipe:ignore") {
				findings = append(findings, Finding{
					RuleID:      "unpipe/gitlab-script-injection",
					Severity:    "critical",
					File:        relPath,
					Line:        ln,
					Job:         curJob,
					Title:       "Untrusted GitLab CI variable $" + v + " interpolated directly in shell script",
					Evidence:    truncate(cmd, 120),
					Remediation: "Quote and sanitize untrusted MR/commit metadata or pass via argv to a non-shell script.",
				})
			}
			if curlPipeShRe.MatchString(cmd) && !strings.Contains(raw, "unpipe:ignore") {
				findings = append(findings, Finding{
					RuleID:      "unpipe/gitlab-curl-pipe-shell",
					Severity:    "high",
					File:        relPath,
					Line:        ln,
					Job:         curJob,
					Title:       "GitLab CI job pipes remote HTTP download directly into shell",
					Evidence:    truncate(cmd, 120),
					Remediation: "Download to a file, verify its SHA-256 checksum, and execute explicitly.",
				})
			}
		}

		if inArtifacts {
			if (secretArtRe.MatchString(trim) || strings.HasPrefix(trim, "dotenv:")) && !strings.Contains(raw, "unpipe:ignore") {
				findings = append(findings, Finding{
					RuleID:      "unpipe/gitlab-unprotected-secret-artifact",
					Severity:    "high",
					File:        relPath,
					Line:        ln,
					Job:         curJob,
					Title:       "GitLab CI artifacts expose sensitive dotenv or credential material",
					Evidence:    truncate(trim, 120),
					Remediation: "Remove credentials/dotenv files from public job artifacts or restrict access with expire_in and access: none.",
				})
			}
		}
	}
	return findings, jobs
}

func checkImageLine(relPath, job string, ln int, val string, findings *[]Finding) {
	img := strings.Trim(val, `"'`)
	if img == "" || strings.HasPrefix(img, "$") || strings.Contains(img, "@sha256:") {
		return
	}
	if strings.HasSuffix(img, ":latest") || !strings.Contains(img, ":") {
		*findings = append(*findings, Finding{
			RuleID:      "unpipe/gitlab-unpinned-image",
			Severity:    "medium",
			File:        relPath,
			Line:        ln,
			Job:         job,
			Title:       "GitLab CI container image '" + img + "' is not pinned to an immutable @sha256 digest",
			Evidence:    img,
			Remediation: "Pin container images by digest (e.g. image@sha256:...).",
		})
	}
}

func findUntrustedVar(cmd string) string {
	for _, v := range untrustedGitLabVars {
		if strings.Contains(cmd, "$"+v) || strings.Contains(cmd, "${"+v+"}") {
			return v
		}
	}
	return ""
}

func leadingSpaces(s string) int {
	n := 0
	for _, r := range s {
		if r == ' ' {
			n++
		} else if r == '\t' {
			n += 2
		} else {
			break
		}
	}
	return n
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	return s[:max-3] + "..."
}
