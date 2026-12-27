package audit

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/azure"
	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/gitlab"
	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/wf"
)

// Finding describes one CI/CD supply-chain or exploit-chain issue.
type Finding struct {
	RuleID      string `json:"rule_id"`
	Severity    string `json:"severity"` // critical, high, medium, low
	File        string `json:"file"`
	Line        int    `json:"line"`
	Job         string `json:"job,omitempty"`
	Title       string `json:"title"`
	Evidence    string `json:"evidence,omitempty"`
	Remediation string `json:"remediation,omitempty"`
}

// Report summarizes all audited workflow files and findings.
type Report struct {
	Target           string         `json:"target"`
	WorkflowsScanned int            `json:"workflows_scanned"`
	JobsScanned      int            `json:"jobs_scanned"`
	ActionsChecked   int            `json:"actions_checked"`
	Summary          map[string]int `json:"summary"`
	Findings         []Finding      `json:"findings"`
}

// Options configures audit thresholds and rule behavior.
type Options struct {
	AllowOfficialTags bool
}

var (
	sha40Re = regexp.MustCompile(`^[0-9a-f]{40}$`)
	exprRe  = regexp.MustCompile(`\$\{\{\s*([^}]+?)\s*\}\}`)

	untrustedExprPatterns = []string{
		"github.event.issue.title",
		"github.event.issue.body",
		"github.event.pull_request.title",
		"github.event.pull_request.body",
		"github.event.pull_request.head.ref",
		"github.event.pull_request.head.label",
		"github.event.pull_request.head.repo.default_branch",
		"github.head_ref",
		"github.event.comment.body",
		"github.event.review.body",
		"github.event.review_comment.body",
		"github.event.discussion.title",
		"github.event.discussion.body",
		"github.event.pages",
		"github.event.commits",
		"github.event.head_commit.message",
		"github.event.head_commit.author",
	}

	untrustedRefRe = regexp.MustCompile(`(?i)(?:github\.event\.pull_request\.head|github\.event\.workflow_run\.head_sha|github\.head_ref|refs/pull/)`)
	ghEnvInjectRe  = regexp.MustCompile(`(?i)>>\s*["']?\$\{?(?:GITHUB_ENV|GITHUB_PATH)\}?["']?`)
	curlPipeShRe   = regexp.MustCompile(`(?i)\b(?:curl|wget)\b[^|\n]*https?://[^|\n]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b`)
)

// SeverityRank converts severity label to sortable rank.
func SeverityRank(sev string) int {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return 4
	case "high":
		return 3
	case "medium":
		return 2
	case "low":
		return 1
	default:
		return 0
	}
}

// ExceedsThreshold reports whether any finding meets or exceeds failOn.
func (r *Report) ExceedsThreshold(failOn string) bool {
	min := SeverityRank(failOn)
	if min == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= min {
			return true
		}
	}
	return false
}

// Finalize sorts findings deterministically and fills Summary counters.
func (r *Report) Finalize() {
	if r.Summary == nil {
		r.Summary = make(map[string]int)
	}
	for _, k := range []string{"critical", "high", "medium", "low"} {
		r.Summary[k] = 0
	}
	sort.Slice(r.Findings, func(i, j int) bool {
		ri, rj := SeverityRank(r.Findings[i].Severity), SeverityRank(r.Findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if r.Findings[i].File != r.Findings[j].File {
			return r.Findings[i].File < r.Findings[j].File
		}
		if r.Findings[i].Line != r.Findings[j].Line {
			return r.Findings[i].Line < r.Findings[j].Line
		}
		return r.Findings[i].RuleID < r.Findings[j].RuleID
	})
	for _, f := range r.Findings {
		r.Summary[strings.ToLower(f.Severity)]++
	}
}

// DiscoverWorkflows finds GitHub Actions YAML files in a file path or repository root.
func DiscoverWorkflows(target string) ([]string, error) {
	info, err := os.Stat(target)
	if err != nil {
		return nil, err
	}
	if !info.IsDir() {
		return []string{target}, nil
	}
	wfDir := filepath.Join(target, ".github", "workflows")
	var out []string
	if st, err := os.Stat(wfDir); err == nil && st.IsDir() {
		err = filepath.WalkDir(wfDir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return nil
			}
			low := strings.ToLower(d.Name())
			if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	// Also discover root .gitlab-ci.yml and Azure Pipelines files if present.
	for _, ciName := range []string{".gitlab-ci.yml", ".gitlab-ci.yaml", "azure-pipelines.yml", "azure-pipelines.yaml"} {
		ciPath := filepath.Join(target, ciName)
		if st, err := os.Stat(ciPath); err == nil && !st.IsDir() {
			out = append(out, ciPath)
		}
	}
	azDir := filepath.Join(target, ".azure-pipelines")
	if st, err := os.Stat(azDir); err == nil && st.IsDir() {
		_ = filepath.WalkDir(azDir, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil || d.IsDir() {
				return nil
			}
			low := strings.ToLower(d.Name())
			if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
				out = append(out, p)
			}
			return nil
		})
	}
	if len(out) == 0 {
		err = filepath.WalkDir(target, func(p string, d fs.DirEntry, werr error) error {
			if werr != nil {
				return nil
			}
			if d.IsDir() {
				switch d.Name() {
				case ".git", "node_modules", "vendor", "target", "dist":
					return filepath.SkipDir
				}
				return nil
			}
			low := strings.ToLower(d.Name())
			if strings.HasSuffix(low, ".yml") || strings.HasSuffix(low, ".yaml") {
				out = append(out, p)
			}
			return nil
		})
		if err != nil {
			return nil, err
		}
	}
	sort.Strings(out)
	return out, nil
}

// AuditPath audits a single workflow YAML file or all GitHub/GitLab CI workflows in a repository.
func AuditPath(target string, opts Options) (Report, error) {
	files, err := DiscoverWorkflows(target)
	if err != nil {
		return Report{}, err
	}
	rep := Report{Target: target}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		rel := f
		if r, rerr := filepath.Rel(target, f); rerr == nil && !strings.HasPrefix(r, "..") {
			rel = filepath.ToSlash(r)
		}
		base := strings.ToLower(filepath.Base(f))
		if base == ".gitlab-ci.yml" || base == ".gitlab-ci.yaml" || strings.HasSuffix(base, ".gitlab-ci.yml") {
			gfs, jobs := gitlab.AuditGitLabCI(rel, string(raw))
			rep.WorkflowsScanned++
			rep.JobsScanned += jobs
			for _, gf := range gfs {
				rep.Findings = append(rep.Findings, Finding{
					RuleID:      gf.RuleID,
					Severity:    gf.Severity,
					File:        gf.File,
					Line:        gf.Line,
					Job:         gf.Job,
					Title:       gf.Title,
					Evidence:    gf.Evidence,
					Remediation: gf.Remediation,
				})
			}
			continue
		}
		if azure.IsAzurePipelineFile(rel) {
			afs, jobs := azure.AuditAzurePipelines(rel, string(raw))
			rep.WorkflowsScanned++
			rep.JobsScanned += jobs
			for _, af := range afs {
				rep.Findings = append(rep.Findings, Finding{
					RuleID:      af.RuleID,
					Severity:    af.Severity,
					File:        af.File,
					Line:        af.Line,
					Job:         af.Job,
					Title:       af.Title,
					Evidence:    af.Evidence,
					Remediation: af.Remediation,
				})
			}
			continue
		}
		parsed := wf.Parse(rel, string(raw))
		rep.WorkflowsScanned++
		rep.JobsScanned += len(parsed.Jobs)
		fs, acts := AuditWorkflow(parsed, opts)
		rep.ActionsChecked += acts
		rep.Findings = append(rep.Findings, fs...)
	}
	rep.Finalize()
	return rep, nil
}

// AuditWorkflow applies all 11 CI/CD security rules to a parsed workflow.
func AuditWorkflow(w wf.Workflow, opts Options) ([]Finding, int) {
	var findings []Finding
	actionsChecked := 0

	add := func(f Finding) {
		if f.Line > 0 && f.Line <= len(w.RawLines) && hasIgnore(w.RawLines[f.Line-1], f.RuleID) {
			return
		}
		findings = append(findings, f)
	}

	isPrivilegedPR := w.Triggers["pull_request_target"] || w.Triggers["workflow_run"]
	isPublicTrigger := w.Triggers["pull_request"] || w.Triggers["pull_request_target"] || w.Triggers["issues"] || w.Triggers["issue_comment"]

	// Workflow-level excessive permissions.
	if w.Permissions.WriteAll {
		add(Finding{
			RuleID:      "unpipe/excessive-permissions",
			Severity:    "high",
			File:        w.Path,
			Line:        findFirstLine(w.RawLines, "permissions:"),
			Title:       "Workflow grants write-all GITHUB_TOKEN permissions",
			Evidence:    "permissions: write-all",
			Remediation: "Replace write-all with minimal explicit scopes (run 'unpipe perms').",
		})
	} else if isPublicTrigger && w.Permissions.Scopes["contents"] == "write" && !w.Triggers["push"] {
		add(Finding{
			RuleID:      "unpipe/excessive-permissions",
			Severity:    "high",
			File:        w.Path,
			Line:        findFirstLine(w.RawLines, "contents:"),
			Title:       "Workflow grants contents: write on a pull_request / issue trigger",
			Evidence:    "contents: write",
			Remediation: "Restrict PR-triggered workflows to 'contents: read'.",
		})
	}

	anyJobMissingPerms := false
	for _, job := range w.Jobs {
		if !w.Permissions.HasExplicit && !job.Permissions.HasExplicit {
			anyJobMissingPerms = true
		}
		if job.Permissions.WriteAll {
			add(Finding{
				RuleID:      "unpipe/excessive-permissions",
				Severity:    "high",
				File:        w.Path,
				Line:        job.Line,
				Job:         job.ID,
				Title:       "Job grants write-all GITHUB_TOKEN permissions",
				Evidence:    "permissions: write-all",
				Remediation: "Declare minimal per-job permissions (run 'unpipe perms').",
			})
		}

		// Rule 3: self-hosted runner on public PR/issue trigger.
		if isPublicTrigger {
			for _, runner := range job.RunsOn {
				if strings.Contains(strings.ToLower(runner), "self-hosted") {
					add(Finding{
						RuleID:      "unpipe/self-hosted-public-trigger",
						Severity:    "critical",
						File:        w.Path,
						Line:        job.Line,
						Job:         job.ID,
						Title:       "Self-hosted runner exposed to public PR or issue trigger",
						Evidence:    "runs-on: " + runner,
						Remediation: "Use GitHub-hosted ephemeral runners for untrusted pull_request/issue events.",
					})
					break
				}
			}
		}

		// Rule 9: unpinned container image.
		if job.ContainerImage != "" && !strings.Contains(job.ContainerImage, "@sha256:") {
			add(Finding{
				RuleID:      "unpipe/unpinned-container-image",
				Severity:    "medium",
				File:        w.Path,
				Line:        job.ContainerLine,
				Job:         job.ID,
				Title:       "Job container image is not pinned to an @sha256 digest",
				Evidence:    job.ContainerImage,
				Remediation: "Pin container image to an immutable @sha256 digest.",
			})
		}

		// Rule 10: secrets: inherit passed to an external reusable workflow.
		if job.UsesReusable != "" && !strings.HasPrefix(job.UsesReusable, "./") {
			actionsChecked++
			if job.SecretsInherit {
				add(Finding{
					RuleID:      "unpipe/secret-inherit-external",
					Severity:    "medium",
					File:        w.Path,
					Line:        job.UsesLine,
					Job:         job.ID,
					Title:       "Reusable external workflow receives 'secrets: inherit'",
					Evidence:    job.UsesReusable,
					Remediation: "Pass only the exact required secrets explicitly instead of 'secrets: inherit'.",
				})
			}
			checkActionRef(w.Path, job.ID, job.UsesReusable, job.UsesLine, isPrivilegedPR, opts, add)
		}

		// Rule 11: missing timeout-minutes on standard jobs.
		if job.UsesReusable == "" && job.TimeoutMinutes <= 0 {
			add(Finding{
				RuleID:      "unpipe/missing-timeout",
				Severity:    "low",
				File:        w.Path,
				Line:        job.Line,
				Job:         job.ID,
				Title:       "Job omits timeout-minutes (defaults to 360 minutes)",
				Evidence:    "job " + job.ID,
				Remediation: "Set an explicit 'timeout-minutes:' (e.g. 10 or 15) on every job.",
			})
		}

		hasRunStep := false
		for _, st := range job.Steps {
			if st.Run != "" {
				hasRunStep = true
			}
		}

		for _, st := range job.Steps {
			// Rule 4 & 9: step uses: pinning and docker:// digest.
			if st.Uses != "" {
				if strings.HasPrefix(strings.ToLower(st.Uses), "docker://") {
					if !strings.Contains(st.Uses, "@sha256:") {
						add(Finding{
							RuleID:      "unpipe/unpinned-container-image",
							Severity:    "medium",
							File:        w.Path,
							Line:        st.UsesLine,
							Job:         job.ID,
							Title:       "Docker step image is not pinned to an @sha256 digest",
							Evidence:    st.Uses,
							Remediation: "Pin docker:// action references to an @sha256 digest.",
						})
					}
				} else if !strings.HasPrefix(st.Uses, "./") {
					actionsChecked++
					checkActionRef(w.Path, job.ID, st.Uses, st.UsesLine, isPrivilegedPR, opts, add)
				}

				// Rule 1: pull_request_target / workflow_run checking out untrusted PR head.
				if isPrivilegedPR && strings.HasPrefix(strings.ToLower(st.Uses), "actions/checkout@") {
					refVal := st.With["ref"]
					if untrustedRefRe.MatchString(refVal) {
						add(Finding{
							RuleID:      "unpipe/pwn-request-checkout",
							Severity:    "critical",
							File:        w.Path,
							Line:        st.UsesLine,
							Job:         job.ID,
							Title:       "Privileged trigger checks out untrusted pull request head code (pwn-request)",
							Evidence:    "uses: " + st.Uses + " with ref: " + refVal,
							Remediation: "Use 'pull_request' instead of 'pull_request_target', or never execute checked-out PR code in a privileged workflow.",
						})
					}
				}

				// Rule 7: workflow_run downloading untrusted artifact into a job with shell steps.
				if w.Triggers["workflow_run"] && strings.HasPrefix(strings.ToLower(st.Uses), "actions/download-artifact@") && hasRunStep {
					add(Finding{
						RuleID:      "unpipe/untrusted-artifact-download",
						Severity:    "high",
						File:        w.Path,
						Line:        st.UsesLine,
						Job:         job.ID,
						Title:       "workflow_run downloads untrusted artifact into a job executing shell commands",
						Evidence:    st.Uses,
						Remediation: "Extract artifacts into an isolated directory, verify checksums, and never execute or source untrusted artifact contents.",
					})
				}
			}

			// Rule 2: expression injection in run: or github-script with.script.
			if st.Run != "" {
				if expr := findUntrustedExpr(st.Run); expr != "" {
					add(Finding{
						RuleID:      "unpipe/expression-injection",
						Severity:    "critical",
						File:        w.Path,
						Line:        st.RunLine,
						Job:         job.ID,
						Title:       "Attacker-controlled GitHub expression interpolated directly into shell run block",
						Evidence:    "${{ " + expr + " }}",
						Remediation: "Bind the expression to a step 'env:' variable and reference \"$VAR\" safely in shell.",
					})
				}
				// Rule 6: GITHUB_ENV / GITHUB_PATH dynamic injection.
				if ghEnvInjectRe.MatchString(st.Run) && (strings.Contains(st.Run, "${{") || strings.Contains(st.Run, "$(") || strings.Contains(st.Run, "`")) {
					add(Finding{
						RuleID:      "unpipe/github-env-injection",
						Severity:    "high",
						File:        w.Path,
						Line:        st.RunLine,
						Job:         job.ID,
						Title:       "Dynamic or untrusted value appended directly to GITHUB_ENV or GITHUB_PATH",
						Evidence:    "writes dynamic expression to GITHUB_ENV/GITHUB_PATH",
						Remediation: "Validate and sanitize values before writing to $GITHUB_ENV or $GITHUB_PATH (use random heredoc delimiters).",
					})
				}
				// Rule 8: curl/wget piped directly to shell.
				if curlPipeShRe.MatchString(st.Run) {
					add(Finding{
						RuleID:      "unpipe/curl-pipe-shell",
						Severity:    "high",
						File:        w.Path,
						Line:        st.RunLine,
						Job:         job.ID,
						Title:       "Step pipes remote curl/wget output directly into a shell",
						Evidence:    "curl/wget ... | sh",
						Remediation: "Download to a file and verify SHA-256 checksums before executing.",
					})
				}
			}
			if script := st.With["script"]; script != "" {
				if expr := findUntrustedExpr(script); expr != "" {
					add(Finding{
						RuleID:      "unpipe/expression-injection",
						Severity:    "critical",
						File:        w.Path,
						Line:        st.Line,
						Job:         job.ID,
						Title:       "Attacker-controlled GitHub expression interpolated into github-script",
						Evidence:    "${{ " + expr + " }}",
						Remediation: "Read untrusted values via context.payload or process.env instead of ${{ ... }} interpolation.",
					})
				}
			}
		}
	}

	// Rule 5b: missing explicit permissions block across workflow/jobs.
	if anyJobMissingPerms && len(w.Jobs) > 0 {
		add(Finding{
			RuleID:      "unpipe/excessive-permissions",
			Severity:    "medium",
			File:        w.Path,
			Line:        1,
			Title:       "Workflow omits explicit top-level or per-job 'permissions:' block",
			Evidence:    "default GITHUB_TOKEN permissions inherited",
			Remediation: "Add top-level 'permissions:\\n  contents: read' and elevate only specific jobs.",
		})
	}

	return findings, actionsChecked
}

func checkActionRef(path, jobID, uses string, line int, privileged bool, opts Options, add func(Finding)) {
	at := strings.LastIndexByte(uses, '@')
	if at <= 0 || at+1 >= len(uses) {
		return
	}
	action := uses[:at]
	ref := uses[at+1:]
	if sha40Re.MatchString(ref) {
		return
	}
	owner := strings.ToLower(strings.Split(action, "/")[0])
	isOfficial := owner == "actions" || owner == "github"
	lowRef := strings.ToLower(ref)
	isBranch := lowRef == "main" || lowRef == "master" || lowRef == "head" || lowRef == "dev" || lowRef == "develop" || lowRef == "latest"

	sev := "medium"
	switch {
	case isBranch || (!isOfficial && privileged):
		sev = "high"
	case isOfficial:
		if opts.AllowOfficialTags {
			return
		}
		sev = "low"
	}
	add(Finding{
		RuleID:      "unpipe/unpinned-action",
		Severity:    sev,
		File:        path,
		Line:        line,
		Job:         jobID,
		Title:       "Action '" + action + "' is pinned to mutable ref '@" + ref + "' instead of a 40-char commit SHA",
		Evidence:    uses,
		Remediation: "Run 'unpipe pin --write' to pin '" + uses + "' to its immutable 40-char commit SHA.",
	})
}

func findUntrustedExpr(s string) string {
	for _, m := range exprRe.FindAllStringSubmatch(s, -1) {
		if len(m) != 2 {
			continue
		}
		low := strings.ToLower(m[1])
		for _, pat := range untrustedExprPatterns {
			if strings.Contains(low, pat) {
				return strings.TrimSpace(m[1])
			}
		}
	}
	return ""
}

func findFirstLine(lines []string, needle string) int {
	for i, l := range lines {
		if strings.Contains(l, needle) {
			return i + 1
		}
	}
	return 1
}

func hasIgnore(line, ruleID string) bool {
	low := strings.ToLower(line)
	if !strings.Contains(low, "unpipe:ignore") {
		return false
	}
	return strings.Contains(low, strings.ToLower(ruleID))
}
