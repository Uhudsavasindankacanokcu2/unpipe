package wf

import (
	"strconv"
	"strings"
)

// Permissions represents workflow-level or job-level GITHUB_TOKEN permissions.
type Permissions struct {
	HasExplicit bool
	WriteAll    bool
	ReadAll     bool
	Scopes      map[string]string
}

// Step represents a single step inside a GitHub Actions job.
type Step struct {
	Name     string
	Line     int
	Uses     string
	UsesLine int
	Run      string
	RunLine  int
	With     map[string]string
	Env      map[string]string
}

// Job represents a single job inside a GitHub Actions workflow.
type Job struct {
	ID             string
	Line           int
	Name           string
	RunsOn         []string
	TimeoutMinutes int
	Permissions    Permissions
	UsesReusable   string
	UsesLine       int
	SecretsInherit bool
	ContainerImage string
	ContainerLine  int
	Steps          []Step
}

// Workflow is a line-accurate parsed representation of a GitHub Actions YAML file.
type Workflow struct {
	Path        string
	Name        string
	Triggers    map[string]bool
	Permissions Permissions
	Jobs        []Job
	RawLines    []string
}

// Parse parses a GitHub Actions workflow YAML document using zero external
// dependencies while preserving exact 1-indexed line numbers for every node.
func Parse(relPath, content string) Workflow {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	w := Workflow{
		Path:     relPath,
		Triggers: make(map[string]bool),
		Permissions: Permissions{
			Scopes: make(map[string]string),
		},
		RawLines: lines,
	}

	var topSection string
	onIndent := -1
	permIndent := -1
	jobsIndent := -1

	var curJob *Job
	jobIndent := -1
	jobSection := ""
	jobSubIndent := -1

	var curStep *Step
	stepIndent := -1
	stepSection := ""
	stepSubIndent := -1

	// Block scalar state (for run: |, script: |, etc.)
	inBlock := false
	blockIndent := -1
	blockTarget := "" // "step_run", "step_with"
	blockKey := ""

	flushStep := func() {
		if curJob != nil && curStep != nil {
			curJob.Steps = append(curJob.Steps, *curStep)
			curStep = nil
		}
		stepSection = ""
	}
	flushJob := func() {
		flushStep()
		if curJob != nil {
			w.Jobs = append(w.Jobs, *curJob)
			curJob = nil
		}
		jobSection = ""
	}

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)

		if inBlock {
			if trimmed == "" {
				appendBlockLine(curStep, blockTarget, blockKey, "")
				continue
			}
			ind := leadingSpaces(raw)
			if blockIndent < 0 {
				blockIndent = ind
			}
			if ind >= blockIndent {
				appendBlockLine(curStep, blockTarget, blockKey, raw[blockIndent:])
				continue
			}
			inBlock = false
			blockIndent = -1
		}

		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		ind := leadingSpaces(raw)
		clean := stripInlineYAMLComment(trimmed)

		// Top-level keys (indent == 0).
		if ind == 0 {
			flushJob()
			k, v, hasColon := splitKV(clean)
			if !hasColon {
				continue
			}
			switch k {
			case "name":
				w.Name = unquoteYAML(v)
				topSection = ""
			case "on", `"on"`, `'on'`:
				topSection = "on"
				onIndent = 0
				parseInlineTriggers(v, w.Triggers)
			case "permissions":
				topSection = "permissions"
				permIndent = 0
				parsePermissionsValue(v, &w.Permissions)
			case "jobs":
				topSection = "jobs"
				jobsIndent = 0
			default:
				topSection = k
			}
			continue
		}

		// Handle sections under top-level keys.
		switch topSection {
		case "on":
			if ind > onIndent {
				if strings.HasPrefix(clean, "- ") {
					trig := unquoteYAML(strings.TrimSpace(clean[2:]))
					if trig != "" {
						w.Triggers[strings.ToLower(trig)] = true
					}
				} else if k, _, ok := splitKV(clean); ok && ind <= onIndent+4 {
					w.Triggers[strings.ToLower(unquoteYAML(k))] = true
				}
			}
			continue

		case "permissions":
			if ind > permIndent {
				if k, v, ok := splitKV(clean); ok {
					w.Permissions.HasExplicit = true
					w.Permissions.Scopes[strings.ToLower(k)] = strings.ToLower(unquoteYAML(v))
				}
			}
			continue

		case "jobs":
			// New job ID declaration (typically indent 2).
			if jobIndent < 0 || ind == jobIndent {
				if k, _, ok := splitKV(clean); ok && !strings.HasPrefix(clean, "- ") {
					flushJob()
					jobIndent = ind
					curJob = &Job{
						ID:          unquoteYAML(k),
						Line:        lineNo,
						Permissions: Permissions{Scopes: make(map[string]string)},
					}
					continue
				}
			}
			if curJob == nil || ind <= jobsIndent {
				continue
			}

			// Step list item inside curJob.Steps.
			if jobSection == "steps" && ind >= jobSubIndent {
				if strings.HasPrefix(clean, "- ") || clean == "-" {
					if stepIndent < 0 || ind <= stepIndent {
						flushStep()
						stepIndent = ind
						curStep = &Step{
							Line: lineNo,
							With: make(map[string]string),
							Env:  make(map[string]string),
						}
						rest := strings.TrimSpace(strings.TrimPrefix(clean, "-"))
						if rest != "" {
							if k, v, ok := splitKV(rest); ok {
								inBlock, blockTarget, blockKey = applyStepKV(curStep, k, v, lineNo)
								if inBlock {
									blockIndent = -1
								}
								if v == "" && (k == "with" || k == "env") {
									stepSection = k
									stepSubIndent = ind + 2
								}
							}
						}
						continue
					}
				}

				if curStep != nil && ind > stepIndent {
					if stepSection != "" && ind > stepSubIndent {
						if k, v, ok := splitKV(clean); ok {
							if stepSection == "with" {
								if isBlockScalar(v) {
									inBlock = true
									blockIndent = -1
									blockTarget = "step_with"
									blockKey = k
								} else {
									curStep.With[k] = unquoteYAML(v)
								}
							} else if stepSection == "env" {
								curStep.Env[k] = unquoteYAML(v)
							}
						}
						continue
					}

					stepSection = ""
					if k, v, ok := splitKV(clean); ok {
						if v == "" && (k == "with" || k == "env") {
							stepSection = k
							stepSubIndent = ind
							continue
						}
						inBlock, blockTarget, blockKey = applyStepKV(curStep, k, v, lineNo)
						if inBlock {
							blockIndent = -1
						}
					}
					continue
				}
			}

			// Job-level nested blocks (permissions, runs-on list, container, secrets).
			if jobSection != "" && jobSection != "steps" && ind > jobSubIndent {
				switch jobSection {
				case "permissions":
					if k, v, ok := splitKV(clean); ok {
						curJob.Permissions.HasExplicit = true
						curJob.Permissions.Scopes[strings.ToLower(k)] = strings.ToLower(unquoteYAML(v))
					}
				case "runs-on":
					if strings.HasPrefix(clean, "- ") {
						curJob.RunsOn = append(curJob.RunsOn, unquoteYAML(strings.TrimSpace(clean[2:])))
					}
				case "container":
					if k, v, ok := splitKV(clean); ok && k == "image" {
						curJob.ContainerImage = unquoteYAML(v)
						curJob.ContainerLine = lineNo
					}
				}
				continue
			}

			// Direct properties of curJob.
			flushStep()
			jobSection = ""
			if k, v, ok := splitKV(clean); ok {
				switch k {
				case "name":
					curJob.Name = unquoteYAML(v)
				case "uses":
					curJob.UsesReusable = unquoteYAML(v)
					curJob.UsesLine = lineNo
				case "secrets":
					if strings.EqualFold(unquoteYAML(v), "inherit") {
						curJob.SecretsInherit = true
					}
				case "timeout-minutes":
					if n, err := strconv.Atoi(unquoteYAML(v)); err == nil {
						curJob.TimeoutMinutes = n
					}
				case "runs-on":
					if v == "" {
						jobSection = "runs-on"
						jobSubIndent = ind
					} else {
						curJob.RunsOn = append(curJob.RunsOn, parseYAMLListOrScalar(v)...)
					}
				case "permissions":
					parsePermissionsValue(v, &curJob.Permissions)
					if v == "" {
						jobSection = "permissions"
						jobSubIndent = ind
					}
				case "container":
					if v == "" {
						jobSection = "container"
						jobSubIndent = ind
					} else {
						curJob.ContainerImage = unquoteYAML(v)
						curJob.ContainerLine = lineNo
					}
				case "steps":
					jobSection = "steps"
					jobSubIndent = ind
					stepIndent = -1
				default:
					if v == "" {
						jobSection = k
						jobSubIndent = ind
					}
				}
			}
		}
	}

	flushJob()
	return w
}

func applyStepKV(st *Step, k, v string, lineNo int) (inBlock bool, target, key string) {
	switch k {
	case "name":
		st.Name = unquoteYAML(v)
	case "uses":
		st.Uses = unquoteYAML(v)
		st.UsesLine = lineNo
	case "run":
		st.RunLine = lineNo
		if isBlockScalar(v) {
			return true, "step_run", ""
		}
		st.Run = unquoteYAML(v)
	}
	return false, "", ""
}

func appendBlockLine(st *Step, target, key, line string) {
	if st == nil {
		return
	}
	switch target {
	case "step_run":
		if st.Run != "" {
			st.Run += "\n"
		}
		st.Run += line
	case "step_with":
		if st.With[key] != "" {
			st.With[key] += "\n"
		}
		st.With[key] += line
	}
}

func isBlockScalar(v string) bool {
	v = strings.TrimSpace(v)
	return v == "|" || v == "|-" || v == "|+" || v == ">" || v == ">-" || v == ">+"
}

func leadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func stripInlineYAMLComment(s string) string {
	var inSingle, inDouble bool
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == '#' && !inSingle && !inDouble && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			return strings.TrimSpace(s[:i])
		}
	}
	return strings.TrimSpace(s)
}

func splitKV(s string) (key, val string, ok bool) {
	idx := strings.IndexByte(s, ':')
	if idx <= 0 {
		return "", "", false
	}
	// Avoid splitting URLs or expressions if colon is not followed by space or EOL.
	if idx+1 < len(s) && s[idx+1] != ' ' && s[idx+1] != '\t' {
		return "", "", false
	}
	return strings.TrimSpace(s[:idx]), strings.TrimSpace(s[idx+1:]), true
}

func unquoteYAML(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return s[1 : len(s)-1]
	}
	return s
}

func parseYAMLListOrScalar(v string) []string {
	v = strings.TrimSpace(v)
	if strings.HasPrefix(v, "[") && strings.HasSuffix(v, "]") {
		inner := strings.TrimSpace(v[1 : len(v)-1])
		if inner == "" {
			return nil
		}
		parts := strings.Split(inner, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if item := unquoteYAML(p); item != "" {
				out = append(out, item)
			}
		}
		return out
	}
	if u := unquoteYAML(v); u != "" {
		return []string{u}
	}
	return nil
}

func parseInlineTriggers(v string, out map[string]bool) {
	for _, item := range parseYAMLListOrScalar(v) {
		out[strings.ToLower(item)] = true
	}
}

func parsePermissionsValue(v string, p *Permissions) {
	u := strings.ToLower(unquoteYAML(v))
	switch u {
	case "write-all":
		p.HasExplicit = true
		p.WriteAll = true
	case "read-all", "{}":
		p.HasExplicit = true
		p.ReadAll = true
	}
}
