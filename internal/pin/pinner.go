package pin

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/audit"
	"github.com/Uhudsavasindankacanokcu2/unpipe/internal/wf"
)

var (
	sha40Re  = regexp.MustCompile(`^[0-9a-f]{40}$`)
	usesLine = regexp.MustCompile(`^(\s*(?:-\s+)?uses:\s*)(["']?)([^"'\s#]+)(["']?)(\s*(?:#.*)?)$`)
)

// PinRecord records a single resolved action reference to commit SHA mapping.
type PinRecord struct {
	Action string `json:"action"` // owner/repo or owner/repo/subpath
	Ref    string `json:"ref"`
	SHA    string `json:"sha"`
}

// UpdateStatus reports whether a SHA-pinned action matches its annotated upstream tag.
type UpdateStatus struct {
	File       string `json:"file"`
	Line       int    `json:"line"`
	Action     string `json:"action"`
	Tag        string `json:"tag"`
	CurrentSHA string `json:"current_sha"`
	LatestSHA  string `json:"latest_sha"`
	Outdated   bool   `json:"outdated"`
}

var tagCommentRe = regexp.MustCompile(`#\s*([A-Za-z0-9._/-]+)`)

// CheckUpdates inspects SHA-pinned `uses: owner/repo@<40-hex> # <tag>` lines and
// compares each pinned commit SHA against the current upstream SHA of `<tag>`.
func CheckUpdates(file, content string, resolve func(repoSlug, ref string) (string, error)) ([]UpdateStatus, error) {
	lines := strings.Split(content, "\n")
	var out []UpdateStatus
	for i, line := range lines {
		m := usesLine.FindStringSubmatch(line)
		if len(m) != 6 {
			continue
		}
		rawUses, trail := m[3], m[5]
		repoSlug, subpath, ref, ok := ParseActionRef(rawUses)
		if !ok || !sha40Re.MatchString(strings.ToLower(ref)) {
			continue
		}
		cm := tagCommentRe.FindStringSubmatch(trail)
		if len(cm) < 2 {
			continue
		}
		tag := cm[1]
		latest, err := resolve(repoSlug, tag)
		if err != nil {
			return nil, fmt.Errorf("%s:%d %s@%s: %w", file, i+1, repoSlug, tag, err)
		}
		action := repoSlug
		if subpath != "" {
			action += "/" + subpath
		}
		cur := strings.ToLower(ref)
		lat := strings.ToLower(latest)
		out = append(out, UpdateStatus{
			File:       file,
			Line:       i + 1,
			Action:     action,
			Tag:        tag,
			CurrentSHA: cur,
			LatestSHA:  lat,
			Outdated:   cur != lat,
		})
	}
	return out, nil
}

// UpgradeOutdatedPins rewrites outdated 40-char SHA pins in place to the latest resolved commit
// for their commented `# <tag>`, preserving exact indentation, quoting, and comments.
func UpgradeOutdatedPins(file, content string, resolve func(repoSlug, ref string) (string, error)) (string, []UpdateStatus, error) {
	lines := strings.Split(content, "\n")
	var out []UpdateStatus
	for i, line := range lines {
		m := usesLine.FindStringSubmatch(line)
		if len(m) != 6 {
			continue
		}
		prefix, q1, rawUses, q2, trail := m[1], m[2], m[3], m[4], m[5]
		repoSlug, subpath, ref, ok := ParseActionRef(rawUses)
		if !ok || !sha40Re.MatchString(strings.ToLower(ref)) {
			continue
		}
		cm := tagCommentRe.FindStringSubmatch(trail)
		if len(cm) < 2 {
			continue
		}
		tag := cm[1]
		latest, err := resolve(repoSlug, tag)
		if err != nil {
			return "", nil, fmt.Errorf("%s:%d %s@%s: %w", file, i+1, repoSlug, tag, err)
		}
		action := repoSlug
		if subpath != "" {
			action += "/" + subpath
		}
		cur := strings.ToLower(ref)
		lat := strings.ToLower(latest)
		st := UpdateStatus{
			File:       file,
			Line:       i + 1,
			Action:     action,
			Tag:        tag,
			CurrentSHA: cur,
			LatestSHA:  lat,
			Outdated:   cur != lat,
		}
		if st.Outdated {
			lines[i] = prefix + q1 + action + "@" + lat + q2 + trail
		}
		out = append(out, st)
	}
	return strings.Join(lines, "\n"), out, nil
}

// Lockfile pins all workflow action references offline for drift verification.
type Lockfile struct {
	Version   int         `json:"version"`
	Generated time.Time   `json:"generated_at"`
	Pins      []PinRecord `json:"pins"`
}

// ParseActionRef splits "owner/repo[/subpath]@ref" into (repoSlug, subpath, ref, ok).
// Local ("./...") and container ("docker://...") references return ok=false.
func ParseActionRef(uses string) (repoSlug, subpath, ref string, ok bool) {
	u := strings.TrimSpace(uses)
	if u == "" || strings.HasPrefix(u, "./") || strings.HasPrefix(strings.ToLower(u), "docker://") {
		return "", "", "", false
	}
	at := strings.LastIndexByte(u, '@')
	if at <= 0 || at+1 >= len(u) {
		return "", "", "", false
	}
	left := u[:at]
	ref = u[at+1:]
	parts := strings.Split(left, "/")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", "", "", false
	}
	repoSlug = parts[0] + "/" + parts[1]
	if len(parts) > 2 {
		subpath = strings.Join(parts[2:], "/")
	}
	return repoSlug, subpath, ref, true
}

// Resolver resolves GitHub action refs to immutable 40-char commit SHAs,
// peeling annotated git tag objects cleanly to their underlying commit SHA.
type Resolver struct {
	BaseURL string
	Token   string
	Client  *http.Client
	cache   map[string]string
}

// NewResolver constructs a GitHub API ref resolver using GITHUB_TOKEN or GH_TOKEN if set.
func NewResolver(baseURL string) *Resolver {
	if baseURL == "" {
		baseURL = "https://api.github.com"
	}
	tok := strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	if tok == "" {
		tok = strings.TrimSpace(os.Getenv("GH_TOKEN"))
	}
	return &Resolver{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   tok,
		Client:  &http.Client{Timeout: 15 * time.Second},
		cache:   make(map[string]string),
	}
}

// Resolve resolves owner/repo@ref to a 40-char lowercase commit SHA.
func (r *Resolver) Resolve(repoSlug, ref string) (string, error) {
	if sha40Re.MatchString(ref) {
		return ref, nil
	}
	key := repoSlug + "@" + ref
	if sha, ok := r.cache[key]; ok {
		return sha, nil
	}

	// 1. Try tag ref first (peeling annotated tag objects).
	if sha, err := r.resolveGitRef(repoSlug, "tags/"+ref); err == nil {
		r.cache[key] = sha
		return sha, nil
	}
	// 2. Fall back to branch ref.
	if sha, err := r.resolveGitRef(repoSlug, "heads/"+ref); err == nil {
		r.cache[key] = sha
		return sha, nil
	}
	// 3. Fall back to direct commit lookup (handles short SHAs or lightweight refs).
	var commitResp struct {
		SHA string `json:"sha"`
	}
	if err := r.getJSON(fmt.Sprintf("%s/repos/%s/commits/%s", r.BaseURL, repoSlug, ref), &commitResp); err == nil && sha40Re.MatchString(strings.ToLower(commitResp.SHA)) {
		sha := strings.ToLower(commitResp.SHA)
		r.cache[key] = sha
		return sha, nil
	}
	return "", fmt.Errorf("could not resolve %s@%s via GitHub API", repoSlug, ref)
}

func (r *Resolver) resolveGitRef(repoSlug, refPath string) (string, error) {
	var resp struct {
		Object struct {
			SHA  string `json:"sha"`
			Type string `json:"type"`
			URL  string `json:"url"`
		} `json:"object"`
	}
	if err := r.getJSON(fmt.Sprintf("%s/repos/%s/git/ref/%s", r.BaseURL, repoSlug, refPath), &resp); err != nil {
		return "", err
	}
	sha := strings.ToLower(resp.Object.SHA)
	typ := strings.ToLower(resp.Object.Type)
	for depth := 0; typ == "tag" && depth < 4; depth++ {
		var tagObj struct {
			Object struct {
				SHA  string `json:"sha"`
				Type string `json:"type"`
			} `json:"object"`
		}
		if err := r.getJSON(fmt.Sprintf("%s/repos/%s/git/tags/%s", r.BaseURL, repoSlug, sha), &tagObj); err != nil {
			return "", err
		}
		sha = strings.ToLower(tagObj.Object.SHA)
		typ = strings.ToLower(tagObj.Object.Type)
	}
	if !sha40Re.MatchString(sha) {
		return "", fmt.Errorf("invalid resolved SHA %q", sha)
	}
	return sha, nil
}

func (r *Resolver) getJSON(url string, dst any) error {
	req, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "unpipe/1.0")
	if r.Token != "" {
		req.Header.Set("Authorization", "Bearer "+r.Token)
	}
	resp, err := r.Client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, url)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return err
	}
	return json.Unmarshal(body, dst)
}

// RewriteWorkflowYAML performs a line-surgical rewrite of mutable `uses:` lines
// to 40-char commit SHAs with trailing `# <ref>` comments, preserving all other
// formatting, comments, quotes, and blank lines untouched.
func RewriteWorkflowYAML(content string, resolve func(repoSlug, ref string) (string, error), includeOfficial bool) (string, []PinRecord, error) {
	lines := strings.Split(content, "\n")
	var pins []PinRecord
	seen := make(map[string]bool)

	for i, line := range lines {
		m := usesLine.FindStringSubmatch(line)
		if len(m) != 6 {
			continue
		}
		prefix, q1, rawUses, q2, trail := m[1], m[2], m[3], m[4], m[5]
		repoSlug, subpath, ref, ok := ParseActionRef(rawUses)
		if !ok || sha40Re.MatchString(ref) {
			continue
		}
		owner := strings.ToLower(strings.Split(repoSlug, "/")[0])
		if !includeOfficial && (owner == "actions" || owner == "github") {
			continue
		}
		sha, err := resolve(repoSlug, ref)
		if err != nil {
			return "", nil, err
		}
		action := repoSlug
		if subpath != "" {
			action += "/" + subpath
		}
		// Preserve existing trailing comment if present, otherwise annotate with # <ref>.
		comment := trail
		if strings.TrimSpace(comment) == "" {
			comment = " # " + ref
		}
		lines[i] = prefix + q1 + action + "@" + sha + q2 + comment
		key := action + "@" + sha
		if !seen[key] {
			seen[key] = true
			pins = append(pins, PinRecord{Action: action, Ref: ref, SHA: sha})
		}
	}
	return strings.Join(lines, "\n"), pins, nil
}

// BuildLockFromDir extracts all currently SHA-pinned actions across workflows in root.
func BuildLockFromDir(root string) (Lockfile, error) {
	files, err := audit.DiscoverWorkflows(root)
	if err != nil {
		return Lockfile{}, err
	}
	seen := make(map[string]PinRecord)
	for _, f := range files {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		w := wf.Parse(f, string(raw))
		collectUses := func(u string, line int) {
			repoSlug, subpath, ref, ok := ParseActionRef(u)
			if !ok || !sha40Re.MatchString(ref) {
				return
			}
			action := repoSlug
			if subpath != "" {
				action += "/" + subpath
			}
			tag := ""
			if line > 0 && line <= len(w.RawLines) {
				if idx := strings.IndexByte(w.RawLines[line-1], '#'); idx >= 0 {
					tag = strings.TrimSpace(w.RawLines[line-1][idx+1:])
				}
			}
			seen[action+"@"+ref] = PinRecord{Action: action, Ref: tag, SHA: ref}
		}
		for _, j := range w.Jobs {
			if j.UsesReusable != "" {
				collectUses(j.UsesReusable, j.UsesLine)
			}
			for _, st := range j.Steps {
				if st.Uses != "" {
					collectUses(st.Uses, st.UsesLine)
				}
			}
		}
	}
	pins := make([]PinRecord, 0, len(seen))
	for _, p := range seen {
		pins = append(pins, p)
	}
	sort.Slice(pins, func(i, j int) bool {
		if pins[i].Action != pins[j].Action {
			return pins[i].Action < pins[j].Action
		}
		return pins[i].SHA < pins[j].SHA
	})
	return Lockfile{Version: 1, Generated: time.Now().UTC(), Pins: pins}, nil
}

// SaveLock writes lf as indented JSON.
func SaveLock(path string, lf Lockfile) error {
	buf, err := json.MarshalIndent(lf, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(buf, '\n'), 0o644)
}

// VerifyLock checks that every action in root's workflows is SHA-pinned and matches lockPath.
func VerifyLock(root, lockPath string) ([]string, error) {
	raw, err := os.ReadFile(lockPath)
	if err != nil {
		return nil, err
	}
	var expected Lockfile
	if err := json.Unmarshal(raw, &expected); err != nil {
		return nil, err
	}
	allowed := make(map[string]bool, len(expected.Pins))
	for _, p := range expected.Pins {
		if !sha40Re.MatchString(p.SHA) {
			return nil, errors.New("lockfile contains invalid SHA entry")
		}
		allowed[p.Action+"@"+p.SHA] = true
	}

	files, err := audit.DiscoverWorkflows(root)
	if err != nil {
		return nil, err
	}
	var mismatches []string
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		w := wf.Parse(f, string(b))
		check := func(u string, line int) {
			repoSlug, subpath, ref, ok := ParseActionRef(u)
			if !ok {
				return
			}
			action := repoSlug
			if subpath != "" {
				action += "/" + subpath
			}
			if !sha40Re.MatchString(ref) {
				mismatches = append(mismatches, fmt.Sprintf("%s:%d unpinned action %s@%s", f, line, action, ref))
				return
			}
			if !allowed[action+"@"+ref] {
				mismatches = append(mismatches, fmt.Sprintf("%s:%d action %s@%s not present in %s", f, line, action, ref[:12], lockPath))
			}
		}
		for _, j := range w.Jobs {
			if j.UsesReusable != "" {
				check(j.UsesReusable, j.UsesLine)
			}
			for _, st := range j.Steps {
				if st.Uses != "" {
					check(st.Uses, st.UsesLine)
				}
			}
		}
	}
	return mismatches, nil
}
