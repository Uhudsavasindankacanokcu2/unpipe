package pin

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAnnotatedTagPeelingAndSurgicalRewrite(t *testing.T) {
	const tagObj = "2222222222222222222222222222222222222222"
	const commitSHA = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	const officialSHA = "cccccccccccccccccccccccccccccccccccccccc"

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/softprops/action-gh-release/git/ref/tags/v3":
			_, _ = w.Write([]byte(`{"object":{"sha":"` + tagObj + `","type":"tag"}}`))
		case "/repos/softprops/action-gh-release/git/tags/" + tagObj:
			_, _ = w.Write([]byte(`{"object":{"sha":"` + commitSHA + `","type":"commit"}}`))
		case "/repos/actions/checkout/git/ref/tags/v7":
			_, _ = w.Write([]byte(`{"object":{"sha":"` + officialSHA + `","type":"commit"}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	res := NewResolver(srv.URL)
	src := `name: Release
on:
  push:
    tags: ["v*"]
jobs:
  rel:
    steps:
      # Keep this comment verbatim
      - uses: actions/checkout@v7
      - uses: softprops/action-gh-release@v3
      - uses: ./local-action
`
	// Third-party only (includeOfficial=false).
	out1, pins1, err := RewriteWorkflowYAML(src, res.Resolve, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins1) != 1 || pins1[0].SHA != commitSHA {
		t.Fatalf("expected 1 third-party pin, got %+v", pins1)
	}
	if !strings.Contains(out1, "actions/checkout@v7") || !strings.Contains(out1, "softprops/action-gh-release@"+commitSHA+" # v3") {
		t.Fatalf("unexpected third-party rewrite:\n%s", out1)
	}

	// All actions including official (includeOfficial=true).
	out2, pins2, err := RewriteWorkflowYAML(src, res.Resolve, true)
	if err != nil {
		t.Fatal(err)
	}
	if len(pins2) != 2 {
		t.Fatalf("expected 2 pins, got %+v", pins2)
	}
	if !strings.Contains(out2, "# Keep this comment verbatim") || !strings.Contains(out2, "actions/checkout@"+officialSHA+" # v7") {
		t.Fatalf("unexpected full rewrite:\n%s", out2)
	}

	// Lockfile round-trip & drift detection.
	dir := t.TempDir()
	wfDir := filepath.Join(dir, ".github", "workflows")
	_ = os.MkdirAll(wfDir, 0o755)
	wfPath := filepath.Join(wfDir, "release.yml")
	_ = os.WriteFile(wfPath, []byte(out2), 0o600)

	lf, err := BuildLockFromDir(dir)
	if err != nil || len(lf.Pins) != 2 {
		t.Fatalf("BuildLockFromDir failed: err=%v pins=%+v", err, lf.Pins)
	}
	lockPath := filepath.Join(dir, ".unpipe.lock")
	if err := SaveLock(lockPath, lf); err != nil {
		t.Fatal(err)
	}
	if mis, err := VerifyLock(dir, lockPath); err != nil || len(mis) != 0 {
		t.Fatalf("expected clean verify, got err=%v mis=%+v", err, mis)
	}
	// Drift by introducing an unpinned action.
	_ = os.WriteFile(wfPath, []byte(src), 0o600)
	if mis, err := VerifyLock(dir, lockPath); err != nil || len(mis) != 2 {
		t.Fatalf("expected 2 unpinned mismatches, got err=%v mis=%+v", err, mis)
	}
}

func FuzzRewriteWorkflowYAML(f *testing.F) {
	f.Add("jobs:\n  a:\n    steps:\n      - uses: owner/repo@v1\n")
	f.Fuzz(func(t *testing.T, data string) {
		_, _, _ = RewriteWorkflowYAML(data, func(slug, ref string) (string, error) {
			return strings.Repeat("a", 40), nil
		}, true)
	})
}
