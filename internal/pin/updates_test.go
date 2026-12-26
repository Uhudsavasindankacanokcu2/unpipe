package pin

import "testing"

func TestCheckUpdatesDetectsOutdatedAndUpToDatePins(t *testing.T) {
	yml := `
jobs:
  ci:
    steps:
      - uses: actions/checkout@1111111111111111111111111111111111111111 # v7
      - uses: softprops/action-gh-release@2222222222222222222222222222222222222222 # v3
`
	resolve := func(slug, ref string) (string, error) {
		if slug == "actions/checkout" && ref == "v7" {
			return "1111111111111111111111111111111111111111", nil
		}
		return "3333333333333333333333333333333333333333", nil
	}
	ups, err := CheckUpdates(".github/workflows/ci.yml", yml, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if len(ups) != 2 {
		t.Fatalf("expected 2 pins checked, got %d", len(ups))
	}
	if ups[0].Outdated {
		t.Fatalf("expected checkout up to date, got %+v", ups[0])
	}
	if !ups[1].Outdated {
		t.Fatalf("expected action-gh-release outdated, got %+v", ups[1])
	}
}
