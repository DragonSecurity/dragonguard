package zizmor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/ingest/sarif"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

func tree(t *testing.T, files map[string]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestInputsAreWhatAForgeWouldRun(t *testing.T) {
	dir := tree(t, map[string]string{
		".github/workflows/ci.yml":            "",
		".github/workflows/rel.yaml":          "",
		".github/workflows/README.md":         "",
		".github/workflows/nested/x.yml":      "",
		"actions/build/action.yml":            "",
		"sub/.github/workflows/never-run.yml": "",
		".forgejo/workflows/ci.yml":           "",
		"sub/.forgejo/workflows/never.yml":    "",
		"node_modules/a/action.yml":           "",
		"fixtures/action.yml":                 "",
	})
	got, err := inputs(scanner.Target{Dir: dir, Config: &config.Config{Ignore: []string{"fixtures"}}})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{".forgejo/workflows/ci.yml", ".github/workflows/ci.yml", ".github/workflows/rel.yaml", "actions/build/action.yml"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("inputs = %v, want %v", got, want)
	}
}

func parse(t *testing.T, results string) []finding.Finding {
	t.Helper()
	log, err := sarif.Parse([]byte(`{"runs":[{"tool":{"driver":{"name":"zizmor","version":"1.33.1","rules":[
		{"id":"zizmor/unpinned-uses","help":{"text":"unpinned action reference"}}]}},"results":[` + results + `]}]}`))
	if err != nil {
		t.Fatal(err)
	}
	return fromSARIF(log, []string{".github/workflows/x.yml"})
}

func result(rule, severity, confidence, snippet string) string {
	return `{"ruleId":"zizmor/` + rule + `","level":"error","message":{"text":"m"},
		"properties":{"zizmor/severity":"` + severity + `","zizmor/confidence":"` + confidence + `"},
		"locations":[{"physicalLocation":{"artifactLocation":{"uri":"sub/dir/.github/workflows/x.yml"},
		"region":{"startLine":6,"endLine":6,"snippet":{"text":"` + snippet + `"}}}}]}`
}

func TestUnpinnedActionNamesTheAction(t *testing.T) {
	f := parse(t, result("unpinned-uses", "High", "High", "org/repo/path@main"))[0]
	if f.Package == nil || f.Package.Name != "org/repo/path" || f.Package.Version != "main" {
		t.Fatalf("package = %+v", f.Package)
	}
	if f.Title != "Unpinned action reference: org/repo/path@main" {
		t.Errorf("title = %q", f.Title)
	}
	if f.Category.Dimension() != "ci" || f.Severity != finding.SeverityHigh {
		t.Errorf("dimension %q severity %q", f.Category.Dimension(), f.Severity)
	}
	// The URI is relative to the git root, not to the directory scanned.
	if f.Location.File != ".github/workflows/x.yml" {
		t.Errorf("file = %q, want it relative to the scan root", f.Location.File)
	}
}

func TestFingerprintSurvivesUnrelatedEdits(t *testing.T) {
	fp := func(rule, snippet string) string {
		f := parse(t, result(rule, "Medium", "Low", snippet))[0]
		f.Normalize(time.Now())
		return f.Fingerprint
	}
	if fp("artipacked", `uses: actions/checkout@aaa # v6`) != fp("artipacked", `uses: actions/checkout@bbb # v7\n with: {}`) {
		t.Error("bumping a pinned SHA must not re-report the step as new")
	}
	if fp("excessive-permissions", `build:\n  steps: [a]`) != fp("excessive-permissions", `build:\n  steps: [b]`) {
		t.Error("editing a job must not re-report its permissions as new")
	}
	if fp("unpinned-uses", "a/b@v1") == fp("unpinned-uses", "a/c@v1") {
		t.Error("two actions are two findings")
	}
}

func TestOnlyAnAttackerControlledExpansionIsReachable(t *testing.T) {
	for _, c := range []struct {
		rule, confidence string
		want             bool
	}{
		{"template-injection", "High", true},
		{"template-injection", "Low", false},
		{"unpinned-uses", "High", false},
	} {
		if got := parse(t, result(c.rule, "High", c.confidence, "x"))[0].Analysis.Reachable; got != c.want {
			t.Errorf("%s at %s confidence: reachable = %v, want %v", c.rule, c.confidence, got, c.want)
		}
	}
}

func TestNoWorkflowsIsAGapNotACleanResult(t *testing.T) {
	if ok, reason := New().Available(context.Background(), scanner.Target{Dir: t.TempDir()}); ok || reason == "" {
		t.Errorf("available = %v, %q", ok, reason)
	}
}

// Left to its defaults zizmor exits zero having skipped a file it could not
// parse. The rest of the evidence is kept, and the gap has to surface.
func TestMalformedWorkflowFailsTheEngineAndKeepsTheRest(t *testing.T) {
	if _, err := exec.LookPath(binary); err != nil {
		t.Skip("zizmor not installed")
	}
	dir := tree(t, map[string]string{
		".github/workflows/broken.yml": "on: [push\njobs: {",
		".github/workflows/ok.yml": "on: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n" +
			"      - uses: org/repo@main\n",
		// A path that would be a flag without the -- separator.
		"--help/action.yml": "name: x\ndescription: x\nruns:\n  using: composite\n  steps:\n" +
			"    - uses: org/other@main\n",
	})
	fs, err := New().Scan(context.Background(), scanner.Target{Dir: dir, Config: &config.Config{Offline: true}})
	if err == nil || !strings.Contains(err.Error(), "broken.yml") {
		t.Errorf("error = %v, want it to name the unreadable workflow", err)
	}
	found := map[string]bool{}
	for _, f := range fs {
		if f.RuleID == "zizmor/unpinned-uses" {
			found[f.Location.File] = true
		}
	}
	if !found[".github/workflows/ok.yml"] || !found["--help/action.yml"] {
		t.Errorf("unpinned findings in %v, want both readable files", found)
	}
}
