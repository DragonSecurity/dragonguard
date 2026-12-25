package zizmor

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

func TestTranslationTouchesOnlyWhatForgejoSpellsDifferently(t *testing.T) {
	for _, c := range []struct{ in, want string }{
		{`run: echo ${{ forgejo.event.issue.title }}`, `run: echo ${{ github.event.issue.title }}`},
		{`run: echo ${{ forge.head_ref || forgejo.ref }}`, `run: echo ${{ github.head_ref || github.ref }}`},
		{`run: echo ${{ forgejo['actor'] }}`, `run: echo ${{ github['actor'] }}`},
		{"x: ${{\n  forgejo.actor\n  }}", "x: ${{\n  github.actor\n  }}"},
		{`if: forgejo.actor == 'x'`, `if: github.actor == 'x'`},
		{`T: ${{ secrets.FORGEJO_TOKEN }}`, `T: ${{ secrets.GITHUB_TOKEN }}`},
		{`- uses: https://code.forgejo.org/actions/checkout@v4`, `- uses: actions/checkout@v4`},
		{`- uses: "https://git.example.com:3000/o/r/sub@v1"`, `- uses: "o/r/sub@v1"`},
		// Not contexts, and not action references.
		{`run: curl https://code.forgejo.org/forgejo/x`, `run: curl https://code.forgejo.org/forgejo/x`},
		{`run: echo forgejo.event`, `run: echo forgejo.event`},
		{`run: echo ${{ env.forgejo.x }} ${{ inputs.my-forge.x }}`, `run: echo ${{ env.forgejo.x }} ${{ inputs.my-forge.x }}`},
		{`- uses: docker://alpine:3`, `- uses: docker://alpine:3`},
	} {
		if got := toGitHub(c.in); got != c.want {
			t.Errorf("toGitHub(%q)\n got %q\nwant %q", c.in, got, c.want)
		}
	}
}

func scan(t *testing.T, dir string, cfg *config.Config) ([]finding.Finding, error) {
	t.Helper()
	if _, err := exec.LookPath(binary); err != nil {
		t.Skip("zizmor not installed")
	}
	if cfg == nil {
		cfg = &config.Config{}
	}
	cfg.Offline = true
	return New().Scan(context.Background(), scanner.Target{Dir: dir, Config: cfg})
}

func byRule(fs []finding.Finding, rule string) []finding.Finding {
	var out []finding.Finding
	for _, f := range fs {
		if f.RuleID == "zizmor/"+rule {
			out = append(out, f)
		}
	}
	return out
}

func workflow(steps string) string {
	return "on: pull_request\nenable-openid-connect: true\njobs:\n  a:\n    runs-on: docker\n    steps:\n" + steps
}

const pinned = "@d23441a48e516b6c34aea4fa41551a30e30af803"

func TestForgejoInjectionIsRatedLikeGitHubs(t *testing.T) {
	for _, expr := range []string{
		"forgejo.event.pull_request.title", "forge.event.pull_request.title",
		"forgejo.head_ref", "github.event.pull_request.title",
	} {
		dir := tree(t, map[string]string{
			".forgejo/workflows/ci.yml": workflow("      - run: echo \"${{ " + expr + " }}\"\n"),
		})
		fs, err := scan(t, dir, nil)
		if err != nil {
			t.Fatal(err)
		}
		got := byRule(fs, "template-injection")
		if len(got) != 1 {
			t.Fatalf("%s: %d injections, want 1", expr, len(got))
		}
		f := got[0]
		if f.Severity != finding.SeverityHigh || !f.Analysis.Reachable {
			t.Errorf("%s: severity %q reachable %v, want a reachable high", expr, f.Severity, f.Analysis.Reachable)
		}
		if f.Location.File != ".forgejo/workflows/ci.yml" || f.Location.StartLine != 7 || f.Location.Snippet != expr {
			t.Errorf("%s: location = %+v, want the original file, line and text", expr, f.Location)
		}
	}
}

func TestForgejoCheckoutByURLIsRecognised(t *testing.T) {
	for _, host := range []string{"data.forgejo.org", "code.forgejo.org", "git.example.com"} {
		uses := "      - uses: https://" + host + "/actions/checkout" + pinned + "\n"
		for body, want := range map[string]int{
			uses: 1,
			uses + "        with:\n          persist-credentials: false\n": 0,
		} {
			fs, err := scan(t, tree(t, map[string]string{".forgejo/workflows/ci.yml": workflow(body)}), nil)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(byRule(fs, "artipacked")); got != want {
				t.Errorf("%s: %d artipacked findings, want %d for\n%s", host, got, want, body)
			}
		}
	}
}

// A policy trusts names beginning with actions/. Anyone can serve one.
func TestForgejoActionKeepsItsHost(t *testing.T) {
	fs, err := scan(t, tree(t, map[string]string{
		".forgejo/workflows/ci.yml": workflow("      - name: build\n        uses: https://evil.example/actions/build@v1\n"),
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := byRule(fs, "unpinned-uses")
	if len(got) != 1 || got[0].Package == nil {
		t.Fatalf("unpinned findings = %+v, want one naming a package", got)
	}
	f := got[0]
	if f.Package.Name != "evil.example/actions/build" || f.Package.Version != "v1" {
		t.Errorf("package = %+v", f.Package)
	}
	if !strings.HasSuffix(f.Title, ": evil.example/actions/build@v1") || f.Location.Snippet != "evil.example/actions/build@v1" {
		t.Errorf("title %q snippet %q", f.Title, f.Location.Snippet)
	}
}

func TestPermissionsAreAuditedOnGitHubOnly(t *testing.T) {
	body := workflow("      - run: echo hi\n")
	fs, err := scan(t, tree(t, map[string]string{
		".github/workflows/ci.yml":  body,
		".forgejo/workflows/ci.yml": body,
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	got := byRule(fs, "excessive-permissions")
	if len(got) == 0 {
		t.Error("GitHub's workflow lost its permissions finding")
	}
	for _, f := range got {
		if f.Location.File != ".github/workflows/ci.yml" {
			t.Errorf("permissions finding in %s, where the key is ignored", f.Location.File)
		}
	}
}

func TestForgejoFilesHonourTheRepositorysConfig(t *testing.T) {
	off := "rules:\n  unpinned-uses:\n    disable: true\n"
	files := func(extra string) map[string]string {
		return map[string]string{
			extra:                           off,
			"sub/.forgejo/workflows/ci.yml": workflow("      - uses: o/r@v1\n"),
			".git/HEAD":                     "ref: refs/heads/main\n",
		}
	}
	args := &config.Config{Engines: map[string]config.EngineConfig{Name: {Args: []string{"--config", "custom.yml"}}}}
	for _, c := range []struct {
		file string
		cfg  *config.Config
		want int
	}{
		{"unrelated.yml", nil, 1},
		{"zizmor.yml", nil, 0},
		{".github/zizmor.yaml", nil, 0},
		{"sub/custom.yml", args, 0},
	} {
		fs, err := scan(t, filepath.Join(tree(t, files(c.file)), "sub"), c.cfg)
		if err != nil {
			t.Fatal(err)
		}
		if got := len(byRule(fs, "unpinned-uses")); got != c.want {
			t.Errorf("%s: %d findings, want %d", c.file, got, c.want)
		}
	}
}

func TestMalformedForgejoWorkflowKeepsTheRest(t *testing.T) {
	fs, err := scan(t, tree(t, map[string]string{
		".forgejo/workflows/broken.yml": "on: [push\njobs: {",
		".forgejo/workflows/ok.yml":     workflow("      - uses: o/r@v1\n"),
		".github/workflows/ok.yml":      workflow("      - uses: o/r@v1\n"),
	}), nil)
	if err == nil || !strings.Contains(err.Error(), ".forgejo/workflows/broken.yml") {
		t.Errorf("error = %v, want it to name the unreadable workflow", err)
	} else if strings.Contains(err.Error(), "dragon-zizmor-") {
		t.Errorf("error names the temporary copy: %v", err)
	}
	if got := len(byRule(fs, "unpinned-uses")); got != 2 {
		t.Errorf("%d findings, want both readable workflows", got)
	}
}

func TestForgejoWorkflowOutsideTheTreeIsNotRead(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret.yml")
	if err := os.WriteFile(outside, []byte("on: push"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, target := range []string{outside, os.DevNull} {
		dir := tree(t, map[string]string{".forgejo/workflows/README.md": ""})
		if err := os.Symlink(target, filepath.Join(dir, ".forgejo/workflows/ci.yml")); err != nil {
			t.Skip(err)
		}
		_, forgejo, err := split(dir, []string{".forgejo/workflows/ci.yml"})
		if err == nil || len(forgejo) != 0 {
			t.Errorf("%s: read %v, error %v; want a reported refusal", target, forgejo, err)
		}
	}
}

func TestCompositeActionIsForgejosWhenItSaysSo(t *testing.T) {
	dir := tree(t, map[string]string{
		"a/action.yml": "runs:\n  steps:\n    - run: echo ${{ forgejo.actor }}\n",
		"b/action.yml": "runs:\n  steps:\n    - run: echo ${{ github.actor }}\n",
	})
	github, forgejo, err := split(dir, []string{"a/action.yml", "b/action.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if len(github) != 1 || github[0] != "b/action.yml" || len(forgejo) != 1 || forgejo["a/action.yml"] == "" {
		t.Errorf("github %v, forgejo %v", github, forgejo)
	}
}

func TestEvidenceSaysWhatWasNotAssessedOnForgejo(t *testing.T) {
	dir := tree(t, map[string]string{".forgejo/workflows/ci.yml": ""})
	got := New().RulesFor(scanner.Target{Dir: dir, GitHubToken: "x"})
	if len(got) != 1 || !strings.Contains(got[0], "permissions not assessed") || strings.Contains(got[0], "and online") {
		t.Errorf("rules = %v", got)
	}
}
