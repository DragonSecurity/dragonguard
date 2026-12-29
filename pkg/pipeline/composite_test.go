package pipeline

import (
	"context"
	"errors"
	"slices"
	"testing"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/zizmor"
)

// runComposite runs only that pass, with GitHub and zizmor answered by got.
func runComposite(t *testing.T, got zizmor.Followed, err error, change func(*Options)) (*scanner.Result, *zizmor.FollowOptions) {
	t.Helper()
	engine := &fakeScanner{name: zizmor.Name, available: true, cats: []finding.Category{finding.CategoryCI}}
	opts := imageOptions(t, t.TempDir(), "", engine)
	opts.Offline, opts.Config.Offline = false, false
	depth := 3
	opts.Config.Engines = map[string]config.EngineConfig{zizmor.Name: {Composite: &config.CompositeConfig{Depth: &depth}}}
	opts.GitHubToken = "tok"
	if change != nil {
		change(&opts)
	}
	var asked *zizmor.FollowOptions
	old := followActions
	t.Cleanup(func() { followActions = old })
	followActions = func(_ context.Context, target scanner.Target, o zizmor.FollowOptions) (zizmor.Followed, error) {
		if target.GitHubToken != "tok" {
			t.Errorf("token = %q", target.GitHubToken)
		}
		asked = &o
		return got, err
	}
	only := opts.Only
	if only == nil {
		only = opts.Registry.Names()
	}
	return scanUsedActions(context.Background(), opts, opts.Config, opts.Registry, only), asked
}

func TestCompositePassReportsWhatItAudited(t *testing.T) {
	found := zizmor.Followed{Actions: []string{"o/r@v1"}, Notes: []string{"n"}, Findings: []finding.Finding{{RuleID: "x"}}}
	res, asked := runComposite(t, found, nil, nil)
	if asked == nil || asked.Depth != 3 {
		t.Fatalf("asked %+v", asked)
	}
	if !res.Available || res.Count != 1 || !slices.Equal(res.Rules, []string{"o/r@v1", "n"}) {
		t.Errorf("got %+v", res)
	}
	// A partial answer keeps its findings and still counts as a failure.
	res, _ = runComposite(t, found, errors.New("unreadable"), nil)
	if res.Error == "" || res.Skipped || len(res.Findings) != 1 {
		t.Errorf("got %+v", res)
	}
	if res, _ = runComposite(t, zizmor.Followed{}, nil, nil); !res.Skipped {
		t.Errorf("nothing to audit is not a clean result: %+v", res)
	}
}

func TestCompositePassRunsOnlyWhenAsked(t *testing.T) {
	off := false
	for name, change := range map[string]func(*Options){
		"not configured":  func(o *Options) { o.Config.Engines = nil },
		"turned off":      func(o *Options) { o.Config.Engines[zizmor.Name].Composite.Enabled = &off },
		"other engines":   func(o *Options) { o.Only = []string{"trivy"} },
		"other evidence":  func(o *Options) { o.Categories = []finding.Category{finding.CategorySecret} },
		"scanning images": func(o *Options) { o.Image = "alpine:3" },
	} {
		if res, asked := runComposite(t, zizmor.Followed{}, nil, change); res != nil || asked != nil {
			t.Errorf("%s: got %+v", name, res)
		}
	}
	res, asked := runComposite(t, zizmor.Followed{}, nil, func(o *Options) { o.Config.Offline = true })
	if asked != nil || res == nil || !res.Skipped {
		t.Errorf("offline: got %+v", res)
	}
}
