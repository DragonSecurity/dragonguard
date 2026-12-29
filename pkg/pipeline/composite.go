package pipeline

import (
	"context"
	"slices"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/zizmor"
	"github.com/DragonSecurity/dragonguard/pkg/scorecard"
	"github.com/DragonSecurity/dragonguard/pkg/vcs"
)

// followActions is a variable so tests need neither zizmor nor GitHub.
var followActions = zizmor.Follow

// scanUsedActions audits the actions and reusable workflows the repository
// uses from other repositories, or returns nil when that is not part of this
// scan.
//
// Separate from zizmor's own result so that a file GitHub would not hand over
// does not read as the repository's workflows having gone unaudited, and so
// that the first scan to look there can be told from the ones after it.
func scanUsedActions(ctx context.Context, opts Options, cfg *config.Config, reg *scanner.Registry, only []string) *scanner.Result {
	depth := cfg.Engines[zizmor.Name].Composite.Levels()
	if depth == 0 || opts.scansImages() || !wants(opts.Categories, finding.CategoryCI) || !slices.Contains(only, zizmor.Name) {
		return nil
	}
	engine, ok := reg.Get(zizmor.Name)
	if !ok {
		return nil
	}
	res := &scanner.Result{Scanner: scorecard.EngineComposite}
	target := scanner.Target{Dir: opts.Dir, Config: cfg, GitHubToken: opts.GitHubToken}
	if ok, reason := engine.Available(ctx, target); !ok {
		res.Skipped, res.Reason = true, reason
		return res
	}
	if cfg.Offline {
		res.Skipped, res.Reason = true, "reading actions from other repositories needs the network"
		return res
	}
	if opts.EngineTimeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, opts.EngineTimeout)
		defer cancel()
	}

	start := time.Now()
	tree := vcs.Open(ctx, opts.Dir)
	followed, err := followActions(ctx, target, zizmor.FollowOptions{
		Depth: depth,
		Skip:  func(rel string) bool { return !cfg.ScanIgnoredFiles && tree.IsIgnored(rel) },
	})
	res.Duration = time.Since(start)
	res.DurationMS = res.Duration.Milliseconds()
	if err == nil && len(followed.Actions) == 0 {
		res.Skipped, res.Reason = true, "no workflow or action uses one from another repository"
		return res
	}
	res.Available = true
	res.Findings, res.Count = followed.Findings, len(followed.Findings)
	res.Rules = append(followed.Actions, followed.Notes...)
	if err != nil {
		res.Err, res.Error = err, err.Error()
	}
	return res
}
