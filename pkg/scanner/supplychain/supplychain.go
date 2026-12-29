// Package supplychain assesses the projects behind a dependency, rather than
// the dependency itself.
//
// Every other engine answers "what is wrong with this code". This one answers
// "how likely is the project that publishes it to ship the next problem, or to
// be slow fixing it" -- which is the question a dependency choice is actually
// a bet on, and the only one that is answerable before anything has gone
// wrong.
//
// The data was already being fetched. OpenSSF Scorecard results arrive through
// deps.dev on every scan and were consumed only as a modifier on findings that
// already existed, so a dependency with no vulnerability contributed nothing
// and the supply_chain dimension reported "no engine configured" permanently.
// A dimension that can never be assessed is worse than one that does not
// exist: it looks like coverage.
package supplychain

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"sync"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/depsdev"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

// Name is the stable engine identifier.
const Name = "supplychain"

// lowScorecard is the default overall OpenSSF Scorecard below which a direct
// dependency is worth listing. Overridable per project via
// supply_chain.min_scorecard.
//
// Four rather than something higher because most of the ecosystem sits between
// four and seven, and a threshold that flags half the dependency tree is a
// threshold nobody reads. Below four means several of the checks that matter
// are failing at once, not that a project skipped one questionnaire.
const lowScorecard = 4.0

// quietAndWeak is the default overall score below which prolonged inactivity
// is worth listing. Above it, no recent commits usually means finished rather
// than abandoned. Overridable via supply_chain.quiet_below.
const quietAndWeak = 5.0

// Why only deprecation is a finding.
//
// Scorecard measures how a project is run -- branch protection, code review,
// fuzzing, a CII badge -- not how dangerous its code is to you. Small, stable,
// finished libraries fail those checks by construction: clsx scores 3/10 on
// Branch-Protection, CII-Best-Practices, Code-Review and Fuzzing, and none of
// those is a thing wrong with a two-hundred-byte utility that does one thing
// correctly. These were findings at info once, and still ranked in the thirties
// beside real problems, because the risk model takes every finding for a flaw.
//
// So a low score is returned as scanner.Upstream, which nothing scores or
// gates. A publisher marking a version deprecated is an unambiguous statement
// that it will not be fixed, and stays a finding.

// Scanner assesses the upstream posture of a project's direct dependencies.
type Scanner struct {
	Client *depsdev.Client
	// Concurrency bounds in-flight deps.dev lookups.
	Concurrency int
}

func New() *Scanner { return &Scanner{Client: depsdev.New(), Concurrency: 8} }

func (s *Scanner) Name() string { return Name }

// NeedsInventory marks this engine as second-pass: it assesses what the
// lockfile readers resolved, so it cannot run alongside them.
func (s *Scanner) NeedsInventory() bool { return true }

func (s *Scanner) Categories() []finding.Category {
	return []finding.Category{finding.CategorySupplyChain}
}

// Available reports whether this engine can say anything on this run.
//
// It needs a resolved inventory, which is produced by the engines that read
// lockfiles, so on the first pass it has nothing to assess and says so. That
// is the same answer a DAST engine gives with no target configured: a standing
// coverage gap rather than a failure.
func (s *Scanner) Available(_ context.Context, t scanner.Target) (bool, string) {
	if t.Config != nil && t.Config.Offline {
		return false, "offline: upstream posture needs deps.dev"
	}
	if len(t.Components) == 0 {
		return false, "no resolved components; run an SCA engine in the same scan"
	}
	if len(directOf(t.Components)) == 0 {
		// Not an error. Trivy classifies nothing for some lockfiles, so
		// "direct" is unestablished rather than false, and assessing every
		// transitive package would report projects nobody chose.
		return false, "no dependency was established as direct; nothing to assess"
	}
	return true, ""
}

// thresholds resolves where this project draws its lines.
//
// A project knows its own dependencies better than a constant does: a shop
// whose tree is mostly small finished libraries wants a lower bar, and one that
// only takes well-run upstreams wants a higher one. Zero means unset rather
// than "flag nothing", because an unset field in YAML is indistinguishable from
// a field nobody wrote, and reading it as "silence this engine" would turn
// adding an empty supply_chain block into a coverage gap.
func thresholds(cfg *config.Config) (weakBelow, quietBelow float64) {
	weakBelow, quietBelow = lowScorecard, quietAndWeak
	if cfg == nil {
		return
	}
	if v := cfg.SupplyChain.MinScorecard; v > 0 {
		weakBelow = v
	}
	if v := cfg.SupplyChain.QuietBelow; v > 0 {
		quietBelow = v
	}
	return
}

func (s *Scanner) Scan(ctx context.Context, t scanner.Target) ([]finding.Finding, error) {
	fs, _, err := s.ScanWithUpstream(ctx, t)
	return fs, err
}

// ScanWithUpstream returns the deprecated dependencies as findings, and the
// ones whose project scores low, lowest first.
func (s *Scanner) ScanWithUpstream(ctx context.Context, t scanner.Target) ([]finding.Finding, []scanner.Upstream, error) {
	direct := directOf(t.Components)
	if len(direct) == 0 {
		return nil, nil, nil
	}

	conc := s.Concurrency
	if conc <= 0 {
		conc = 8
	}
	sem := make(chan struct{}, conc)
	weakBelow, quietBelow := thresholds(t.Config)
	var (
		mu  sync.Mutex
		out []finding.Finding
		low []scanner.Upstream
		wg  sync.WaitGroup
	)

	for i := range direct {
		n := direct[i]
		sys, ok := depsdev.SystemFor(n.Ecosystem)
		if !ok {
			// An ecosystem deps.dev does not serve is not a finding. Querying
			// the wrong system returns a confident answer about the wrong
			// package.
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			deprecated, upstream := s.assess(ctx, sys, n, weakBelow, quietBelow)
			mu.Lock()
			defer mu.Unlock()
			if deprecated != nil {
				out = append(out, *deprecated)
			}
			if upstream != nil {
				low = append(low, *upstream)
			}
		}()
	}
	wg.Wait()

	// Stable order: engines run concurrently and a report that reshuffles
	// between identical scans looks like it changed.
	sort.Slice(out, func(i, j int) bool { return out[i].Location.File < out[j].Location.File })
	sort.Slice(low, func(i, j int) bool {
		a, b := low[i], low[j]
		if a.Score != b.Score {
			return a.Score < b.Score
		}
		return a.Package+"@"+a.Version < b.Package+"@"+b.Version
	})
	return out, low, nil
}

// assess looks up one direct dependency.
func (s *Scanner) assess(ctx context.Context, sys depsdev.System, n scanner.PackageNode,
	weakBelow, quietBelow float64,
) (*finding.Finding, *scanner.Upstream) {
	var found *finding.Finding
	if deprecated, err := s.Client.Deprecated(ctx, sys, n.Name, n.Version); err == nil && deprecated {
		found = &finding.Finding{
			Scanner:  Name,
			Category: finding.CategorySupplyChain,
			RuleID:   "supply-chain/deprecated",
			Title:    fmt.Sprintf("%s is deprecated upstream", n.Name),
			Message: "The publisher has marked this version deprecated. It will not " +
				"receive fixes, so the next vulnerability found in it stays open.",
			// Unambiguous: the upstream is saying stop, in its own registry,
			// rather than it being inferred from commit activity.
			Severity: finding.SeverityHigh,
			Package: &finding.Package{
				Ecosystem: n.Ecosystem, Name: n.Name, Version: n.Version,
				PURL: n.PURL, Direct: true, DevOnly: n.DevOnly,
			},
			Location:   finding.Location{File: n.Name + "@" + n.Version},
			References: []string{"https://deps.dev/" + string(sys) + "/" + n.Name},
		}
	}

	card, err := s.Client.ScorecardFor(ctx, sys, n.Name, n.Version)
	if err != nil || card == nil || card.OverallScore <= 0 {
		// A project deps.dev cannot resolve -- private, vendored, renamed --
		// has no upstream to assess.
		return found, nil
	}

	// The Maintained check scores zero after ninety quiet days, which is normal
	// for a library that is simply finished, so silence only counts when the
	// rest of the score is weak too.
	maintained, ok := checkScore(card, "Maintained")
	quiet := ok && maintained == 0
	if card.OverallScore >= weakBelow && (!quiet || card.OverallScore >= quietBelow) {
		return found, nil
	}
	up := &scanner.Upstream{
		Package: n.Name, Version: n.Version, Score: card.OverallScore,
		Quiet: quiet, Weakest: weakest(card),
	}
	if card.Repo.Name != "" {
		up.URL = "https://scorecard.dev/viewer/?uri=" + card.Repo.Name
	}
	return found, up
}

// directOf returns the dependencies the project's own manifest names.
//
// Direct only, deliberately. A weak Scorecard on a transitive dependency five
// levels down is not something anybody can act on -- you did not choose it and
// cannot replace it -- and a dimension full of findings nobody can action is
// one people learn to skip.
//
// The root package is excluded because it is not a dependency: it is the
// project being scanned. Looking it up returns whatever public package shares
// its name, which for a workspace called "ui" is a stranger's library, and the
// finding would be about their project attributed to this one.
func directOf(nodes []scanner.PackageNode) []scanner.PackageNode {
	var out []scanner.PackageNode
	for _, n := range nodes {
		if n.Direct && !n.Root && n.Name != "" {
			out = append(out, n)
		}
	}
	return out
}

func checkScore(card *depsdev.Scorecard, name string) (int, bool) {
	for _, c := range card.Checks {
		if strings.EqualFold(c.Name, name) {
			return c.Score, true
		}
	}
	return 0, false
}

// weakest names the checks dragging a score down, at most four.
func weakest(card *depsdev.Scorecard) []string {
	var names []string
	for _, c := range card.Checks {
		if c.Score >= 0 && c.Score <= 2 {
			names = append(names, c.Name)
		}
	}
	sort.Strings(names)
	return names[:min(len(names), 4)]
}
