// Package scanner defines the adapter contract every security engine is
// wrapped in, and the registry that runs them.
//
// The contract is deliberately narrow: an engine takes a target and returns
// canonical Findings. Everything an engine knows that the schema cannot
// express is dropped at this boundary on purpose -- if the control plane
// could see it, swapping the engine would become a breaking change.
package scanner

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/engines"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
)

// Target describes what is being scanned.
type Target struct {
	// Dir is the root of the source tree.
	Dir string
	// Image, when set, names a container image to scan instead of a directory.
	// Only engines that implement ImageScanner run against it: the rest read
	// Dir, and would report on whichever directory the scan was started from.
	Image string
	// NamedByRepository says Image was read from a file in the repository
	// rather than chosen by the person scanning, so a password that would be
	// offered to any registry is withheld. See Command.
	NamedByRepository bool
	// VulnerabilitiesOnly leaves out what an image scan finds besides
	// vulnerable packages. The licences and test keys inside somebody else's
	// base image are not this project's to fix.
	VulnerabilitiesOnly bool
	// Config carries project context so an adapter can honour ignore globs.
	Config *config.Config
	// Components is the resolved inventory, for engines that assess what was
	// found rather than reading the tree themselves.
	//
	// Empty during the first pass, because it is what the first pass produces.
	// An engine that needs it reports itself unavailable until it has one,
	// which is the same answer a DAST engine gives with no target configured.
	Components []PackageNode
	// GitHubToken, when set, is handed to zizmor for its online audits, and to
	// no other engine. The caller decides where it comes from: a CLI run takes
	// it from its own environment, a hosted scan mints one for the repository.
	GitHubToken string
}

// Scanner is one security engine.
type Scanner interface {
	// Name is the stable identifier used in config and in Finding.Scanner.
	Name() string
	// Categories reports which evidence kinds this engine can produce.
	Categories() []finding.Category
	// Available reports whether the engine can run against this target, and
	// why not if it cannot. The target is passed because availability is not
	// only about a binary being installed: a DAST engine with no configured
	// URL is unavailable in exactly the same sense, and reporting that as a
	// scan failure would mark every unconfigured project as degraded.
	Available(ctx context.Context, t Target) (bool, string)
	// Scan runs the engine and returns canonical findings.
	Scan(ctx context.Context, t Target) ([]finding.Finding, error)
}

// Result records what one engine did, including the reason it did nothing.
// A scan that silently omits an engine is worse than one that reports the
// gap: the gate would pass on evidence it never actually collected.
type Result struct {
	Scanner   string            `json:"scanner"`
	Available bool              `json:"available"`
	Skipped   bool              `json:"skipped"`
	Reason    string            `json:"reason,omitempty"`
	Findings  []finding.Finding `json:"-"`
	// Graph is the dependency graph this engine observed, when it reports one.
	Graph      *PackageGraph `json:"-"`
	Count      int           `json:"count"`
	Duration   time.Duration `json:"-"`
	DurationMS int64         `json:"duration_ms"`
	Err        error         `json:"-"`
	Error      string        `json:"error,omitempty"`
	// Rules names where this engine's rules came from, for engines whose
	// ruleset is configurable.
	//
	// Reported because the alternative is a silent divergence: running the
	// engine by hand with one ruleset and DragonGuard with another produces
	// different findings from what looks like the same tool, and nothing on
	// screen says why. An unconfigured project falls back to the bundled
	// pack, which is a good default and a surprising one to discover by
	// comparing outputs.
	Rules []string `json:"rules,omitempty"`
	// Suppressed counts results the engine silenced in source -- a nosemgrep
	// comment and the like -- which are honoured rather than reported.
	//
	// Counted rather than dropped in silence, for the reason every other
	// filter here reports itself: a suppression nobody can see is
	// indistinguishable from a scanner that stopped looking.
	Suppressed int `json:"suppressed,omitempty"`
	// Upstream lists dependencies whose own project scores low. Context for
	// whoever chose them, not findings: see Upstream.
	Upstream []Upstream `json:"upstream,omitempty"`
}

// Upstream is how the project behind a dependency is run, as OpenSSF Scorecard
// measures it.
//
// Not a finding, because it does not describe a flaw. Small, finished libraries
// score low for having no fuzzer or branch protection, and ranking that beside
// vulnerabilities reads as suspicion of somebody's work.
type Upstream struct {
	Package string  `json:"package"`
	Version string  `json:"version"`
	Score   float64 `json:"score"`
	// Quiet means no recent commits or releases.
	Quiet bool `json:"quiet,omitempty"`
	// Weakest names the checks that pull the score down.
	Weakest []string `json:"weakest,omitempty"`
	URL     string   `json:"url,omitempty"`
}

// UpstreamScanner is implemented by engines that also assess the projects
// behind the dependencies.
type UpstreamScanner interface {
	ScanWithUpstream(ctx context.Context, t Target) ([]finding.Finding, []Upstream, error)
}

// SuppressionCounter is implemented by engines that honour in-source
// suppressions, so a scan can say how many it respected.
//
// Read immediately after Scan, in the same goroutine, which is what makes a
// count held on the adapter safe: one Scan per engine per pass.
type SuppressionCounter interface {
	SuppressedInLastScan() int
}

// InventoryScanner is implemented by engines that assess the resolved
// inventory rather than reading the source tree.
//
// They run in a second pass, because what they read is what the first pass
// produces. Declaring it rather than naming them lets the pipeline hold them
// back, and lets anything checking engine availability up front know not to
// ask -- an engine that needs an inventory is correctly unavailable before
// there is one, which is a fact about ordering rather than about the engine
// being broken.
type InventoryScanner interface {
	NeedsInventory() bool
}

// ImageScanner is implemented by engines that can read a container image.
//
// Opt-in, so that an engine which has never heard of Target.Image is left out
// of an image scan rather than quietly scanning the working directory and
// having its findings attributed to the image.
type ImageScanner interface {
	ScansImages() bool
}

// ReadsImages reports whether an engine has anything to say about an image.
// One that assesses the inventory does: it never reads Dir, and by the time it
// runs the inventory is the image's.
func ReadsImages(s Scanner) bool {
	if img, ok := s.(ImageScanner); ok && img.ScansImages() {
		return true
	}
	inv, ok := s.(InventoryScanner)
	return ok && inv.NeedsInventory()
}

// ImageCategories returns the evidence kinds the registered engines can
// produce from a container image, whether or not they are installed.
func (r *Registry) ImageCategories() []finding.Category {
	var out []finding.Category
	for _, s := range r.All() {
		if ReadsImages(s) {
			out = append(out, s.Categories()...)
		}
	}
	return out
}

// InventoryScanners returns the registered engines that assess the inventory.
func (r *Registry) InventoryScanners() []string {
	var out []string
	for _, s := range r.All() {
		if inv, ok := s.(InventoryScanner); ok && inv.NeedsInventory() {
			out = append(out, s.Name())
		}
	}
	return out
}

// RuleReporter is implemented by engines whose ruleset is configurable, so a
// scan can say which rules produced its findings.
//
// A separate method rather than a field on the adapter: resolution depends on
// the target, engines run concurrently, and a value stashed on the scanner
// during Scan would be shared mutable state for the sake of a log line.
type RuleReporter interface {
	RulesFor(t Target) []string
}

// Registry holds the available adapters.
type Registry struct {
	mu       sync.RWMutex
	scanners map[string]Scanner
}

func NewRegistry() *Registry {
	return &Registry{scanners: make(map[string]Scanner)}
}

func (r *Registry) Register(s Scanner) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.scanners[s.Name()] = s
}

func (r *Registry) Get(name string) (Scanner, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	s, ok := r.scanners[name]
	return s, ok
}

// Names returns registered scanner names in stable order.
func (r *Registry) Names() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.scanners))
	for n := range r.scanners {
		out = append(out, n)
	}
	sort.Strings(out)
	return out
}

// All returns every registered scanner in stable order.
func (r *Registry) All() []Scanner {
	names := r.Names()
	out := make([]Scanner, 0, len(names))
	for _, n := range names {
		if s, ok := r.Get(n); ok {
			out = append(out, s)
		}
	}
	return out
}

// ForCategories returns the scanners that can produce any of the given
// categories. An empty list means every scanner.
func (r *Registry) ForCategories(cats []finding.Category) []Scanner {
	if len(cats) == 0 {
		return r.All()
	}
	want := make(map[finding.Category]bool, len(cats))
	for _, c := range cats {
		want[c] = true
	}
	var out []Scanner
	for _, s := range r.All() {
		for _, c := range s.Categories() {
			if want[c] {
				out = append(out, s)
				break
			}
		}
	}
	return out
}

// RunOptions tunes a scan pass.
type RunOptions struct {
	// Only restricts the run to these scanner names when non-empty.
	Only []string
	// Except excludes these scanner names. Used to hold back engines that
	// assess the inventory until there is one to assess.
	Except []string
	// Categories restricts the run to engines producing these categories.
	Categories []finding.Category
	// Concurrency caps engines running at once. Zero means one per engine.
	Concurrency int
	// Timeout bounds a single engine. Zero means no per-engine bound.
	Timeout time.Duration
	// OnStart, when set, is called as each engine begins.
	OnStart func(name string)
	// OnDone, when set, is called as each engine finishes.
	OnDone func(Result)
}

// Run executes the selected engines and returns their results in stable order.
//
// An engine that is unavailable or that fails does not abort the pass. The
// caller gets a partial result plus an explicit record of what was missed, and
// decides whether that is good enough to gate on.
func (r *Registry) Run(ctx context.Context, t Target, opts RunOptions) []Result {
	scanners := r.ForCategories(opts.Categories)
	if len(opts.Only) > 0 {
		want := make(map[string]bool, len(opts.Only))
		for _, n := range opts.Only {
			want[n] = true
		}
		var filtered []Scanner
		for _, s := range scanners {
			if want[s.Name()] {
				filtered = append(filtered, s)
			}
		}
		scanners = filtered
	}

	if len(opts.Except) > 0 {
		skip := make(map[string]bool, len(opts.Except))
		for _, n := range opts.Except {
			skip[n] = true
		}
		var kept []Scanner
		for _, s := range scanners {
			if !skip[s.Name()] {
				kept = append(kept, s)
			}
		}
		scanners = kept
	}

	conc := opts.Concurrency
	if conc <= 0 {
		conc = len(scanners)
	}
	if conc <= 0 {
		return nil
	}

	results := make([]Result, len(scanners))
	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for i, s := range scanners {
		wg.Add(1)
		go func(i int, s Scanner) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			res := Result{Scanner: s.Name()}
			if t.Image != "" && !ReadsImages(s) {
				res.Skipped = true
				res.Reason = "reads source code, not container images"
				results[i] = res
				if opts.OnDone != nil {
					opts.OnDone(res)
				}
				return
			}
			if rr, ok := s.(RuleReporter); ok {
				res.Rules = rr.RulesFor(t)
			}
			if opts.OnStart != nil {
				opts.OnStart(s.Name())
			}

			// A panic in one adapter must not take down a security scan that
			// other engines have already contributed evidence to.
			defer func() {
				if p := recover(); p != nil {
					res.Err = fmt.Errorf("scanner %s panicked: %v", s.Name(), p)
					res.Error = res.Err.Error()
					results[i] = res
				}
			}()

			start := time.Now()
			ok, reason := s.Available(ctx, t)
			res.Available = ok
			if !ok {
				res.Skipped = true
				res.Reason = reason
				res.Duration = time.Since(start)
				res.DurationMS = res.Duration.Milliseconds()
				results[i] = res
				if opts.OnDone != nil {
					opts.OnDone(res)
				}
				return
			}

			runCtx := ctx
			if opts.Timeout > 0 {
				var cancel context.CancelFunc
				runCtx, cancel = context.WithTimeout(ctx, opts.Timeout)
				defer cancel()
			}

			var (
				fs  []finding.Finding
				err error
			)
			// Take the dependency graph from any engine that offers one, in
			// the same pass, rather than re-reading the lockfiles for it.
			if gs, ok := s.(GraphScanner); ok {
				fs, res.Graph, err = gs.ScanWithGraph(runCtx, t)
			} else if us, ok := s.(UpstreamScanner); ok {
				fs, res.Upstream, err = us.ScanWithUpstream(runCtx, t)
			} else {
				fs, err = s.Scan(runCtx, t)
			}
			res.Duration = time.Since(start)
			res.DurationMS = res.Duration.Milliseconds()
			if err != nil {
				res.Err = err
				res.Error = err.Error()
			}
			res.Findings = fs
			if sc, ok := s.(SuppressionCounter); ok {
				res.Suppressed = sc.SuppressedInLastScan()
			}
			res.Count = len(fs)
			results[i] = res
			if opts.OnDone != nil {
				opts.OnDone(res)
			}
		}(i, s)
	}
	wg.Wait()
	return results
}

// Collect flattens engine results into one finding set, normalizing each.
func Collect(results []Result, now time.Time) []finding.Finding {
	var out []finding.Finding
	seen := make(map[string]int)
	for _, r := range results {
		for _, f := range r.Findings {
			f.Normalize(now)
			// The same problem found by two engines is one problem for the
			// developer. Merge rather than drop: each engine usually knows
			// something the other does not.
			if idx, dup := seen[f.Fingerprint]; dup {
				out[idx].Merge(f)
				continue
			}
			seen[f.Fingerprint] = len(out)
			out = append(out, f)
		}
	}
	return out
}

// LookPath reports where an engine binary is, and a usable reason if it is
// neither on PATH nor installed by `dragon engines --install`.
func LookPath(bin string) (string, bool, string) {
	p, ok := engines.Find(bin)
	if !ok {
		return "", false, fmt.Sprintf("%s not found; `dragon engines --install` installs it", bin)
	}
	return p, true, ""
}
