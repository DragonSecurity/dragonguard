// Package pipeline wires the control plane together: evidence in, decision
// out.
//
// The stage order is load-bearing and worth stating explicitly, because
// several stages read what earlier ones wrote:
//
//	scan       engines produce raw evidence
//	normalize  evidence becomes canonical findings
//	diff       findings are compared against the recorded baseline
//	enrich     EPSS and KEV are attached
//	score      Dragon Risk runs, needing enrichment and the new/old diff
//	policy     CEL runs, needing risk scores it can reference and adjust
//	aggregate  the scorecard is built from post-policy risk
//	gate       the baseline breaks the circuit or does not
package pipeline

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/baseline"
	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/enrich"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/ignore"
	"github.com/DragonSecurity/dragonguard/pkg/policy"
	"github.com/DragonSecurity/dragonguard/pkg/remediate"
	"github.com/DragonSecurity/dragonguard/pkg/report"
	"github.com/DragonSecurity/dragonguard/pkg/risk"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/dast"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/gitleaks"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/opengrep"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/osv"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/supplychain"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/trivy"
	"github.com/DragonSecurity/dragonguard/pkg/scanner/zizmor"
	"github.com/DragonSecurity/dragonguard/pkg/scorecard"
	"github.com/DragonSecurity/dragonguard/pkg/ships"
	"github.com/DragonSecurity/dragonguard/pkg/state"
	"github.com/DragonSecurity/dragonguard/pkg/vcs"
)

// Options control one scan.
type Options struct {
	Dir string
	// Image, when set, is scanned instead of Dir. Dir still supplies the
	// configuration, policies and state directory, but nothing in it is
	// evidence: see the places Image is consulted below.
	Image string
	// Published scans the images listed under images.published instead of Dir,
	// as one scan with one verdict.
	Published bool
	// RepositoryImages lets a scan of Dir download the images its Dockerfiles
	// and workflows name, when images.used asks for it.
	//
	// The caller's decision because the names are the repository's. A CLI run
	// already trusts the checkout it was pointed at; a server scanning
	// strangers' repositories would be fetching from any host they write down,
	// including ones only the server can reach.
	RepositoryImages bool

	Config   *config.Config
	Baseline *baseline.Baseline

	// Only restricts which engines run.
	Only []string
	// Categories restricts which evidence kinds are collected.
	Categories []finding.Category

	// Offline disables all network access.
	Offline bool
	// Record saves this scan as the new baseline snapshot.
	Record bool
	// Timeout bounds a single engine.
	EngineTimeout time.Duration

	// GitHubToken is handed to zizmor for its online audits, and to no other
	// engine. Never read from the environment here: engines run with an
	// allowlisted environment (see scanner.Command), and a library caller
	// holding a GITHUB_TOKEN for its own purposes has not thereby lent it to
	// a scan. The CLI fills it from GH_TOKEN, GITHUB_TOKEN or
	// ZIZMOR_GITHUB_TOKEN; a hosted scan passes a token minted for the
	// repository.
	//
	// With engines.zizmor.composite on, it also reads private actions the
	// repository names, and findings quote them. Pass a token limited to what
	// everyone who sees the report may read.
	GitHubToken string

	// Progress, when set, receives human-readable stage updates.
	Progress func(string)

	// Registry overrides the engine set. Injectable so the control plane can
	// be tested against known evidence rather than against whatever the
	// machine happens to have installed.
	Registry *scanner.Registry
}

// DefaultRegistry returns the built-in engine adapters.
func DefaultRegistry() *scanner.Registry {
	r := scanner.NewRegistry()
	r.Register(trivy.New())
	r.Register(opengrep.New())
	r.Register(gitleaks.New())
	r.Register(osv.New())
	r.Register(zizmor.New())
	// DAST engines refuse to run without an explicitly configured target, so
	// registering them is safe: an unconfigured project simply reports the
	// API dimension as unassessed rather than scanning something by accident.
	r.Register(dast.NewZAP())
	r.Register(dast.NewSchemathesis())
	// Assesses the inventory the others produce, so it runs in a second pass
	// and reports itself unavailable until there is one.
	r.Register(supplychain.New())
	return r
}

// Run executes the full pipeline.
func Run(ctx context.Context, opts Options) (*report.Result, error) {
	cfg := opts.Config
	if cfg == nil {
		return nil, fmt.Errorf("no configuration supplied")
	}
	if opts.Offline {
		cfg.Offline = true
	}

	progress := opts.Progress
	if progress == nil {
		progress = func(string) {}
	}

	// Before anything else. A setting this build does not understand behaves
	// exactly like one that was never written, so a person reading a config
	// that plainly contains the thing they configured has no way to tell that
	// it did nothing -- which is how an afternoon goes into a block that was
	// silently discarded at load.
	if note := cfg.UnrecognizedNote(); note != "" {
		progress(note)
	}
	if note := cfg.DroppedNote(); note != "" {
		progress(note)
	}

	// --- scan ---
	reg := opts.Registry
	if reg == nil {
		reg = DefaultRegistry()
	}
	only := opts.Only
	if len(only) == 0 {
		// A disabled engine is a deliberate choice, not an outage; honour it.
		for _, s := range reg.All() {
			if ec, ok := cfg.Engines[s.Name()]; ok && !ec.IsEnabled() {
				continue
			}
			only = append(only, s.Name())
		}
	}

	target := scanner.Target{Dir: opts.Dir, Image: opts.Image, Config: cfg, GitHubToken: opts.GitHubToken}
	runOpts := scanner.RunOptions{
		Only: only,
		// Held back for the second pass: these assess the components the
		// lockfile readers resolve, and there are none yet.
		Except:     reg.InventoryScanners(),
		Categories: opts.Categories,
		Timeout:    opts.EngineTimeout,
		OnStart:    func(n string) { progress("scanning: " + n) },
		OnDone: func(r scanner.Result) {
			switch {
			case r.Skipped:
				progress(fmt.Sprintf("skipped %s: %s", r.Scanner, r.Reason))
			case r.Error != "":
				progress(fmt.Sprintf("%s failed: %s", r.Scanner, r.Error))
			default:
				progress(fmt.Sprintf("%s: %d findings", r.Scanner, r.Count))
			}
		},
	}

	// An image nothing could read is a scan that did not happen. For a
	// directory a failed engine degrades the result, because the others still
	// looked; here there is usually only one, and a mistyped image name would
	// otherwise score 100 and pass.
	var engineResults []scanner.Result
	var imageBase string
	if opts.scansImages() {
		targets, name, err := imageTargets(opts, cfg)
		if err != nil {
			return nil, err
		}
		imageBase = name
		target.NamedByRepository = opts.Published
		if engineResults, err = scanImages(ctx, reg, targets, target, runOpts); err != nil {
			return nil, err
		}
	} else {
		engineResults = reg.Run(ctx, target, runOpts)
	}

	// --- normalize ---
	now := time.Now().UTC()
	findings := scanner.Collect(engineResults, now)

	graph := scanner.NewPackageGraph()
	for _, r := range engineResults {
		graph.Merge(r.Graph)
	}

	// --- establish what actually ships ---
	//
	// Before the second pass, because the upstream-posture engine reads
	// dev_only off the components it is handed, and before the risk model for
	// the same reason: a build-only dependency is a different risk from one the
	// server links, and that has to be known before anything scores it.
	components := graph.Sorted()
	shipsReport := resolveShipped(ctx, opts, cfg, components, findings)
	if note := shipsReport.Note(); note != "" {
		progress(note)
	}

	// --- second pass: engines that assess the inventory ---
	//
	// Separate because the question is different. The first pass reads the
	// tree; this one reads what the tree resolved to, which does not exist
	// until the first pass has finished. Running it in the same pass would
	// mean assessing an empty inventory and reporting the dimension clean.
	if len(components) > 0 {
		inventoryTarget := target
		inventoryTarget.Components = components
		engineResults = append(engineResults, reg.Run(ctx, inventoryTarget, scanner.RunOptions{
			Only:       reg.InventoryScanners(),
			Categories: opts.Categories,
			Timeout:    opts.EngineTimeout,
			OnStart:    func(n string) { progress("scanning: " + n) },
			OnDone: func(r scanner.Result) {
				switch {
				case r.Skipped:
					progress(fmt.Sprintf("skipped %s: %s", r.Scanner, r.Reason))
				case r.Error != "":
					progress(fmt.Sprintf("%s failed: %s", r.Scanner, r.Error))
				default:
					progress(fmt.Sprintf("%s: %d findings", r.Scanner, r.Count))
				}
			},
		})...)
		findings = append(findings, scanner.Collect(engineResults[len(engineResults)-1:], now)...)
	}

	// --- actions the repository uses from others ---
	if r := scanUsedActions(ctx, opts, cfg, reg, only); r != nil {
		switch {
		case r.Skipped:
			progress("skipped composite: " + r.Reason)
		case r.Error != "":
			progress("composite failed: " + r.Error)
		default:
			progress(fmt.Sprintf("composite: %d findings", r.Count))
		}
		engineResults = append(engineResults, *r)
		findings = append(findings, scanner.Collect([]scanner.Result{*r}, now)...)
	}

	// --- images the repository is built from ---
	//
	// Last, and appended: everything above reasons about the project's own
	// dependencies, and what is inside a base image is not one.
	if r := scanUsedImages(ctx, opts, cfg, reg, only); r != nil {
		switch {
		case r.Skipped:
			progress("skipped images: " + r.Reason)
		case r.Error != "":
			progress("images failed: " + r.Error)
		default:
			progress(fmt.Sprintf("images: %d findings", r.Count))
		}
		engineResults = append(engineResults, *r)
		findings = append(findings, scanner.Collect([]scanner.Result{*r}, now)...)
	}

	// Apply the configured ignore list to every engine's output, not just the
	// engines that happen to have an exclude flag. Trivy, OpenGrep and OSV are
	// each handed the list; Gitleaks has no flag to hand it to, so a path in
	// `ignore:` was scanned and reported regardless of the configuration
	// saying otherwise. Enforcing it here is what makes the list mean the same
	// thing for all of them, and for the next engine added.
	//
	// Not to an image's: the list names paths in the repository, and a path
	// inside an image that happens to match is a different file.
	var excludedReport ignore.Report
	if !opts.scansImages() {
		findings, excludedReport = ignore.Filter(ignore.New(cfg.Ignore), opts.Dir, findings)
		if note := excludedReport.Note(); note != "" {
			progress(note)
		}
	}

	// Drop findings in files git deliberately excludes, before anything
	// downstream counts them. Engines scan the working tree, which includes a
	// developer's local .env and any gitignored key material -- files that
	// were never committed and so were never disclosed. Reporting those as
	// critical secrets is a false positive that pushes genuine findings off
	// the page, and it can trip a gate on its own.
	//
	// Everything in an image has been shipped, whatever git thinks of a file
	// with the same path here.
	var ignoreReport vcs.FilterReport
	if !cfg.ScanIgnoredFiles && !opts.scansImages() {
		findings, ignoreReport = vcs.FilterIgnored(vcs.Open(ctx, opts.Dir), findings)
		if note := ignoreReport.Note(); note != "" {
			progress(note)
		}
	}

	// --- diff against the recorded baseline ---
	branch, commit := gitInfo(opts.Dir)
	// The gate compares against the default branch, not the branch in hand.
	// "Does merging this make main worse" is the question; a branch measured
	// against its own last scan answers "is this worse than it was an hour
	// ago", which a branch that is already below main passes trivially.
	base := defaultBranch(opts.Dir, cfg.DefaultBranch)
	snapshot := branch
	if opts.scansImages() {
		// An image has its own history. Compared against the repository's, it
		// reads as a collapse in posture nobody caused, and recording it would
		// replace the bar every pull request is held to. The checkout's branch
		// and commit are left off too, since nothing says the image came from
		// them.
		branch, commit = "", ""
		base = imageBase
		snapshot = base
	}
	store := state.New(cfg.StatePath())
	prev, err := store.Load(base)
	if err != nil {
		// A corrupt snapshot must not silently become "no baseline", which
		// would make every finding look new and every regression invisible.
		return nil, fmt.Errorf("load baseline snapshot: %w", err)
	}
	_, fixed := state.MarkNew(findings, prev)

	// --- enrich ---
	progress("enriching with EPSS and KEV")
	enricher := enrich.New(enrich.Options{
		CacheDir: cfg.StatePath(),
		Offline:  cfg.Offline,
	})
	enrichReport := enricher.Enrich(ctx, findings)

	// Supply-chain posture must land before scoring: it is the evidence that
	// makes Dragon Risk's supply-chain component scoreable at all, and a
	// component scored after the fact would not be in the weighting.
	//
	// Neither it nor remediation is asked about the contents of the images the
	// repository uses, which are always last.
	own := findings
	if !opts.scansImages() {
		for i := range findings {
			if len(findings[i].Images()) > 0 {
				own = findings[:i]
				break
			}
		}
	}
	progress("resolving upstream supply-chain posture")
	enrichReport.SupplyChain = enricher.SupplyChain(ctx, own)

	// --- remediate ---
	// Before scoring, because remediation decides whether a fix is available,
	// which is itself a scored component.
	progress("resolving remediation paths")
	resolver := remediate.New()
	resolver.Offline = cfg.Offline
	resolver.Graph = graph
	resolver.Apply(ctx, own, remediate.NewInventory(own, graph))

	// --- score ---
	riskEngine := risk.New(cfg.Asset)
	riskEngine.ScoreAll(findings)

	// --- policy ---
	policyEngine, err := policy.NewEngine()
	if err != nil {
		return nil, err
	}
	policyPaths := resolvePolicyPaths(cfg)
	if len(policyPaths) > 0 {
		if err := policyEngine.LoadPaths(policyPaths); err != nil {
			return nil, err
		}
	}
	// After the packs, so a hand-written rule can still be the last word on a
	// licence the project has an opinion about.
	if err := policyEngine.LoadLicensePolicy(cfg.Licenses); err != nil {
		return nil, err
	}
	// Last, so an acceptance is the final word. It is the most specific
	// statement a project can make -- this finding, reviewed, by this person --
	// and a pack rule that outranked it would make the register look broken.
	expiredAcceptances, err := policyEngine.LoadAcceptances(now, cfg.Accept)
	if err != nil {
		return nil, err
	}
	if n := len(policyEngine.Rules()); n > 0 {
		progress(fmt.Sprintf("loaded %d policy rules", n))
	}
	scanCtx := map[string]any{
		"project":        cfg.Project,
		"branch":         branch,
		"commit":         commit,
		"total_findings": int64(len(findings)),
	}
	evaluations := policyEngine.EvaluateAll(findings, cfg.Asset, scanCtx)

	acceptReport := report.AcceptanceReport{
		Entries: len(cfg.Accept) - len(expiredAcceptances),
		Expired: expiredAcceptances,
	}
	for i := range findings {
		for _, tag := range findings[i].PolicyTags {
			if tag == "accepted" {
				acceptReport.Applied++
				break
			}
		}
	}
	acceptReport.Unmatched = unmatchedAcceptances(cfg, opts.scansImages(), expiredAcceptances, evaluations)
	if note := acceptReport.ExpiredNote(); note != "" {
		progress(note)
	}

	// A policy risk_boost changes the score, so the rating it implies has to
	// be recomputed. Leaving a stale rating would let a boosted finding be
	// counted in the wrong bucket by every gate downstream.
	for i := range findings {
		findings[i].RiskRating = risk.Rate(findings[i].RiskScore)
	}
	finding.SortByRisk(findings)

	// --- aggregate ---
	assessed := assessedDimensions(engineResults, reg)
	supported := supportedDimensions(reg, engineResults)
	var enginesRun, enginesUnavailable, enginesFailed []string
	for _, r := range engineResults {
		switch {
		case !r.Available:
			enginesUnavailable = append(enginesUnavailable, r.Scanner)
		case r.Error != "":
			enginesFailed = append(enginesFailed, r.Scanner)
		default:
			enginesRun = append(enginesRun, r.Scanner)
		}
	}

	sc := scorecard.Build(scorecard.Input{
		Project:             cfg.Project,
		Asset:               cfg.Asset.Name,
		Commit:              commit,
		Branch:              branch,
		Findings:            findings,
		Evaluations:         evaluations,
		EnginesRun:          enginesRun,
		EnginesUnavailable:  enginesUnavailable,
		EnginesFailed:       enginesFailed,
		AssessedDimensions:  assessed,
		SupportedDimensions: supported,
		Notes:               enrichReport.Notes,
	})

	// --- gate ---
	bl := opts.Baseline
	if bl == nil {
		bl = baseline.Default()
	}
	// Said out loud, the way the policy packs are. Every threshold in the
	// output comes from this file, but a reader cannot tell a loaded baseline
	// from the built-in defaults by looking at the numbers -- and when the
	// regression row says nothing was recorded, the natural conclusion is that
	// the file was not read at all. Naming it settles that before it is asked.
	if bl.Path != "" {
		progress("baseline: " + bl.Path)
	} else {
		progress("baseline: built-in defaults (none configured)")
	}
	var prevCard *scorecard.Scorecard
	if prev != nil {
		prevCard = prev.Scorecard
	}
	if opts.scansImages() {
		bl = baselineForImage(bl, reg)
	}
	decision := bl.Evaluate(sc, prevCard, findings)

	// --- record ---
	if opts.Record {
		if err := store.Save(snapshot, sc, findings); err != nil {
			return nil, fmt.Errorf("record baseline: %w", err)
		}
		if base != "" && snapshot != base {
			// Said out loud because it is the obvious mistake: recording on a
			// feature branch looks like it has set the bar, and the gate will
			// go on comparing against the default branch regardless.
			progress(fmt.Sprintf("recorded snapshot for %s; the gate compares against %s, so this does not change it", branch, base))
		} else {
			progress("recorded baseline snapshot")
		}
	}

	return &report.Result{
		DragonVersion:   report.Version,
		Ignored:         ignoreReport,
		Excluded:        excludedReport,
		Unrecognized:    cfg.Unrecognized,
		DroppedSettings: cfg.Dropped,
		UnresolvedVars:  cfg.Unresolved,
		// Names only: the values are credentials and this struct is
		// serialized into artifacts people share.
		DASTAuthHeaders: dastHeaderNames(cfg),
		Accepted:        acceptReport,
		Components:      components,
		Ships:           shipsReport,
		Scorecard:       sc,
		Decision:        decision,
		Findings:        findings,
		Evaluations:     evaluations,
		Engines:         engineResults,
		Enrichment:      enrichReport,
		Fixed:           fixed,
	}, nil
}

// assessedDimensions reports which scorecard dimensions had an engine that
// actually ran successfully.
//
// This is computed from engines, not from findings. Deriving it from findings
// would make "no findings" and "nobody looked" identical, which is precisely
// the confusion the whole Assessed flag exists to prevent.
func assessedDimensions(results []scanner.Result, reg *scanner.Registry) map[string]bool {
	ran := make(map[string]bool)
	for _, r := range results {
		if r.Skipped || r.Error != "" {
			continue
		}
		ran[r.Scanner] = true
	}
	out := make(map[string]bool)
	for name := range ran {
		s, ok := reg.Get(name)
		if !ok {
			continue
		}
		for _, c := range s.Categories() {
			out[c.Dimension()] = true
		}
	}
	return out
}

// supportedDimensions reports which dimensions an engine could actually have
// covered on this run.
//
// Availability is the test, not registration. An engine whose binary is
// missing, or which has no target configured, covers nothing -- so its
// dimension is a standing coverage gap rather than a failure of this scan.
// Subtracting assessed from supported therefore leaves exactly the engines
// that could have run and did not, which is the set worth warning about.
func supportedDimensions(reg *scanner.Registry, results []scanner.Result) map[string]bool {
	out := map[string]bool{}
	for _, r := range results {
		if !r.Available {
			continue
		}
		s, ok := reg.Get(r.Scanner)
		if !ok {
			continue
		}
		for _, c := range s.Categories() {
			out[c.Dimension()] = true
		}
	}
	return out
}

func resolvePolicyPaths(cfg *config.Config) []string {
	var out []string
	for _, p := range cfg.Policies {
		out = append(out, cfg.Resolve(p))
	}
	if len(out) > 0 {
		return out
	}
	// Fall back to a conventional location so a project that drops policies
	// into policies/ gets them without also editing config.
	for _, candidate := range []string{"policies", ".dragon/policies"} {
		p := cfg.Resolve(candidate)
		if st, err := os.Stat(p); err == nil && st.IsDir() {
			return []string{p}
		}
	}
	return nil
}

// gitInfo reads the branch and commit, tolerating a non-repository.
// defaultBranch resolves the branch the gate measures against.
//
// Configuration wins, then the remote's own idea of its trunk, then a local
// main or master. Empty when none of those exist -- a directory that is not a
// repository has no default branch, and inventing one would silently compare a
// scan against a snapshot belonging to something else.
func defaultBranch(dir, configured string) string {
	if configured != "" {
		return configured
	}
	run := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return ""
	}
	if ref := run("symbolic-ref", "--short", "refs/remotes/origin/HEAD"); ref != "" {
		return strings.TrimPrefix(ref, "origin/")
	}
	for _, candidate := range []string{"main", "master"} {
		if run("rev-parse", "--verify", "--quiet", "refs/heads/"+candidate) != "" {
			return candidate
		}
	}
	return ""
}

func gitInfo(dir string) (branch, commit string) {
	run := func(args ...string) string {
		cmd := exec.Command("git", args...)
		cmd.Dir = dir
		out, err := cmd.Output()
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(out))
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err != nil {
		return "", ""
	}
	return run("rev-parse", "--abbrev-ref", "HEAD"), run("rev-parse", "HEAD")
}

// resolveShipped establishes which Go dependencies reach production, and says
// what happened when it cannot.
//
// Silence would be the wrong outcome either way. Go records nothing about
// build-only dependencies, so before this the answer was an unqualified "every
// dependency ships" -- a claim, not a gap, and one that made the built-in rule
// for build-only dependencies inert without anything on screen saying so.
func resolveShipped(
	ctx context.Context,
	opts Options,
	cfg *config.Config,
	components []scanner.PackageNode,
	findings []finding.Finding,
) ships.Report {
	var hasGo bool
	for _, c := range components {
		if !c.Root && isGoEcosystem(c.Ecosystem) {
			hasGo = true
			break
		}
	}
	if !hasGo || opts.scansImages() {
		// Nothing to say. What is in an image has shipped, and the repository's
		// own closure says nothing about it. Every other ecosystem records this in its manifest.
		return ships.Report{}
	}
	if len(cfg.Ships) == 0 {
		return ships.Report{Reason: "set ships: to name the packages that reach production"}
	}

	shipped, err := ships.Resolve(ctx, opts.Dir, cfg.Ships, cfg.Offline)
	if err != nil {
		return ships.Report{Reason: err.Error()}
	}
	return ships.Apply(shipped, components, findings)
}

func isGoEcosystem(eco string) bool {
	switch strings.ToLower(strings.TrimSpace(eco)) {
	case "go", "gomod", "golang":
		return true
	}
	return false
}

// unmatchedAcceptances names entries that are in force and exempted nothing.
//
// Worth reporting because a selector is easy to get subtly wrong and
// impossible to check by reading. A supply-chain finding titled "viper has
// been quiet and scores 4.5/10" is rule supply-chain/quiet, not
// supply-chain/weak-upstream, and nothing on screen says so -- so an
// acceptance written against the wrong one is a decision somebody recorded,
// believes is in effect, and is not.
//
// An entry may also match nothing because the finding is genuinely gone, which
// is the happy case and wants the opposite response: delete the entry. Naming
// which entry is what lets the two be told apart.
func unmatchedAcceptances(cfg *config.Config, forImages bool, expired []string, evals []policy.Evaluation) []string {
	// Most of a project's acceptances are about its source, so against an image
	// they match nothing without anything being wrong with them.
	if len(cfg.Accept) == 0 || forImages {
		return nil
	}
	fired := map[string]bool{}
	for _, ev := range evals {
		for _, res := range ev.Results {
			if strings.HasPrefix(res.RuleID, policy.AcceptRulePrefix) {
				fired[res.RuleID] = true
			}
		}
	}
	lapsed := make(map[string]bool, len(expired))
	for _, e := range expired {
		lapsed[e] = true
	}

	var out []string
	for _, a := range cfg.Accept {
		if fired[policy.AcceptRuleID(a)] {
			continue
		}
		// An expired entry already has its own, more specific line.
		if lapsed[a.Label()+" (expired "+a.Expires+")"] {
			continue
		}
		out = append(out, a.Label())
	}
	return out
}

// dastHeaderNames lists the configured DAST header names, never their values.
func dastHeaderNames(cfg *config.Config) []string {
	hs := cfg.DAST.SortedHeaders()
	if len(hs) == 0 {
		return nil
	}
	out := make([]string, 0, len(hs))
	for _, h := range hs {
		out = append(out, h[0])
	}
	return out
}
