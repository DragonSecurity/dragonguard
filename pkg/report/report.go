// Package report renders scan results for humans and for machines.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/DragonSecurity/dragonguard/pkg/baseline"
	"github.com/DragonSecurity/dragonguard/pkg/enrich"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/ignore"
	"github.com/DragonSecurity/dragonguard/pkg/images"
	"github.com/DragonSecurity/dragonguard/pkg/policy"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
	"github.com/DragonSecurity/dragonguard/pkg/scorecard"
	"github.com/DragonSecurity/dragonguard/pkg/ships"
	"github.com/DragonSecurity/dragonguard/pkg/vcs"
)

// Result bundles everything one scan produced.
type Result struct {
	Scorecard   *scorecard.Scorecard `json:"scorecard"`
	Decision    *baseline.Decision   `json:"decision"`
	Findings    []finding.Finding    `json:"findings"`
	Evaluations []policy.Evaluation  `json:"policy_evaluations,omitempty"`
	Engines     []scanner.Result     `json:"engines"`
	Enrichment  enrich.Report        `json:"enrichment"`
	Fixed       int                  `json:"fixed_since_baseline"`
	// Ignored records findings excluded because git ignores their file.
	// Surfaced rather than dropped silently: a filter nobody can see is
	// indistinguishable from a scanner that missed something.
	Ignored vcs.FilterReport `json:"ignored"`
	// DragonVersion is the build that produced this scan.
	//
	// Recorded because the engine changes what it reports: a release that
	// alters fingerprints, honours a suppression it previously ignored, or
	// adds a rule moves the numbers without a line of the scanned code
	// changing. Without it, a posture drop is indistinguishable from an
	// upgrade, and the first question about any surprising scan -- what
	// produced this -- has no answer in the artifact itself.
	DragonVersion string `json:"dragon_version,omitempty"`
	// Components is every package the scan observed, not only the ones that
	// carry a finding.
	//
	// A scan that finds nothing has still learned something: which components
	// this project resolved, at which versions, and how they reach each other.
	// Without it the only components anybody can see are the ones that already
	// went wrong, so "which projects use this package" is unanswerable and a
	// advisory published tomorrow has nothing to match against until somebody
	// happens to scan again.
	Components []scanner.PackageNode `json:"components,omitempty"`
	// Excluded records findings removed by the `ignore:` list in the
	// configuration, kept separate from Ignored because the two are different
	// claims: git excludes a file from the repository, `ignore:` excludes a
	// path from the scan, and only the second one is a decision this project
	// made about what it does not want to hear about.
	Excluded ignore.Report `json:"excluded"`
	// Accepted records the standing exceptions the acceptance register applied,
	// and the ones that have run out.
	Accepted AcceptanceReport `json:"accepted"`
	// Ships records whether build-only dependencies could be told apart from
	// the ones that reach production, and how many there were.
	Ships ships.Report `json:"ships"`
	// Unrecognized names configuration keys this build read and did not
	// understand -- a typo, or a block written for a newer release.
	Unrecognized []string `json:"unrecognized_config,omitempty"`
	// DroppedSettings names configuration removed because a variable it
	// referenced could not be resolved.
	DroppedSettings []string `json:"dropped_settings,omitempty"`
	// UnresolvedVars names the variables that were not available.
	UnresolvedVars []string `json:"unresolved_vars,omitempty"`
	// DASTAuthHeaders names the headers the dynamic engines were given.
	//
	// Names only. The values are credentials, and a report is a file that gets
	// attached to tickets, uploaded as a CI artifact and pasted into chat.
	//
	// Reported at all because the difference between an authenticated scan and
	// an unauthenticated one is most of the findings, and nothing else on
	// screen distinguishes them: an unauthenticated run of an authenticated
	// API finds the login wall and calls it clean.
	DASTAuthHeaders []string `json:"dast_auth_headers,omitempty"`
}

// AcceptanceReport summarises what the `accept:` register did to this scan.
type AcceptanceReport struct {
	// Entries is how many acceptances were in force.
	Entries int `json:"entries"`
	// Applied is how many findings they matched.
	//
	// Reported separately from Entries because the interesting case is zero: a
	// register whose entries match nothing has usually outlived the findings it
	// was written for, and nothing else on screen would say so.
	Applied int `json:"applied"`
	// Expired names acceptances whose date has passed. Their findings count
	// again, which is what the date was for.
	Expired []string `json:"expired,omitempty"`
	// Unmatched names acceptances that are in force and matched nothing.
	//
	// Named rather than merely counted, because the two reasons for it need
	// opposite responses and only the entry itself distinguishes them. The
	// finding may be genuinely gone, in which case the entry can go too. Or
	// the selector is wrong -- a rule id guessed from a finding's title, a
	// package spelled the way the report abbreviates it -- in which case
	// somebody has written down a decision that is quietly not in effect,
	// which is the failure this whole register exists to prevent.
	Unmatched []string `json:"unmatched,omitempty"`
}

// Note renders the one-line summary, or empty when the register is unused.
func (r AcceptanceReport) Note() string {
	if r.Entries == 0 {
		return ""
	}
	return fmt.Sprintf("%d finding(s) accepted by %d standing exception(s)", r.Applied, r.Entries)
}

// UnmatchedNote renders the warning for acceptances that matched nothing.
func (r AcceptanceReport) UnmatchedNote() string {
	if len(r.Unmatched) == 0 {
		return ""
	}
	return fmt.Sprintf("%d acceptance(s) matched nothing: %s",
		len(r.Unmatched), strings.Join(r.Unmatched, "; "))
}

// ExpiredNote renders the expiry warning, or empty when nothing has run out.
func (r AcceptanceReport) ExpiredNote() string {
	if len(r.Expired) == 0 {
		return ""
	}
	return fmt.Sprintf("%d acceptance(s) no longer apply: %s",
		len(r.Expired), strings.Join(r.Expired, "; "))
}

// Options tune rendering.
type Options struct {
	Color bool
	// MaxFindings caps the finding list; 0 means all.
	MaxFindings int
	// ShowAll includes findings below the "worth reading" bar.
	ShowAll bool
}

const (
	reset  = "\033[0m"
	bold   = "\033[1m"
	dim    = "\033[2m"
	red    = "\033[31m"
	green  = "\033[32m"
	yellow = "\033[33m"
	blue   = "\033[34m"
	orange = "\033[38;5;208m"
)

type painter struct{ on bool }

func (p painter) c(code, s string) string {
	if !p.on {
		return s
	}
	return code + s + reset
}

// ColorEnabled reports whether ANSI colour should be used on a stream.
func ColorEnabled(f *os.File) bool {
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if os.Getenv("TERM") == "dumb" {
		return false
	}
	st, err := f.Stat()
	if err != nil {
		return false
	}
	return st.Mode()&os.ModeCharDevice != 0
}

// Text renders the terminal report.
func Text(w io.Writer, r *Result, opts Options) error {
	p := painter{on: opts.Color}
	sc := r.Scorecard

	fmt.Fprintf(w, "\n%s\n", p.c(bold, "Dragon Scorecard"))
	fmt.Fprintln(w, rule(46))
	fmt.Fprintf(w, "  %-24s %s\n", "Overall", scoreCell(p, sc.Score, true))

	for _, name := range scorecard.Dimensions {
		d, ok := sc.Dimensions[name]
		if !ok {
			continue
		}
		label := displayName(name)
		if !d.Assessed {
			// "no engine configured" is a coverage gap; "not assessed" means
			// an engine was meant to cover this and did not. Only the second
			// is something to go and fix today.
			note := "no engine configured"
			if d.Supported {
				note = "not assessed"
			}
			fmt.Fprintf(w, "  %-24s %s\n", label, p.c(dim, note))
			continue
		}
		suffix := ""
		if d.Counts.Total > 0 {
			suffix = p.c(dim, fmt.Sprintf("   %s", countSummary(d.Counts)))
		}
		fmt.Fprintf(w, "  %-24s %s%s\n", label, scoreCell(p, d.Score, false), suffix)
	}

	// Findings worth reading now.
	top := scorecard.TopFindings(r.Findings, findingLimit(opts))
	if len(top) > 0 {
		fmt.Fprintf(w, "\n%s\n", p.c(bold, "Dragon Risk"))
		fmt.Fprintln(w, rule(46))
		for _, f := range top {
			if !opts.ShowAll && f.RiskScore < 25 {
				continue
			}
			writeFinding(w, p, f)
		}
		hidden := countAbove(r.Findings, 0) - len(top)
		if hidden > 0 {
			fmt.Fprintf(w, "  %s\n", p.c(dim, fmt.Sprintf("... and %d more", hidden)))
		}
	}

	// Baseline gate.
	if r.Decision != nil {
		fmt.Fprintf(w, "\n%s\n", p.c(bold, "Dragon Baseline"))
		fmt.Fprintln(w, rule(46))
		if len(r.Decision.Checks) == 0 {
			fmt.Fprintf(w, "  %s\n", p.c(dim, "no constraints defined"))
		}
		for _, c := range r.Decision.Checks {
			mark := p.c(green, "OK")
			if c.NotEvaluated {
				mark = p.c(dim, "--")
			} else if !c.Passed {
				if c.Verdict == baseline.VerdictWarn {
					mark = p.c(yellow, "!!")
				} else {
					mark = p.c(red, "XX")
				}
			}
			fmt.Fprintf(w, "  %s  %-30s %-22s %s\n",
				mark, truncate(c.Name, 30), c.Required, p.c(dim, c.Actual))
		}
	}

	// Engines actually run: never let the report imply coverage it lacks.
	fmt.Fprintf(w, "\n%s\n", p.c(bold, "Evidence"))
	fmt.Fprintln(w, rule(46))
	for _, e := range r.Engines {
		switch {
		case e.Skipped:
			fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(yellow, "--"), e.Scanner, p.c(dim, e.Reason))
		case e.Error != "":
			fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(red, "XX"), e.Scanner, p.c(red, truncate(e.Error, 60)))
		default:
			fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(green, "OK"), e.Scanner,
				p.c(dim, fmt.Sprintf("%d findings in %dms", e.Count, e.DurationMS)))
		}
		// Which rules produced that, for engines whose ruleset is
		// configurable. Running the engine by hand with one ruleset and
		// DragonGuard with another gives different answers from what looks
		// like the same tool, and the difference was invisible.
		if e.Suppressed > 0 {
			fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "",
				p.c(dim, fmt.Sprintf("%d finding(s) suppressed in source", e.Suppressed)))
		}
		if len(e.Rules) > 0 {
			fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "",
				p.c(dim, "rules: "+strings.Join(e.Rules, ", ")))
		}
		if note := upstreamNote(e.Upstream); note != "" {
			fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "", p.c(dim, note))
		}
	}
	intel := "EPSS " + sourceLabel(r.Enrichment.EPSSSource) + ", KEV " + sourceLabel(r.Enrichment.KEVSource)
	fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "intelligence", p.c(dim, intel))
	if note := r.Ignored.Note(); note != "" {
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "gitignore", p.c(dim, note))
	}
	if note := r.Excluded.Note(); note != "" {
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "ignore", p.c(dim, note))
	}
	if note := r.Accepted.Note(); note != "" {
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "accepted", p.c(dim, note))
	}
	if len(r.Unrecognized) > 0 {
		// Not dim, like the lapsed acceptance. A setting that did nothing is
		// something to act on, and the whole failure it replaces was one of
		// not being told.
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(yellow, "!!"), "config",
			p.c(yellow, fmt.Sprintf("%d setting(s) this build does not understand were ignored: %s",
				len(r.Unrecognized), strings.Join(r.Unrecognized, ", "))))
	}
	if len(r.DroppedSettings) > 0 {
		// Not dim. A setting in the file and not in effect is the failure this
		// line exists to prevent, and an unauthenticated DAST run that looks
		// like an authenticated one is the specific way it hurts.
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(yellow, "!!"), "config",
			p.c(yellow, fmt.Sprintf("%d setting(s) dropped for want of %s: %s",
				len(r.DroppedSettings), strings.Join(r.UnresolvedVars, ", "),
				strings.Join(r.DroppedSettings, ", "))))
	}
	if len(r.DASTAuthHeaders) > 0 {
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "dast auth",
			p.c(dim, fmt.Sprintf("%d header(s) sent with every request: %s",
				len(r.DASTAuthHeaders), strings.Join(r.DASTAuthHeaders, ", "))))
	}
	if note := r.Ships.Note(); note != "" {
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(dim, ".."), "ships", p.c(dim, note))
	}
	if note := r.Accepted.UnmatchedNote(); note != "" {
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(yellow, "!!"), "accepted", p.c(yellow, note))
	}
	if note := r.Accepted.ExpiredNote(); note != "" {
		// Not dim. An expiry that passed is a decision that needs remaking, and
		// it arrives as a posture drop with no visible cause otherwise.
		fmt.Fprintf(w, "  %s  %-14s %s\n", p.c(yellow, "!!"), "accepted", p.c(yellow, note))
	}

	// Verdict.
	if r.Decision != nil {
		fmt.Fprintln(w)
		var label string
		switch r.Decision.Verdict {
		case baseline.VerdictPass:
			label = p.c(green+bold, "Dragon Gate: PASS")
		case baseline.VerdictWarn:
			label = p.c(yellow+bold, "Dragon Gate: WARN")
		default:
			label = p.c(red+bold, "Dragon Gate: BLOCKED")
		}
		fmt.Fprintf(w, "%s", label)
		if r.Decision.HasPrevious {
			fmt.Fprintf(w, "   %s", p.c(dim, postureLine(r.Decision)))
		} else {
			// Not "no baseline recorded". The baseline is .dragon-baseline.yaml
			// and it is plainly loaded -- every threshold printed above came
			// out of it. What is missing is the recorded snapshot the
			// regression gate compares against, and calling that a baseline
			// too has people checking a file that was never the problem.
			fmt.Fprintf(w, "   %s", p.c(dim, fmt.Sprintf("posture %.0f (nothing recorded to compare against)", r.Decision.Score)))
		}
		fmt.Fprintln(w)

		if fails := r.Decision.Failures(); len(fails) > 0 {
			fmt.Fprintln(w)
			for _, c := range fails {
				marker := "-"
				if c.Verdict == baseline.VerdictBlock {
					marker = p.c(red, "-")
				} else {
					marker = p.c(yellow, "-")
				}
				fmt.Fprintf(w, "  %s %s\n", marker, c.Detail)
			}
		}
		if r.Fixed > 0 {
			fmt.Fprintf(w, "\n  %s\n", p.c(green, fmt.Sprintf("%d finding(s) fixed since the last scan.", r.Fixed)))
		}
	}
	fmt.Fprintln(w)
	return nil
}

// upstreamNote names the lowest few. The JSON report has them all.
func upstreamNote(low []scanner.Upstream) string {
	if len(low) == 0 {
		return ""
	}
	const show = 3
	var names []string
	for _, u := range low[:min(len(low), show)] {
		names = append(names, fmt.Sprintf("%s %.1f", u.Package, u.Score))
	}
	if n := len(low) - show; n > 0 {
		names = append(names, fmt.Sprintf("%d more", n))
	}
	who := "direct dependencies score"
	if len(low) == 1 {
		who = "direct dependency scores"
	}
	return fmt.Sprintf("%d %s low on OpenSSF Scorecard, which rates how a project is run: %s",
		len(low), who, strings.Join(names, ", "))
}

func writeFinding(w io.Writer, p painter, f finding.Finding) {
	color := green
	switch f.RiskRating {
	case "critical":
		color = red
	case "high":
		color = orange
	case "medium":
		color = yellow
	case "low":
		color = blue
	}
	tag := ""
	if f.New {
		tag = p.c(yellow, " NEW")
	}
	fmt.Fprintf(w, "  %s  %s%s\n",
		p.c(color+bold, fmt.Sprintf("%3.0f", f.RiskScore)),
		truncate(f.Title, 58), tag)

	meta := []string{string(f.Category)}
	if loc := f.LocationRef(); loc != "" {
		meta = append(meta, loc)
	}
	if cve := f.PrimaryCVE(); cve != "" {
		meta = append(meta, cve)
	}
	// The rule id, for the categories where a person suppresses by naming one.
	//
	// Without it the only identifier on screen is the human-readable title,
	// and a suppression comment needs the id -- so somebody reaching for
	// "// nosemgrep: ..." has to guess. The predictable guess is the upstream
	// registry rule whose message looks similar, which silently suppresses
	// nothing, because a rule-scoped comment only applies to the rule it
	// names. It reads as the engine ignoring the comment.
	//
	// SAST and IaC only: a CVE already identifies an SCA finding, and adding
	// the scanner's internal id beside it is noise.
	if f.RuleID != "" && (f.Category == finding.CategorySAST || f.Category == finding.CategoryIaC || f.Category == finding.CategoryCI) {
		meta = append(meta, f.RuleID)
	}
	for _, img := range f.Images() {
		meta = append(meta, "in "+images.Short(img))
	}
	if a := f.Action(); a != "" {
		meta = append(meta, "in "+a)
	}
	if f.Threat.KEV {
		meta = append(meta, "KEV")
	}
	if f.Threat.EPSSKnown && f.Threat.EPSS >= 0.01 {
		meta = append(meta, fmt.Sprintf("EPSS %.2f", f.Threat.EPSS))
	}
	fmt.Fprintf(w, "       %s\n", p.c(dim, strings.Join(meta, "  ")))

	if len(f.RiskReasons) > 0 {
		fmt.Fprintf(w, "       %s\n", p.c(dim, "why: "+strings.Join(f.RiskReasons, "; ")))
	}
	if f.Analysis.MinimalUpgrade != "" {
		fmt.Fprintf(w, "       %s\n", p.c(green, "fix: "+f.Analysis.MinimalUpgrade))
	}
}

func scoreCell(p painter, v float64, wide bool) string {
	color := green
	switch {
	case v < 50:
		color = red
	case v < 75:
		color = orange
	case v < 90:
		color = yellow
	}
	if wide {
		return p.c(color+bold, fmt.Sprintf("%3.0f/100", v))
	}
	return p.c(color, fmt.Sprintf("%3.0f", v))
}

func countSummary(c scorecard.Counts) string {
	var parts []string
	if c.Critical > 0 {
		parts = append(parts, fmt.Sprintf("%dC", c.Critical))
	}
	if c.High > 0 {
		parts = append(parts, fmt.Sprintf("%dH", c.High))
	}
	if c.Medium > 0 {
		parts = append(parts, fmt.Sprintf("%dM", c.Medium))
	}
	if c.Low > 0 {
		parts = append(parts, fmt.Sprintf("%dL", c.Low))
	}
	return strings.Join(parts, " ")
}

func sourceLabel(s string) string {
	switch s {
	case "network":
		return "live"
	case "cache":
		return "cached"
	case "":
		return "not needed"
	default:
		return "unavailable"
	}
}

func displayName(s string) string {
	switch s {
	case "iac":
		return "IaC"
	case "api":
		return "API"
	case "ci":
		return "CI"
	case "supply_chain":
		return "Supply Chain"
	default:
		return strings.ToUpper(s[:1]) + s[1:]
	}
}

func findingLimit(o Options) int {
	if o.MaxFindings > 0 {
		return o.MaxFindings
	}
	return 12
}

func countAbove(fs []finding.Finding, min float64) int {
	n := 0
	for _, f := range fs {
		if f.RiskScore >= min && f.Status != finding.StatusAccepted {
			n++
		}
	}
	return n
}

func rule(n int) string { return strings.Repeat("-", n) }

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	if n <= 3 {
		return s[:n]
	}
	return s[:n-3] + "..."
}

// JSON renders the machine-readable report.
func JSON(w io.Writer, r *Result) error {
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(r)
}

// postureLine sets the score beside the previous one. When a dimension is
// assessed for the first time, the two totals cover different ground, and
// "81 (was 100)" reads as a regression that never happened: the like-for-like
// number is given alongside.
func postureLine(d *baseline.Decision) string {
	if len(d.NewlyAssessed) == 0 {
		return fmt.Sprintf("posture %.0f (was %.0f)", d.Score, d.PreviousScore)
	}
	return fmt.Sprintf("posture %.0f (was %.0f; %.0f not counting newly assessed %s)",
		d.Score, d.PreviousScore, d.ComparableScore, strings.Join(d.NewlyAssessed, ", "))
}
