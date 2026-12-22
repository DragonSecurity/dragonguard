// Package zizmor adapts zizmor, a static analyser for GitHub Actions, into
// DragonGuard's Finding schema.
//
// A workflow is code that runs with a repository's credentials, and nothing
// else here reads it as such: Trivy does not report on workflows, and a SAST
// rule pack for Go has no opinion about a `uses:` line. An action pinned to a
// tag is a dependency whose contents its publisher can change after review,
// executing beside a token that can push.
package zizmor

import (
	"bytes"
	"context"
	"fmt"
	"io/fs"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/ignore"
	"github.com/DragonSecurity/dragonguard/pkg/ingest/sarif"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

// Name is the stable engine identifier.
const Name = "zizmor"

const binary = "zizmor"

// Ecosystem is the package ecosystem recorded for a referenced action, so a
// policy or an acceptance can name one: component.name == "actions/checkout".
const Ecosystem = "github-actions"

// Scanner runs zizmor over a repository's workflows and composite actions.
type Scanner struct{}

func New() *Scanner { return &Scanner{} }

func (s *Scanner) Name() string { return Name }

func (s *Scanner) Categories() []finding.Category {
	return []finding.Category{finding.CategoryCI}
}

// Available reports whether there is anything here to audit and a zizmor to
// audit it with.
//
// A repository with no workflows is unavailable rather than clean, for the
// reason a DAST engine with no target is: scoring the ci dimension 100 because
// there was nothing in it would raise the overall score on no evidence.
func (s *Scanner) Available(_ context.Context, t scanner.Target) (bool, string) {
	if _, ok, reason := scanner.LookPath(binary); !ok {
		return false, reason
	}
	files, err := inputs(t)
	if err != nil {
		// Let Scan report it: a tree that cannot be read is a failure, not a
		// repository without workflows.
		return true, ""
	}
	if len(files) == 0 {
		return false, "no GitHub Actions workflows or actions to audit"
	}
	return true, ""
}

// RulesFor says whether the audits that need GitHub ran.
//
// zizmor enables them when it finds a token in the environment, so the same
// commit can produce different findings on two machines. Known-vulnerable and
// impostor-commit checks are among them, and their absence should be visible.
func (s *Scanner) RulesFor(t scanner.Target) []string {
	if online(t) {
		return []string{"offline and online audits"}
	}
	return []string{"offline audits only (online ones need GH_TOKEN and network access)"}
}

// online reports whether the online audits can run: a token was handed to
// this scan, and the scan is allowed the network. Only Target.GitHubToken
// counts -- zizmor is never given one from the environment, so checking there
// would report online audits that did not run.
func online(t scanner.Target) bool {
	if t.Config != nil && t.Config.Offline {
		return false
	}
	return t.GitHubToken != ""
}

// Scan audits every workflow and action.
//
// The first pass is strict: left to its defaults zizmor skips a workflow it
// cannot parse, warns on stderr and exits zero, which would report an unread
// file as a clean one. If that pass fails -- a malformed workflow, or GitHub
// refusing an online audit -- a lenient offline pass keeps whatever evidence
// can still be had. The error is returned with it, so the dimension reads as
// not assessed and the scan as degraded while the findings are kept.
func (s *Scanner) Scan(ctx context.Context, t scanner.Target) ([]finding.Finding, error) {
	files, err := inputs(t)
	if err != nil {
		return nil, fmt.Errorf("find workflows: %w", err)
	}
	if len(files) == 0 {
		return nil, nil
	}

	strict := []string{"--strict-collection"}
	if !online(t) {
		strict = append(strict, "--offline")
	}
	log, err := run(ctx, t, files, strict...)
	if err == nil {
		return fromSARIF(log, files), nil
	}
	if ctx.Err() != nil {
		return nil, err
	}
	partial, ferr := run(ctx, t, files, "--offline")
	if ferr != nil {
		return nil, err
	}
	return fromSARIF(partial, files), fmt.Errorf("incomplete audit: %w", err)
}

func run(ctx context.Context, t scanner.Target, files []string, flags ...string) (*sarif.Log, error) {
	// SARIF, not JSON: with it zizmor exits zero whether or not it found
	// anything, so a non-zero status always means the audit itself failed.
	args := append([]string{"--quiet", "--format", "sarif"}, flags...)
	if t.Config != nil {
		args = append(args, t.Config.Engines[Name].Args...)
	}
	// The paths come from the tree being scanned, so one beginning with a
	// dash must not be able to pass itself off as a flag.
	args = append(args, "--")
	args = append(args, files...)

	cmd := scanner.Command(ctx, Name, t, binary, args...)
	cmd.Dir = t.Dir
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("zizmor: %w: %s", err, summarize(stderr.String()))
	}
	return sarif.Parse(stdout.Bytes())
}

// inputs lists what to audit, relative to the scan root.
//
// Collected here rather than by handing zizmor the directory, because it has
// no exclude flag: an ignored fixture that does not parse would otherwise fail
// the strict pass. Only the root .github/workflows counts, since that is the
// only one GitHub runs; a composite action can live anywhere.
func inputs(t scanner.Target) ([]string, error) {
	var skip ignore.Matcher
	if t.Config != nil {
		skip = ignore.New(t.Config.Ignore)
	}
	var out []string
	err := filepath.WalkDir(t.Dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == t.Dir {
				return err
			}
			// One unreadable directory is not a reason to audit nothing.
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(t.Dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (d.Name() == ".git" || d.Name() == "node_modules" || skip.Match(rel)) {
				return fs.SkipDir
			}
			return nil
		}
		if isInput(rel) && !skip.Match(rel) {
			out = append(out, rel)
		}
		return nil
	})
	sort.Strings(out)
	return out, err
}

func isInput(rel string) bool {
	dir, name := "", rel
	if i := strings.LastIndex(rel, "/"); i >= 0 {
		dir, name = rel[:i], rel[i+1:]
	}
	if name == "action.yml" || name == "action.yaml" {
		return true
	}
	return dir == ".github/workflows" &&
		(strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml"))
}

func fromSARIF(log *sarif.Log, files []string) []finding.Finding {
	var out []finding.Finding
	for ri := range log.Runs {
		run := &log.Runs[ri]
		for i := range run.Results {
			res := &run.Results[i]
			if res.Suppressed() {
				continue
			}
			rule := run.RuleFor(res)
			uri, start, end, snippet := res.Primary()
			symbolic := symbolicOf(res)
			audit := strings.TrimPrefix(res.RuleID, "zizmor/")

			f := finding.Finding{
				Scanner:          Name,
				ScannerVersion:   run.Tool.Driver.Version,
				ScannerFindingID: res.RuleID,
				Category:         finding.CategoryCI,
				RuleID:           res.RuleID,
				Title:            audit,
				Message:          res.Message.Text,
				Severity:         severityOf(res),
				Location: finding.Location{
					File:      fileOf(symbolic, uri, files),
					StartLine: start,
					EndLine:   end,
				},
			}
			if confidence, _ := res.Properties["zizmor/confidence"].(string); confidence != "" {
				f.Metadata = map[string]any{"confidence": strings.ToLower(confidence)}
				// An expression an outsider controls, expanded into a shell.
				// The rest describe how exposed a workflow is rather than a
				// path through it, so their reachability stays unknown.
				if audit == "template-injection" && confidence == "High" {
					f.Analysis = finding.Analysis{Reachable: true, Reachability: "reachable"}
				}
			}
			if rule != nil {
				if help := rule.Help.String(); help != "" {
					f.Title = strings.ToUpper(help[:1]) + help[1:]
				}
				if rule.HelpURI != "" {
					f.References = []string{rule.HelpURI}
				}
			}

			site := siteOf(symbolic, snippet)
			if aboutTheReference[audit] {
				if f.Package = actionOf(site); f.Package != nil {
					f.Title += ": " + f.Package.Name + "@" + f.Package.Version
				}
			} else {
				site = withoutRef(site)
			}
			f.Location.Snippet = site
			out = append(out, f)
		}
	}
	return out
}

// aboutTheReference lists the audits whose subject is the action being used
// rather than how a step uses it.
var aboutTheReference = map[string]bool{
	"unpinned-uses":            true,
	"known-vulnerable-actions": true,
	"impostor-commit":          true,
	"ref-confusion":            true,
	"ref-version-mismatch":     true,
	"stale-action-refs":        true,
	"archived-uses":            true,
	"forbidden-uses":           true,
}

// siteOf picks the text that identifies one occurrence of a finding.
//
// It feeds the fingerprint, and zizmor's own snippet is too wide for that: a
// permissions finding quotes the entire job, so any edit to the job would make
// an old problem look new and trip the gate. The fragment zizmor matched is
// best, then the first line, which for a job or a step is what names it.
func siteOf(symbolic map[string]any, snippet string) string {
	if raw, ok := dig(symbolic, "feature_kind", "Subfeature", "fragment", "Raw").(string); ok && raw != "" {
		return raw
	}
	first, _, _ := strings.Cut(strings.TrimSpace(snippet), "\n")
	first = strings.TrimSpace(first)
	if strings.HasPrefix(first, "|") || strings.HasPrefix(first, ">") {
		// A block scalar opens with its indicator, which identifies nothing.
		return strings.TrimSpace(snippet)
	}
	return first
}

var usesRef = regexp.MustCompile(`^(?:uses:\s*)?["']?([\w.-]+/[\w./-]+)@([^\s"'#]+)`)

// actionOf reads owner/repo[/path]@ref, and returns nil for anything else,
// such as a docker:// image.
func actionOf(s string) *finding.Package {
	m := usesRef.FindStringSubmatch(s)
	if m == nil {
		return nil
	}
	return &finding.Package{Ecosystem: Ecosystem, Name: m[1], Version: m[2], Direct: true}
}

// withoutRef drops the version from a `uses:` line, where the finding is about
// the step. Otherwise every bump of a pinned SHA would re-report it as new.
func withoutRef(s string) string {
	if m := usesRef.FindStringSubmatch(s); m != nil {
		return "uses: " + m[1]
	}
	return s
}

// fileOf resolves the path to the one zizmor was given.
//
// The SARIF URI is relative to the enclosing git repository, not to the scan
// root, so scanning a subdirectory would report paths that do not exist from
// where the scan ran and that no ignore pattern matches.
func fileOf(symbolic map[string]any, uri string, files []string) string {
	if p, ok := dig(symbolic, "key", "Local", "verbatim_path").(string); ok && p != "" {
		return strings.TrimPrefix(filepath.ToSlash(p), "./")
	}
	best := ""
	for _, f := range files {
		if (uri == f || strings.HasSuffix(uri, "/"+f)) && len(f) > len(best) {
			best = f
		}
	}
	if best != "" {
		return best
	}
	return uri
}

// symbolicOf returns zizmor's own description of the primary location. Its
// shape is not a documented contract, so every reader has a fallback.
func symbolicOf(res *sarif.Result) map[string]any {
	if len(res.Locations) == 0 || len(res.Locations[0].LogicalLocations) == 0 {
		return nil
	}
	m, _ := res.Locations[0].LogicalLocations[0].Properties["symbolic"].(map[string]any)
	return m
}

func dig(m map[string]any, keys ...string) any {
	var cur any = m
	for _, k := range keys {
		next, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = next[k]
	}
	return cur
}

// severityOf prefers zizmor's own rating, since SARIF's levels cannot tell
// low from informational.
func severityOf(res *sarif.Result) finding.Severity {
	if sev, _ := res.Properties["zizmor/severity"].(string); sev != "" {
		switch strings.ToLower(sev) {
		case "high":
			return finding.SeverityHigh
		case "medium":
			return finding.SeverityMedium
		case "low":
			return finding.SeverityLow
		case "informational":
			return finding.SeverityInfo
		}
	}
	switch res.Level {
	case "error":
		return finding.SeverityHigh
	case "note":
		return finding.SeverityLow
	default:
		return finding.SeverityMedium
	}
}

// summarize flattens stderr to one bounded line for the report.
func summarize(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > 400 {
		return string(r[:400]) + "..."
	}
	return s
}
