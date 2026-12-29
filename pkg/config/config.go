// Package config loads .dragon.yaml, the per-project description of what is
// being scanned and how much it matters.
package config

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/DragonSecurity/dragonguard/pkg/images"
)

// DefaultFilenames are searched, in order, when no --config is given.
var DefaultFilenames = []string{".dragon.yaml", ".dragon.yml", "dragon.yaml"}

// Asset describes the thing being scanned. This is the context that turns a
// CVSS number into an operational priority: the same vulnerability in an
// internet-facing production payments service and in a developer's local
// scratch tool are not the same problem.
type Asset struct {
	Name string `yaml:"name" json:"name"`
	// Environment is one of production, staging, development.
	Environment string `yaml:"environment" json:"environment"`
	// Criticality is one of critical, high, medium, low.
	Criticality string `yaml:"criticality" json:"criticality"`
	// InternetExposed reports whether an unauthenticated attacker can reach it.
	InternetExposed bool `yaml:"internet_exposed" json:"internet_exposed"`
	// HandlesPII / HandlesPayments raise the cost of a breach.
	HandlesPII      bool     `yaml:"handles_pii" json:"handles_pii"`
	HandlesPayments bool     `yaml:"handles_payments" json:"handles_payments"`
	Owner           string   `yaml:"owner,omitempty" json:"owner,omitempty"`
	Tags            []string `yaml:"tags,omitempty" json:"tags,omitempty"`
}

// EngineConfig toggles and tunes a single scanner adapter.
type EngineConfig struct {
	Enabled *bool    `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	Args    []string `yaml:"args,omitempty" json:"args,omitempty"`
	// Rules points an engine at a ruleset (OpenGrep config, Trivy policy dir).
	Rules []string `yaml:"rules,omitempty" json:"rules,omitempty"`
	// Timeout in seconds; 0 means the engine default.
	Timeout int `yaml:"timeout,omitempty" json:"timeout,omitempty"`
	// Composite is for zizmor only. See CompositeConfig.
	Composite *CompositeConfig `yaml:"composite,omitempty" json:"composite,omitempty"`
	// Healthcheck is for trivy only: report Dockerfiles with no HEALTHCHECK.
	// Off by default, because it is about availability and not security, and
	// orchestrators such as Kubernetes ignore the instruction.
	Healthcheck bool `yaml:"healthcheck,omitempty" json:"healthcheck,omitempty"`
}

// MaxCompositeDepth is how deep GitHub lets composite actions nest, so
// following further would find nothing that can run.
const MaxCompositeDepth = 9

// CompositeConfig asks for the actions and reusable workflows a repository
// uses from other repositories to be audited too, and the ones those use.
type CompositeConfig struct {
	// Enabled is on when unset, like an engine's.
	Enabled *bool `yaml:"enabled,omitempty" json:"enabled,omitempty"`
	// Depth is how many levels to follow, MaxCompositeDepth when unset.
	Depth *int `yaml:"depth,omitempty" json:"depth,omitempty"`
}

// Levels is how many levels to follow, 0 for none.
func (c *CompositeConfig) Levels() int {
	switch {
	case c == nil || (c.Enabled != nil && !*c.Enabled):
		return 0
	case c.Depth == nil:
		return MaxCompositeDepth
	}
	return *c.Depth
}

func validateEngines(engines map[string]EngineConfig) error {
	for name, e := range engines {
		if e.Healthcheck && name != "trivy" {
			return fmt.Errorf("engines.%s.healthcheck: only trivy reads Dockerfiles; write it under engines.trivy", name)
		}
		switch {
		case e.Composite == nil:
		case name != "zizmor":
			return fmt.Errorf("engines.%s.composite: only zizmor reads actions; write it under engines.zizmor", name)
		case e.Composite.Depth != nil && (*e.Composite.Depth < 1 || *e.Composite.Depth > MaxCompositeDepth):
			return fmt.Errorf("engines.zizmor.composite.depth is %d; use 1 to %d, the deepest GitHub runs", *e.Composite.Depth, MaxCompositeDepth)
		}
	}
	return nil
}

// IsEnabled reports the toggle, defaulting to on when unset.
func (e EngineConfig) IsEnabled() bool { return e.Enabled == nil || *e.Enabled }

// Config is the root of .dragon.yaml.
type Config struct {
	Version string `yaml:"version" json:"version"`
	Project string `yaml:"project" json:"project"`

	Asset Asset `yaml:"asset" json:"asset"`

	// Engines is keyed by scanner name: trivy, opengrep, gitleaks, ...
	Engines map[string]EngineConfig `yaml:"engines,omitempty" json:"engines,omitempty"`

	// Policies lists policy pack files or directories. Relative paths resolve
	// against the config file's directory.
	Policies []string `yaml:"policies,omitempty" json:"policies,omitempty"`

	// DefaultBranch names the branch the regression gate compares against.
	//
	// Empty means detect it: origin/HEAD, then a local main or master. Set it
	// when neither is right -- a repository whose trunk is called something
	// else, or a CI checkout with no remote HEAD ref to read.
	DefaultBranch string `yaml:"default_branch,omitempty" json:"default_branch,omitempty"`

	// Baseline is the path to the baseline (circuit breaker) definition.
	Baseline string `yaml:"baseline,omitempty" json:"baseline,omitempty"`

	// Licenses records which dependency licences this project has decided
	// about. See LicensePolicy.
	Licenses LicensePolicy `yaml:"licenses,omitempty" json:"licenses,omitempty"`

	// Accept records findings this project has decided to live with.
	//
	// Distinct from Ignore, which is about paths that were never in scope.
	// An acceptance is about a finding that is real, in scope, and staying:
	// an advisory with no fixed version, a dependency whose upstream process
	// score is not this project's risk. It keeps the finding in the report,
	// marked, and stops it counting against the score or the gate.
	//
	// Shown rather than deleted, because a suppression nobody can see is
	// indistinguishable from a scanner that stopped looking -- the same
	// reason the ignore list reports its own count.
	Accept []Acceptance `yaml:"accept,omitempty" json:"accept,omitempty"`

	// Ships names the packages this project actually ships, as `go list`
	// patterns: ".", "./cmd/...", an import path.
	//
	// Go is the only supported ecosystem that does not record this. go.mod
	// lists what the module needs to build, so a code-generation tool sits in
	// the same list as the database driver the server opens at startup, and
	// every dependency was reported as reaching production. Not "unknown" --
	// false, which is a claim rather than a gap, and which made the built-in
	// rule for build-only dependencies impossible to fire.
	//
	// Naming the entry points lets the toolchain answer it exactly: anything
	// outside the closure of these packages is build-only by construction.
	// Unset means undetermined, and the scan says so rather than continuing to
	// assert that everything ships.
	Ships []string `yaml:"ships,omitempty" json:"ships,omitempty"`

	// DAST carries what the dynamic engines need to get past a login.
	DAST DASTPolicy `yaml:"dast,omitempty" json:"dast,omitempty"`

	// Images says which container images belong to this project.
	Images ImagesConfig `yaml:"images,omitempty" json:"images,omitempty"`

	// SupplyChain tunes the upstream-posture engine.
	SupplyChain SupplyChainPolicy `yaml:"supply_chain,omitempty" json:"supply_chain,omitempty"`

	// Ignore lists path globs excluded from all engines.
	//
	// Enforced by pkg/ignore over the findings every engine returns, not only
	// by the per-engine exclude flags. Those flags are an optimisation --
	// Gitleaks has none at all, and --skip-dirs cannot exclude a single file
	// -- so relying on them alone made the list mean something different for
	// each engine.
	//
	// A pattern with no "/" matches any path segment at any depth; a pattern
	// containing "/" is anchored at the scan root and covers that path and
	// everything beneath it. "*" and "?" glob within a segment, "**" spans
	// segments.
	Ignore []string `yaml:"ignore,omitempty" json:"ignore,omitempty"`

	// StateDir holds previous scorecards, which the regression gate needs.
	StateDir string `yaml:"state_dir,omitempty" json:"state_dir,omitempty"`

	// Offline disables every network call, including EPSS/KEV refresh.
	Offline bool `yaml:"offline,omitempty" json:"offline,omitempty"`

	// ScanIgnoredFiles includes findings from files .gitignore excludes.
	//
	// Off by default. A finding is a security problem because the code is
	// disclosed, and a gitignored file was never committed -- so a credential
	// in a developer's local .env is not a disclosure, and reporting it as a
	// critical one pushes real findings off the page. Turn it on when the
	// working tree itself is the artifact, such as when scanning a build
	// context that will be COPYed into an image.
	ScanIgnoredFiles bool `yaml:"scan_ignored_files,omitempty" json:"scan_ignored_files,omitempty"`

	// VerifySecrets enables live-credential verification: a detected secret is
	// sent to its own issuer's read-only identity endpoint to establish
	// whether it still authenticates. Off by default. The plaintext never
	// leaves the scanning process and is never stored -- only the verdict is
	// attached to the finding.
	VerifySecrets bool `yaml:"verify_secrets,omitempty" json:"verify_secrets,omitempty"`

	// Unrecognized names keys this build read and did not understand.
	//
	// YAML unmarshalling ignores an unknown key in silence, which for a
	// configuration file is the worst of the available behaviours. A typo does
	// nothing and says nothing. A block copied from the documentation of a
	// newer release does nothing and says nothing -- the setting is right
	// there in the file, the scan behaves as though it were absent, and there
	// is no way to tell which of the two is happening.
	//
	// Reported rather than refused, because both cases want the same answer.
	// Refusing would mean a config written for a newer DragonGuard cannot run
	// on an older one at all, which turns a warning into an outage; ignoring
	// means somebody spends an afternoon on a setting that was never read.
	// Not serialized.
	Unrecognized []string `yaml:"-" json:"-"`

	// Dropped names the settings removed because a variable they referenced
	// could not be resolved, and Unresolved names the variables.
	//
	// Reported rather than silent, for the same reason every other filter here
	// reports itself: a setting that is in the file and not in effect is
	// indistinguishable from one that does not work. Not serialized.
	Dropped    []string `yaml:"-" json:"-"`
	Unresolved []string `yaml:"-" json:"-"`

	// Dir is the directory the config was loaded from. Not serialized.
	Dir string `yaml:"-" json:"-"`
	// Path is where the config was loaded from, empty if defaults were used.
	Path string `yaml:"-" json:"-"`
}

// Default returns the configuration used when a project has no .dragon.yaml.
//
// The defaults are deliberately conservative about context: an unknown asset
// is treated as production, because assuming otherwise silently downgrades
// real risk on every unconfigured repository.
func Default() *Config {
	return &Config{
		Version: "dragonguard/v1",
		Project: "unnamed",
		Asset: Asset{
			Name:        "unnamed",
			Environment: "production",
			Criticality: "medium",
		},
		StateDir: ".dragon",
	}
}

// Load reads a config from an explicit path, or discovers one by walking up
// from dir. A project with no config gets Default rather than an error.
// Load reads a configuration, resolving ${VAR} against the process environment.
//
// Correct for the command line, where the person running it owns both the
// config and the secrets. A server reading a repository it did not write must
// use LoadWithEnv and supply a source scoped to what that repository is
// entitled to see -- see Lookup.
func Load(path, dir string) (*Config, error) {
	return LoadWithEnv(path, dir, OSEnv)
}

// LoadWithEnv reads a configuration, resolving ${VAR} through lookup.
//
// A nil lookup resolves nothing, so a caller that forgets to decide gets the
// safe answer rather than the process environment.
func LoadWithEnv(path, dir string, lookup Lookup) (*Config, error) {
	if path == "" {
		path = discover(dir)
	}
	if path == "" {
		c := Default()
		c.Dir = dir
		if abs, err := filepath.Abs(dir); err == nil {
			c.Dir = abs
			c.Project = filepath.Base(abs)
			c.Asset.Name = c.Project
		}
		return c, nil
	}

	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	// Parse first, then resolve references in the values the parse produced.
	//
	// Secrets reach the scan through the environment because .dragon.yaml is a
	// committed file, and a credential in a repository is a disclosed
	// credential whatever the reason for putting it there. Resolving after the
	// parse rather than over the text is what lets a block carrying a reference
	// be commented out -- a comment is not a value, so it is never visited.
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if lookup == nil {
		lookup = NoEnv
	}
	missing := map[string]bool{}
	interpolateNode(&doc, lookup, missing)
	// A setting whose reference nothing could resolve is removed, not fatal.
	//
	// Rejecting the file took the engine selection and the ignore list with
	// it, so a missing DAST credential silently widened the scan and then
	// blocked the gate on the very false positives the discarded ignore list
	// existed to suppress. Losing one header is a small and visible gap;
	// losing the file is a large and invisible one.
	dropped := prune(&doc, "")

	c := Default()
	// An empty document decodes to nothing rather than erroring, which is what
	// a .dragon.yaml holding only comments should do.
	if len(doc.Content) > 0 {
		if err := doc.Decode(c); err != nil {
			return nil, fmt.Errorf("parse config %s: %w", path, err)
		}
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		abs = path
	}
	c.Unrecognized = unrecognizedKeys(raw)
	c.Dropped = dropped
	c.Unresolved = sortedNames(missing)
	c.Path = abs
	c.Dir = filepath.Dir(abs)
	if c.Asset.Name == "" {
		c.Asset.Name = c.Project
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// unrecognizedKeys re-reads the document with strict field checking and
// collects the names it did not know.
//
// A second decode rather than making the first one strict. The first decode is
// what produces the configuration, and it has to keep succeeding: a key from a
// newer release must not stop an older build from scanning. This one exists
// only to notice, and its own failure is not interesting -- a document that
// does not parse at all was already reported by the decode that matters.
func unrecognizedKeys(raw []byte) []string {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)

	var probe Config
	err := dec.Decode(&probe)
	if err == nil {
		return nil
	}
	var te *yaml.TypeError
	if !errors.As(err, &te) {
		return nil
	}

	seen := map[string]bool{}
	var out []string
	for _, msg := range te.Errors {
		name := fieldFromTypeError(msg)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// fieldNotFound matches the one thing this cares about in a yaml type error.
// Anything else -- a string where a number belongs, say -- is a real parse
// problem that the decode which produced the configuration already reported.
var fieldNotFound = regexp.MustCompile(`field ([^\s]+) not found`)

func fieldFromTypeError(msg string) string {
	m := fieldNotFound.FindStringSubmatch(msg)
	if len(m) != 2 {
		return ""
	}
	return m[1]
}

// DroppedNote renders a one-line summary of settings removed for want of a
// variable, or empty when nothing was.
func (c *Config) DroppedNote() string {
	if len(c.Dropped) == 0 {
		return ""
	}
	return fmt.Sprintf("%d setting(s) dropped for want of %s: %s",
		len(c.Dropped), strings.Join(c.Unresolved, ", "), strings.Join(c.Dropped, ", "))
}

// UnrecognizedNote renders a one-line summary, or empty when everything in the
// file was understood.
func (c *Config) UnrecognizedNote() string {
	if len(c.Unrecognized) == 0 {
		return ""
	}
	return fmt.Sprintf("%d setting(s) this build does not understand were ignored: %s",
		len(c.Unrecognized), strings.Join(c.Unrecognized, ", "))
}

// discover walks up from dir looking for a config file, stopping at the
// filesystem root or a .git directory boundary.
func discover(dir string) string {
	cur, err := filepath.Abs(dir)
	if err != nil {
		return ""
	}
	for {
		for _, name := range DefaultFilenames {
			p := filepath.Join(cur, name)
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
		parent := filepath.Dir(cur)
		if parent == cur {
			return ""
		}
		cur = parent
	}
}

var (
	validEnvironments = map[string]bool{"production": true, "staging": true, "development": true, "test": true}
	validCriticality  = map[string]bool{"critical": true, "high": true, "medium": true, "low": true}
)

// Validate rejects a config that would silently misprice risk. An unknown
// environment string is a typo, and a typo that quietly reads as "not
// production" is exactly the failure this whole tool exists to prevent.
// LicensePolicy is the project's standing decision about dependency licences.
//
// Licence obligations are not a property of the licence alone; they are a
// property of how the dependency is used. MPL-2.0 is file-level copyleft, so
// consuming a library unmodified triggers nothing while vendoring and patching
// it does. A scanner cannot see the difference, and a bare list of approved
// identifiers records the conclusion while losing the reasoning -- so when
// somebody later forks that dependency, nothing reopens the question.
//
// Which is why a reason is required rather than optional. It is the only part
// of the decision that survives the person who made it.
type LicensePolicy struct {
	// Allow suppresses findings for these licences: the obligation has been
	// read and accepted, and the finding stops counting against the score.
	Allow []LicenseDecision `yaml:"allow,omitempty" json:"allow,omitempty"`
	// Deny fails the gate on these licences, whatever the scanner's own
	// classification of them.
	Deny []LicenseDecision `yaml:"deny,omitempty" json:"deny,omitempty"`
}

// LicenseDecision is one licence and the reasoning behind its verdict.
type LicenseDecision struct {
	// ID is the licence identifier as the scanner reports it, normally SPDX:
	// MPL-2.0, AGPL-3.0, BlueOak-1.0.0.
	ID string `yaml:"id" json:"id"`
	// Reason is why this project decided what it decided. Required.
	Reason string `yaml:"reason" json:"reason"`
	// ApprovedBy names who made the call.
	//
	// Optional here and required on Accept, which is an inconsistency with a
	// reason: this field is being added to a surface projects already use, and
	// requiring it would fail every existing config on upgrade. New entries
	// should carry it -- a standing exception whose author cannot be found is
	// one nobody is willing to revisit.
	ApprovedBy string `yaml:"approved_by,omitempty" json:"approved_by,omitempty"`
}

// Acceptance is a standing decision to carry a finding rather than fix it.
type Acceptance struct {
	// Finding selects by advisory identifier, CVE, or engine rule id --
	// GO-2026-5932, CVE-2021-44228, supply-chain/deprecated.
	Finding string `yaml:"finding,omitempty" json:"finding,omitempty"`
	// Package selects by dependency name, for a decision about a dependency
	// rather than about a particular advisory in it.
	Package string `yaml:"package,omitempty" json:"package,omitempty"`
	// Fingerprint selects one specific finding, in full or abbreviated.
	//
	// The narrowest selector there is, and the one a DAST finding usually
	// needs: a rule id accepts every occurrence of that rule, so accepting a
	// schema check that is wrong about one endpoint silences it on every other
	// endpoint too. A fingerprint names the occurrence.
	Fingerprint string `yaml:"fingerprint,omitempty" json:"fingerprint,omitempty"`
	// Reason is why carrying this is acceptable. Required.
	Reason string `yaml:"reason" json:"reason"`
	// ApprovedBy names who decided. Required.
	ApprovedBy string `yaml:"approved_by" json:"approved_by"`
	// Expires is an optional YYYY-MM-DD date after which the acceptance stops
	// applying and the finding counts again.
	//
	// Optional, but the difference between a register and a graveyard. An
	// acceptance was written against a situation -- no fix available, a
	// dependency under review -- and situations change without anyone being
	// reminded to look. An expiry is that reminder, and an expired entry is
	// reported rather than silently dropped.
	Expires string `yaml:"expires,omitempty" json:"expires,omitempty"`
}

// minFingerprintPrefix is the shortest abbreviation that still names one
// finding rather than a family of them.
const minFingerprintPrefix = 8

var fingerprintPattern = regexp.MustCompile(`^[0-9a-fA-F]+$`)

// selectorPattern is narrow for the same reason licenseIDPattern is: these
// strings are interpolated into CEL literals, so anything that could close the
// quote is refused at load rather than escaped later.
var selectorPattern = regexp.MustCompile(`^[A-Za-z0-9@][A-Za-z0-9 ._:/@+-]*$`)

// ExpiresOn parses the expiry, returning false when there is not one.
func (a Acceptance) ExpiresOn() (time.Time, bool) {
	if strings.TrimSpace(a.Expires) == "" {
		return time.Time{}, false
	}
	t, err := time.Parse("2006-01-02", strings.TrimSpace(a.Expires))
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

// Label names the acceptance in a report.
func (a Acceptance) Label() string {
	switch {
	case a.Finding != "" && a.Package != "":
		return a.Finding + " in " + a.Package
	case a.Finding != "":
		return a.Finding
	case a.Package != "":
		return a.Package
	default:
		return "fingerprint " + a.Fingerprint
	}
}

func validateAcceptances(list []Acceptance) error {
	for i, a := range list {
		f, pkg := strings.TrimSpace(a.Finding), strings.TrimSpace(a.Package)
		fp := strings.TrimSpace(a.Fingerprint)
		if f == "" && pkg == "" && fp == "" {
			return fmt.Errorf("accept[%d] selects nothing: give a finding, a package or a fingerprint", i)
		}
		for _, sel := range []struct{ name, val string }{{"finding", f}, {"package", pkg}} {
			if sel.val != "" && !selectorPattern.MatchString(sel.val) {
				return fmt.Errorf("accept[%d] %s %q is not a valid selector", i, sel.name, sel.val)
			}
		}
		if fp != "" {
			if !fingerprintPattern.MatchString(fp) {
				return fmt.Errorf("accept[%d] fingerprint %q is not hexadecimal", i, a.Fingerprint)
			}
			// An abbreviation shorter than this stops naming one finding and
			// starts matching whatever happens to share those digits, which
			// would silence findings nobody decided about.
			if len(fp) < minFingerprintPrefix {
				return fmt.Errorf("accept[%d] fingerprint %q is too short; give at least %d characters",
					i, a.Fingerprint, minFingerprintPrefix)
			}
		}
		if strings.TrimSpace(a.Reason) == "" {
			// Refused rather than defaulted, as with a licence approval: an
			// exception with no reason is the failure mode this field exists
			// to prevent.
			return fmt.Errorf("accept[%d] (%s) needs a reason", i, a.Label())
		}
		if strings.TrimSpace(a.ApprovedBy) == "" {
			return fmt.Errorf("accept[%d] (%s) needs approved_by", i, a.Label())
		}
		if raw := strings.TrimSpace(a.Expires); raw != "" {
			if _, err := time.Parse("2006-01-02", raw); err != nil {
				return fmt.Errorf("accept[%d] (%s) expires %q is not a YYYY-MM-DD date",
					i, a.Label(), a.Expires)
			}
		}
	}
	return nil
}

// validateShips refuses patterns that would be read as flags.
//
// The patterns are passed to `go list` as separate arguments, so there is no
// shell to inject into -- but a leading dash is read as a flag by the tool
// itself, and `-ldflags=...` reaching a subprocess from a config file is not a
// thing to leave to chance.
func validateShips(patterns []string) error {
	for i, p := range patterns {
		p = strings.TrimSpace(p)
		if p == "" {
			return fmt.Errorf("ships[%d] is empty", i)
		}
		if strings.HasPrefix(p, "-") {
			return fmt.Errorf("ships[%d] %q looks like a flag, not a package pattern", i, p)
		}
	}
	return nil
}

// DASTPolicy is what the dynamic engines need to reach past a login.
//
// One block for both, rather than a setting on each. ZAP and Schemathesis are
// pointed at the same running API and need the same credential to see anything
// behind its login -- and they express it completely differently, ZAP through
// a replacer configuration and Schemathesis through a command-line flag.
// Writing it once and letting each engine translate is the difference between
// configuring authentication and learning two tools' dialects for it.
//
// Values almost always come from the environment:
//
//	dast:
//	  headers:
//	    Authorization: "Bearer ${DAST_TOKEN}"
type DASTPolicy struct {
	// Headers are sent with every request both engines make.
	Headers map[string]string `yaml:"headers,omitempty" json:"headers,omitempty"`
}

// SortedHeaders returns the headers in a stable order.
//
// Stable because both engines put them on a command line, and a scan whose
// arguments reshuffle between identical runs is one nobody can diff.
func (p DASTPolicy) SortedHeaders() [][2]string {
	if len(p.Headers) == 0 {
		return nil
	}
	names := make([]string, 0, len(p.Headers))
	for n := range p.Headers {
		names = append(names, n)
	}
	sort.Strings(names)
	out := make([][2]string, 0, len(names))
	for _, n := range names {
		out = append(out, [2]string{n, p.Headers[n]})
	}
	return out
}

// headerNamePattern is the HTTP token production, narrowed. A name outside it
// cannot be a header, and letting one through would put arbitrary text on a
// command line that a scanner builds.
var headerNamePattern = regexp.MustCompile(`^[A-Za-z0-9!#$%&'*+._` + "`" + `|~^-]+$`)

func (p DASTPolicy) validate() error {
	for name, value := range p.Headers {
		if !headerNamePattern.MatchString(name) {
			return fmt.Errorf("dast.headers: %q is not a valid header name", name)
		}
		// A value interpolated from the environment is not trusted input, and a
		// newline in one is request splitting: everything after it becomes a
		// header, or a second request, in whichever engine is least careful.
		if strings.ContainsAny(value, "\r\n") {
			return fmt.Errorf("dast.headers[%s] contains a newline", name)
		}
		if strings.TrimSpace(value) == "" {
			// Almost always an unset ${VAR:-} that nobody meant to leave empty.
			// Sending "Authorization: " is worse than not sending it: the scan
			// looks authenticated and is not.
			return fmt.Errorf("dast.headers[%s] is empty; remove it or set the value it interpolates", name)
		}
	}
	return nil
}

// SupplyChainPolicy tunes where the upstream-posture engine draws its lines.
//
// Exposed because the defaults are a judgement about a whole ecosystem, and a
// project knows its own dependencies better than a constant does. Nothing here
// gates -- these findings are recorded at info -- so the knobs change what is
// worth reading, not what blocks a release.
type SupplyChainPolicy struct {
	// MinScorecard is the OpenSSF Scorecard below which a direct dependency is
	// listed under the evidence. Zero means the default, 4.0.
	MinScorecard float64 `yaml:"min_scorecard,omitempty" json:"min_scorecard,omitempty"`
	// QuietBelow is the score below which one with no recent activity is
	// listed too. Zero means the default, 5.0. Above it, no recent
	// commits usually means finished rather than abandoned.
	QuietBelow float64 `yaml:"quiet_below,omitempty" json:"quiet_below,omitempty"`
}

// ImagesConfig says which container images to scan besides the source.
type ImagesConfig struct {
	// Used scans the images named in Dockerfiles, workflows and actions as
	// part of every scan.
	Used bool `yaml:"used,omitempty" json:"used,omitempty"`
	// Published lists the images this project releases. They were built from
	// an earlier commit, so they are not part of a scan of this one: see
	// `dragon scan --published`.
	Published []string `yaml:"published,omitempty" json:"published,omitempty"`
}

// The registry is required because leaving it out does not mean "ours". A bare
// "api" is docker.io/library/api, which is somebody else's image.
func (c ImagesConfig) validate() error {
	for i, name := range c.Published {
		host, _, ok := strings.Cut(name, "/")
		if !images.Valid(name) || !ok || (host != "localhost" && !strings.ContainsAny(host, ".:")) {
			return fmt.Errorf("images.published[%d] is %q; write the full name with its registry, such as ghcr.io/example/api:latest", i, name)
		}
	}
	return nil
}

func (p SupplyChainPolicy) validate() error {
	for _, f := range []struct {
		name string
		val  float64
	}{{"min_scorecard", p.MinScorecard}, {"quiet_below", p.QuietBelow}} {
		if f.val < 0 || f.val > 10 {
			return fmt.Errorf("supply_chain.%s is %.1f; Scorecard runs 0 to 10", f.name, f.val)
		}
	}
	return nil
}

// licenseIDPattern is deliberately narrow. These identifiers are interpolated
// into a CEL string literal, so anything that could close the quote is
// rejected at load rather than escaped later.
var licenseIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._+-]*$`)

func (p LicensePolicy) validate() error {
	seen := map[string]string{}
	for _, group := range []struct {
		name  string
		items []LicenseDecision
	}{{"allow", p.Allow}, {"deny", p.Deny}} {
		for i, d := range group.items {
			id := strings.TrimSpace(d.ID)
			if id == "" {
				return fmt.Errorf("licenses.%s[%d] has no id", group.name, i)
			}
			if !licenseIDPattern.MatchString(id) {
				return fmt.Errorf("licenses.%s[%d] id %q is not a licence identifier", group.name, i, d.ID)
			}
			if strings.TrimSpace(d.Reason) == "" {
				// Refused rather than defaulted: an approval with no reason is
				// the failure mode this field exists to prevent.
				return fmt.Errorf("licenses.%s[%d] (%s) needs a reason", group.name, i, id)
			}
			if prev, ok := seen[strings.ToLower(id)]; ok {
				return fmt.Errorf("licence %s is listed in both %s and %s", id, prev, group.name)
			}
			seen[strings.ToLower(id)] = group.name
		}
	}
	return nil
}

func (c *Config) Validate() error {
	env := strings.ToLower(c.Asset.Environment)
	if env == "" {
		env = "production"
	}
	if !validEnvironments[env] {
		return fmt.Errorf("asset.environment %q is not one of production, staging, development, test", c.Asset.Environment)
	}
	c.Asset.Environment = env

	crit := strings.ToLower(c.Asset.Criticality)
	if crit == "" {
		crit = "medium"
	}
	if !validCriticality[crit] {
		return fmt.Errorf("asset.criticality %q is not one of critical, high, medium, low", c.Asset.Criticality)
	}
	c.Asset.Criticality = crit

	if err := c.Licenses.validate(); err != nil {
		return err
	}
	if err := validateAcceptances(c.Accept); err != nil {
		return err
	}
	if err := validateShips(c.Ships); err != nil {
		return err
	}
	if err := c.DAST.validate(); err != nil {
		return err
	}
	if err := c.Images.validate(); err != nil {
		return err
	}
	if err := validateEngines(c.Engines); err != nil {
		return err
	}
	return c.SupplyChain.validate()
}

// Resolve turns a config-relative path into an absolute one.
func (c *Config) Resolve(p string) string {
	if p == "" {
		return ""
	}
	if filepath.IsAbs(p) {
		return p
	}
	return filepath.Join(c.Dir, p)
}

// StatePath returns the absolute state directory.
func (c *Config) StatePath() string {
	sd := c.StateDir
	if sd == "" {
		sd = ".dragon"
	}
	return c.Resolve(sd)
}
