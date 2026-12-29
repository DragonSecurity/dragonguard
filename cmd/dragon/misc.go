package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/engines"
	"github.com/DragonSecurity/dragonguard/pkg/pipeline"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

// cliGitHubToken is the token a CLI run hands zizmor: the first of
// GH_TOKEN, GITHUB_TOKEN and ZIZMOR_GITHUB_TOKEN that is set. The person
// running dragon owns their environment, so reading it is the point here; it
// is the library that must not, which is why this is the CLI's job.
func cliGitHubToken() string {
	for _, name := range scanner.GitHubTokenEnv {
		if v := os.Getenv(name); v != "" {
			return v
		}
	}
	return ""
}

func gitBranch() (string, error) {
	out, err := exec.Command("git", "rev-parse", "--abbrev-ref", "HEAD").Output()
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(out)), nil
}

func newEnginesCmd() *cobra.Command {
	var (
		install, force bool
		dir            string
	)
	cmd := &cobra.Command{
		Use:   "engines",
		Short: "Show which security engines are available, or install them",
		Long: `Lists every engine adapter and whether it can run here.

A missing engine degrades a scan rather than failing it, so this is the
command that tells you which dimensions your gate is currently blind to.

--install downloads the engines that are missing: Trivy, Gitleaks,
OSV-Scanner, OpenGrep and zizmor, about 300 MB in all. The version and SHA-256
of each are built into this release of dragon, and a download that does not
match is not installed. They go in a directory of your own, so nothing needs
sudo. An engine already on PATH is left alone and stays the one used.

ZAP and Schemathesis are not installed. They run from their official
containers, which needs docker.`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			if !install {
				if force || dir != "" {
					return errors.New("--force and --dir only mean something with --install")
				}
				return listEngines(cmd)
			}
			return installEngines(cmd.Context(), cmd.OutOrStdout(), dir, force)
		},
	}
	cmd.Flags().BoolVar(&install, "install", false, "install the engines that are missing")
	cmd.Flags().BoolVar(&force, "force", false, "with --install, install the pinned build even if PATH already has the engine")
	cmd.Flags().StringVar(&dir, "dir", "", "with --install, install here instead (dragon then finds them only if it is on PATH)")
	return cmd
}

func installEngines(ctx context.Context, out io.Writer, dir string, force bool) error {
	home, err := engines.DefaultDir()
	if err != nil && dir == "" {
		return err
	}
	if dir == "" {
		dir = home
	}
	if dir, err = filepath.Abs(dir); err != nil {
		return err
	}
	err = engines.Install(ctx, engines.All(), engines.Options{
		Dir: dir, Platform: runtime.GOOS + "/" + runtime.GOARCH, Force: force,
		Log: func(format string, args ...any) { fmt.Fprintf(out, format+"\n", args...) },
	})
	if dir != home && !slices.Contains(filepath.SplitList(os.Getenv("PATH")), dir) {
		fmt.Fprintf(out, "\n%s is not on PATH, so dragon will not find engines there until it is\n", dir)
	}
	if _, lerr := exec.LookPath("docker"); lerr != nil {
		fmt.Fprintln(out, "\ndocker is not on PATH; ZAP and Schemathesis need it, or their own CLI, for DAST")
	}
	return err
}

func listEngines(cmd *cobra.Command) error {
	// Availability depends on configuration as well as installation,
	// so the real project config is loaded rather than a bare default.
	dir, _ := os.Getwd()
	cfg, err := config.Load("", dir)
	if err != nil {
		return err
	}
	target := scanner.Target{Dir: dir, Config: cfg}

	reg := pipeline.DefaultRegistry()
	w := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "ENGINE\tSTATUS\tCOVERS")
	for _, s := range reg.All() {
		ok, reason := s.Available(cmd.Context(), target)
		status := "available"
		if !ok {
			status = reason
		}
		var cats []string
		for _, c := range s.Categories() {
			cats = append(cats, string(c))
		}
		fmt.Fprintf(w, "%s\t%s\t%s\n", s.Name(), status, strings.Join(cats, ", "))
	}
	if err := w.Flush(); err != nil {
		return err
	}
	for _, e := range engines.All() {
		if engines.Outdated(e.Binary, runtime.GOOS+"/"+runtime.GOARCH) {
			fmt.Fprintf(cmd.OutOrStdout(), "\n%s was installed by an earlier dragon; this one pins %s. Run `dragon engines --install`\n", e.Binary, e.Version)
		}
	}
	return nil
}

func newInitCmd() *cobra.Command {
	var force bool
	return &cobra.Command{
		Use:   "init",
		Short: "Create .dragon.yaml, a starter baseline and a policy pack",
		RunE: func(cmd *cobra.Command, args []string) error {
			dir, err := os.Getwd()
			if err != nil {
				return err
			}
			name := filepath.Base(dir)

			files := map[string]string{
				".dragon.yaml":          fmt.Sprintf(starterConfig, name, name),
				".dragon-baseline.yaml": starterBaseline,
			}
			for path, content := range files {
				if _, err := os.Stat(path); err == nil && !force {
					fmt.Printf("skip  %s (already exists)\n", path)
					continue
				}
				if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
					return err
				}
				fmt.Printf("write %s\n", path)
			}

			if err := os.MkdirAll("policies", 0o755); err != nil {
				return err
			}
			pp := filepath.Join("policies", "dragon-recommended.yaml")
			if _, err := os.Stat(pp); err != nil || force {
				if err := os.WriteFile(pp, []byte(recommendedPolicies), 0o644); err != nil {
					return err
				}
				fmt.Printf("write %s\n", pp)
			} else {
				fmt.Printf("skip  %s (already exists)\n", pp)
			}

			fmt.Printf(`
Next:

  dragon engines                  see which engines are available
  dragon scan                     scan and evaluate the gate
  dragon scan --record            record the baseline the ratchet compares to

Edit .dragon.yaml first. The asset context -- environment, criticality,
internet exposure -- is what turns a CVSS number into a priority, and the
defaults assume production because assuming otherwise silently understates
real risk.
`)
			return nil
		},
	}
}

const starterConfig = `version: dragonguard/v1
project: %s

# Asset context. This is what separates "CVSS 9.8" from "fix this today":
# the same vulnerability is not the same problem in a public payments API and
# in an internal batch job.
asset:
  name: %s
  environment: production      # production | staging | development | test
  criticality: medium          # critical | high | medium | low
  internet_exposed: false
  handles_pii: false
  handles_payments: false
  # owner: platform-team

engines:
  trivy:
    enabled: true
  opengrep:
    enabled: true
    # This list replaces the default rather than adding to it, so "builtin"
    # keeps DragonGuard's own pack in play. Dropping it is a decision, not a
    # side effect of naming a second ruleset.
    #
    # Point at your own rules too. Engine compatibility with Semgrep-format
    # rules is not permission to redistribute someone else's ruleset; check
    # the licence of any pack you bundle.
    rules:
      - builtin
      - p/security-audit
  gitleaks:
    enabled: true

# Go alone does not record which dependencies are build-only: a
# code-generation tool sits in the same go.mod as the driver the server opens
# at startup. Name what this project actually ships and the toolchain works out
# the rest -- everything outside the closure of these packages is build-only.
#
# Leave it out and the scan says the question is unanswered, rather than
# reporting that every dependency reaches production.
# ships:
#   - .
#   - ./cmd/...

policies:
  - policies

baseline: .dragon-baseline.yaml

ignore:
  - node_modules
  - vendor
  - .git

state_dir: .dragon
`

const recommendedPolicies = `apiVersion: dragonguard/v1
kind: PolicyPack
metadata:
  name: dragon-recommended
  description: The rules that mean the same thing at every organization.

rules:
  # Policies decide what to do. They never do it -- an action is a name the
  # enforcement layer resolves. That boundary is what stops a policy language
  # turning into an integration runtime.

  - id: active-credential-committed
    description: A credential reached the repository.
    when: finding.category == "SECRET"
    then:
      decision: deny
      actions: [block_merge, notify_security, create_incident]
      tags: [secret, rotate-now]
      message: >-
        A credential is present in the repository. Rotate it first: removing
        the line does not un-disclose the key, and history keeps a copy.

  - id: kev-in-production
    description: Actively exploited vulnerability in a production asset.
    when: threat.kev && asset.environment == "production"
    then:
      decision: deny
      actions: [block_merge, create_ticket, notify_security]
      risk_boost: 10
      tags: [kev, must-fix]
      message: This vulnerability is on CISA's Known Exploited Vulnerabilities list.

  - id: reachable-critical-internet-facing
    description: Critical, reachable, and exposed to the internet.
    match:
      all:
        - risk.score >= 90
        - analysis.reachable
        - asset.internet_exposed
    then:
      decision: deny
      actions: [block_merge, create_ticket]
      tags: [urgent]

  - id: high-risk-with-a-fix-available
    description: High risk, and someone can close it today.
    match:
      all:
        - risk.score >= 75
        - analysis.fix_available
        - finding.new
    then:
      decision: warn
      actions: [annotate_pr]
      tags: [fixable]
      message: A fix is available for this finding.

  - id: unmaintained-upstream-dependency
    description: Poor upstream security posture, even with no known CVE.
    match:
      all:
        - analysis.has_scorecard
        - analysis.scorecard_score < 4.0
    then:
      decision: warn
      actions: [annotate_pr]
      tags: [supply-chain]
      message: >-
        This dependency has a weak OpenSSF Scorecard. No CVE exists today, but
        the project's security practices make one more likely and slower to fix.

  - id: unpinned-third-party-action
    description: An action somebody else can change after it was reviewed.
    match:
      all:
        - finding.rule_id == "zizmor/unpinned-uses"
        - '!component.name.startsWith("actions/") && !component.name.startsWith("github/")'
        - component.direct || !component.present
    then:
      decision: deny
      actions: [block_merge]
      tags: [ci, pin-action]
      message: >-
        Pin this action to a full commit SHA. A tag or branch can be moved to
        different code, which then runs with this workflow's credentials.

  - id: unpinned-github-action
    description: A GitHub-owned action that is not pinned.
    match:
      all:
        - finding.rule_id == "zizmor/unpinned-uses"
        - component.name.startsWith("actions/") || component.name.startsWith("github/")
        - component.direct
    then:
      decision: warn
      actions: [annotate_pr]
      tags: [ci, pin-action]
      message: >-
        Pin this action to a full commit SHA. GitHub publishes it, so this is
        a warning rather than a block.

  - id: unpinned-nested-action
    description: An action used by another action, which does not pin it.
    match:
      all:
        - finding.rule_id == "zizmor/unpinned-uses"
        - component.present && !component.direct
    then:
      decision: warn
      actions: [annotate_pr]
      tags: [ci, pin-action]
      message: >-
        An action this repository uses runs another one without pinning it, so
        pinning yours does not fix what runs. Only its publisher can change
        that: ask them to, or use a different action.

  # Exemptions are policy too, and belong in the same reviewed file as the
  # rules -- not in an ignore list nobody reads.
  - id: accept-dev-only-medium-risk
    description: Medium-risk findings in build-only dependencies are accepted.
    match:
      all:
        - component.dev_only
        - risk.score < 75
    then:
      decision: allow
      exempt: true
      tags: [accepted-dev-dependency]
`
