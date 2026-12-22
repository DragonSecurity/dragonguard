package baseline

import (
	"testing"

	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/policy"
	"github.com/DragonSecurity/dragonguard/pkg/scorecard"
)

func card(score float64, mutate ...func(*scorecard.Scorecard)) *scorecard.Scorecard {
	sc := &scorecard.Scorecard{
		Score:      score,
		Dimensions: map[string]scorecard.Dimension{},
		Mandatory: map[string]bool{
			"no_active_secrets":                   true,
			"no_kev_in_production":                true,
			"no_reachable_critical_vulnerability": true,
			"no_critical_risk":                    true,
			"no_policy_errors":                    true,
		},
	}
	for _, name := range scorecard.Dimensions {
		sc.Dimensions[name] = scorecard.Dimension{Name: name, Score: score, Assessed: true, Supported: true}
	}
	for _, m := range mutate {
		m(sc)
	}
	return sc
}

// prevCard is the scorecard a run is measured against.
func snapshot(score float64) *scorecard.Scorecard { return card(score) }

func ptrI(i int) *int         { return &i }
func ptrF(f float64) *float64 { return &f }

func TestHardGateBlocksRegardlessOfScore(t *testing.T) {
	bl := &Baseline{Mandatory: []string{"no_active_secrets"}}
	sc := card(99, func(s *scorecard.Scorecard) { s.Mandatory["no_active_secrets"] = false })

	d := bl.Evaluate(sc, snapshot(99), nil)
	if d.Verdict != VerdictBlock {
		t.Errorf("verdict = %s; a live credential must block even at posture 99", d.Verdict)
	}
}

// The ratchet: the gate a legacy codebase can actually pass on day one.
func TestRegressionGateBlocksADropAndAllowsASteadyState(t *testing.T) {
	bl := &Baseline{MaximumScoreRegression: ptrF(5)}

	if d := bl.Evaluate(card(75), snapshot(90), nil); d.Verdict != VerdictBlock {
		t.Errorf("a 15-point drop should block, got %s", d.Verdict)
	}
	if d := bl.Evaluate(card(88), snapshot(90), nil); d.Verdict != VerdictPass {
		t.Errorf("a 2-point drop is within tolerance, got %s: %v", d.Verdict, d.Reasons)
	}
	// A poor but stable codebase passes. That is the point: it can adopt the
	// gate today and improve from there.
	if d := bl.Evaluate(card(40), snapshot(40), nil); d.Verdict != VerdictPass {
		t.Errorf("stable low posture should pass the ratchet, got %s: %v", d.Verdict, d.Reasons)
	}
	// Improving must never be penalized.
	if d := bl.Evaluate(card(95), snapshot(60), nil); d.Verdict != VerdictPass {
		t.Errorf("an improvement should pass, got %s", d.Verdict)
	}
}

func TestNoBaselineWarnsRatherThanBlocks(t *testing.T) {
	bl := &Baseline{MaximumScoreRegression: ptrF(5)}
	d := bl.Evaluate(card(50), nil, nil)
	if d.Verdict == VerdictBlock {
		t.Error("a first scan with no recorded baseline must not block on regression")
	}
	if d.HasPrevious {
		t.Error("HasPrevious should be false with no snapshot")
	}
}

func TestNewFindingAllowanceIsEnforced(t *testing.T) {
	bl := &Baseline{High: Limit{MaximumNew: ptrI(2)}}

	sc := card(90, func(s *scorecard.Scorecard) { s.New.High = 3 })
	d := bl.Evaluate(sc, snapshot(90), nil)
	if d.Verdict != VerdictBlock {
		t.Errorf("3 new high findings should exceed an allowance of 2, got %s", d.Verdict)
	}

	sc2 := card(90, func(s *scorecard.Scorecard) { s.New.High = 2 })
	if d := bl.Evaluate(sc2, snapshot(90), nil); d.Verdict != VerdictPass {
		t.Errorf("2 new high findings is within the allowance, got %s: %v", d.Verdict, d.Reasons)
	}
}

// A gate that passes because it could not look is not a gate.
func TestDegradedScanDoesNotSilentlyPass(t *testing.T) {
	bl := &Baseline{}
	sc := card(100, func(s *scorecard.Scorecard) {
		s.Degraded = true
		s.EnginesSkipped = []string{"opengrep"}
	})

	d := bl.Evaluate(sc, snapshot(100), nil)
	if d.Verdict == VerdictPass {
		t.Error("a degraded scan must not report a clean pass")
	}

	bl.AllowDegraded = true
	if d := bl.Evaluate(sc, snapshot(100), nil); d.Verdict != VerdictPass {
		t.Errorf("allow_degraded should permit a pass, got %s", d.Verdict)
	}
}

// A dimension the baseline requires but nobody assessed is a blocking gap,
// not a clean result.
func TestRequiredDimensionMustBeAssessed(t *testing.T) {
	bl := &Baseline{Dimensions: map[string]DimensionRule{"secrets": {Required: true}}}
	sc := card(100, func(s *scorecard.Scorecard) {
		s.Dimensions["secrets"] = scorecard.Dimension{Name: "secrets", Assessed: false, Supported: true}
	})
	sc.Degraded = false

	if d := bl.Evaluate(sc, snapshot(100), nil); d.Verdict != VerdictBlock {
		t.Errorf("a required but unassessed dimension must block, got %s", d.Verdict)
	}
}

// A policy that failed to evaluate has stopped enforcing.
func TestPolicyErrorsBlock(t *testing.T) {
	block := true
	bl := &Baseline{BlockOnPolicyDeny: &block}
	sc := card(100, func(s *scorecard.Scorecard) { s.Policy.Errors = 1 })

	if d := bl.Evaluate(sc, snapshot(100), nil); d.Verdict != VerdictBlock {
		t.Errorf("policy evaluation errors must block, got %s", d.Verdict)
	}
}

func TestWarnOnlyDowngradesBlocks(t *testing.T) {
	bl := &Baseline{Mandatory: []string{"no_active_secrets"}, WarnOnly: true}
	sc := card(99, func(s *scorecard.Scorecard) { s.Mandatory["no_active_secrets"] = false })

	d := bl.Evaluate(sc, snapshot(99), nil)
	if d.Verdict != VerdictWarn {
		t.Errorf("warn_only should downgrade a block to warn, got %s", d.Verdict)
	}
	if len(d.Failures()) == 0 {
		t.Error("warn_only must still report what would have blocked")
	}
}

// An unknown mandatory condition is a typo in the baseline, and a typo that
// silently enforces nothing is the worst possible outcome.
func TestUnknownMandatoryConditionBlocks(t *testing.T) {
	bl := &Baseline{Mandatory: []string{"no_activ_secrets"}}
	if d := bl.Evaluate(card(100), snapshot(100), nil); d.Verdict != VerdictBlock {
		t.Error("a misspelled mandatory condition must block rather than silently pass")
	}
}

func TestDefaultBaselineBlocksTheIndefensible(t *testing.T) {
	bl := Default()
	clean := card(60) // deliberately mediocre posture
	if d := bl.Evaluate(clean, snapshot(60), nil); d.Verdict != VerdictPass {
		t.Errorf("the default baseline should not block a stable mediocre codebase, got %s: %v", d.Verdict, d.Reasons)
	}

	leaked := card(60, func(s *scorecard.Scorecard) { s.Mandatory["no_active_secrets"] = false })
	if d := bl.Evaluate(leaked, snapshot(60), nil); d.Verdict != VerdictBlock {
		t.Error("the default baseline must block a committed credential")
	}
}

func TestVerdictExitCodes(t *testing.T) {
	if VerdictPass.ExitCode() != 0 || VerdictWarn.ExitCode() != 0 || VerdictBlock.ExitCode() != 1 {
		t.Error("only a block should produce a non-zero exit status")
	}
}

var _ = finding.Finding{}

// A configured regression rule that produces no output when there is nothing
// to compare against is indistinguishable, in the report, from one that ran
// and passed. That is the failure this reports around: the author believes the
// constraint is enforced, and it has never once been evaluated.
func TestRegressionRulesAreReportedWhenTheyCannotBeEvaluated(t *testing.T) {
	three := 3.0
	five := 5.0
	b := &Baseline{
		MaximumScoreRegression: &five,
		Dimensions: map[string]DimensionRule{
			"dependencies": {MaximumRegression: &three},
		},
	}
	sc := &scorecard.Scorecard{
		Score:      38,
		Dimensions: map[string]scorecard.Dimension{"dependencies": {Score: 93, Assessed: true}},
	}

	d := b.Evaluate(sc, nil, nil)

	var found []Check
	for _, c := range d.Checks {
		if c.Gate == "regression" {
			found = append(found, c)
		}
	}
	if len(found) != 2 {
		t.Fatalf("got %d regression checks, want both the overall and the dimension rule: %+v", len(found), found)
	}
	for _, c := range found {
		if !c.NotEvaluated {
			t.Errorf("%s is not marked not-evaluated; it reads as a pass", c.Name)
		}
		if !c.Passed {
			t.Errorf("%s blocks; a first scan cannot regress and must not fail the gate", c.Name)
		}
	}
}

// The ordinary path still blocks: a real drop past the allowance fails.
func TestDimensionRegressionStillBlocksOnARealDrop(t *testing.T) {
	three := 3.0
	b := &Baseline{Dimensions: map[string]DimensionRule{"dependencies": {MaximumRegression: &three}}}
	prev := &scorecard.Scorecard{Dimensions: map[string]scorecard.Dimension{"dependencies": {Score: 98, Assessed: true}}}
	sc := &scorecard.Scorecard{Dimensions: map[string]scorecard.Dimension{"dependencies": {Score: 93, Assessed: true}}}

	d := b.Evaluate(sc, prev, nil)

	for _, c := range d.Checks {
		if c.Name == "dependencies regression" {
			if c.Passed {
				t.Error("a 5 point drop passed a 3 point allowance")
			}
			if c.NotEvaluated {
				t.Error("a check with both scores present was reported as not evaluated")
			}
			return
		}
	}
	t.Error("no dependencies regression check was emitted")
}

// Installing an engine must not read as decay: the dimension it opens was
// never in the score it would be compared with.
func TestNewlyAssessedDimensionIsNotARegression(t *testing.T) {
	limit := 5.0
	b := &Baseline{MaximumScoreRegression: &limit}
	dims := func(code, ci float64, ciAssessed bool) *scorecard.Scorecard {
		return &scorecard.Scorecard{Score: 60, Dimensions: map[string]scorecard.Dimension{
			"code": {Score: code, Assessed: true}, "ci": {Score: ci, Assessed: ciAssessed},
		}}
	}
	prev := dims(100, 0, false)
	prev.Score = 100

	if d := b.Evaluate(dims(100, 30, true), prev, nil); d.Verdict == VerdictBlock {
		t.Errorf("first ci assessment blocked: %+v", d.Checks)
	}
	if d := b.Evaluate(dims(50, 30, true), prev, nil); d.Verdict != VerdictBlock {
		t.Error("a real drop elsewhere must still block")
	}
	prev.Dimensions["ci"] = scorecard.Dimension{Score: 100, Assessed: true}
	if d := b.Evaluate(dims(100, 30, true), prev, nil); d.Verdict != VerdictBlock {
		t.Error("once recorded, the dimension must ratchet like any other")
	}
}

// newEngineScan is a real scorecard: one clean code dimension already on
// record, and a ci dimension a just-installed engine has found two new high
// findings in, one of them denied by policy.
func newEngineScan(t *testing.T, extra ...finding.Finding) (*scorecard.Scorecard, []finding.Finding) {
	t.Helper()
	fs := append([]finding.Finding{
		{Fingerprint: "ci-1", Category: finding.CategoryCI, RiskRating: "high", RiskScore: 75, New: true},
		{Fingerprint: "ci-2", Category: finding.CategoryCI, RiskRating: "high", RiskScore: 72, New: true},
	}, extra...)
	sc := scorecard.Build(scorecard.Input{
		Findings:            fs,
		Evaluations:         []policy.Evaluation{{Fingerprint: "ci-1", Decision: policy.DecisionDeny}},
		AssessedDimensions:  map[string]bool{"code": true, "ci": true},
		SupportedDimensions: map[string]bool{"code": true, "ci": true},
	})
	return sc, fs
}

func onRecord(dims ...string) *scorecard.Scorecard {
	prev := &scorecard.Scorecard{Score: 100, Dimensions: map[string]scorecard.Dimension{}}
	for _, n := range dims {
		prev.Dimensions[n] = scorecard.Dimension{Name: n, Score: 100, Assessed: true}
	}
	return prev
}

// A new engine must not fail any gate on what it finds the first time it
// runs: not the overall floor, not the new-finding allowance, not policy.
// That is the difference between better coverage and every pull request on
// every project blocked on the day the engine ships.
func TestNewlyAssessedDimensionIsReportedNotGated(t *testing.T) {
	yes := true
	b := &Baseline{
		MinimumScore:      ptrF(90),
		High:              Limit{Maximum: ptrI(1), MaximumNew: ptrI(0)},
		BlockOnPolicyDeny: &yes,
	}
	sc, fs := newEngineScan(t)
	if sc.Score >= 90 || sc.New.High != 2 || sc.Policy.Blocking != 1 {
		t.Fatalf("fixture does not exercise the gates: score %.0f, new high %d, denials %d",
			sc.Score, sc.New.High, sc.Policy.Blocking)
	}

	d := b.Evaluate(sc, onRecord("code"), fs)
	if d.Verdict != VerdictPass {
		t.Fatalf("newly assessed ci gated: %v", d.Reasons)
	}
	if len(d.NewlyAssessed) != 1 || d.NewlyAssessed[0] != "ci" {
		t.Errorf("NewlyAssessed = %v, want [ci]", d.NewlyAssessed)
	}
	var noted bool
	for _, c := range d.Checks {
		if c.Gate == "evidence" && c.NotEvaluated && c.Actual == "2 finding(s) reported, not yet gated" {
			noted = true
		}
	}
	if !noted {
		t.Errorf("withheld findings must be stated, not silent: %+v", d.Checks)
	}

	// Recorded once, the same findings are enforced like any others.
	d = b.Evaluate(sc, onRecord("code", "ci"), fs)
	failed := map[string]bool{}
	for _, c := range d.Failures() {
		failed[c.Name] = true
	}
	for _, want := range []string{"overall score", "high findings", "new high findings", "policy denials"} {
		if !failed[want] {
			t.Errorf("once ci is on record, %q must fail; failures: %v", want, d.Reasons)
		}
	}
}

// What the rest of the scan finds is gated exactly as before.
func TestNewlyAssessedDimensionDoesNotShelterTheRest(t *testing.T) {
	b := &Baseline{High: Limit{MaximumNew: ptrI(0)}}
	code := finding.Finding{Fingerprint: "code-1", Category: finding.CategorySAST, RiskRating: "high", RiskScore: 80, New: true}
	sc, fs := newEngineScan(t, code)
	d := b.Evaluate(sc, onRecord("code"), fs)
	if d.Verdict != VerdictBlock {
		t.Fatal("a new high finding in code must still block")
	}
	for _, c := range d.Checks {
		if c.Name == "new high findings" && c.Actual != "1" {
			t.Errorf("new high counted %s, want 1 (code only)", c.Actual)
		}
	}
}

// Mandatory conditions hold at any score and are never grandfathered: a live
// credential is no less live because the engine that found it is new.
func TestNewlyAssessedDimensionStillMeetsMandatoryConditions(t *testing.T) {
	b := &Baseline{Mandatory: []string{"no_active_secrets"}}
	sc, fs := newEngineScan(t)
	sc.Mandatory["no_active_secrets"] = false
	if d := b.Evaluate(sc, onRecord("code"), fs); d.Verdict != VerdictBlock {
		t.Error("a mandatory condition must block whatever dimension it came from")
	}
}

// A rule written for the new dimension by name is enforced at once: somebody
// wrote it for exactly this case.
func TestExplicitRuleForNewlyAssessedDimensionApplies(t *testing.T) {
	b := &Baseline{Dimensions: map[string]DimensionRule{"ci": {Minimum: ptrF(95)}}}
	sc, fs := newEngineScan(t)
	if d := b.Evaluate(sc, onRecord("code"), fs); d.Verdict != VerdictBlock {
		t.Error("dimensions.ci.minimum must apply on the first ci scan")
	}
}

// Nothing recorded: every dimension is new, so none is special, and the
// gates behave exactly as they did before newly assessed dimensions existed.
func TestNothingRecordedGatesEverything(t *testing.T) {
	b := &Baseline{High: Limit{MaximumNew: ptrI(0)}}
	sc, fs := newEngineScan(t)
	d := b.Evaluate(sc, nil, fs)
	if d.Verdict != VerdictBlock || len(d.NewlyAssessed) != 0 {
		t.Errorf("verdict %s, newly assessed %v: with no snapshot nothing is withheld", d.Verdict, d.NewlyAssessed)
	}
}
