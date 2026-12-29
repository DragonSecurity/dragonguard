package trivy

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/images"
)

const (
	untaggedCheck    = "DS-0001"
	healthcheckCheck = "DS-0026"

	// maxDockerfile is far beyond any real one.
	maxDockerfile = 1 << 20
)

func isCheck(m misconfig, id string) bool {
	return m.ID == id || strings.TrimPrefix(m.AVDID, "AVD-") == id
}

func misconfigFinding(m misconfig, rel, version string) finding.Finding {
	return finding.Finding{
		Scanner:          "trivy",
		ScannerVersion:   version,
		ScannerFindingID: m.AVDID,
		Category:         finding.CategoryIaC,
		RuleID:           firstNonEmpty(m.AVDID, m.ID),
		Title:            m.Title,
		Message:          firstNonEmpty(m.Message, m.Description),
		Severity:         finding.NormalizeSeverity(m.Severity),
		Location: finding.Location{
			File:      rel,
			StartLine: m.CauseMetadata.StartLine,
			EndLine:   m.CauseMetadata.EndLine,
		},
		Analysis:   finding.Analysis{FixAvailable: m.Resolution != ""},
		References: appendURL(m.References, m.PrimaryURL),
		Metadata: map[string]any{
			"resolution": m.Resolution,
			"provider":   m.CauseMetadata.Provider,
			"service":    m.CauseMetadata.Service,
			"resource":   m.CauseMetadata.Resource,
		},
	}
}

// untaggedBases turns Trivy's results for one Dockerfile's untagged images into
// a finding that names all of them and is ranked by whether one ships.
//
// Low when one does, and info when none do. A moving tag is not a flaw: it can
// bring a change nobody here made, and it also brings the patches, which for a
// base image that only carries a static binary may be the better trade.
//
// Trivy says neither: it gives golang in a build stage the same severity as the
// image that goes to production, and it takes `FROM alpine AS alpine` for a
// stage built on itself, so that image is never reported. The Dockerfile is
// read again here for both.
//
// checks holds what Trivy said, passes included. None means the check did not
// run on this file, because of .trivyignore or --severity, and is respected.
//
// One finding for the file, however many images: they have always shared a
// fingerprint, which people have in baselines and acceptances.
func untaggedBases(checks []misconfig, dir, rel, version string) *finding.Finding {
	if len(checks) == 0 {
		return nil
	}
	check := checks[0]
	var failed []misconfig
	for _, m := range checks {
		if !strings.EqualFold(m.Status, "PASS") {
			failed = append(failed, m)
		}
	}
	if len(failed) > 0 {
		check = failed[0]
	}

	bases := readUntagged(filepath.Join(dir, filepath.FromSlash(rel)))
	known := map[int]bool{}
	for _, b := range bases {
		known[b.Line] = true
	}
	for _, m := range failed {
		if !known[m.CauseMetadata.StartLine] {
			// Trivy read the file differently. Reported as it said, and as if
			// it ships, because the reading here missed something.
			f := misconfigFinding(m, rel, version)
			f.Severity = finding.SeverityLow
			return &f
		}
	}
	if len(bases) == 0 {
		return nil
	}

	worst := bases[0]
	for _, b := range bases {
		if b.Shipped {
			worst = b
			break
		}
	}
	f := misconfigFinding(check, rel, version)
	f.Location.StartLine, f.Location.EndLine = worst.Line, worst.Line
	f.Severity = finding.SeverityLow
	f.Title = "Base image has no version tag: " + worst.Image
	if !worst.Shipped {
		f.Title = "Build image has no version tag: " + worst.Image
		f.Severity = finding.SeverityInfo
	}
	var each []string
	for _, b := range bases {
		use := "used only while building"
		if b.Shipped {
			use = "in an image this builds"
		}
		each = append(each, fmt.Sprintf("%s on line %d, %s", b.Image, b.Line, use))
	}
	f.Message = "A rebuild can pick up a different image without anything here changing. No version tag: " +
		strings.Join(each, "; ") + "."
	return &f
}

// readUntagged returns a Dockerfile's untagged base images, without the ones a
// comment tells Trivy to ignore. Nil when the file cannot be read.
func readUntagged(path string) []images.Base {
	// Regular files only: a symbolic link could point out of the tree.
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxDockerfile {
		return nil
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	lines := strings.Split(string(raw), "\n")
	var out []images.Base
	for _, b := range images.UntaggedBases(raw) {
		if !ignoredAbove(lines, b.Line) {
			out = append(out, b)
		}
	}
	return out
}

var ignoresUntagged = regexp.MustCompile(`trivy:ignore:(?:AVD-)?(?:\*|DS-?0*1\b)`)

// ignoredAbove reports whether the comments directly above a line, counted from
// one, tell Trivy to leave it alone.
func ignoredAbove(lines []string, line int) bool {
	for i := line - 2; i >= 0 && i < len(lines); i-- {
		text := strings.TrimSpace(lines[i])
		if !strings.HasPrefix(text, "#") {
			return false
		}
		if ignoresUntagged.MatchString(text) {
			return true
		}
	}
	return false
}
