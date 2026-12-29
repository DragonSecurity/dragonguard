package trivy

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

func untaggedAt(line int) misconfig {
	m := misconfig{ID: untaggedCheck, AVDID: untaggedCheck, Title: "':latest' tag used", Message: "Specify a tag", Severity: "MEDIUM", Status: "FAIL", Resolution: "Add a tag"}
	m.CauseMetadata.StartLine = line
	return m
}

func passed() misconfig {
	m := untaggedAt(0)
	m.Status = "PASS"
	return m
}

func TestUntaggedBases(t *testing.T) {
	const twoStages = "FROM golang AS build\nRUN x\nFROM alpine AS alpine\nCOPY --from=build /x /x\n"
	cases := []struct {
		name, dockerfile string
		checks           []misconfig
		severity         finding.Severity // empty: no finding
		line             int
		mentions         []string
		silentAbout      string
	}{
		{
			// Trivy reports golang here and never alpine.
			name: "the one that ships leads", dockerfile: twoStages, checks: []misconfig{untaggedAt(1)},
			severity: finding.SeverityLow, line: 3, mentions: []string{"alpine on line 3, in an image", "golang on line 1, used only"},
		},
		{
			name: "build stage only", dockerfile: "FROM golang AS build\nRUN x\nFROM scratch\nCOPY --from=build /x /x\n", checks: []misconfig{untaggedAt(1)},
			severity: finding.SeverityInfo, line: 1, mentions: []string{"golang on line 1, used only"},
		},
		{
			name: "missed by Trivy altogether", dockerfile: "FROM alpine AS alpine\n", checks: []misconfig{passed()},
			severity: finding.SeverityLow, line: 1, mentions: []string{"alpine"},
		},
		{
			// .trivyignore and --severity leave no result for the check at all.
			name: "the check did not run", dockerfile: "FROM alpine AS alpine\n",
		},
		{
			name: "ignored by a comment", dockerfile: "FROM golang AS build\n# trivy:ignore:DS-0001\n# we follow alpine on purpose\nFROM alpine AS alpine\nCOPY --from=build /x /x\n", checks: []misconfig{untaggedAt(1)},
			severity: finding.SeverityInfo, line: 1, mentions: []string{"golang"}, silentAbout: "alpine",
		},
		{
			name: "a comment about another check", dockerfile: "# trivy:ignore:DS-0010\nFROM alpine AS alpine\n", checks: []misconfig{passed()},
			severity: finding.SeverityLow, line: 2, mentions: []string{"alpine"},
		},
		{
			name: "every image is tagged", dockerfile: "FROM golang:1.27 AS build\nFROM localhost:5000/x:1\nCOPY --from=build /x /x\n", checks: []misconfig{passed()},
		},
		{
			// Never called build-only by a reading that missed what Trivy saw.
			name: "Trivy saw one we did not", dockerfile: twoStages, checks: []misconfig{untaggedAt(9)},
			severity: finding.SeverityLow, line: 9, mentions: []string{"Specify a tag"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(tc.dockerfile), 0o600); err != nil {
				t.Fatal(err)
			}
			f := untaggedBases(tc.checks, dir, "Dockerfile", "1")
			if tc.severity == "" {
				if f != nil {
					t.Fatalf("reported %q", f.Message)
				}
				return
			}
			if f == nil {
				t.Fatal("not reported")
			}
			if f.Severity != tc.severity || f.Location.StartLine != tc.line {
				t.Errorf("got %s on line %d, want %s on line %d", f.Severity, f.Location.StartLine, tc.severity, tc.line)
			}
			for _, want := range tc.mentions {
				if !strings.Contains(f.Message, want) {
					t.Errorf("message %q does not mention %q", f.Message, want)
				}
			}
			if tc.silentAbout != "" && strings.Contains(f.Message, tc.silentAbout) {
				t.Errorf("message %q mentions %q", f.Message, tc.silentAbout)
			}

			// What people already have in baselines and acceptances.
			before := misconfigFinding(untaggedAt(1), "Dockerfile", "1")
			before.Normalize(time.Now())
			f.Normalize(time.Now())
			if f.Fingerprint != before.Fingerprint {
				t.Error("the fingerprint changed")
			}
		})
	}
}

// A repository's Dockerfile can be a link to a file outside it.
func TestALinkedDockerfileIsNotRead(t *testing.T) {
	outside := filepath.Join(t.TempDir(), "secret")
	if err := os.WriteFile(outside, []byte("FROM private-name\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(dir, "Dockerfile")); err != nil {
		t.Skip(err)
	}
	if f := untaggedBases([]misconfig{passed()}, dir, "Dockerfile", "1"); f != nil {
		t.Errorf("read through the link: %q", f.Message)
	}
}

// Through the adapter, with a stand-in for the binary: the switch, and that
// results for checks that passed never become findings.
func TestHealthcheckIsReportedOnlyWhenAskedFor(t *testing.T) {
	bin := t.TempDir()
	out := `{"Results":[{"Target":"Dockerfile","Class":"config","Type":"dockerfile","Misconfigurations":[
		{"ID":"DS-0026","AVDID":"DS-0026","Title":"No HEALTHCHECK defined","Severity":"LOW","Status":"FAIL"},
		{"ID":"DS-0002","AVDID":"DS-0002","Title":"root user","Severity":"HIGH","Status":"FAIL"},
		{"ID":"DS-0004","AVDID":"DS-0004","Title":"port 22","Severity":"MEDIUM","Status":"PASS"}]}]}`
	script := "#!/bin/sh\ncat <<'EOF'\n" + out + "\nEOF\n"
	if err := os.WriteFile(filepath.Join(bin, "trivy"), []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))

	for _, on := range []bool{false, true} {
		cfg := &config.Config{Engines: map[string]config.EngineConfig{"trivy": {Healthcheck: on}}}
		fs, err := New().Scan(context.Background(), scanner.Target{Dir: t.TempDir(), Config: cfg})
		if err != nil {
			t.Fatal(err)
		}
		got := map[string]bool{}
		for _, f := range fs {
			got[f.RuleID] = true
		}
		if got[healthcheckCheck] != on || !got["DS-0002"] || got["DS-0004"] {
			t.Errorf("healthcheck %v: reported %v", on, got)
		}
	}
}
