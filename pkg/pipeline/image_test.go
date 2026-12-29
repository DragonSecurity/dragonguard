package pipeline

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/DragonSecurity/dragonguard/pkg/baseline"
	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
	"github.com/DragonSecurity/dragonguard/pkg/state"
)

// fakeImageScanner is an engine that can read a container image.
type fakeImageScanner struct{ fakeScanner }

func (f *fakeImageScanner) ScansImages() bool { return true }

func imageFinding(file string) finding.Finding {
	return finding.Finding{
		Scanner: "image-engine", Category: finding.CategoryContainer,
		RuleID: "CVE-2024-1", Title: "in the image", Severity: finding.SeverityHigh,
		CVE:      []string{"CVE-2024-1"},
		Location: finding.Location{File: file},
		Package:  &finding.Package{Ecosystem: "alpine", Name: "openssl", Version: "3.0.0"},
	}
}

func imageEngine(fs ...finding.Finding) *fakeImageScanner {
	return &fakeImageScanner{fakeScanner{
		name: "image-engine", available: true,
		cats: []finding.Category{finding.CategoryContainer}, findings: fs,
	}}
}

// sourceEngine reads the working directory, and always finds something there.
func sourceEngine() *fakeScanner {
	return &fakeScanner{
		name: "source-engine", available: true,
		cats: []finding.Category{finding.CategorySAST},
		findings: []finding.Finding{{
			Scanner: "source-engine", Category: finding.CategorySAST,
			RuleID: "in-the-directory", Title: "in the directory", Severity: finding.SeverityHigh,
			Location: finding.Location{File: "main.go"},
		}},
	}
}

func imageOptions(t *testing.T, dir, image string, ss ...scanner.Scanner) Options {
	t.Helper()
	return Options{
		Dir: dir, Image: image, Offline: true, Registry: regWith(ss...),
		Config: testConfig(t, dir, config.Asset{Name: "t", Environment: "production", Criticality: "medium"}),
	}
}

func TestImageScanLeavesTheDirectoryOut(t *testing.T) {
	res, err := Run(context.Background(),
		imageOptions(t, t.TempDir(), "example/api:1", imageEngine(imageFinding("")), sourceEngine()))
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Findings) != 1 || res.Findings[0].RuleID != "CVE-2024-1" {
		t.Errorf("want only the image's finding, got %+v", res.Findings)
	}
	for _, r := range res.Engines {
		if r.Scanner == "source-engine" && (!r.Skipped || r.Reason == "") {
			t.Errorf("an engine left out of an image scan must be reported as skipped, with a reason: %+v", r)
		}
	}
}

// A name nobody could read used to score 100 and pass.
func TestImageThatCannotBeScannedIsAnError(t *testing.T) {
	broken := imageEngine()
	broken.err = os.ErrNotExist
	missing := imageEngine()
	missing.available = false

	for name, engines := range map[string][]scanner.Scanner{
		"the engine failed":        {broken, sourceEngine()},
		"the engine is missing":    {missing, sourceEngine()},
		"no engine reads an image": {sourceEngine()},
		"no engine was selected":   {},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := Run(context.Background(), imageOptions(t, t.TempDir(), "example/api:1", engines...))
			if err == nil || !strings.Contains(err.Error(), "example/api:1") {
				t.Errorf("want an error naming the image, got %v", err)
			}
		})
	}
}

// ignore: and .gitignore name files in the repository. The same path inside an
// image is a different file.
func TestRepositoryIgnoresDoNotReachIntoAnImage(t *testing.T) {
	dir := t.TempDir()
	if out, err := exec.Command("git", "init", "-q", dir).CombinedOutput(); err != nil {
		t.Fatalf("git init: %v: %s", err, out)
	}
	if err := os.WriteFile(filepath.Join(dir, ".gitignore"), []byte("usr/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	for _, ignored := range [][]string{nil, {"usr"}} {
		opts := imageOptions(t, dir, "example/api:1", imageEngine(imageFinding("usr/bin/api")))
		opts.Config.Ignore = ignored
		res, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		if len(res.Findings) != 1 {
			t.Errorf("ignore %v hid a finding inside the image", ignored)
		}
	}
}

func TestImageHasItsOwnSnapshot(t *testing.T) {
	dir := t.TempDir()
	run := func(opts Options, record bool) *baseline.Decision {
		t.Helper()
		opts.Record = record
		res, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return res.Decision
	}
	repository := imageOptions(t, dir, "", &fakeScanner{
		name: "clean", available: true, cats: []finding.Category{finding.CategorySAST}})
	run(repository, true)

	if d := run(imageOptions(t, dir, "example/api:1", imageEngine(imageFinding(""))), true); d.HasPrevious {
		t.Error("the first scan of an image was compared with the repository's snapshot")
	}
	if d := run(imageOptions(t, dir, "example/api:2", imageEngine(imageFinding(""))), false); !d.HasPrevious {
		t.Error("a new version of an image should be compared with the last one recorded")
	}
	if d := run(imageOptions(t, dir, "example/worker:1", imageEngine(imageFinding(""))), false); d.HasPrevious {
		t.Error("two images share a snapshot")
	}

	snap, err := state.New(repository.Config.StatePath()).Load("")
	if err != nil || snap == nil {
		t.Fatalf("the repository's snapshot is gone: %v", err)
	}
	if len(snap.Fingerprints) != 0 {
		t.Error("recording an image replaced the repository's snapshot")
	}
}

func TestImageSnapshotIgnoresTheVersion(t *testing.T) {
	for image, want := range map[string]string{
		"alpine":                            "image:alpine",
		"alpine:3.20":                       "image:alpine",
		"localhost:5000/api":                "image:localhost:5000/api",
		"localhost:5000/api:1":              "image:localhost:5000/api",
		"ghcr.io/example/api:1@sha256:abcd": "image:ghcr.io/example/api",
	} {
		if got := imageSnapshot(image); got != want {
			t.Errorf("imageSnapshot(%q) = %q, want %q", image, got, want)
		}
	}
}

func TestBaselineRequiresOfAnImageOnlyWhatAnImageCanShow(t *testing.T) {
	code, container := finding.CategorySAST.Dimension(), finding.CategoryContainer.Dimension()
	bl := baseline.Default()
	bl.Dimensions = map[string]baseline.DimensionRule{
		code: {Required: true}, container: {Required: true},
	}
	got := baselineForImage(bl, regWith(imageEngine(), sourceEngine()))
	if got.Dimensions[code].Required {
		t.Error("no image can satisfy a requirement to assess source code")
	}
	if !got.Dimensions[container].Required {
		t.Error("a dimension an image engine covers must stay required")
	}
	if !bl.Dimensions[code].Required {
		t.Error("the caller's baseline was modified")
	}
}
