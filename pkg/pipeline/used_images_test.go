package pipeline

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/DragonSecurity/dragonguard/pkg/baseline"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

// registryEngine stands in for Trivy: it knows what each image contains, and
// records what it was asked for.
type registryEngine struct {
	fakeScanner
	mu       sync.Mutex
	contents map[string][]finding.Finding
	asked    []scanner.Target
}

func (e *registryEngine) ScansImages() bool { return true }
func (e *registryEngine) Scan(_ context.Context, t scanner.Target) ([]finding.Finding, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if t.Image == "" {
		return nil, nil
	}
	e.asked = append(e.asked, t)
	fs, ok := e.contents[t.Image]
	if !ok {
		return nil, errors.New("manifest unknown")
	}
	return slices.Clone(fs), nil
}
func (e *registryEngine) images() []string {
	var out []string
	for _, t := range e.asked {
		out = append(out, t.Image)
	}
	return out
}

func vulnerable(pkg string) finding.Finding {
	f := imageFinding("usr/lib/" + pkg)
	f.Package = &finding.Package{Ecosystem: "alpine", Name: pkg, Version: "1.0"}
	f.Analysis.FixedVersion = "1.1"
	return f
}

func newRegistryEngine(contents map[string][]finding.Finding) *registryEngine {
	return &registryEngine{contents: contents, fakeScanner: fakeScanner{
		name: "trivy", available: true,
		cats: []finding.Category{finding.CategorySCA, finding.CategoryContainer},
	}}
}

const twoStages = "FROM golang:1 AS build\nFROM alpine:3\nCOPY --from=build /x /x\n"

func usedOptions(t *testing.T, dir string, e *registryEngine) Options {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, "Dockerfile"), []byte(twoStages), 0o644); err != nil {
		t.Fatal(err)
	}
	opts := imageOptions(t, dir, "", e)
	opts.Offline = false
	opts.Config.Images.Used = true
	opts.RepositoryImages = true
	return opts
}

// runUsed runs only the images pass, which needs the network allowed; the full
// pipeline would then also fetch threat intelligence.
func runUsed(opts Options) *scanner.Result {
	return scanUsedImages(context.Background(), opts, opts.Config, opts.Registry, opts.Registry.Names())
}

func TestUsedImagesAreScannedAndAttributed(t *testing.T) {
	e := newRegistryEngine(map[string][]finding.Finding{
		"golang:1": {vulnerable("gcc"), vulnerable("both")},
		"alpine:3": {vulnerable("musl"), vulnerable("both")},
	})
	res := runUsed(usedOptions(t, t.TempDir(), e))
	if res == nil || res.Error != "" || res.Skipped {
		t.Fatalf("got %+v", res)
	}
	got := map[string]finding.Finding{}
	for _, f := range scanner.Collect([]scanner.Result{*res}, res.Findings[0].FirstSeen) {
		got[f.Package.Name] = f
	}
	for pkg, want := range map[string]struct {
		dev  bool
		line int
	}{"gcc": {true, 1}, "musl": {false, 2}, "both": {false, 2}} {
		f := got[pkg]
		if f.Package == nil || f.Package.DevOnly != want.dev || f.Location.File != "Dockerfile" || f.Location.StartLine != want.line {
			t.Errorf("%s: got %+v at %+v, want %+v", pkg, f.Package, f.Location, want)
		}
	}
	both := got["both"]
	if len(both.Images()) != 2 {
		t.Errorf("a package in two images should name both, got %v", both.Images())
	}
	for _, target := range e.asked {
		if !target.NamedByRepository || !target.VulnerabilitiesOnly {
			t.Errorf("an image a repository names must be scanned as one: %+v", target)
		}
	}
}

func TestUsedImagesAreOnlyDownloadedWhenAllowed(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*Options)
		silent bool
	}{
		"not configured":           {func(o *Options) { o.Config.Images.Used = false }, true},
		"another kind of scan":     {func(o *Options) { o.Categories = []finding.Category{finding.CategorySecret} }, true},
		"the caller did not agree": {func(o *Options) { o.RepositoryImages = false }, false},
		"offline":                  {func(o *Options) { o.Config.Offline = true }, false},
		"ignored file":             {func(o *Options) { o.Config.Ignore = []string{"Dockerfile"} }, false},
	} {
		t.Run(name, func(t *testing.T) {
			e := newRegistryEngine(nil)
			opts := usedOptions(t, t.TempDir(), e)
			tc.change(&opts)
			res := runUsed(opts)
			if len(e.asked) != 0 {
				t.Errorf("downloaded %v", e.images())
			}
			if tc.silent != (res == nil) || (res != nil && (!res.Skipped || res.Reason == "")) {
				t.Errorf("got %+v", res)
			}
		})
	}
}

func TestAUsedImageThatCannotBeReadIsAFailure(t *testing.T) {
	e := newRegistryEngine(map[string][]finding.Finding{"alpine:3": {vulnerable("musl")}})
	res := runUsed(usedOptions(t, t.TempDir(), e))
	if !strings.Contains(res.Error, "golang:1") {
		t.Errorf("the image that failed should be named: %q", res.Error)
	}
	if len(res.Findings) != 1 {
		t.Errorf("the image that was read should keep its findings, got %d", len(res.Findings))
	}
}

// Everything in a base image was there before anybody looked.
func TestLookingAtImagesForTheFirstTimeDoesNotBlock(t *testing.T) {
	if testing.Short() {
		t.Skip("fetches threat intelligence")
	}
	var many []finding.Finding
	for _, p := range strings.Split("abcdefghijklmnop", "") {
		f := vulnerable(p)
		f.Severity, f.Threat.CVSS = finding.SeverityCritical, 9.8
		many = append(many, f)
	}
	dir := t.TempDir()
	e := newRegistryEngine(map[string][]finding.Finding{"golang:1": nil, "alpine:3": many})
	opts := usedOptions(t, dir, e)
	run := func(used, record bool) *baseline.Decision {
		t.Helper()
		opts.Config.Images.Used, opts.Record = used, record
		res, err := Run(context.Background(), opts)
		if err != nil {
			t.Fatal(err)
		}
		return res.Decision
	}
	opts.Registry.Register(sourceEngine())
	run(false, true)
	d := run(true, true)
	if d.Verdict == baseline.VerdictBlock || !slices.Contains(d.NewlyAssessed, "container") {
		t.Errorf("first look at images: verdict %s, newly assessed %v, reasons %v", d.Verdict, d.NewlyAssessed, d.Reasons)
	}
	if d := run(true, false); len(d.NewlyAssessed) != 0 {
		t.Errorf("once recorded, images are gated like anything else; still new: %v", d.NewlyAssessed)
	}
}

func TestPublishedImagesAreOneScan(t *testing.T) {
	e := newRegistryEngine(map[string][]finding.Finding{
		"ghcr.io/x/api:1":    {vulnerable("musl"), vulnerable("only-api")},
		"ghcr.io/x/worker:1": {vulnerable("musl")},
	})
	opts := imageOptions(t, t.TempDir(), "", e, sourceEngine())
	opts.Published = true
	if _, err := Run(context.Background(), opts); err == nil {
		t.Error("nothing listed should be an error, not a pass")
	}

	opts.Config.Images.Published = []string{"ghcr.io/x/api:1", "ghcr.io/x/worker:1"}
	res, err := Run(context.Background(), opts)
	if err != nil {
		t.Fatal(err)
	}
	images := map[string][]string{}
	for _, f := range res.Findings {
		images[f.Package.Name] = f.Images()
	}
	if len(images) != 2 || len(images["musl"]) != 2 || len(images["only-api"]) != 1 {
		t.Errorf("got %v", images)
	}
	if len(res.Engines) != 2 {
		t.Errorf("each engine should be reported once, got %d", len(res.Engines))
	}

	opts.Config.Images.Published = append(opts.Config.Images.Published, "ghcr.io/x/gone:1")
	if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "gone") {
		t.Errorf("one unreadable image must fail the scan, got %v", err)
	}

	opts.Config.Dropped = []string{"images.published[3]"}
	if _, err := Run(context.Background(), opts); err == nil || !strings.Contains(err.Error(), "dropped") {
		t.Errorf("a name lost to an unset variable must fail the scan, got %v", err)
	}
}
