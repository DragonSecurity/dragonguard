package pipeline

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/baseline"
	"github.com/DragonSecurity/dragonguard/pkg/config"
	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/ignore"
	"github.com/DragonSecurity/dragonguard/pkg/images"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
	"github.com/DragonSecurity/dragonguard/pkg/scorecard"
	"github.com/DragonSecurity/dragonguard/pkg/vcs"
)

// maxUsedImages bounds what one repository can make a scan download.
const maxUsedImages = 25

// scansImages reports whether images are scanned instead of Dir.
func (o Options) scansImages() bool { return o.Image != "" || o.Published }

// imageTargets returns the images to scan instead of Dir, and the name of the
// snapshot they are compared against. The colon in it keeps it apart from
// every branch, since git does not allow one in a ref name.
func imageTargets(opts Options, cfg *config.Config) ([]string, string, error) {
	if !opts.Published {
		return []string{opts.Image}, imageSnapshot(opts.Image), nil
	}
	if opts.Image != "" {
		return nil, "", errors.New("choose one image or the published ones, not both")
	}
	// A name lost to an unset variable leaves a shorter list, and the image
	// missing from it would look clean.
	for _, d := range cfg.Dropped {
		if strings.HasPrefix(d, "images") {
			return nil, "", fmt.Errorf("published images not scanned: %s", cfg.DroppedNote())
		}
	}
	if len(cfg.Images.Published) == 0 {
		return nil, "", errors.New("no published images: list them under images.published in .dragon.yaml")
	}
	return cfg.Images.Published, "images:published", nil
}

// scanImages runs the engines over each image and returns one result per
// engine. Every image has to be read: one that was not would be missing from
// the report with nothing in the verdict to say so.
func scanImages(ctx context.Context, reg *scanner.Registry, targets []string, t scanner.Target, run scanner.RunOptions) ([]scanner.Result, error) {
	var out []scanner.Result
	at := map[string]int{}
	for i, image := range targets {
		t.Image = image
		results := reg.Run(ctx, t, run)
		if err := imageScanned(image, reg, results); err != nil {
			return nil, err
		}
		for _, r := range results {
			for j := range r.Findings {
				setMeta(&r.Findings[j], finding.MetaImages, []string{image})
			}
			if i == 0 {
				at[r.Scanner] = len(out)
				out = append(out, r)
				continue
			}
			// The engines that read no image said so for the first one.
			if j, ok := at[r.Scanner]; ok && !r.Skipped {
				fold(&out[j], r)
			}
		}
	}
	return out, nil
}

func fold(into *scanner.Result, r scanner.Result) {
	into.Findings = append(into.Findings, r.Findings...)
	into.Count += r.Count
	into.Suppressed += r.Suppressed
	into.Duration += r.Duration
	into.DurationMS += r.DurationMS
	if into.Graph == nil {
		into.Graph = r.Graph
	} else {
		into.Graph.Merge(r.Graph)
	}
	if r.Err != nil {
		into.Err = errors.Join(into.Err, r.Err)
		into.Error = into.Err.Error()
	}
}

// scanUsedImages scans the images the repository's Dockerfiles and workflows
// name, and returns one result for all of them, or nil when that is not part
// of this scan.
//
// Their components are kept out of the dependency graph. They are not the
// project's dependencies, and nothing that reasons about those -- what ships,
// what introduced a package, which upstream is healthy -- applies to them.
func scanUsedImages(ctx context.Context, opts Options, cfg *config.Config, reg *scanner.Registry, only []string) *scanner.Result {
	if !cfg.Images.Used || opts.scansImages() || !wants(opts.Categories, finding.CategoryContainer) {
		return nil
	}
	var engines []string
	for _, name := range only {
		if s, ok := reg.Get(name); ok {
			if img, ok := s.(scanner.ImageScanner); ok && img.ScansImages() {
				engines = append(engines, name)
			}
		}
	}
	if len(engines) == 0 {
		return nil
	}

	res := &scanner.Result{Scanner: scorecard.EngineImages}
	skip := func(reason string) *scanner.Result {
		res.Skipped, res.Reason = true, reason
		return res
	}
	switch {
	case !opts.RepositoryImages:
		return skip("this scan does not download images a repository names")
	case cfg.Offline:
		return skip("downloading images needs the network")
	}

	start := time.Now()
	ignored := ignore.New(cfg.Ignore)
	tree := vcs.Open(ctx, opts.Dir)
	refs, unresolved, err := images.Discover(opts.Dir, func(rel string) bool {
		return ignored.Match(rel) || (!cfg.ScanIgnoredFiles && tree.IsIgnored(rel))
	})
	if err != nil {
		res.Available, res.Err, res.Error = true, err, err.Error()
		return res
	}
	for _, u := range unresolved {
		res.Rules = append(res.Rules, fmt.Sprintf("not scanned: %s:%d names %q, which has no fixed value", u.File, u.Line, u.Text))
	}
	if len(refs) == 0 {
		return skip("no Dockerfile or workflow names an image")
	}

	var failed []error
	if len(refs) > maxUsedImages {
		failed = append(failed, fmt.Errorf("the repository names %d images; only the first %d were scanned", len(refs), maxUsedImages))
		refs = refs[:maxUsedImages]
	}
	// One at a time: Trivy holds a lock on its cache.
	for _, ref := range refs {
		results := reg.Run(ctx, scanner.Target{
			Dir: opts.Dir, Image: ref.Image, Config: cfg,
			NamedByRepository: true, VulnerabilitiesOnly: true,
		}, scanner.RunOptions{Only: engines, Timeout: opts.EngineTimeout})

		label := images.Short(ref.Image)
		if !ref.Shipped {
			label += " (build only)"
		}
		if err := imageScanned(ref.Image, reg, results); err != nil {
			if !anyAvailable(results) {
				return skip(results[0].Reason)
			}
			failed = append(failed, err)
			label += " (failed)"
		}
		res.Rules = append(res.Rules, label)
		for _, r := range results {
			for _, f := range r.Findings {
				if f.Category == finding.CategoryContainer {
					res.Findings = append(res.Findings, attribute(f, ref))
				}
			}
		}
	}
	res.Available = true
	res.Count = len(res.Findings)
	res.Duration = time.Since(start)
	res.DurationMS = res.Duration.Milliseconds()
	if err := errors.Join(failed...); err != nil {
		res.Err, res.Error = err, err.Error()
	}
	return res
}

// attribute points a finding at the line that names the image, which is the
// line somebody can change.
func attribute(f finding.Finding, ref images.Reference) finding.Finding {
	if f.Location.File != "" {
		setMeta(&f, "image_path", f.Location.File)
	}
	setMeta(&f, finding.MetaImages, []string{ref.Image})
	f.Location = finding.Location{File: ref.Sites[0].File, StartLine: ref.Sites[0].Line}
	if f.Package != nil {
		f.Package.DevOnly = !ref.Shipped
	}
	f.Analysis.MinimalUpgrade = ""
	if v := f.Analysis.FixedVersion; v != "" && f.Package != nil {
		f.Analysis.MinimalUpgrade = fmt.Sprintf("use a newer %s, one with %s %s", images.Short(ref.Image), f.Package.Name, v)
	}
	return f
}

func setMeta(f *finding.Finding, key string, value any) {
	if f.Metadata == nil {
		f.Metadata = map[string]any{}
	}
	f.Metadata[key] = value
}

func wants(cats []finding.Category, c finding.Category) bool {
	for _, x := range cats {
		if x == c {
			return true
		}
	}
	return len(cats) == 0
}

func anyAvailable(results []scanner.Result) bool {
	for _, r := range results {
		if r.Available {
			return true
		}
	}
	return false
}

// imageScanned returns an error unless an engine read the image.
func imageScanned(image string, reg *scanner.Registry, results []scanner.Result) error {
	var why []string
	for _, r := range results {
		// The engines that were never going to read it explain nothing.
		if s, ok := reg.Get(r.Scanner); ok && !scanner.ReadsImages(s) {
			continue
		}
		switch {
		case r.Error != "":
			why = append(why, r.Error)
		case r.Skipped:
			why = append(why, r.Scanner+": "+r.Reason)
		default:
			return nil
		}
	}
	if len(why) == 0 {
		why = append(why, "no selected engine reads container images")
	}
	return fmt.Errorf("image %s was not scanned: %s", image, strings.Join(why, "; "))
}

// imageSnapshot names the snapshot an image is compared against: the image
// without its tag or digest, so that a new version is measured against the
// last one. The colon keeps it apart from every branch, since git does not
// allow one in a ref name.
func imageSnapshot(image string) string {
	name, _, _ := strings.Cut(image, "@")
	// A colon before the last slash is a registry's port, not a tag.
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	return "image:" + name
}

// baselineForImage drops the requirement to assess dimensions no engine can
// assess from an image. A baseline requiring static analysis is right about
// the repository, and would otherwise block every image it is used with. A
// dimension an image engine covers stays required, installed or not.
func baselineForImage(bl *baseline.Baseline, reg *scanner.Registry) *baseline.Baseline {
	covered := map[string]bool{}
	for _, c := range reg.ImageCategories() {
		covered[c.Dimension()] = true
	}
	out := *bl
	out.Dimensions = make(map[string]baseline.DimensionRule, len(bl.Dimensions))
	for name, rule := range bl.Dimensions {
		if !covered[name] {
			rule.Required = false
		}
		out.Dimensions[name] = rule
	}
	return &out
}
