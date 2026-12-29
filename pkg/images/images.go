// Package images finds the container images a repository is built from.
//
// A Dockerfile's base image is a dependency that no lockfile records. It is
// usually larger than everything the project wrote, and a scan that reads only
// the Dockerfile's text can say that it runs as root but not that it starts
// from an image with a known vulnerability in it.
package images

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Site is where an image is named.
type Site struct {
	File string
	Line int
}

// Reference is one image the repository names.
type Reference struct {
	Image string
	// Shipped reports that something the repository builds is based on this
	// image. The others are used while building or in CI: they can tamper with
	// what ships, but are not themselves in it.
	Shipped bool
	// Sites lists every place the image is named, a shipped one first.
	Sites []Site
}

// Unresolved is a reference whose image cannot be known from the file, such as
// one built from an argument with no default.
type Unresolved struct {
	Site
	Text string
}

// named is one mention of an image, before mentions are grouped.
type named struct {
	image   string
	line    int
	shipped bool
	// from says a stage starts from it, rather than only copying out of it.
	from bool
}

// refPattern is what an image reference may contain. Its first character also
// keeps a name taken from a repository from being read as a flag.
var refPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/:@-]*$`)

// Valid reports whether s could be an image reference.
func Valid(s string) bool { return refPattern.MatchString(s) }

// Short drops a digest, which is too long to read, when there is a tag to
// go by.
func Short(image string) string {
	name, _, pinned := strings.Cut(image, "@")
	if pinned && strings.LastIndex(name, ":") <= strings.LastIndex(name, "/") {
		return image
	}
	return name
}

// maxFileSize is far beyond any real Dockerfile or workflow.
const maxFileSize = 1 << 20

// Discover reads every Dockerfile, workflow and action under dir and returns
// the images they name, shipped ones first. skip is asked about each path,
// relative to dir with forward slashes, and may be nil.
func Discover(dir string, skip func(rel string) bool) ([]Reference, []Unresolved, error) {
	byImage := map[string]*Reference{}
	var unresolved []Unresolved

	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == dir {
				return err
			}
			if d != nil && d.IsDir() {
				return fs.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel != "." && (d.Name() == ".git" || d.Name() == "node_modules" || (skip != nil && skip(rel))) {
				return fs.SkipDir
			}
			return nil
		}
		read := readerFor(rel)
		// Regular files only: a symbolic link could point out of the tree.
		if read == nil || !d.Type().IsRegular() || (skip != nil && skip(rel)) {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > maxFileSize {
			return nil
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return nil
		}
		for _, n := range read(raw) {
			site := Site{File: rel, Line: n.line}
			if !Valid(n.image) {
				unresolved = append(unresolved, Unresolved{Site: site, Text: n.image})
				continue
			}
			ref := byImage[n.image]
			if ref == nil {
				ref = &Reference{Image: n.image}
				byImage[n.image] = ref
			}
			if n.shipped && !ref.Shipped {
				ref.Shipped = true
				ref.Sites = append([]Site{site}, ref.Sites...)
				continue
			}
			ref.Sites = append(ref.Sites, site)
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}

	out := make([]Reference, 0, len(byImage))
	for _, r := range byImage {
		out = append(out, *r)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Shipped != out[j].Shipped {
			return out[i].Shipped
		}
		return out[i].Image < out[j].Image
	})
	return out, unresolved, nil
}

func readerFor(rel string) func([]byte) []named {
	dir, name := "", strings.ToLower(rel)
	if i := strings.LastIndex(name, "/"); i >= 0 {
		dir, name = name[:i], name[i+1:]
	}
	yaml := strings.HasSuffix(name, ".yml") || strings.HasSuffix(name, ".yaml")
	switch {
	case yaml && (dir == ".github/workflows" || dir == ".forgejo/workflows"):
		return readWorkflow
	case name == "action.yml" || name == "action.yaml":
		return readWorkflow
	case strings.HasSuffix(name, ".dockerignore"):
		return nil
	case name == "dockerfile" || name == "containerfile",
		strings.HasPrefix(name, "dockerfile."), strings.HasPrefix(name, "containerfile."),
		strings.HasSuffix(name, ".dockerfile"):
		return readDockerfile
	}
	return nil
}
