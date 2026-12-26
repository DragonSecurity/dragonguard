// Package engines knows which build of each scanning engine this release of
// dragon was tested with, and how to find or install it.
package engines

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// Renovate bumps these. checksums.txt has to follow, with `make engines-lock`:
// it is keyed by URL, the version is in the URL, and a build with no checksum
// is never installed.
const (
	// renovate: datasource=github-releases depName=aquasecurity/trivy
	trivyVersion = "0.77.0"
	// renovate: datasource=github-releases depName=gitleaks/gitleaks
	gitleaksVersion = "8.30.1"
	// renovate: datasource=github-releases depName=google/osv-scanner
	osvVersion = "2.8.0"
	// renovate: datasource=github-releases depName=opengrep/opengrep
	opengrepVersion = "2.2.0"
	// renovate: datasource=github-releases depName=zizmorcore/zizmor
	zizmorVersion = "1.33.1"
)

//go:embed checksums.txt
var checksums string

// Platforms are the ones every engine is pinned for, as GOOS/GOARCH. They are
// the ones dragon itself is released for.
var Platforms = []string{"darwin/amd64", "darwin/arm64", "linux/amd64", "linux/arm64"}

// Engine is one scanner that runs as a separate binary.
type Engine struct {
	// Binary is the name it is looked up and installed under.
	Binary  string
	Version string
	builds  map[string]build
}

type build struct {
	url string
	// member is the path of the binary inside an archive. Empty means the
	// download is the binary.
	member string
}

// All lists the engines dragon can install. ZAP and Schemathesis are not among
// them: they run from their official containers.
func All() []Engine {
	return []Engine{
		{"trivy", trivyVersion, github("aquasecurity/trivy", trivyVersion, "trivy", map[string]string{
			"darwin/amd64": "trivy_" + trivyVersion + "_macOS-64bit.tar.gz",
			"darwin/arm64": "trivy_" + trivyVersion + "_macOS-ARM64.tar.gz",
			"linux/amd64":  "trivy_" + trivyVersion + "_Linux-64bit.tar.gz",
			"linux/arm64":  "trivy_" + trivyVersion + "_Linux-ARM64.tar.gz",
		})},
		{"gitleaks", gitleaksVersion, github("gitleaks/gitleaks", gitleaksVersion, "gitleaks", map[string]string{
			"darwin/amd64": "gitleaks_" + gitleaksVersion + "_darwin_x64.tar.gz",
			"darwin/arm64": "gitleaks_" + gitleaksVersion + "_darwin_arm64.tar.gz",
			"linux/amd64":  "gitleaks_" + gitleaksVersion + "_linux_x64.tar.gz",
			"linux/arm64":  "gitleaks_" + gitleaksVersion + "_linux_arm64.tar.gz",
		})},
		{"osv-scanner", osvVersion, github("google/osv-scanner", osvVersion, "", map[string]string{
			"darwin/amd64": "osv-scanner_darwin_amd64",
			"darwin/arm64": "osv-scanner_darwin_arm64",
			"linux/amd64":  "osv-scanner_linux_amd64",
			"linux/arm64":  "osv-scanner_linux_arm64",
		})},
		{"opengrep", opengrepVersion, github("opengrep/opengrep", opengrepVersion, "", map[string]string{
			"darwin/amd64": "opengrep_osx_x86",
			"darwin/arm64": "opengrep_osx_arm64",
			"linux/amd64":  "opengrep_linux_x86",
			"linux/arm64":  "opengrep_linux_aarch64",
		})},
		{"zizmor", zizmorVersion, zizmorBuilds()},
	}
}

func github(repo, version, member string, assets map[string]string) map[string]build {
	out := make(map[string]build, len(assets))
	for platform, asset := range assets {
		out[platform] = build{
			url:    fmt.Sprintf("https://github.com/%s/releases/download/v%s/%s", repo, version, asset),
			member: member,
		}
	}
	return out
}

// zizmorBuilds takes Linux from PyPI. The GitHub builds are linked against
// glibc and do not start on Alpine; the musl wheel, which is a zip, runs on
// both.
func zizmorBuilds() map[string]build {
	out := github("zizmorcore/zizmor", zizmorVersion, "zizmor", map[string]string{
		"darwin/amd64": "zizmor-x86_64-apple-darwin.tar.gz",
		"darwin/arm64": "zizmor-aarch64-apple-darwin.tar.gz",
	})
	for platform, arch := range map[string]string{"linux/amd64": "x86_64", "linux/arm64": "aarch64"} {
		out[platform] = build{
			url: fmt.Sprintf("https://files.pythonhosted.org/packages/py3/z/zizmor/zizmor-%s-py3-none-musllinux_1_2_%s.whl",
				zizmorVersion, arch),
			member: "zizmor-" + zizmorVersion + ".data/scripts/zizmor",
		}
	}
	return out
}

// URLs lists every pinned download, for the tool that writes checksums.txt.
func URLs() []string {
	var out []string
	for _, e := range All() {
		for _, p := range Platforms {
			out = append(out, e.builds[p].url)
		}
	}
	return out
}

// Checksums returns the pinned SHA-256 of each download, by URL.
func Checksums() map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(checksums, "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			out[f[1]] = f[0]
		}
	}
	return out
}

// DefaultDir is where engines are installed, and the one place besides PATH
// that dragon looks for them. It belongs to the user, so nothing needs sudo.
func DefaultDir() (string, error) {
	if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
		return filepath.Join(d, "dragon", "engines"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("find a place for engines: %w", err)
	}
	return filepath.Join(home, ".local", "share", "dragon", "engines"), nil
}

// Find locates an engine: on PATH first, so a version somebody chose for
// themselves wins, then among those dragon installed.
func Find(binary string) (string, bool) {
	if p, err := exec.LookPath(binary); err == nil {
		return p, true
	}
	if !installable(binary) {
		return "", false
	}
	dir, err := DefaultDir()
	if err != nil {
		return "", false
	}
	p := filepath.Join(dir, binary)
	return p, isExecutable(p)
}

func installable(binary string) bool {
	for _, e := range All() {
		if e.Binary == binary {
			return true
		}
	}
	return false
}

func isExecutable(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Mode().Perm()&0o111 != 0
}
