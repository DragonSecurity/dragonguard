package engines

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The one that fails when a version is bumped without its checksums.
func TestEveryPinnedBuildHasAChecksum(t *testing.T) {
	pins := Checksums()
	urls := URLs()
	for _, u := range urls {
		if raw, err := hex.DecodeString(pins[u]); err != nil || len(raw) != sha256.Size {
			t.Errorf("no checksum for %s; run `make engines-lock`", u)
		}
	}
	if len(pins) != len(urls) || len(urls) != len(All())*len(Platforms) {
		t.Errorf("%d checksums for %d builds of %d engines on %d platforms", len(pins), len(urls), len(All()), len(Platforms))
	}
}

type web map[string][]byte

func (w web) RoundTrip(r *http.Request) (*http.Response, error) {
	body, ok := w[r.URL.String()]
	if !ok {
		return &http.Response{StatusCode: 404, Status: "404 Not Found", Body: io.NopCloser(strings.NewReader("")), Request: r}, nil
	}
	return &http.Response{StatusCode: 200, Body: io.NopCloser(bytes.NewReader(body)), Request: r}, nil
}

func tarball(t *testing.T, headers ...tar.Header) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, h := range headers {
		body := "from " + h.Name
		if h.Typeflag == tar.TypeReg {
			h.Size = int64(len(body))
		}
		if err := tw.WriteHeader(&h); err != nil {
			t.Fatal(err)
		}
		if h.Typeflag == tar.TypeReg {
			if _, err := tw.Write([]byte(body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	tw.Close()
	gz.Close()
	return buf.Bytes()
}

// fixture is an engine whose download is body, pinned to the digest of pinned.
func fixture(t *testing.T, binary, url, member string, body, pinned []byte) (Engine, web) {
	t.Helper()
	sum := sha256.Sum256(pinned)
	old := checksums
	checksums += fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), url)
	t.Cleanup(func() { checksums = old })
	return Engine{binary, "1.0.0", map[string]build{"test/test": {url, member}}}, web{url: body}
}

func install(t *testing.T, dir string, w web, force bool, list ...Engine) (string, error) {
	t.Helper()
	var log strings.Builder
	err := Install(context.Background(), list, Options{
		Dir: dir, Platform: "test/test", Force: force, Client: &http.Client{Transport: w},
		Log: func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) },
	})
	return log.String(), err
}

// onlyFiles fails if the directory holds anything else, a leftover download included.
func onlyFiles(t *testing.T, dir string, want ...string) {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("directory holds %v, want %v", got, want)
	}
}

func TestInstallsEachKindOfDownload(t *testing.T) {
	t.Setenv("PATH", "")
	var wheel bytes.Buffer
	zw := zip.NewWriter(&wheel)
	f, _ := zw.Create("x.data/scripts/zipped")
	_, _ = f.Write([]byte("from wheel"))
	zw.Close()
	tgz := tarball(t, tar.Header{Name: "README", Typeflag: tar.TypeReg}, tar.Header{Name: "./tarred", Typeflag: tar.TypeReg})

	raw, w1 := fixture(t, "raw", "https://x.test/raw", "", []byte("from raw"), []byte("from raw"))
	tarred, w2 := fixture(t, "tarred", "https://x.test/a.tar.gz", "tarred", tgz, tgz)
	zipped, w3 := fixture(t, "zipped", "https://x.test/a.whl", "x.data/scripts/zipped", wheel.Bytes(), wheel.Bytes())
	all := web{}
	for _, w := range []web{w1, w2, w3} {
		for k, v := range w {
			all[k] = v
		}
	}

	dir := filepath.Join(t.TempDir(), "new", "engines")
	if log, err := install(t, dir, all, false, raw, tarred, zipped); err != nil {
		t.Fatalf("%v\n%s", err, log)
	}
	for name, want := range map[string]string{"raw": "from raw", "tarred": "from ./tarred", "zipped": "from wheel"} {
		p := filepath.Join(dir, name)
		if got, _ := os.ReadFile(p); string(got) != want || !isExecutable(p) {
			t.Errorf("%s holds %q, executable=%v", name, got, isExecutable(p))
		}
	}
	onlyFiles(t, dir, receiptName, "raw", "tarred", "zipped")

	// Nothing is served now, so a second download would fail.
	if log, err := install(t, dir, web{}, false, raw, tarred, zipped); err != nil || strings.Count(log, "current") != 3 {
		t.Errorf("second run: %v\n%s", err, log)
	}
}

func TestATamperedDownloadLeavesTheOldEngineInPlace(t *testing.T) {
	t.Setenv("PATH", "")
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "raw"), []byte("previous"), 0o755); err != nil {
		t.Fatal(err)
	}
	e, w := fixture(t, "raw", "https://x.test/raw", "", []byte("evil"), []byte("good"))
	_, err := install(t, dir, w, false, e)
	if err == nil || !strings.Contains(err.Error(), "checksum mismatch") {
		t.Errorf("err = %v", err)
	}
	if got, _ := os.ReadFile(filepath.Join(dir, "raw")); string(got) != "previous" {
		t.Errorf("the engine is now %q", got)
	}
	onlyFiles(t, dir, "raw")
}

func TestAnUnpinnedBuildIsRefusedAndTheRestStillInstall(t *testing.T) {
	t.Setenv("PATH", "")
	good, w := fixture(t, "raw", "https://x.test/raw", "", []byte("good"), []byte("good"))
	unpinned := Engine{"nopin", "1", map[string]build{"test/test": {"https://x.test/nopin", ""}}}
	w["https://x.test/nopin"] = []byte("anything")
	foreign := Engine{"foreign", "1", map[string]build{"plan9/arm": {"https://x.test/f", ""}}}

	dir := t.TempDir()
	_, err := install(t, dir, w, false, unpinned, foreign, good)
	for _, want := range []string{"nopin: no checksum", "foreign: no pinned build for test/test"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("err = %v, want it to mention %q", err, want)
		}
	}
	onlyFiles(t, dir, receiptName, "raw")
}

func TestOnlyTheExactRegularFileIsUnpacked(t *testing.T) {
	t.Setenv("PATH", "")
	for name, h := range map[string]tar.Header{
		"traversal": {Name: "../../bin/tool", Typeflag: tar.TypeReg},
		"nested":    {Name: "other/tool", Typeflag: tar.TypeReg},
		"symlink":   {Name: "tool", Typeflag: tar.TypeSymlink, Linkname: "/bin/sh"},
	} {
		t.Run(name, func(t *testing.T) {
			tgz := tarball(t, h)
			e, w := fixture(t, "tool", "https://x.test/a.tar.gz", "tool", tgz, tgz)
			dir := t.TempDir()
			if _, err := install(t, dir, w, false, e); err == nil {
				t.Error("installed it")
			}
			onlyFiles(t, dir)
		})
	}
}

func TestPathWinsUnlessForced(t *testing.T) {
	mine := t.TempDir()
	if err := os.WriteFile(filepath.Join(mine, "trivy"), []byte("mine"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir, err := DefaultDir()
	if err != nil {
		t.Fatal(err)
	}
	managed := filepath.Join(dir, "trivy")
	e, w := fixture(t, "trivy", "https://x.test/trivy", "", []byte("pinned"), []byte("pinned"))

	t.Setenv("PATH", mine)
	if log, err := install(t, dir, w, false, e); err != nil || !strings.Contains(log, "skip") || isExecutable(managed) {
		t.Errorf("not skipped: %v\n%s", err, log)
	}
	if log, err := install(t, dir, w, true, e); err != nil || !strings.Contains(log, "still the one used") || !isExecutable(managed) {
		t.Errorf("not forced: %v\n%s", err, log)
	}
	if p, _ := Find("trivy"); p != filepath.Join(mine, "trivy") {
		t.Errorf("found %s, want the one on PATH", p)
	}

	t.Setenv("PATH", "")
	if p, ok := Find("trivy"); !ok || p != managed {
		t.Errorf("found %q, %v, want the installed one", p, ok)
	}
	// Its receipt is for the fixture, not for this release's real pin.
	if !Outdated("trivy", Platforms[0]) {
		t.Error("an engine from another pin is not reported as outdated")
	}
}

// Only the pinned names: anything else in that directory is not an engine.
func TestFindDoesNotRunOtherProgramsFromTheEngineDirectory(t *testing.T) {
	t.Setenv("PATH", "")
	t.Setenv("XDG_DATA_HOME", t.TempDir())
	dir, _ := DefaultDir()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"docker", "trivy"} {
		if err := os.WriteFile(filepath.Join(dir, name), nil, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if p, ok := Find("docker"); ok {
		t.Errorf("found %s", p)
	}
	if _, ok := Find("trivy"); !ok {
		t.Error("trivy not found")
	}
}

type cutOff struct{}

func (cutOff) RoundTrip(r *http.Request) (*http.Response, error) {
	return &http.Response{StatusCode: 200, Request: r, Body: io.NopCloser(io.MultiReader(
		strings.NewReader("partial"), errReader{}))}, nil
}

type errReader struct{}

func (errReader) Read([]byte) (int, error) { return 0, errors.New("connection reset") }

func TestAnInterruptedDownloadLeavesNothingBehind(t *testing.T) {
	t.Setenv("PATH", "")
	e, _ := fixture(t, "raw", "https://x.test/raw", "", nil, []byte("partial"))
	dir := t.TempDir()
	err := Install(context.Background(), []Engine{e}, Options{
		Dir: dir, Platform: "test/test", Client: &http.Client{Transport: cutOff{}}, Log: func(string, ...any) {},
	})
	if err == nil {
		t.Error("reported success")
	}
	onlyFiles(t, dir)
}
