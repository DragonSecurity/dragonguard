package engines

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// maxSize bounds a download and what is unpacked from it. OpenGrep, the
// largest, is about 170 MB.
const maxSize = 1 << 30

// receiptName records what dragon put in a directory. A binary cannot be
// compared with its pin, because most pins are of the archive around it.
const receiptName = ".dragon-engines.json"

// Options says where and how to install.
type Options struct {
	Dir string
	// Platform is GOOS/GOARCH.
	Platform string
	// Force installs an engine even if PATH already has one.
	Force  bool
	Client *http.Client
	// Log is called with one line at a time.
	Log func(format string, args ...any)
}

// Install puts the pinned build of each engine in o.Dir, skipping those already
// on PATH or already installed.
//
// Every engine is attempted. One failing does not stop the rest, but it does
// make the whole call fail.
func Install(ctx context.Context, list []Engine, o Options) error {
	if err := os.MkdirAll(o.Dir, 0o755); err != nil {
		return err
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: 20 * time.Minute}
	}
	pins := Checksums()
	receipt := readReceipt(o.Dir)

	var (
		wg   sync.WaitGroup
		mu   sync.Mutex
		errs []error
	)
	say := func(format string, args ...any) {
		mu.Lock()
		defer mu.Unlock()
		o.Log(format, args...)
	}
	fail := func(err error) {
		mu.Lock()
		defer mu.Unlock()
		errs = append(errs, err)
	}
	// Only read from here on; what gets installed is recorded separately.
	installed := map[string]string{}
	for _, e := range list {
		dest := filepath.Join(o.Dir, e.Binary)
		b, ok := e.builds[o.Platform]
		if !ok {
			fail(fmt.Errorf("%s: no pinned build for %s", e.Binary, o.Platform))
			continue
		}
		want := pins[b.url]
		if want == "" {
			fail(fmt.Errorf("%s: no checksum recorded for %s, so it cannot be verified", e.Binary, b.url))
			continue
		}
		if onPath, err := exec.LookPath(e.Binary); err == nil && !sameFile(onPath, dest) {
			if !o.Force {
				say("skip     %s (already on PATH: %s)", e.Binary, onPath)
				continue
			}
			say("note     %s on PATH is still the one used: %s", e.Binary, onPath)
		}
		if receipt[e.Binary] == want && isExecutable(dest) && !o.Force {
			say("current  %s %s", e.Binary, e.Version)
			continue
		}

		wg.Add(1)
		go func() {
			defer wg.Done()
			say("fetch    %s %s", e.Binary, e.Version)
			if err := installOne(ctx, o.Client, b, want, dest); err != nil {
				fail(fmt.Errorf("%s %s: %w", e.Binary, e.Version, err))
				return
			}
			say("install  %s %s -> %s", e.Binary, e.Version, dest)
			mu.Lock()
			defer mu.Unlock()
			installed[e.Binary] = want
		}()
	}
	wg.Wait()
	if len(installed) > 0 {
		maps.Copy(receipt, installed)
		if err := writeReceipt(o.Dir, receipt); err != nil {
			fail(err)
		}
	}
	return errors.Join(errs...)
}

// installOne downloads, verifies, and only then unpacks. The binary is renamed
// into place, so an interrupted install leaves whatever was there before.
func installOne(ctx context.Context, client *http.Client, b build, want, dest string) error {
	dir := filepath.Dir(dest)
	dl, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return err
	}
	defer os.Remove(dl.Name())
	defer dl.Close()

	got, err := download(ctx, client, b.url, dl)
	if err != nil {
		return fmt.Errorf("download %s: %w", b.url, err)
	}
	if got != want {
		return fmt.Errorf("checksum mismatch for %s\n  pinned   %s\n  received %s\nnothing was installed", b.url, want, got)
	}

	out := dl
	if b.member != "" {
		if out, err = os.CreateTemp(dir, ".unpack-*"); err != nil {
			return err
		}
		defer os.Remove(out.Name())
		defer out.Close()
		if err := unpack(dl, b, out); err != nil {
			return fmt.Errorf("unpack %s: %w", b.url, err)
		}
	}
	if err := out.Chmod(0o755); err != nil {
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Rename(out.Name(), dest)
}

func download(ctx context.Context, client *http.Client, url string, w io.Writer) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "dragon")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %s", resp.Status)
	}
	h := sha256.New()
	if err := copyBounded(io.MultiWriter(w, h), resp.Body); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// unpack writes the one member asked for. Its name must match exactly and its
// path is never used to choose where to write.
func unpack(archive *os.File, b build, w io.Writer) error {
	if strings.HasSuffix(b.url, ".whl") {
		st, err := archive.Stat()
		if err != nil {
			return err
		}
		zr, err := zip.NewReader(archive, st.Size())
		if err != nil {
			return err
		}
		for _, f := range zr.File {
			if f.Name != b.member || !f.Mode().IsRegular() {
				continue
			}
			r, err := f.Open()
			if err != nil {
				return err
			}
			defer r.Close()
			return copyBounded(w, r)
		}
		return fmt.Errorf("the archive contains no %s", b.member)
	}

	if _, err := archive.Seek(0, io.SeekStart); err != nil {
		return err
	}
	gz, err := gzip.NewReader(archive)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		h, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("the archive contains no %s", b.member)
		}
		if err != nil {
			return err
		}
		if h.Typeflag == tar.TypeReg && strings.TrimPrefix(h.Name, "./") == b.member {
			return copyBounded(w, tr)
		}
	}
}

func copyBounded(w io.Writer, r io.Reader) error {
	n, err := io.Copy(w, io.LimitReader(r, maxSize+1))
	if err == nil && n > maxSize {
		err = fmt.Errorf("larger than %d bytes", maxSize)
	}
	return err
}

func sameFile(a, b string) bool {
	sa, errA := os.Stat(a)
	sb, errB := os.Stat(b)
	return errA == nil && errB == nil && os.SameFile(sa, sb)
}

// Outdated reports whether binary is one dragon installed in its own directory
// from an earlier pin.
func Outdated(binary, platform string) bool {
	dir, err := DefaultDir()
	if err != nil {
		return false
	}
	found, ok := Find(binary)
	if !ok || !sameFile(found, filepath.Join(dir, binary)) {
		return false
	}
	for _, e := range All() {
		if e.Binary == binary {
			return readReceipt(dir)[binary] != Checksums()[e.builds[platform].url]
		}
	}
	return false
}

// readReceipt treats a missing or damaged receipt as empty: the cost is one
// repeated download.
func readReceipt(dir string) map[string]string {
	out := map[string]string{}
	if raw, err := os.ReadFile(filepath.Join(dir, receiptName)); err == nil {
		if json.Unmarshal(raw, &out) != nil || out == nil {
			return map[string]string{}
		}
	}
	return out
}

func writeReceipt(dir string, r map[string]string) error {
	raw, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, receiptName), append(raw, '\n'), 0o644)
}
