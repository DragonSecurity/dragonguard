// Command enginelock writes pkg/engines/checksums.txt: the SHA-256 of every
// pinned engine download, as its publisher reports it. With -check it compares
// instead, and fails on any difference.
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"strings"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/engines"
)

const file = "pkg/engines/checksums.txt"

func main() {
	check := flag.Bool("check", false, "compare "+file+" with what publishers report, without writing")
	flag.Parse()
	if err := run(*check); err != nil {
		fmt.Fprintln(os.Stderr, "enginelock:", err)
		os.Exit(1)
	}
}

func run(check bool) error {
	published := map[string]string{} // by release and file name
	done := map[string]bool{}
	var out strings.Builder
	for _, u := range engines.URLs() {
		api := metadataURL(u)
		if !done[api] {
			if err := digests(api, published); err != nil {
				return fmt.Errorf("%s: %w", api, err)
			}
			done[api] = true
		}
		sum := published[api+" "+path.Base(u)]
		if len(sum) != 64 {
			return fmt.Errorf("the publisher reports no SHA-256 for %s", u)
		}
		fmt.Fprintf(&out, "%s  %s\n", sum, u)
	}
	if !check {
		return os.WriteFile(file, []byte(out.String()), 0o644)
	}
	have, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	if string(have) != out.String() {
		return fmt.Errorf("%s does not match the pinned versions; run `make engines-lock` and review the change", file)
	}
	return nil
}

// metadataURL is where the publisher lists digests for the release u is in.
func metadataURL(u string) string {
	p := strings.Split(strings.TrimPrefix(u, "https://"), "/")
	if p[0] == "github.com" {
		// github.com/owner/repo/releases/download/tag/file
		return fmt.Sprintf("https://api.github.com/repos/%s/%s/releases/tags/%s", p[1], p[2], p[5])
	}
	// files.pythonhosted.org/packages/py3/z/project/project-version-...whl
	name := p[len(p)-2]
	version, _, _ := strings.Cut(strings.TrimPrefix(p[len(p)-1], name+"-"), "-")
	return fmt.Sprintf("https://pypi.org/pypi/%s/%s/json", name, version)
}

// get reads public metadata. The token only raises GitHub's rate limit, and an
// organization can refuse a token for what it shows to anybody, so a refusal is
// retried without one.
func get(api string) ([]byte, error) {
	var tokens []string
	if tok := os.Getenv("GITHUB_TOKEN"); tok != "" && strings.HasPrefix(api, "https://api.github.com/") {
		tokens = append(tokens, tok)
	}
	var errs []error
	for _, tok := range append(tokens, "") {
		req, err := http.NewRequest(http.MethodGet, api, nil)
		if err != nil {
			return nil, err
		}
		if tok != "" {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
		if err != nil {
			return nil, err
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
		resp.Body.Close()
		if err != nil {
			return nil, err
		}
		if resp.StatusCode == http.StatusOK {
			return body, nil
		}
		errs = append(errs, fmt.Errorf("HTTP %s (token sent: %t): %.500s", resp.Status, tok != "", body))
		if resp.StatusCode != http.StatusUnauthorized && resp.StatusCode != http.StatusForbidden {
			break
		}
		fmt.Fprintln(os.Stderr, "enginelock:", api, errs[len(errs)-1])
	}
	return nil, errors.Join(errs...)
}

func digests(api string, into map[string]string) error {
	raw, err := get(api)
	if err != nil {
		return err
	}
	var body struct {
		Assets []struct{ Name, Digest string }
		URLs   []struct {
			Filename string
			Digests  struct{ SHA256 string }
		}
	}
	if err := json.Unmarshal(raw, &body); err != nil {
		return err
	}
	for _, a := range body.Assets {
		into[api+" "+a.Name] = strings.TrimPrefix(a.Digest, "sha256:")
	}
	for _, u := range body.URLs {
		into[api+" "+u.Filename] = u.Digests.SHA256
	}
	return nil
}
