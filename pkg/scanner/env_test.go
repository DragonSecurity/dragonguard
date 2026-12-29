package scanner

import (
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// What a hosted worker's environment looks like, give or take.
var workerEnviron = []string{
	"PATH=/usr/local/bin:/usr/bin",
	"HOME=/home/dragon",
	"HTTPS_PROXY=http://proxy:3128",
	"LC_ALL=C.UTF-8",
	"DATABASE_URL=postgres://app:hunter2@db/dragon",
	"GITHUB_APP_PRIVATE_KEY=-----BEGIN RSA PRIVATE KEY-----",
	"JWT_SECRET=x",
	"GITHUB_TOKEN=ghs_inherited",
	"GH_TOKEN=ghs_inherited",
	"ZIZMOR_GITHUB_TOKEN=ghs_inherited",
	"LD_PRELOAD=/tmp/checkout/evil.so",
	"GOOGLE_APPLICATION_CREDENTIALS=/var/run/gcp.json",
	"GOPRIVATE=example.com/*",
	"TRIVY_CACHE_DIR=/cache/trivy",
	"ZIZMOR_CACHE_DIR=/cache/zizmor",
	"NOEQUALS",
}

func envMap(env []string) map[string]string {
	m := make(map[string]string, len(env))
	for _, kv := range env {
		k, v, _ := strings.Cut(kv, "=")
		m[k] = v
	}
	return m
}

func TestEnvironDropsWhatNoEngineNeeds(t *testing.T) {
	for _, engine := range []string{"trivy", "opengrep", "gitleaks", "osv", "zizmor", "zap", "schemathesis", "unknown"} {
		got := envMap(Environ(engine, workerEnviron, nil))
		for _, secret := range []string{
			"DATABASE_URL", "GITHUB_APP_PRIVATE_KEY", "JWT_SECRET",
			"GITHUB_TOKEN", "GH_TOKEN", "ZIZMOR_GITHUB_TOKEN", "LD_PRELOAD",
		} {
			if _, ok := got[secret]; ok {
				t.Errorf("%s inherited %s", engine, secret)
			}
		}
		for _, want := range []string{"PATH", "HOME", "HTTPS_PROXY", "LC_ALL"} {
			if _, ok := got[want]; !ok {
				t.Errorf("%s lost %s, which every engine needs", engine, want)
			}
		}
	}
}

func TestEnvironGivesEachEngineOnlyItsOwn(t *testing.T) {
	cases := []struct {
		engine, name string
		want         bool
	}{
		{"trivy", "TRIVY_CACHE_DIR", true},
		{"osv", "TRIVY_CACHE_DIR", false},
		{"osv", "GOPRIVATE", true},
		{"trivy", "GOPRIVATE", false},
		// The "GO" family must not be a prefix match.
		{"osv", "GOOGLE_APPLICATION_CREDENTIALS", false},
		// Registry auth for --image.
		{"trivy", "GOOGLE_APPLICATION_CREDENTIALS", true},
		{"zizmor", "ZIZMOR_CACHE_DIR", true},
		{"opengrep", "ZIZMOR_CACHE_DIR", false},
	}
	for _, c := range cases {
		_, got := envMap(Environ(c.engine, workerEnviron, nil))[c.name]
		if got != c.want {
			t.Errorf("%s receives %s = %t, want %t", c.engine, c.name, got, c.want)
		}
	}
}

func TestEnvironExtraWins(t *testing.T) {
	got := envMap(Environ("zizmor", workerEnviron, map[string]string{"GH_TOKEN": "ghs_minted"}))
	if got["GH_TOKEN"] != "ghs_minted" {
		t.Errorf("GH_TOKEN = %q, want the token handed to this scan", got["GH_TOKEN"])
	}
}

// End to end, through a real process: what the engine actually sees.
func TestCommandEnvironmentReachesTheProcess(t *testing.T) {
	env, err := exec.LookPath("env")
	if err != nil {
		t.Skip("no env binary")
	}
	t.Setenv("DATABASE_URL", "postgres://app:hunter2@db/dragon")
	t.Setenv("GITHUB_TOKEN", "ghs_inherited")

	run := func(engine string, target Target) map[string]string {
		out, err := Command(context.Background(), engine, target, env).Output()
		if err != nil {
			t.Fatal(err)
		}
		return envMap(strings.Split(strings.TrimSpace(string(out)), "\n"))
	}

	z := run("zizmor", Target{GitHubToken: "ghs_minted"})
	if z["GH_TOKEN"] != "ghs_minted" {
		t.Errorf("zizmor GH_TOKEN = %q, want the token handed to this scan", z["GH_TOKEN"])
	}
	for _, name := range []string{"DATABASE_URL", "GITHUB_TOKEN"} {
		if _, ok := z[name]; ok {
			t.Errorf("zizmor inherited %s", name)
		}
	}
	if z["PATH"] == "" {
		t.Error("zizmor lost PATH")
	}

	tr := run("trivy", Target{GitHubToken: "ghs_minted"})
	if _, ok := tr["GH_TOKEN"]; ok {
		t.Error("the token reached trivy; it is for zizmor alone")
	}
}

// Every engine launches through Command. One exec.Command in an adapter is an
// engine running with the whole environment of whatever launched it.
func TestAdaptersLaunchOnlyThroughCommand(t *testing.T) {
	err := filepath.WalkDir(".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") ||
			strings.HasSuffix(path, "_test.go") || path == "env.go" {
			return err
		}
		src, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, call := range []string{"exec.Command(", "exec.CommandContext("} {
			if strings.Contains(string(src), call) {
				t.Errorf("%s calls %s: launch engines with scanner.Command", path, call)
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRegistryPasswordIsNotSentToARegistryTheRepositoryNamed(t *testing.T) {
	t.Setenv("TRIVY_USERNAME", "u")
	t.Setenv("TRIVY_PASSWORD", "p")
	t.Setenv("TRIVY_REGISTRY_TOKEN", "t")
	t.Setenv("TRIVY_CACHE_DIR", "/cache")
	count := func(target Target) (n int, cache bool) {
		for _, kv := range Command(t.Context(), "trivy", target, "trivy").Env {
			name, _, _ := strings.Cut(kv, "=")
			switch name {
			case "TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN":
				n++
			case "TRIVY_CACHE_DIR":
				cache = true
			}
		}
		return n, cache
	}
	if n, cache := count(Target{Image: "evil.example/x", NamedByRepository: true}); n != 0 || !cache {
		t.Errorf("%d credentials passed on, other settings kept: %v", n, cache)
	}
	if n, _ := count(Target{Image: "ghcr.io/x/y"}); n != 3 {
		t.Errorf("an image the caller chose should get the caller's credentials, got %d of 3", n)
	}
}
