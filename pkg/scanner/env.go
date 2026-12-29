package scanner

import (
	"context"
	"os"
	"os/exec"
	"slices"
	"sort"
	"strings"

	"github.com/DragonSecurity/dragonguard/pkg/engines"
)

// An engine runs with an environment built from an allowlist, never with the
// environment of the process that launched it.
//
// The launching process is not always a developer's shell. On a hosted worker
// it holds the GitHub App private key, the JWT signing secret and the database
// credentials, and an inherited environment hands all of them to every engine
// binary, on every scan, of every repository -- to be echoed into a debug log,
// captured in a crash report, or passed on to whatever that engine runs in
// turn. None of the engines needs any of it.
//
// The allowlist is in code, deliberately, and not in .dragon.yaml. A hosted
// scan reads that file out of a repository it did not write, and a setting
// naming the variables an engine receives would let that repository ask for
// the worker's secrets by name -- or set LD_PRELOAD or PATH to something in
// its own checkout and run code in the worker.
//
// This is not a sandbox. An engine running as the same user can still read
// the parent's environment out of /proc. What it removes is every way a
// secret leaves by accident, which is how they usually leave.

// baseEnv is what every engine gets: where things are, how to reach the
// network, and how to print.
var baseEnv = []string{
	"PATH", "HOME", "USER", "LOGNAME", "SHELL",
	"TMPDIR", "TMP", "TEMP",
	"LANG", "LANGUAGE", "TZ", "TERM", "NO_COLOR",
	"XDG_CACHE_HOME", "XDG_CONFIG_HOME", "XDG_DATA_HOME", "XDG_RUNTIME_DIR",
	// Proxies and private CAs, in both of the spellings tools read.
	"HTTP_PROXY", "HTTPS_PROXY", "NO_PROXY", "ALL_PROXY",
	"http_proxy", "https_proxy", "no_proxy", "all_proxy",
	"SSL_CERT_FILE", "SSL_CERT_DIR", "CURL_CA_BUNDLE",
	// Windows cannot start a process without these.
	"SYSTEMROOT", "SystemRoot", "COMSPEC", "ComSpec", "PATHEXT",
	"USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "ProgramData",
}

// basePrefixes are families every engine may read: locale settings.
var basePrefixes = []string{"LC_"}

// dockerEnv is what the docker CLI needs to find and authenticate to a
// daemon, for the engines that fall back to a container.
var dockerEnv = []string{
	"DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG",
	"DOCKER_CERT_PATH", "DOCKER_TLS_VERIFY", "DOCKER_API_VERSION",
}

// goEnv is what the go command reads, by name. Not the prefix "GO": that
// also matches GOOGLE_APPLICATION_CREDENTIALS.
var goEnv = []string{
	"GOPATH", "GOROOT", "GOBIN", "GOCACHE", "GOMODCACHE", "GOENV", "GOFLAGS",
	"GOPROXY", "GOPRIVATE", "GONOPROXY", "GONOSUMDB", "GONOSUMCHECK", "GOSUMDB",
	"GOINSECURE", "GOVCS", "GOAUTH", "GOTOOLCHAIN", "GOWORK", "GOTMPDIR",
	"GOOS", "GOARCH", "GOEXPERIMENT", "GODEBUG", "GOTELEMETRY", "CGO_ENABLED",
}

// engineEnv is what each engine needs beyond the base, by name.
var engineEnv = map[string][]string{
	// Registry credentials for --image: a cloud registry authenticates from
	// the ambient credentials of the person scanning, as docker pull would.
	"trivy": append(append([]string{
		"AWS_PROFILE", "AWS_REGION", "AWS_DEFAULT_REGION", "AWS_ACCESS_KEY_ID",
		"AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_CONFIG_FILE",
		"AWS_SHARED_CREDENTIALS_FILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
		"GOOGLE_APPLICATION_CREDENTIALS",
		"AZURE_CLIENT_ID", "AZURE_TENANT_ID", "AZURE_CLIENT_SECRET", "AZURE_FEDERATED_TOKEN_FILE",
	}, dockerEnv...), "CONTAINERD_ADDRESS", "CONTAINERD_NAMESPACE", "PODMAN_HOST"),
	// Call analysis builds the module, so the Go and Rust toolchains need
	// their own settings: a private module proxy is a GOPRIVATE away from
	// "module not found".
	"osv": append(append([]string{
		"CARGO_HOME", "RUSTUP_HOME", "RUSTUP_TOOLCHAIN", "CARGO_TARGET_DIR",
	}, goEnv...), "GIT_SSH_COMMAND", "GIT_CONFIG_GLOBAL", "GIT_TERMINAL_PROMPT"),
	// gitleaks reads history through git.
	"gitleaks":     {"GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM"},
	"zap":          dockerEnv,
	"schemathesis": dockerEnv,
	// The token is for zizmor's online audits, and zizmor is the only engine
	// that receives one, through Target.GitHubToken: never inherited, so a
	// GITHUB_TOKEN the launching process happens to hold goes nowhere.
	"zizmor": {"GH_HOST"},
}

// enginePrefixes are each engine's own settings family.
var enginePrefixes = map[string][]string{
	"trivy":        {"TRIVY_"},
	"opengrep":     {"OPENGREP_", "SEMGREP_"},
	"gitleaks":     {"GITLEAKS_"},
	"osv":          {"OSV_"},
	"zizmor":       {"ZIZMOR_"},
	"zap":          {"ZAP_"},
	"schemathesis": {"SCHEMATHESIS_"},
}

// GitHubTokenEnv lists the variables a CLI run takes a GitHub token for zizmor
// from, in order. The token reaches zizmor as GH_TOKEN and no other engine.
var GitHubTokenEnv = []string{"GH_TOKEN", "GITHUB_TOKEN", "ZIZMOR_GITHUB_TOKEN"}

// Environ is the environment the named engine runs with: the allowlisted
// subset of environ, a list of KEY=value pairs as os.Environ returns, plus
// extra.
//
// extra is for what the caller decided this engine gets -- a token minted for
// this scan, say -- and is applied last, so it wins over anything inherited.
func Environ(engine string, environ []string, extra map[string]string) []string {
	allowed := make(map[string]bool, len(baseEnv)+len(engineEnv[engine]))
	for _, n := range baseEnv {
		allowed[n] = true
	}
	for _, n := range engineEnv[engine] {
		allowed[n] = true
	}
	prefixes := append(append([]string(nil), basePrefixes...), enginePrefixes[engine]...)

	vars := make(map[string]string)
	for _, kv := range environ {
		name, value, ok := strings.Cut(kv, "=")
		if !ok || name == "" {
			continue
		}
		keep := allowed[name]
		for _, p := range prefixes {
			keep = keep || strings.HasPrefix(name, p)
		}
		// A token is never inherited, ZIZMOR_GITHUB_TOKEN included, which
		// the ZIZMOR_ family would otherwise let through. It arrives through
		// extra or not at all.
		keep = keep && !slices.Contains(GitHubTokenEnv, name)
		if keep {
			vars[name] = value
		}
	}
	for k, v := range extra {
		vars[k] = v
	}

	out := make([]string, 0, len(vars))
	for k, v := range vars {
		out = append(out, k+"="+v)
	}
	sort.Strings(out)
	return out
}

// Command is exec.CommandContext for an engine binary, with the engine's
// allowlisted environment rather than an inherited one. Every engine launches
// through it; an exec.Command anywhere else in an adapter is a leak.
func Command(ctx context.Context, engine string, t Target, bin string, args ...string) *exec.Cmd {
	if p, ok := engines.Find(bin); ok {
		bin = p
	}
	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = Environ(engine, os.Environ(), t.engineExtra(engine))
	if t.NamedByRepository {
		cmd.Env = withoutRegistryPassword(cmd.Env)
	}
	return cmd
}

// withoutRegistryPassword drops the credentials Trivy offers to whichever
// registry an image is on. When a repository names the image, it names the
// registry too, so a pull request could have them sent to a host of its own.
// Credentials stored by `docker login` belong to one registry and stay.
func withoutRegistryPassword(env []string) []string {
	return slices.DeleteFunc(env, func(kv string) bool {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "TRIVY_USERNAME", "TRIVY_PASSWORD", "TRIVY_REGISTRY_TOKEN":
			return true
		}
		return false
	})
}

// engineExtra is what the caller handed this engine for this scan.
func (t Target) engineExtra(engine string) map[string]string {
	if engine == "zizmor" && t.GitHubToken != "" {
		return map[string]string{"GH_TOKEN": t.GitHubToken}
	}
	return nil
}
