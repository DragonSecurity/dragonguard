package zizmor

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/DragonSecurity/dragonguard/pkg/finding"
)

// Forgejo Actions is close enough to GitHub Actions for zizmor to parse, and
// different enough for it to misjudge. It does not know that forgejo.event is
// github.event, so an injection an outsider controls is rated informational,
// and it does not recognise actions/checkout behind a https:// host. Forgejo
// files are therefore audited as a translated copy, in which every line keeps
// its number, and the findings are translated back.

const forgejoWorkflows = ".forgejo/workflows"

// notOnForgejo lists audits of a permissions: block, which Forgejo ignores.
// Following their advice would silence the finding and restrict nothing.
var notOnForgejo = map[string]bool{
	"excessive-permissions":    true,
	"undocumented-permissions": true,
}

var (
	// Contexts mean something in an expression, and an if: is one without
	// the braces. Anywhere else, forgejo. is likely to be a hostname.
	expression = regexp.MustCompile(`(?s)\$\{\{.*?\}\}|(?m:^[ \t]*(?:-[ \t]+)?if:.*$)`)
	contextRef = regexp.MustCompile(`(?i)(^|[^\w./-])(?:forgejo|forge)([.\[])`)
	tokenName  = regexp.MustCompile(`(?i)\b(secrets|env)\.FORGEJO_TOKEN\b`)
	// Any host, since an instance serves actions of its own.
	usesURL = regexp.MustCompile(`(\buses["']?[ \t]*:[ \t]*["']?)https?://([^/\s"'@]+)/([\w.-]+/[\w./-]+@)`)
)

// toGitHub rewrites what Forgejo spells differently, without moving a line.
func toGitHub(src string) string {
	src = expression.ReplaceAllStringFunc(src, func(e string) string {
		e = contextRef.ReplaceAllString(e, "${1}github${2}")
		return tokenName.ReplaceAllString(e, "${1}.GITHUB_TOKEN")
	})
	return usesURL.ReplaceAllString(src, "${1}${3}")
}

// split separates the files to audit as Forgejo's, returning their contents.
//
// A composite action does not say which forge it is for, so it counts as
// Forgejo's when it uses something only Forgejo has.
func split(dir string, files []string) (github []string, forgejo map[string]string, err error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, nil, err
	}
	defer root.Close()

	forgejo = map[string]string{}
	var errs []error
	for _, f := range files {
		workflow := strings.HasPrefix(f, forgejoWorkflows+"/")
		if !workflow && strings.HasPrefix(f, ".github/") {
			github = append(github, f)
			continue
		}
		src, err := read(root, f)
		switch {
		case err != nil && workflow:
			errs = append(errs, fmt.Errorf("read %s: %w", f, err))
		case err == nil && (workflow || toGitHub(src) != src):
			forgejo[f] = src
		default:
			// An action that cannot be read is left for zizmor to report.
			github = append(github, f)
		}
	}
	return github, forgejo, errors.Join(errs...)
}

// read goes through os.Root and insists on a regular file: the tree may be a
// stranger's, and a committed symlink can name /dev/zero or the host's files.
func read(root *os.Root, name string) (string, error) {
	info, err := root.Stat(name)
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(f)
	return string(b), err
}

// writeMirror writes the translated files under tmp at their own paths, next
// to the zizmor configuration that would have applied to the originals.
func writeMirror(tmp, dir string, files map[string]string) error {
	put := func(name, body string) error {
		p := filepath.Join(tmp, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return err
		}
		return os.WriteFile(p, []byte(body), 0o600)
	}
	for name, src := range files {
		if err := put(name, toGitHub(src)); err != nil {
			return err
		}
	}

	root, err := os.OpenRoot(repositoryRoot(dir))
	if err != nil {
		return err
	}
	defer root.Close()
	// All of them, so that precedence stays zizmor's decision.
	for _, name := range []string{".github/zizmor.yml", ".github/zizmor.yaml", "zizmor.yml", "zizmor.yaml"} {
		body, err := read(root, name)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return fmt.Errorf("read %s: %w", name, err)
		}
		if err := put(name, body); err != nil {
			return err
		}
	}
	return nil
}

// repositoryRoot is where zizmor looks for its configuration: the enclosing
// git repository, or dir itself outside one.
func repositoryRoot(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	for d := abs; ; d = filepath.Dir(d) {
		if _, err := os.Stat(filepath.Join(d, ".git")); err == nil {
			return d
		}
		if d == filepath.Dir(d) {
			return abs
		}
	}
}

// fromMirror turns findings about the translated copy into findings about the
// files it was made from.
func fromMirror(fs []finding.Finding, tmp string, files map[string]string) []finding.Finding {
	out := fs[:0]
	for _, f := range fs {
		if notOnForgejo[strings.TrimPrefix(f.RuleID, "zizmor/")] {
			continue
		}
		f.Location.File = strings.TrimPrefix(f.Location.File, filepath.ToSlash(tmp)+"/")
		src := files[f.Location.File]
		if f.Package != nil {
			// The host is part of which action this is. Without it, anyone's
			// actions/checkout would pass for GitHub's in a policy.
			if host := hostOf(src, f.Location.StartLine, f.Package.Name); host != "" {
				bare, full := f.Package.Name+"@", host+"/"+f.Package.Name+"@"
				f.Package.Name = host + "/" + f.Package.Name
				f.Title = strings.Replace(f.Title, bare, full, 1)
				f.Location.Snippet = strings.Replace(f.Location.Snippet, bare, full, 1)
			}
		}
		f.Location.Snippet = asWritten(f.Location.Snippet, src)
		out = append(out, f)
	}
	return out
}

func hostOf(src string, line int, action string) string {
	lines := strings.Split(src, "\n")
	if line < 1 || line > len(lines) {
		return ""
	}
	m := usesURL.FindStringSubmatch(lines[line-1])
	if m == nil || m[3] != action+"@" {
		return ""
	}
	return m[2]
}

// asWritten restores the context name the author used, so the report quotes
// text that is in the file.
func asWritten(snippet, src string) string {
	if strings.Contains(src, snippet) {
		return snippet
	}
	for _, name := range []string{"forgejo", "forge"} {
		s := strings.ReplaceAll(snippet, "github.", name+".")
		if strings.Contains(src, s) {
			return s
		}
	}
	return snippet
}
