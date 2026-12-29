package zizmor

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

// Scan audits what is in the repository. A `uses:` line pointing at another
// one runs code from there with this repository's credentials, and that action
// may in turn use others. Follow reads those, level by level.
//
// Only the files named are fetched. zizmor can audit a remote repository
// itself, but it takes everything in it, including workflows nobody here runs,
// and does not accept the owner/repo/path form.

const (
	// maxFollowed bounds how many files one repository can make a scan fetch.
	maxFollowed = 200
	// maxActionSize is far above any real action, and stops a scan from
	// reading whatever a stranger committed under that name.
	maxActionSize = 1 << 20
	fetchers      = 8
)

// FollowOptions tunes Follow.
type FollowOptions struct {
	// Depth is how many levels to follow. An action the repository names
	// itself is level 1.
	Depth int
	// Skip leaves out files of the repository, by path relative to its root.
	Skip func(rel string) bool

	source *source
}

// Followed is what following a repository's references found.
type Followed struct {
	Findings []finding.Finding
	// Actions names what was audited, as owner/repo/path@ref.
	Actions []string
	// Notes says what was left out on purpose.
	Notes []string
}

// reference is one action or reusable workflow in another repository.
type reference struct {
	owner, repo, path, ref string
	workflow               bool

	// site is the line in the scanned repository that leads here, and via the
	// actions in between.
	site finding.Location
	via  []string

	file string
	src  []byte
	err  error
}

func (r *reference) String() string { return r.name() + "@" + r.ref }

func (r *reference) name() string {
	n := r.owner + "/" + r.repo
	if r.path != "" {
		n += "/" + r.path
	}
	return n
}

// Follow audits the actions and reusable workflows the repository uses from
// other repositories, and the ones those use. An error means some could not be
// read; the findings from the rest are returned with it.
func Follow(ctx context.Context, t scanner.Target, opts FollowOptions) (Followed, error) {
	var out Followed
	files, err := inputs(t)
	if err != nil {
		return out, fmt.Errorf("find workflows: %w", err)
	}
	if opts.Skip != nil {
		files = slices.DeleteFunc(files, opts.Skip)
	}
	// Forgejo resolves an action on its own instance, so GitHub may answer for
	// a different repository of the same name.
	github, forgejo, err := split(t.Dir, files)
	if err != nil {
		return out, err
	}
	if len(forgejo) > 0 {
		out.Notes = append(out.Notes, "not followed: actions used by Forgejo workflows")
	}
	src := opts.source
	if src == nil {
		if host := os.Getenv("GH_HOST"); host != "" && host != "github.com" {
			return out, fmt.Errorf("actions are only followed on github.com, and GH_HOST is %s", host)
		}
		src = newSource(t.GitHubToken)
	}

	level, errs := named(t.Dir, github)
	seen := map[string]bool{}
	var read []*reference
	for depth := 1; len(level) > 0; depth++ {
		var fresh []*reference
		for _, r := range level {
			if key := strings.ToLower(r.owner+"/"+r.repo) + "/" + r.path + "@" + r.ref; !seen[key] {
				seen[key] = true
				fresh = append(fresh, r)
			}
		}
		if len(fresh) == 0 {
			break
		}
		if depth > opts.Depth {
			out.Notes = append(out.Notes, fmt.Sprintf("not followed: %d more below level %d", len(fresh), opts.Depth))
			break
		}
		if room := maxFollowed - len(read); len(fresh) > room {
			errs = append(errs, fmt.Errorf("the repository leads to more than %d actions; the rest were not audited", maxFollowed))
			fresh = fresh[:room]
		}
		src.fetch(ctx, fresh)
		if err := ctx.Err(); err != nil {
			return out, err
		}
		level = nil
		for _, r := range fresh {
			read = append(read, r)
			if r.err != nil {
				errs = append(errs, fmt.Errorf("read %s, used in %s: %w", r, r.site.File, r.err))
				continue
			}
			next, workspace, err := r.uses()
			for _, u := range workspace {
				out.Notes = append(out.Notes, fmt.Sprintf("not followed: %s uses %s, which depends on what is checked out when it runs", r, u))
			}
			if err != nil {
				errs = append(errs, fmt.Errorf("read %s: %w", r, err))
			}
			level = append(level, next...)
		}
	}

	read = slices.DeleteFunc(read, func(r *reference) bool { return r.err != nil })
	for _, r := range read {
		out.Actions = append(out.Actions, r.String())
	}
	out.Findings, err = auditFollowed(ctx, t, read)
	return out, errors.Join(append(errs, err)...)
}

// named returns what the repository's own files use from elsewhere.
func named(dir string, files []string) ([]*reference, []error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, []error{err}
	}
	defer root.Close()
	var out []*reference
	var errs []error
	for _, f := range files {
		body, err := read(root, f)
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", f, err))
			continue
		}
		us, err := usesIn([]byte(body))
		if err != nil {
			errs = append(errs, fmt.Errorf("read %s: %w", f, err))
		}
		for _, u := range us {
			r, err := parseUse(u)
			if err != nil {
				errs = append(errs, fmt.Errorf("%s:%d: %w", f, u.line, err))
			}
			if r != nil {
				r.site = finding.Location{File: f, StartLine: u.line, EndLine: u.line}
				out = append(out, r)
			}
		}
	}
	return out, errs
}

// uses returns what a fetched file uses in turn, and separately what it takes
// from the workspace, whose contents are only decided when it runs.
func (r *reference) uses() (out []*reference, workspace []string, err error) {
	us, err := usesIn(r.src)
	errs := []error{err}
	for _, u := range us {
		next, err := parseUse(u)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if next == nil {
			// $/x is the repository this file is in, at the same commit, and
			// so is ./x when a job calls a workflow. In a step ./x is the
			// workspace.
			local, own := strings.CutPrefix(u.text, "$/")
			if !own && u.job {
				local, own = strings.CutPrefix(u.text, "./")
			}
			local = strings.TrimSuffix(local, "/")
			switch {
			case strings.HasPrefix(u.text, "docker://"):
				continue
			case !own:
				workspace = append(workspace, u.text)
				continue
			case (local == "" && u.job) || (local != "" && !safePath(local)):
				errs = append(errs, fmt.Errorf("%q does not name an action", u.text))
				continue
			}
			next = &reference{owner: r.owner, repo: r.repo, path: local, ref: r.ref, workflow: u.job}
		}
		next.site = r.site
		next.via = append(slices.Clone(r.via), r.String())
		out = append(out, next)
	}
	return out, workspace, errors.Join(errs...)
}

type use struct {
	text string
	line int
	// job says a whole job is another workflow, rather than a step an action.
	job bool
}

// usesIn lists the `uses:` of a workflow or action, in file order.
func usesIn(src []byte) ([]use, error) {
	type step struct {
		Uses yaml.Node `yaml:"uses"`
	}
	var doc struct {
		Jobs map[string]struct {
			Uses  yaml.Node `yaml:"uses"`
			Steps []step    `yaml:"steps"`
		} `yaml:"jobs"`
		Runs struct {
			Steps []step `yaml:"steps"`
		} `yaml:"runs"`
	}
	// What could be decoded is kept: an odd field elsewhere is not a reason
	// to follow nothing.
	err := yaml.Unmarshal(src, &doc)
	var out []use
	add := func(n yaml.Node, job bool) {
		v := &n
		if v.Kind == yaml.AliasNode {
			v = v.Alias
		}
		if v.Kind == yaml.ScalarNode && v.Value != "" {
			out = append(out, use{text: v.Value, line: v.Line, job: job})
		}
	}
	for _, j := range doc.Jobs {
		add(j.Uses, true)
		for _, s := range j.Steps {
			add(s.Uses, false)
		}
	}
	for _, s := range doc.Runs.Steps {
		add(s.Uses, false)
	}
	slices.SortFunc(out, func(a, b use) int {
		if a.line != b.line {
			return a.line - b.line
		}
		return strings.Compare(a.text, b.text)
	})
	return out, err
}

var (
	remoteUse = regexp.MustCompile(`^([A-Za-z0-9][\w-]*)/([\w.-]+)((?:/[^/@\s]+)*)/?@(\S+)$`)
	// Only what a git ref can hold; the rest is not ours to put in a URL.
	refChars = regexp.MustCompile(`^[^\s\\~^:?*\[\]{}#%]+$`)
)

// parseUse reads owner/repo[/path]@ref. It returns nil for an image or a path
// in the same repository, which are nowhere else to follow.
func parseUse(u use) (*reference, error) {
	for _, here := range []string{"docker://", "./", "$/"} {
		if strings.HasPrefix(u.text, here) {
			return nil, nil
		}
	}
	m := remoteUse.FindStringSubmatch(u.text)
	if m == nil {
		return nil, fmt.Errorf("%q does not name an action", u.text)
	}
	r := &reference{owner: m[1], repo: m[2], path: strings.TrimPrefix(m[3], "/"), ref: m[4], workflow: u.job}
	if r.repo == "." || r.repo == ".." || (r.path != "" && !safePath(r.path)) ||
		!refChars.MatchString(r.ref) || !safePath(r.ref) || (r.workflow && r.path == "") {
		return nil, fmt.Errorf("%q does not name an action", u.text)
	}
	return r, nil
}

// safePath refuses a path that would leave the repository it is read from, or
// the directory it is written to.
func safePath(p string) bool {
	return filepath.IsLocal(filepath.FromSlash(p)) && path.Clean(p) == p && !strings.Contains(p, `\`)
}

// source fetches files from GitHub.
type source struct {
	raw, api string
	token    string
	client   *http.Client
}

func newSource(token string) *source {
	return &source{
		raw: "https://raw.githubusercontent.com", api: "https://api.github.com",
		token: token, client: &http.Client{Timeout: 30 * time.Second},
	}
}

func (s *source) fetch(ctx context.Context, refs []*reference) {
	slots := make(chan struct{}, fetchers)
	var wg sync.WaitGroup
	for _, r := range refs {
		wg.Add(1)
		go func() {
			defer wg.Done()
			slots <- struct{}{}
			defer func() { <-slots }()
			r.file, r.src, r.err = s.read(ctx, r)
		}()
	}
	wg.Wait()
}

var errNotFound = errors.New("not found")

// read returns the file a reference runs, and its path in its repository.
//
// Without the token first: nearly every action is public, and the token has a
// quota the rest of the job needs. It is used for what cannot be read without
// it, such as an organization's private actions.
func (s *source) read(ctx context.Context, r *reference) (string, []byte, error) {
	names := []string{r.path}
	if !r.workflow {
		names = []string{path.Join(r.path, "action.yml"), path.Join(r.path, "action.yaml"), path.Join(r.path, "Dockerfile")}
	}
	var failed error
	for _, private := range []bool{false, true} {
		if private && s.token == "" {
			break
		}
		failed = errNotFound
		for _, name := range names {
			body, err := s.get(ctx, r, name, private)
			if err == nil {
				if path.Base(name) == "Dockerfile" {
					// An action can be a Dockerfile alone. It uses no others.
					body = nil
				}
				return name, body, nil
			}
			if !errors.Is(err, errNotFound) {
				failed = err
				break
			}
		}
	}
	if errors.Is(failed, errNotFound) {
		failed = errors.New("not found, or private and not readable with the GitHub token this scan has")
	}
	return "", nil, failed
}

func (s *source) get(ctx context.Context, r *reference, name string, private bool) ([]byte, error) {
	address := s.raw + "/" + r.owner + "/" + r.repo + "/" + escape(r.ref) + "/" + escape(name)
	if private {
		address = s.api + "/repos/" + r.owner + "/" + r.repo + "/contents/" + escape(name) + "?ref=" + url.QueryEscape(r.ref)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "dragonguard")
	if private {
		req.Header.Set("Accept", "application/vnd.github.raw+json")
		req.Header.Set("Authorization", "Bearer "+s.token)
	}
	resp, err := s.client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errNotFound
	default:
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxActionSize+1))
	if err == nil && len(body) > maxActionSize {
		err = errors.New("too large to be an action")
	}
	return body, err
}

func escape(p string) string {
	parts := strings.Split(p, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// auditFollowed audits the fetched files from a temporary directory. The
// scanned repository's zizmor.yml is not copied there: what it silences was
// decided about its own files.
func auditFollowed(ctx context.Context, t scanner.Target, refs []*reference) ([]finding.Finding, error) {
	tmp, err := os.MkdirTemp("", "dragon-zizmor-")
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(tmp)

	from := map[string]*reference{}
	var paths []string
	for i, r := range refs {
		if len(r.src) == 0 {
			continue
		}
		p := filepath.Join(tmp, fmt.Sprint(i), filepath.FromSlash(r.file))
		if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
			return nil, err
		}
		if err := os.WriteFile(p, r.src, 0o600); err != nil {
			return nil, err
		}
		from[filepath.ToSlash(p)] = r
		paths = append(paths, p)
	}

	found, err := audit(ctx, t, paths, online(t))
	if err != nil {
		// Name the action, not the copy of it.
		text := err.Error()
		for p, r := range from {
			text = strings.ReplaceAll(text, filepath.FromSlash(p), r.String()+" "+r.file)
		}
		err = errors.New(text)
	}
	out := found[:0]
	for _, f := range found {
		r := from[f.Location.File]
		if r == nil {
			err = errors.Join(err, fmt.Errorf("zizmor reported on %s, which it was not given", f.Location.File))
			continue
		}
		out = append(out, attribute(f, r))
	}
	return out, err
}

// attribute points a finding at the line here that leads to it, which is the
// line somebody can change, and says where the problem itself is.
func attribute(f finding.Finding, r *reference) finding.Finding {
	where := fmt.Sprintf("%s, %s line %d", r, r.file, f.Location.StartLine)
	if len(r.via) > 0 {
		where += ", used through " + strings.Join(r.via, " and ")
	}
	f.Message = "In " + where + ": " + f.Message
	if f.Metadata == nil {
		f.Metadata = map[string]any{}
	}
	f.Metadata[finding.MetaAction] = r.String()
	f.Metadata["action_file"] = r.file
	f.Metadata["action_line"] = f.Location.StartLine
	if len(r.via) > 0 {
		f.Metadata["action_via"] = r.via
	}
	if f.Package != nil {
		f.Package.Direct = false
	}
	// Without the ref, so that updating an action does not turn everything
	// already known about it into something new.
	snippet := r.name() + ": " + f.Location.Snippet
	f.Location = r.site
	f.Location.Snippet = snippet
	return f
}
