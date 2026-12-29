package zizmor

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/DragonSecurity/dragonguard/pkg/finding"
	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

// github serves files by "owner/repo/ref/path". Those in private need the
// token and are only answered by the API.
type github struct {
	mu              sync.Mutex
	public, private map[string]string
	asked           []string
	leaked          bool
}

func (g *github) source(t *testing.T, token string) *source {
	t.Helper()
	answer := func(w http.ResponseWriter, files map[string]string, key string) {
		if body, ok := files[key]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		http.NotFound(w, nil)
	}
	raw := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		g.mu.Lock()
		defer g.mu.Unlock()
		g.asked = append(g.asked, r.URL.Path)
		g.leaked = g.leaked || r.Header.Get("Authorization") != ""
		answer(w, g.public, strings.TrimPrefix(r.URL.Path, "/"))
	}))
	api := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "", http.StatusUnauthorized)
			return
		}
		repo, file, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/repos/"), "/contents/")
		answer(w, g.private, repo+"/"+r.URL.Query().Get("ref")+"/"+file)
	}))
	t.Cleanup(raw.Close)
	t.Cleanup(api.Close)
	return &source{raw: raw.URL, api: api.URL, token: token, client: &http.Client{Timeout: 5 * time.Second}}
}

func needZizmor(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath(binary); err != nil {
		t.Skip("zizmor is not installed")
	}
}

func composite(uses ...string) string {
	out := "name: x\ndescription: x\nruns:\n  using: composite\n  steps:\n"
	for _, u := range uses {
		out += "    - uses: " + u + "\n"
	}
	out += "    - shell: bash\n      run: echo\n"
	return out
}

func workflowUsing(uses ...string) string {
	out := "on: push\npermissions: {}\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n"
	for _, u := range uses {
		out += "      - uses: " + u + "\n"
	}
	return out
}

func follow(t *testing.T, g *github, token string, depth int, files map[string]string) (Followed, error) {
	t.Helper()
	return Follow(context.Background(), scanner.Target{Dir: tree(t, files)}, FollowOptions{Depth: depth, source: g.source(t, token)})
}

const sha = "0123456789012345678901234567890123456789"

func TestFollowReachesEveryLevelUpToTheDepth(t *testing.T) {
	needZizmor(t)
	g := &github{public: map[string]string{
		"o/one/" + sha + "/action.yml":           composite("o/two/sub/dir@"+sha, "docker://alpine:3"),
		"o/two/" + sha + "/sub/dir/action.yaml":  composite("$/sibling@x", "$/sibling", "o/one@"+sha),
		"o/two/" + sha + "/sibling@x/action.yml": composite(),
		"o/two/" + sha + "/sibling/action.yml":   composite("o/four@" + sha),
		"o/four/" + sha + "/action.yml":          composite("./from-workspace"),
	}}
	files := map[string]string{
		".github/workflows/ci.yml":  workflowUsing("./local", "$/local"),
		"local/action.yml":          composite("o/one@" + sha),
		".github/workflows/dup.yml": workflowUsing("o/one@" + sha),
	}
	all := []string{"o/one@" + sha, "o/two/sub/dir@" + sha, "o/two/sibling@x@" + sha, "o/two/sibling@" + sha, "o/four@" + sha}
	for depth, want := range map[int][]string{1: all[:1], 2: all[:2], 3: all[:4], 9: all} {
		got, err := follow(t, g, "", depth, files)
		if err != nil {
			t.Fatalf("depth %d: %v", depth, err)
		}
		if !reflect.DeepEqual(got.Actions, want) {
			t.Errorf("depth %d audited %v, want %v", depth, got.Actions, want)
		}
		note := strings.Join(got.Notes, "\n")
		if below := strings.Contains(note, "below level"); below != (depth < 4) {
			t.Errorf("depth %d: notes = %q", depth, note)
		}
		if ws := strings.Contains(note, "./from-workspace"); ws != (depth == 9) {
			t.Errorf("depth %d: notes = %q", depth, note)
		}
	}
}

func TestFollowReadsReusableWorkflows(t *testing.T) {
	needZizmor(t)
	call := func(u string) string { return "on: push\npermissions: {}\njobs:\n  a:\n    uses: " + u + "\n" }
	g := &github{public: map[string]string{
		"o/r/v1/.github/workflows/a.yml": call("./.github/workflows/b.yml"),
		"o/r/v1/.github/workflows/b.yml": call("$/.github/workflows/c.yml"),
		"o/r/v1/.github/workflows/c.yml": workflowUsing("$/act"),
		"o/r/v1/act/action.yml":          composite(),
	}}
	got, err := follow(t, g, "", 9, map[string]string{".github/workflows/ci.yml": call("o/r/.github/workflows/a.yml@v1")})
	if err != nil || len(got.Actions) != 4 {
		t.Fatalf("audited %v, err %v", got.Actions, err)
	}
}

func TestFollowedFindingPointsHereAndNamesThere(t *testing.T) {
	needZizmor(t)
	inject := "name: x\ndescription: x\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: echo ${{ github.event.pull_request.title }}\n    - uses: p/q@v1\n"
	g := &github{public: map[string]string{
		"o/one/v1/action.yml":          composite("o/two@" + sha),
		"o/one/v2/action.yml":          composite("o/two@v9"),
		"o/two/v9/action.yml":          inject,
		"o/two/" + sha + "/action.yml": inject,
		"p/q/v1/action.yml":            composite(),
	}}
	scan := func(ref, file string) map[string]finding.Finding {
		got, err := follow(t, g, "", 9, map[string]string{file: workflowUsing("o/one@" + ref)})
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]finding.Finding{}
		for _, f := range scanner.Collect([]scanner.Result{{Scanner: Name, Findings: got.Findings}}, time.Now()) {
			if strings.HasPrefix(f.Action(), "o/two@") {
				out[f.RuleID] = f
			}
		}
		return out
	}
	before := scan("v1", ".github/workflows/ci.yml")
	f, ok := before["zizmor/template-injection"]
	if !ok {
		t.Fatalf("injection not found: %v", before)
	}
	if f.Location.File != ".github/workflows/ci.yml" || f.Location.StartLine != 7 {
		t.Errorf("location = %+v", f.Location)
	}
	if !strings.HasPrefix(f.Message, "In o/two@"+sha+", action.yml line 7, used through o/one@v1: ") {
		t.Errorf("message = %q", f.Message)
	}
	if p := before["zizmor/unpinned-uses"].Package; p == nil || p.Name != "p/q" || p.Direct {
		t.Errorf("a nested action must be named and not count as this repository's own: %+v", p)
	}
	// Updating either action, or using them from another file, does not make
	// an old problem new.
	after := scan("v2", ".github/workflows/a.yml")
	for rule, f := range before {
		if after[rule].Fingerprint != f.Fingerprint {
			t.Errorf("%s changed identity", rule)
		}
	}
}

func TestFollowUsesTheTokenOnlyWhereItIsNeeded(t *testing.T) {
	needZizmor(t)
	g := &github{
		public:  map[string]string{"o/public/v1/action.yml": composite()},
		private: map[string]string{"o/secret/v1/action.yml": composite()},
	}
	files := map[string]string{".github/workflows/ci.yml": workflowUsing("o/public@v1", "o/secret@v1")}
	got, err := follow(t, g, "tok", 9, files)
	if err != nil || len(got.Actions) != 2 || g.leaked {
		t.Errorf("audited %v, err %v, token sent with public requests: %v", got.Actions, err, g.leaked)
	}
	got, err = follow(t, g, "", 9, files)
	if err == nil || !strings.Contains(err.Error(), "o/secret@v1, used in .github/workflows/ci.yml") {
		t.Errorf("an unreadable action must be reported, got %v", err)
	}
	if !slices.Equal(got.Actions, []string{"o/public@v1"}) {
		t.Errorf("the readable one was lost: %v", got.Actions)
	}

	g.public["o/public/v1/action.yml"] = "runs: {using: composite}\n"
	_, err = follow(t, g, "tok", 9, files)
	if err == nil || !strings.Contains(err.Error(), "o/public@v1 action.yml") {
		t.Errorf("an invalid action must be named, got %v", err)
	}
}

func TestFollowRefusesWhatIsNotAnAction(t *testing.T) {
	for _, text := range []string{
		"o/r/../../x@v1", "../r@v1", "o/..@v1", "o/r@../../x/main", "o/r@v1?x=1", "o/r@v1#x",
		"https://example.com/o/r@v1", "o/r", "o@v1", "o/r/a//b@v1", `o/r/a\b@v1`, "o/r@v1%2f..",
	} {
		if r, err := parseUse(use{text: text}); err == nil {
			t.Errorf("%q was read as %v", text, r)
		}
	}
	for _, text := range []string{"o/r@predicate@2.0.0", "o/r/.github/actions/x@release/v1", "o/r.x_y@main"} {
		if r, err := parseUse(use{text: text}); err != nil || r.String() != text {
			t.Errorf("%q was read as %v, %v", text, r, err)
		}
	}
	if _, err := parseUse(use{text: "o/r@v1", job: true}); err == nil {
		t.Error("a job cannot call an action")
	}
}

func TestFollowStopsAtItsLimits(t *testing.T) {
	needZizmor(t)
	g := &github{public: map[string]string{"o/big/v1/action.yml": strings.Repeat("#", maxActionSize+1)}}
	if _, err := follow(t, g, "", 9, map[string]string{".github/workflows/ci.yml": workflowUsing("o/big@v1")}); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("err = %v", err)
	}

	g = &github{public: map[string]string{}}
	var many []string
	for i := range maxFollowed + 5 {
		ref := "v" + strings.Repeat("1", i+1)
		many = append(many, "o/r@"+ref)
		g.public["o/r/"+ref+"/action.yml"] = composite()
	}
	got, err := follow(t, g, "", 9, map[string]string{".github/workflows/ci.yml": workflowUsing(many...)})
	if err == nil || len(got.Actions) != maxFollowed || len(g.asked) != maxFollowed {
		t.Errorf("audited %d, asked for %d, err %v", len(got.Actions), len(g.asked), err)
	}
}
