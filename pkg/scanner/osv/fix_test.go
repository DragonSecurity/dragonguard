package osv

import (
	"encoding/json"
	"strings"
	"testing"
)

// advisory builds a vulnerability from the JSON OSV-Scanner emits, one
// affected entry per argument, so the tests cover the field names too.
func advisory(t *testing.T, name string, ranges ...string) vulnerability {
	t.Helper()
	var affected []string
	for _, r := range ranges {
		affected = append(affected, `{"package":{"ecosystem":"npm","name":"`+name+`"},"ranges":[`+r+`]}`)
	}
	var v vulnerability
	if err := json.Unmarshal([]byte(`{"id":"X","affected":[`+strings.Join(affected, ",")+`]}`), &v); err != nil {
		t.Fatal(err)
	}
	return v
}

func semverRange(events string) string { return `{"type":"SEMVER","events":[` + events + `]}` }

// GHSA-rfgr-cjwv-66j6 as published: three release lines, each with its own fix.
func TestTheFixIsForTheInstalledReleaseLine(t *testing.T) {
	v := advisory(t, "semver",
		semverRange(`{"introduced":"0"},{"fixed":"5.7.3"}`),
		semverRange(`{"introduced":"6.0.0"},{"fixed":"6.3.2"}`),
		semverRange(`{"introduced":"7.0.0"},{"fixed":"7.8.6"}`))

	for installed, want := range map[string]string{
		"7.8.4": "7.8.6", "6.3.1": "6.3.2", "5.7.1": "5.7.3", "v7.0.0": "7.8.6", "7.8.6-rc.1": "7.8.6",
	} {
		if got, ok := fixFor(v, "semver", installed); got != want || !ok {
			t.Errorf("fix for %s = %q, %v; want %q", installed, got, ok, want)
		}
	}

	p := pkgResult{Vulnerabilities: []vulnerability{v}}
	p.Package.Name, p.Package.Version, p.Package.Ecosystem = "semver", "7.8.4", "npm"
	if got := New().fromPackage(p, "yarn.lock", nil)[0].Analysis.MinimalUpgrade; got != "semver 7.8.4 -> 7.8.6" {
		t.Errorf("upgrade = %q", got)
	}
}

func TestFixSelection(t *testing.T) {
	cases := []struct {
		name, installed string
		ranges          []string
		want            string
		available       bool
	}{
		{"several lines in one range", "2.1.0",
			[]string{semverRange(`{"introduced":"0"},{"fixed":"1.4.0"},{"introduced":"2.0.0"},{"fixed":"2.2.0"}`)}, "2.2.0", true},
		{"only an older line was fixed", "2.1.0",
			[]string{semverRange(`{"introduced":"0"},{"fixed":"1.4.0"}`), semverRange(`{"introduced":"2.0.0"}`)}, "", false},
		{"line ends without a fix", "2.1.0",
			[]string{semverRange(`{"introduced":"2.0.0"},{"last_affected":"2.5.0"}`)}, "", false},
		{"overlapping ranges need the later fix", "1.0.0",
			[]string{semverRange(`{"introduced":"0"},{"fixed":"1.2.0"}`), semverRange(`{"introduced":"0"},{"fixed":"1.10.0"}`)}, "1.10.0", true},
		{"outside every range, never a downgrade", "3.0.0",
			[]string{semverRange(`{"introduced":"0"},{"fixed":"1.4.0"}`)}, "", false},
		{"commit hashes are not releases", "1.0.0",
			[]string{`{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123"}]}`, semverRange(`{"introduced":"0"},{"fixed":"1.4.0"}`)}, "1.4.0", true},
		{"dependency pinned to a commit", "9f8e7d",
			[]string{`{"type":"GIT","events":[{"introduced":"0"},{"fixed":"abc123"}]}`}, "abc123", true},
		{"unorderable version, one fix", "1.0rc1",
			[]string{semverRange(`{"introduced":"0"},{"fixed":"1.4.0"}`)}, "1.4.0", true},
		{"unorderable version, several fixes", "1.0rc1",
			[]string{semverRange(`{"introduced":"0"},{"fixed":"1.4.0"}`), semverRange(`{"introduced":"2.0"},{"fixed":"2.2"}`)}, "", true},
		{"unorderable fix", "1.0",
			[]string{semverRange(`{"introduced":"0"},{"fixed":"1.4.0.post1"}`)}, "", true},
		{"no ranges", "1.0.0", nil, "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ok := fixFor(advisory(t, "pkg", c.ranges...), "pkg", c.installed)
			if got != c.want || ok != c.available {
				t.Errorf("fixFor(%s) = %q, %v; want %q, %v", c.installed, got, ok, c.want, c.available)
			}
		})
	}
}

func TestVersionOrder(t *testing.T) {
	ordered := []string{"0", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-rc.2", "1.0.0-rc.11", "1.0", "1.2.9", "1.2.10", "v2.0.0"}
	for i := 1; i < len(ordered); i++ {
		a, _ := parseVersion(ordered[i-1])
		b, _ := parseVersion(ordered[i])
		if a.compare(b) >= 0 || b.compare(a) <= 0 {
			t.Errorf("%s should sort before %s", ordered[i-1], ordered[i])
		}
	}
}
