package osv

import (
	"regexp"
	"strings"
)

type affectedRange struct {
	Type   string       `json:"type"`
	Events []rangeEvent `json:"events"`
}

type rangeEvent struct {
	Introduced   string `json:"introduced"`
	Fixed        string `json:"fixed"`
	LastAffected string `json:"last_affected"`
}

// span is one stretch of affected versions. An empty fixed means the advisory
// names no release that ends it.
type span struct {
	introduced, fixed, lastAffected string
}

// fixFor returns the version that resolves an advisory for the installed one,
// and whether a fix exists at all.
//
// An advisory covering several maintained release lines lists a fix for each:
// 5.7.3, 6.3.2 and 7.8.6, say. Only the one for the line in use is an upgrade.
// Taking the first listed told people on 7.8.4 to install 5.7.3, a downgrade
// across two major versions.
//
// The two results differ when a fix exists but the versions cannot be ordered
// well enough to say which applies. Naming none is better than guessing, and
// saying there is no fix would let a policy accept the finding as unfixable.
func fixFor(v vulnerability, pkgName, installed string) (fixed string, available bool) {
	spans := affectedSpans(v, pkgName)

	current, ok := parseVersion(installed)
	if !ok {
		return onlyFix(spans)
	}

	var inside, unfixed, unordered bool
	var best, next version
	for _, s := range spans {
		from, okFrom := parseVersion(s.introduced)
		if s.introduced == "" || s.introduced == "0" {
			from, okFrom = version{}, true
		}
		to, okTo := parseVersion(s.fixed)
		last, okLast := parseVersion(s.lastAffected)
		if !okFrom || (s.fixed != "" && !okTo) || (s.lastAffected != "" && !okLast) {
			unordered = true
			continue
		}
		if s.fixed != "" && current.compare(to) < 0 && (next.raw == "" || to.compare(next) < 0) {
			next = to
		}
		if (from.raw != "" && current.compare(from) < 0) ||
			(s.fixed != "" && current.compare(to) >= 0) ||
			(s.lastAffected != "" && current.compare(last) > 0) {
			continue
		}
		inside = true
		switch {
		case s.fixed == "":
			unfixed = true
		case best.raw == "" || to.compare(best) > 0:
			// Overlapping spans all have to be left behind.
			best = to
		}
	}

	switch {
	case unordered && !inside:
		_, available = onlyFix(spans)
		return "", available
	case inside && unfixed:
		return "", false
	case inside:
		return best.raw, true
	default:
		// Affected by an explicit version list rather than a range. The next
		// fixed release up is the only one that could be an upgrade.
		return next.raw, next.raw != ""
	}
}

// onlyFix answers when versions cannot be ordered: a fix is named only if the
// advisory has exactly one.
func onlyFix(spans []span) (fixed string, available bool) {
	for _, s := range spans {
		if s.fixed == "" || s.fixed == fixed {
			continue
		}
		if fixed != "" {
			return "", true
		}
		fixed = s.fixed
	}
	return fixed, fixed != ""
}

func affectedSpans(v vulnerability, pkgName string) []span {
	var versions, commits []span
	for _, aff := range v.Affected {
		if aff.Package.Name != "" && !strings.EqualFold(aff.Package.Name, pkgName) {
			continue
		}
		for _, r := range aff.Ranges {
			spans := spansOf(r.Events)
			if strings.EqualFold(r.Type, "GIT") {
				commits = append(commits, spans...)
			} else {
				versions = append(versions, spans...)
			}
		}
	}
	// A GIT range ends at a commit hash. That is the answer only for a
	// dependency that is itself pinned to a commit.
	if len(versions) > 0 {
		return versions
	}
	return commits
}

func spansOf(events []rangeEvent) []span {
	var out []span
	var cur span
	open := false
	for _, e := range events {
		switch {
		case e.Introduced != "":
			if open {
				out = append(out, cur)
			}
			cur, open = span{introduced: e.Introduced}, true
		case e.Fixed != "" && (open || len(out) == 0):
			// A second fix with nothing introduced in between adds nothing:
			// the first already ended the span.
			cur.fixed = e.Fixed
			out = append(out, cur)
			cur, open = span{}, false
		case e.LastAffected != "" && (open || len(out) == 0):
			cur.lastAffected = e.LastAffected
			out = append(out, cur)
			cur, open = span{}, false
		}
	}
	if open {
		out = append(out, cur)
	}
	return out
}

// version is a dotted numeric version with an optional pre-release, which
// covers npm, Go, crates.io, NuGet and the ordinary cases elsewhere. Schemes
// with their own ordering, such as Python's 1.0rc1 or a Debian epoch, do not
// parse and are left unordered.
type version struct {
	raw     string
	release []string
	pre     []string
}

var plainVersion = regexp.MustCompile(`^v?(\d+(?:\.\d+)*)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$`)

func parseVersion(s string) (version, bool) {
	m := plainVersion.FindStringSubmatch(strings.TrimSpace(s))
	if m == nil {
		return version{}, false
	}
	v := version{raw: strings.TrimSpace(s), release: strings.Split(m[1], ".")}
	if m[2] != "" {
		v.pre = strings.Split(m[2], ".")
	}
	return v, true
}

func (v version) compare(o version) int {
	for i := range max(len(v.release), len(o.release)) {
		a, b := "0", "0"
		if i < len(v.release) {
			a = v.release[i]
		}
		if i < len(o.release) {
			b = o.release[i]
		}
		if c := compareNumbers(a, b); c != 0 {
			return c
		}
	}
	switch {
	case len(v.pre) == 0 && len(o.pre) == 0:
		return 0
	case len(v.pre) == 0:
		return 1
	case len(o.pre) == 0:
		return -1
	}
	for i := range min(len(v.pre), len(o.pre)) {
		a, b := v.pre[i], o.pre[i]
		aNum, bNum := digits(a), digits(b)
		c := 0
		switch {
		case aNum && bNum:
			c = compareNumbers(a, b)
		case aNum:
			c = -1
		case bNum:
			c = 1
		default:
			c = strings.Compare(a, b)
		}
		if c != 0 {
			return c
		}
	}
	return len(v.pre) - len(o.pre)
}

// compareNumbers orders decimal strings of any length, because a Go
// pseudo-version's timestamp and some build numbers are long.
func compareNumbers(a, b string) int {
	a, b = strings.TrimLeft(a, "0"), strings.TrimLeft(b, "0")
	if len(a) != len(b) {
		return len(a) - len(b)
	}
	return strings.Compare(a, b)
}

func digits(s string) bool {
	return s != "" && strings.Trim(s, "0123456789") == ""
}
