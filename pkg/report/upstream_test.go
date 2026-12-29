package report

import (
	"strings"
	"testing"

	"github.com/DragonSecurity/dragonguard/pkg/scanner"
)

func TestUpstreamNote(t *testing.T) {
	low := []scanner.Upstream{{Package: "a", Score: 2.9}, {Package: "b", Score: 3}, {Package: "c", Score: 3.1}, {Package: "d", Score: 3.6}, {Package: "e", Score: 3.7}}
	if got := upstreamNote(nil); got != "" {
		t.Errorf("nothing to say, said %q", got)
	}
	if got := upstreamNote(low[:1]); !strings.HasPrefix(got, "1 direct dependency scores low") || !strings.HasSuffix(got, ": a 2.9") {
		t.Errorf("got %q", got)
	}
	if got := upstreamNote(low); !strings.HasPrefix(got, "5 direct dependencies") || !strings.HasSuffix(got, ": a 2.9, b 3.0, c 3.1, 2 more") {
		t.Errorf("got %q", got)
	}
}
