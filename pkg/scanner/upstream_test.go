package scanner

import (
	"context"
	"testing"

	"github.com/DragonSecurity/dragonguard/pkg/finding"
)

type upstreamEngine struct{}

func (upstreamEngine) Name() string { return "up" }
func (upstreamEngine) Categories() []finding.Category {
	return []finding.Category{finding.CategorySupplyChain}
}
func (upstreamEngine) Available(context.Context, Target) (bool, string) { return true, "" }
func (upstreamEngine) Scan(context.Context, Target) ([]finding.Finding, error) {
	return nil, nil
}
func (upstreamEngine) ScanWithUpstream(context.Context, Target) ([]finding.Finding, []Upstream, error) {
	return nil, []Upstream{{Package: "a", Score: 3}}, nil
}

func TestUpstreamReachesTheResult(t *testing.T) {
	r := NewRegistry()
	r.Register(upstreamEngine{})
	res := r.Run(context.Background(), Target{}, RunOptions{})
	if len(res) != 1 || len(res[0].Upstream) != 1 || res[0].Count != 0 {
		t.Errorf("got %+v", res)
	}
}
