package images

import (
	"strings"

	"gopkg.in/yaml.v3"
)

// readWorkflow returns the images a workflow or action runs: job containers,
// services, and docker:// steps. None of them ship.
//
// A file that does not parse yields nothing here, and is reported by the
// engine that audits workflows.
func readWorkflow(raw []byte) []named {
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil || len(doc.Content) == 0 {
		return nil
	}
	root := doc.Content[0]
	var out []named
	add := func(n *yaml.Node) {
		if n != nil && n.Kind == yaml.ScalarNode && n.Value != "" {
			out = append(out, named{image: strings.TrimPrefix(n.Value, "docker://"), line: n.Line})
		}
	}
	docker := func(n *yaml.Node) {
		if n != nil && strings.HasPrefix(n.Value, "docker://") {
			add(n)
		}
	}
	steps := func(n *yaml.Node) {
		if n != nil && n.Kind == yaml.SequenceNode {
			for _, s := range n.Content {
				docker(field(s, "uses"))
			}
		}
	}

	each(field(root, "jobs"), func(job *yaml.Node) {
		if c := field(job, "container"); c != nil && c.Kind == yaml.ScalarNode {
			add(c)
		} else {
			add(field(c, "image"))
		}
		each(field(job, "services"), func(s *yaml.Node) { add(field(s, "image")) })
		steps(field(job, "steps"))
	})
	runs := field(root, "runs")
	docker(field(runs, "image"))
	steps(field(runs, "steps"))
	return out
}

// field returns a mapping's value for key, following aliases, or nil.
func field(n *yaml.Node, key string) *yaml.Node {
	n = resolve(n)
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return resolve(n.Content[i+1])
		}
	}
	return nil
}

func each(n *yaml.Node, fn func(*yaml.Node)) {
	if n = resolve(n); n == nil || n.Kind != yaml.MappingNode {
		return
	}
	for i := 1; i < len(n.Content); i += 2 {
		fn(n.Content[i])
	}
}

func resolve(n *yaml.Node) *yaml.Node {
	if n != nil && n.Kind == yaml.AliasNode {
		return n.Alias
	}
	return n
}
