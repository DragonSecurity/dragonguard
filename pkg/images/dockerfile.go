package images

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// stage is one FROM block.
type stage struct {
	name string
	// base is the image or the earlier stage this one starts from.
	base string
	line int
	// used holds what the stage copies or mounts files from.
	used []named
}

var (
	heredoc  = regexp.MustCompile(`<<-?["']?([A-Za-z_][A-Za-z0-9_]*)["']?`)
	mountArg = regexp.MustCompile(`(?:^|,)from=([^,]+)`)
	variable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)
)

// readDockerfile returns the external images a Dockerfile names.
//
// An image ships when a final stage is built on it, directly or through other
// stages. A final stage is one no other stage uses: a Dockerfile does not say
// which of its stages are published, and one with several targets publishes
// several.
func readDockerfile(raw []byte) []named {
	stages := parseStages(string(raw))

	index := map[string]int{}
	internal := make([]bool, len(stages))
	// lookup resolves a name to an earlier stage, which is the only kind a
	// stage may refer to: `FROM golang AS golang` names an image.
	lookup := func(name string) (int, bool) {
		i, ok := index[strings.ToLower(name)]
		return i, ok
	}
	baseOf := make([]int, len(stages))
	var out []named
	external := func(n named) {
		if n.image != "" && !strings.EqualFold(n.image, "scratch") {
			out = append(out, n)
		}
	}

	for i, s := range stages {
		baseOf[i] = -1
		if j, ok := lookup(s.base); ok {
			baseOf[i] = j
			internal[j] = true
		}
		for _, u := range s.used {
			if j, ok := lookup(u.image); ok {
				internal[j] = true
			} else if n, err := strconv.Atoi(u.image); err == nil {
				if n >= 0 && n < i {
					internal[n] = true
				}
			} else {
				external(u)
			}
		}
		if s.name != "" {
			index[strings.ToLower(s.name)] = i
		}
	}

	ships := make([]bool, len(stages))
	for i := range stages {
		if internal[i] {
			continue
		}
		for j := i; j >= 0; j = baseOf[j] {
			ships[j] = true
		}
	}
	for i, s := range stages {
		if baseOf[i] < 0 {
			external(named{image: s.base, line: s.line, shipped: ships[i], from: true})
		}
	}
	return out
}

// Base is an image from outside the Dockerfile that a stage starts from.
type Base struct {
	Image string
	Line  int
	// Shipped is as in Reference: false for one used only while building.
	Shipped bool
}

// UntaggedBases returns the base images a Dockerfile leaves to whatever
// "latest" means on the day, in the order they are written.
func UntaggedBases(raw []byte) []Base {
	var out []Base
	for _, n := range readDockerfile(raw) {
		if n.from && Valid(n.image) && untagged(n.image) {
			out = append(out, Base{Image: n.image, Line: n.line, Shipped: n.shipped})
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

func untagged(image string) bool {
	if strings.Contains(image, "@") {
		return false
	}
	// Past the last slash, because a registry's port also follows a colon.
	_, tag, _ := strings.Cut(image[strings.LastIndex(image, "/")+1:], ":")
	return tag == "" || tag == "latest"
}

func parseStages(src string) []stage {
	var stages []stage
	args := map[string]string{}

	for _, in := range instructions(src) {
		fields := strings.Fields(in.text)
		if len(fields) < 2 {
			continue
		}
		op, rest := strings.ToUpper(fields[0]), fields[1:]
		switch op {
		case "ARG":
			// Only an ARG before the first FROM can be used in one.
			if len(stages) > 0 {
				continue
			}
			for _, a := range rest {
				if name, value, ok := strings.Cut(a, "="); ok {
					args[name] = expand(strings.Trim(value, `"'`), args)
				}
			}
		case "FROM":
			for len(rest) > 0 && strings.HasPrefix(rest[0], "--") {
				rest = rest[1:]
			}
			if len(rest) == 0 {
				continue
			}
			s := stage{base: expand(strings.Trim(rest[0], `"'`), args), line: in.line}
			if len(rest) >= 3 && strings.EqualFold(rest[1], "AS") {
				s.name = rest[2]
			}
			stages = append(stages, s)
		case "COPY", "ADD", "RUN":
			if len(stages) == 0 {
				continue
			}
			cur := &stages[len(stages)-1]
			// Flags come first; past them a "--from=" is part of a command.
			for _, f := range rest {
				if !strings.HasPrefix(f, "--") {
					break
				}
				from := ""
				if v, ok := strings.CutPrefix(f, "--from="); ok {
					from = v
				} else if v, ok := strings.CutPrefix(f, "--mount="); ok {
					if m := mountArg.FindStringSubmatch(v); m != nil {
						from = m[1]
					}
				}
				if from != "" {
					cur.used = append(cur.used, named{image: strings.Trim(from, `"'`), line: in.line})
				}
			}
		}
	}
	return stages
}

type instruction struct {
	text string
	line int
}

// instructions joins continued lines, and drops comments and the bodies of
// here-documents, where a line of SQL can begin with FROM.
func instructions(src string) []instruction {
	var out []instruction
	var cur strings.Builder
	start := 0
	lines := strings.Split(strings.ReplaceAll(src, "\r\n", "\n"), "\n")

	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if cur.Len() == 0 {
			start = i + 1
		}
		body, continued := strings.CutSuffix(line, `\`)
		cur.WriteString(body)
		cur.WriteByte(' ')
		if continued {
			continue
		}
		text := strings.TrimSpace(cur.String())
		cur.Reset()
		out = append(out, instruction{text: text, line: start})

		op, _, _ := strings.Cut(text, " ")
		switch strings.ToUpper(op) {
		case "RUN", "COPY", "ADD":
			for _, m := range heredoc.FindAllStringSubmatch(text, -1) {
				end := i + 1
				for end < len(lines) && strings.TrimSpace(lines[end]) != m[1] {
					end++
				}
				// Never closed: not a here-document, so keep reading.
				if end < len(lines) {
					i = end
				}
			}
		}
	}
	if cur.Len() > 0 {
		out = append(out, instruction{text: strings.TrimSpace(cur.String()), line: start})
	}
	return out
}

// expand substitutes build arguments that have a default. One without is left
// as written, which is not a valid reference and so is reported.
func expand(s string, args map[string]string) string {
	return variable.ReplaceAllStringFunc(s, func(m string) string {
		p := variable.FindStringSubmatch(m)
		name := p[1] + p[3]
		if v := args[name]; v != "" {
			return v
		}
		if p[2] != "" {
			return p[2]
		}
		return m
	})
}
