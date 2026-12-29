package images

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func discover(t *testing.T, files map[string]string, skip func(string) bool) (map[string]bool, []Reference, []Unresolved) {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	refs, un, err := Discover(dir, skip)
	if err != nil {
		t.Fatal(err)
	}
	shipped := map[string]bool{}
	for _, r := range refs {
		shipped[r.Image] = r.Shipped
	}
	return shipped, refs, un
}

func TestDockerfileStages(t *testing.T) {
	for name, tc := range map[string]struct {
		src  string
		want map[string]bool
	}{
		"several published targets": {`
FROM --platform=$BUILDPLATFORM node:26@sha256:abc AS frontend
FROM golang:1.27 AS builder
COPY --from=frontend /app /app
FROM alpine:3.25 AS api
COPY --from=builder /bin/x /bin/x
FROM debian:13 AS worker
RUN --mount=type=bind,from=builder,source=/x,target=/y \
    /y install
`, map[string]bool{"node:26@sha256:abc": false, "golang:1.27": false, "alpine:3.25": true, "debian:13": true}},
		"a final stage built on another stage ships that stage's image": {
			"FROM alpine:3 AS base\nFROM golang:1 AS build\nFROM base\nCOPY --from=build /x /x\n",
			map[string]bool{"alpine:3": true, "golang:1": false}},
		"stages by number":           {"FROM golang:1\nFROM alpine:3\nCOPY --from=0 /x /x\n", map[string]bool{"golang:1": false, "alpine:3": true}},
		"files copied from an image": {"FROM alpine:3\nCOPY --from=nginx:1 /x /x\n", map[string]bool{"alpine:3": true, "nginx:1": false}},
		"scratch is not an image":    {"FROM golang:1 AS b\nFROM scratch\nCOPY --from=b /x /x\n", map[string]bool{"golang:1": false}},
		"a stage named after its image": {"FROM golang AS golang\nFROM alpine:3\nCOPY --from=golang /x /x\n",
			map[string]bool{"golang": false, "alpine:3": true}},
		"arguments with defaults": {"ARG V=3.25\nARG I=\"alpine:${V}\"\nFROM $I\nFROM ${X:-busybox:1}\n",
			map[string]bool{"alpine:3.25": true, "busybox:1": true}},
		"here-documents and comments": {"FROM alpine:3\nRUN <<EOF\nFROM users\nEOF\n# FROM nope\nRUN a \\\n # FROM nope\n b\n",
			map[string]bool{"alpine:3": true}},
	} {
		t.Run(name, func(t *testing.T) {
			got, _, un := discover(t, map[string]string{"Dockerfile": tc.src}, nil)
			if !reflect.DeepEqual(got, tc.want) || len(un) != 0 {
				t.Errorf("got %v (unresolved %v), want %v", got, un, tc.want)
			}
		})
	}
}

func TestWorkflowImagesNeverShip(t *testing.T) {
	got, refs, un := discover(t, map[string]string{
		".github/workflows/ci.yml": `on: push
jobs:
  a:
    container: node:20
    services:
      db: {image: "postgres:16"}
    steps:
      - uses: docker://alpine:3.18
      - uses: actions/checkout@v4
  b:
    container: {image: "${{ matrix.image }}"}
`,
		"act/action.yml":    "runs: {using: docker, image: 'docker://busybox:1'}\n",
		"local/action.yml":  "runs: {using: docker, image: Dockerfile}\n",
		"docs/workflow.yml": "jobs: {a: {container: 'nope:1'}}\n",
	}, nil)
	want := map[string]bool{"node:20": false, "postgres:16": false, "alpine:3.18": false, "busybox:1": false}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if len(un) != 1 || un[0].Line != 11 {
		t.Errorf("an image chosen by an expression should be reported as unresolved, got %+v", un)
	}
	for _, r := range refs {
		if r.Image == "node:20" && r.Sites[0] != (Site{".github/workflows/ci.yml", 4}) {
			t.Errorf("wrong location: %+v", r.Sites)
		}
	}
}

func TestAnImageUsedBothWaysCountsAsShipped(t *testing.T) {
	_, refs, _ := discover(t, map[string]string{
		"a/Dockerfile": "FROM alpine:3 AS b\nFROM scratch\nCOPY --from=b / /\n",
		"b/Dockerfile": "\nFROM alpine:3\n",
	}, nil)
	if len(refs) != 1 || !refs[0].Shipped || refs[0].Sites[0] != (Site{"b/Dockerfile", 2}) || len(refs[0].Sites) != 2 {
		t.Errorf("got %+v", refs)
	}
}

func TestDiscoverReadsOnlyWhatItShould(t *testing.T) {
	got, _, un := discover(t, map[string]string{
		"Dockerfile.dev":          "FROM a:1\n",
		"api.Dockerfile":          "FROM b:1\n",
		"Containerfile":           "FROM c:1\n",
		"Dockerfile.dockerignore": "FROM no:1\n",
		"skipped/Dockerfile":      "FROM no:2\n",
		"node_modules/Dockerfile": "FROM no:3\n",
		"bad/Dockerfile":          "ARG X\nFROM $X\nFROM --platform=x\nFROM -flag\n",
	}, func(rel string) bool { return strings.HasPrefix(rel, "skipped") })
	if want := map[string]bool{"a:1": true, "b:1": true, "c:1": true}; !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
	if len(un) != 2 {
		t.Errorf("a name that is no image reference must be reported, never scanned: %+v", un)
	}
}

func TestShortKeepsTheDigestOnlyWhenThereIsNoTag(t *testing.T) {
	for in, want := range map[string]string{
		"alpine:3@sha256:ab":           "alpine:3",
		"alpine@sha256:ab":             "alpine@sha256:ab",
		"localhost:5000/api@sha256:ab": "localhost:5000/api@sha256:ab",
		"alpine:3":                     "alpine:3",
	} {
		if got := Short(in); got != want {
			t.Errorf("Short(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestUntaggedBases(t *testing.T) {
	got := UntaggedBases([]byte(`ARG RUN_ON=debian
FROM golang AS build
RUN x
FROM node:26 AS ui
FROM alpine@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a AS pinned
FROM localhost:5000/tools AS tools
FROM ${UNKNOWN} AS unknown
FROM scratch AS empty
FROM ${RUN_ON}:latest
COPY --from=build /x /x
COPY --from=tools /y /y
COPY --from=busybox /bin/sh /sh
`))
	want := []Base{{Image: "golang", Line: 2}, {Image: "localhost:5000/tools", Line: 6}, {Image: "debian:latest", Line: 9, Shipped: true}}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
}
