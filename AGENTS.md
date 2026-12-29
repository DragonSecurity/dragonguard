# DragonGuard: instructions for AI agents

`dragon` is a security gate. It runs external scanners, normalizes what they
find, scores it, applies policy, and exits with a verdict. It is a CLI
(`cmd/dragon`) and a Go library (`pkg/`), which `dragonguard-platform` imports.

## Configuring DragonGuard, here or in another repository

**Read [docs/configuration.md](docs/configuration.md) before writing or
changing a `.dragon.yaml`.** It is the full reference, and keys are not
guessable: `rules` means something different for each engine. Go straight to
the section you need:

| Task | Section |
| --- | --- |
| Start from a working file | "A complete example" |
| Turn an engine on or off, or point it at rules | "What `rules` means, per engine" |
| Exclude paths | "What `ignore:` actually excludes" |
| Carry a real finding without fixing it | "Accepting a finding you are not going to fix" |
| Allow a dependency licence | "Approving a licence" |
| Separate shipped from build-only Go modules | "Which Go dependencies actually ship" |
| Scan a running app behind a login | "Scanning behind a login" |
| Scan container images | "Scanning container images" |
| Audit workflows and actions | "Auditing GitHub Actions" |
| Understand why a gate blocked, or did not | "What the regression gate compares against" |

Policy packs and baselines are separate files; see "Dragon Policy" and "Dragon
Baseline" in [README.md](README.md).

When a scan blocks, fix the finding. Accepting it, adding to `ignore:` or
lowering the baseline is a decision for the project's owner: propose it, with
the reason, and let them make it. `approved_by` names a person or team who
actually approved; ask who that is.

## Reading a scan

```sh
dragon engines                                # which scanners can run here
dragon scan --format json --output scan.json  # progress goes to stderr
```

Exit status: `0` the gate passed or warned, `1` it blocked, `2` the scan could
not complete. Check the `engines` list in the JSON before calling a result
clean: an engine that is missing or failed found nothing because it did not
look.

## Working on this repository

```sh
make build                 # bin/dragon
go test ./... -race        # what CI runs
go vet ./... && gofmt -l cmd pkg tools
make selfcheck             # after touching rules/ or policies/; needs opengrep
DRAGON_CORPUS=require go test -count=1 -v ./pkg/pipeline/ -run TestCorpus
```

The last one runs the real engines against `testdata/corpus`. Run it after
changing an adapter or an engine version, always with `-count=1`: Go's test
cache cannot see the engine binaries.

A scan flows through `pkg/pipeline/pipeline.go`: engines (`pkg/scanner/*`) →
`pkg/ignore` → `pkg/enrich` → `pkg/remediate` → `pkg/risk` → `pkg/policy` →
`pkg/scorecard` → `pkg/baseline`. Start there to find where a behavior lives.

What the code will not tell you at the point you change it:

- **SAST rules exist twice.** `rules/` and `pkg/rules/` (embedded in the
  binary) hold the same files and nothing checks that they match. Change both.
  Every rule needs `metadata.cwe` and `metadata.severity`, and must be written
  for this project: registry rules have licences that forbid copying them here.
- **Engine versions are pinned** in `pkg/engines/engines.go`. After changing
  one, run `make engines-lock` to rewrite `checksums.txt`.
- **Never report silence as a clean result.** An engine that could not run, or
  a file that could not be parsed, must surface as not assessed or degraded.
- **Launch engines through `scanner.Command`.** It passes an allowlisted
  environment, so a scanner never inherits the caller's credentials. A new
  variable goes in `pkg/scanner/env.go`.
- **Scanned repositories are untrusted input.** Put `--` before paths that come
  from one, as the zizmor adapter does.
- **Fingerprints are stored by users**, in baselines and acceptances. Changing
  how one is computed in `pkg/finding` makes every old finding look new.
- **`testdata/corpus` is broken on purpose.** Leave its vulnerabilities in.
- **A new config key** needs its entry in `docs/configuration.md` in the same
  change. Tests load the examples from that file.

Every change reaches `main` through a pull request, and every commit needs a
`Signed-off-by` trailer taken from `git config`. Pin actions in workflows to a
full commit SHA.
