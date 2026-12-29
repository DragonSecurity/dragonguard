# Configuring `.dragon.yaml`

`dragon init` writes a starter config. This is the full reference: every field,
what it changes, and the ones that are easy to get wrong.

The file is discovered by walking up from the working directory, looking for
`.dragon.yaml`, `.dragon.yml` or `dragon.yaml` in that order. `--config` points
at one explicitly. **A project with no config is not an error** — it gets
defaults, and the defaults assume production, because assuming otherwise
silently understates real risk on every unconfigured repository.

## A complete example

Every field below is optional except `version`. This example sets **all** of
them, uncommented and at the indentation they actually take, so there is one
place to see both what exists and where it goes; a real config is much shorter.

The top-level keys are `version`, `project`, `asset`, `engines`, `policies`,
`baseline`, `default_branch`, `licenses`, `accept`, `ships`, `dast`,
`images`, `supply_chain`, `ignore`, `state_dir`, and the switches at the end. Anything not in that list belongs
inside one of them.

```yaml
version: dragonguard/v1
project: dragonguard-platform

# ---------------------------------------------------------------------------
# Asset context
#
# This is the part that matters most and takes the least time to fill in. It
# is what separates "CVSS 9.8" from "fix this today": the same vulnerability
# in an internet-facing payments service and in a developer's scratch tool is
# not the same problem, and a scanner that cannot tell them apart ranks them
# the same.
# ---------------------------------------------------------------------------
asset:
  name: dragonguard-platform          # defaults to `project`
  environment: production             # production | staging | development | test
  criticality: critical               # critical | high | medium | low
  internet_exposed: true              # reachable by an unauthenticated attacker?
  handles_pii: true                   # raises the cost of a breach
  handles_payments: false
  owner: platform-team                # free text; travels with every finding
  tags: [control-plane, multi-tenant]

# ---------------------------------------------------------------------------
# Engines
#
# Keyed by engine name. A missing engine degrades a scan rather than failing
# it -- `dragon engines` reports which dimensions your gate is currently blind
# to. Every engine takes the same four keys, but `rules` means something
# different in each; see the table below.
# ---------------------------------------------------------------------------
engines:
  trivy:
    enabled: true
    args: ["--severity", "MEDIUM,HIGH,CRITICAL"]
    timeout: 300                      # seconds; 0 or unset means the engine default
    healthcheck: false                # true reports Dockerfiles with no HEALTHCHECK

  opengrep:
    enabled: true
    rules:                            # OpenGrep configs: registry IDs or local paths
      - builtin                       # DragonGuard's own pack; see below
      - p/security-audit
      - ./rules

  gitleaks:
    enabled: true

  osv:
    enabled: true
    rules: [go, javascript]           # languages to run call analysis for

  zap:
    enabled: true
    rules:
      - https://staging.example.com/  # the single target URL. Required.

  schemathesis:
    enabled: true
    rules:
      - https://staging.example.com/api/v1/openapi.json   # the schema
      - https://staging.example.com/api/v1                # the base URL

  supplychain:
    enabled: true                     # no binary; it queries deps.dev

  zizmor:
    enabled: true                     # GitHub and Forgejo Actions; scores the ci dimension
    composite:
      enabled: true                   # also audit the actions these use from other repositories
      depth: 9                        # levels to follow, 1 to 9; 9 when unset

# ---------------------------------------------------------------------------
# Policy packs: files or directories. Relative paths resolve against this
# file's directory, and a directory is read recursively.
# ---------------------------------------------------------------------------
policies:
  - policies

# The baseline is the gate. Without one, a scan reports and never blocks.
baseline: .dragon-baseline.yaml

# The branch the regression gate compares against. Detected when unset:
# origin/HEAD, then a local main or master. See "What the regression gate
# compares against" below.
default_branch: main

# ---------------------------------------------------------------------------
# Standing decisions about dependency licences. Top level, not under an
# engine: the decision is the project's, and it holds whichever engine
# reported the licence. Every entry needs a reason -- see "Approving a
# licence" below for why that is required rather than optional.
# ---------------------------------------------------------------------------
licenses:
  allow:
    - id: MPL-2.0
      reason: >-
        Consumed unmodified. The obligation attaches to modified MPL files and
        we vendor and patch none of them. Revisit if any is ever forked.
      approved_by: the security team
  deny:
    - id: AGPL-3.0
      reason: We ship a hosted service; the network clause is not acceptable here.
      approved_by: the security team

# ---------------------------------------------------------------------------
# Findings this project has decided to carry rather than fix. Distinct from
# ignore: below, which is about paths that were never in scope -- an
# acceptance is about a finding that is real, in scope, and staying. It stays
# in the report, marked, and stops counting. See "Accepting a finding you are
# not going to fix" below.
# ---------------------------------------------------------------------------
accept:
  - finding: GO-2026-5932
    reason: >-
      openpgp is unmaintained upstream with no replacement, and we neither
      sign nor verify PGP. Nothing to upgrade to.
    approved_by: the security team
  - package: left-pad
    finding: supply-chain/deprecated
    reason: Reviewed 2026-09; replaced in the next major version.
    approved_by: the security team
    expires: 2027-03-01

# ---------------------------------------------------------------------------
# What the dynamic engines need to get past a login. One block for both: ZAP
# and Schemathesis hit the same API and need the same credential, and express
# it completely differently. See "Scanning behind a login" below.
#
# A dollar-brace reference reads the environment. Never write a credential
# here directly -- this file is committed, and DragonGuard's own secret
# scanner will flag it.
# ---------------------------------------------------------------------------
dast:
  headers:
    Authorization: "Bearer ${DAST_TOKEN}"

# The packages this project actually ships, as `go list` patterns. Go is the
# only ecosystem that does not record which dependencies are build-only, so
# naming the entry points is what lets the toolchain work it out. See "Which
# Go dependencies actually ship" below.
ships:
  - .
  - ./cmd/...

# Container images. `used` scans the ones named in Dockerfiles and workflows
# with every scan; `published` lists the ones this project releases, for
# `dragon scan --published`. See "Scanning container images" below.
images:
  used: true
  published:
    - ghcr.io/example/api:${IMAGE_TAG:-latest}

# Where the upstream-posture engine draws its lines. These are the defaults;
# see "Tuning the supply-chain engine" below.
supply_chain:
  min_scorecard: 4.0
  quiet_below: 5.0

# Path globs excluded from every engine. See "What ignore: actually
# excludes" below for how a pattern is matched.
ignore:
  - node_modules
  - vendor
  - .git

# Previous scorecards live here; the regression gate needs them to know
# whether posture went down. Commit the baseline, not this directory.
state_dir: .dragon

# ---------------------------------------------------------------------------
# Switches that change what a scan is allowed to do. All default to false.
# ---------------------------------------------------------------------------

# Disable every network call, including the EPSS and KEV refresh. The gate
# then runs on cached intelligence, and reports itself as degraded if there
# is none.
offline: false

# Include findings from files .gitignore excludes.
#
# Off by default, and the default is the considered position: a finding is a
# security problem because the code is disclosed, and a gitignored file was
# never committed. A credential in a developer's local .env is not a
# disclosure, and reporting it as a critical one pushes real findings off the
# page. Turn it on when the working tree itself is the artifact -- scanning a
# build context that is about to be COPYed into an image, for instance.
scan_ignored_files: false

# Verify detected secrets against their own issuer's read-only identity
# endpoint, to establish whether they still authenticate. The plaintext never
# leaves the scanning process and is never stored; only the verdict is
# attached to the finding. Off by default because it makes a scan send
# credentials over the network, which is a decision to take deliberately.
verify_secrets: false
```

## What `rules` means, per engine

There is one `rules` field and five meanings, which is the config's sharpest
edge. It exists because inventing a bespoke config shape per engine costs more
than it saves — but it does mean copying a `rules` block between engines
produces something that parses and is wrong.

| Engine | `rules` is | Notes |
| --- | --- | --- |
| `opengrep` | ruleset configs | Registry IDs (`p/security-audit`), local paths, or `builtin`. Multiple allowed. |
| `osv` | languages for call analysis | e.g. `[go, javascript]`. Not rulesets. |
| `zap` | `[target-url]` | One entry. Required — no target is ever inferred. |
| `schemathesis` | `[schema, base-url]` | **Two** entries, in that order. |
| `trivy` | *unused* | Configure it through `args`. |
| `gitleaks` | *unused* | Configure it through `args`. |
| `zizmor` | *unused* | Configure it through `args`, or the repository's own `zizmor.yml`. |
| `supplychain` | *unused* | Tuned through the top-level `supply_chain:` block. |

The two-entry requirement for `schemathesis` is the common mistake, because
`zap` next to it takes a single URL and the same shape reads as complete.
A one-entry `schemathesis` block is reported as such rather than skipped
silently.

Neither DAST engine will ever guess a target. Inferring one means sending
traffic somewhere nobody authorised, and doing that on a `production` asset is
worse than not scanning.

Both DAST engines fall back to their official container when no CLI is on
`PATH` — `ghcr.io/zaproxy/zaproxy:stable` and `schemathesis/schemathesis:stable`
— so `docker` alone is enough to make them available. Schemathesis is looked up
under **both** the names it installs as, `schemathesis` and `st`; finding
either one skips the container.

One consequence of the fallback: `localhost` inside a container is the
container, so a target pointing at a service on your own host will not resolve
through it.

Of the remaining six engines, five are `PATH`-only — `trivy`, `opengrep`,
`gitleaks`, `osv`, `zizmor` — and see the README for why. `supplychain` needs no binary at
all: it reads the inventory the others resolved and asks deps.dev about the
projects behind it, so what makes it unavailable is `offline: true`, or a scan
where nothing resolved an inventory for it to assess.

## `enabled` and the shape of an engine block

`enabled` defaults to **true** when the key is present but unset, so:

```yaml
engines:
  trivy: {enabled: true}    # explicit
  gitleaks: {}              # also enabled
  osv:
    enabled: false          # the only way to turn one off
```

An engine that is absent from `engines` entirely still runs. The map tunes
engines; it is not an allowlist.

## Dockerfile checks

Trivy reads Dockerfiles, and DragonGuard changes what two of its checks say:

- **No `HEALTHCHECK` (`DS-0026`) is off.** It is about availability rather than
  security, and Kubernetes ignores the instruction. `healthcheck: true` under
  `engines.trivy` turns it on.
- **An untagged base image (`DS-0001`) is `low`, or `info` when it is only used
  in a build stage.** A moving tag can bring a change you did not make, and it
  also brings patches, so either choice can be right. There is one finding per Dockerfile, and its
  message names every untagged image. That includes a stage named after its
  image, such as `FROM alpine AS alpine`, which Trivy skips.

`.trivyignore`, `--severity` and `# trivy:ignore:DS-0001` above a `FROM` line
still apply.

## What an engine can see of your environment

Each engine runs with an **allowlisted** environment, not the one `dragon` was
started with. Every engine gets:
- `PATH` and `HOME`
- temp directories, locale and terminal settings, and the `XDG_*` directories
- proxy settings and CA bundles (`HTTPS_PROXY`, `SSL_CERT_FILE`, ...)

Each also gets its own settings family and what it needs to work:

| Engine | Also receives |
|---|---|
| trivy | `TRIVY_*`; Docker, containerd and Podman settings; AWS, Google Cloud and Azure credentials, to pull from a private registry with `--image` |
| osv | `OSV_*`; the Go toolchain's variables by name (`GOPRIVATE`, `GOPROXY`, `GOFLAGS`, ...); Cargo and rustup; git's SSH and config settings |
| opengrep | `OPENGREP_*`, `SEMGREP_*` |
| gitleaks | `GITLEAKS_*`, `GIT_CONFIG_GLOBAL`, `GIT_CONFIG_NOSYSTEM` |
| zizmor | `ZIZMOR_*`, `GH_HOST`, and the GitHub token (below) |
| zap, schemathesis | `ZAP_*` / `SCHEMATHESIS_*`, and Docker settings for the container fallback |

Everything else stays behind, including `GITHUB_TOKEN`, database URLs and
cloud credentials an engine has no use for. A CI runner or a hosted worker
holds secrets that no scanner needs. If they were inherited, they would reach
every engine on every scan, ready to be echoed into a debug log or passed on
to whatever that engine starts.

**The GitHub token goes to zizmor only.** `dragon` takes the first of `GH_TOKEN`,
`GITHUB_TOKEN` and `ZIZMOR_GITHUB_TOKEN` that is set, and hands it to zizmor as
`GH_TOKEN`. No other engine receives it.

**The list is in code, not in this file.** The platform reads `.dragon.yaml`
out of repositories it did not write. A setting naming the variables an engine
receives would let a repository ask for the worker's secrets by name, or point
`LD_PRELOAD` at a file in its own checkout. If an engine needs a variable that
is not on the list, open an issue.

This prevents accidental exposure; it is not a sandbox. An engine running as
the same user can still read its parent's environment out of `/proc`.

## What `ignore:` actually excludes

A pattern with **no `/`** matches any single path segment, at any depth. So
`node_modules` covers `ui/node_modules/react/index.js`, which is what anyone
writing it means.

A pattern **containing `/`** is anchored at the scan root and matches that path
exactly, or anything beneath it:

```yaml
ignore:
  - internal/migrations/tenant            # the directory and everything in it
  - internal/migrations/tenant/atlas.sum  # just the one file
```

Anchoring is deliberate. An unanchored `docs/build` would also match
`ui/vendor/docs/build`, and a rule that quietly excludes more than it names is
how a finding ends up hidden from someone who does not know it is hidden.

`*` and `?` glob within a segment; `**` spans zero or more segments.

The list is applied to the findings **every** engine returns, not only to the
engines whose command line has a suitable exclude flag. Trivy, OpenGrep and OSV
are each given the list as a flag because it saves them the work, but Gitleaks
has no such flag and `--skip-dirs` cannot exclude a single file. Enforcing the
list centrally is what makes it mean the same thing for every engine, and for
the next engine added.

Anything excluded this way is counted in the scan output on an `ignore` line,
for the same reason gitignored findings are: a filter you cannot see is
indistinguishable from a scanner that missed something.

## Approving a licence

A scan reports dependency licences that carry an obligation — copyleft,
reciprocal, forbidden, and anything it cannot classify. Permissive and
attribution-only licences are dropped, because a gate that reports every MIT
dependency teaches people that the licence dimension is noise.

An obligation reported is not an obligation incurred. MPL-2.0 is the common
case: it is *file-level* copyleft, so the obligation attaches to MPL-licensed
files that are themselves modified. Consuming a library unmodified triggers
nothing — but a scanner cannot see the difference between consuming and
vendoring-then-patching, so it reports both.

That decision belongs in the repository:

```yaml
licenses:
  allow:
    - id: MPL-2.0
      reason: >-
        Consumed unmodified. The obligation attaches to modified MPL files and
        we vendor and patch none of them. Revisit if any is ever forked.
      approved_by: the security team
  deny:
    - id: AGPL-3.0
      reason: We ship a hosted service; the network clause is not acceptable here.
      approved_by: the security team
```

An approved licence's findings stop counting against the `dependencies` score.
A denied licence fails the gate whatever the scanner made of it.

`approved_by` is optional here and required on `accept:` below. The
inconsistency is deliberate: this field was added to a surface projects already
use, and requiring it would have failed every existing config on upgrade. Write
it anyway — a standing exception whose author cannot be found is one nobody is
willing to revisit.

**The reason is required, not optional.** A bare list of approved identifiers
records the conclusion and loses the reasoning, so when somebody later forks
that dependency, nothing reopens the question. The reason is the only part of
the decision that survives the person who made it, and it is shown as the
rule's description in the policy evaluations.

Identifiers are matched exactly as the scanner reports them — normally SPDX:
`MPL-2.0`, `BlueOak-1.0.0`, `Apache-2.0 WITH LLVM-exception`.

### The same thing in a policy rule

`licenses:` is desugared into ordinary Dragon Policy rules, so there is one
evaluation path and the approvals appear in the policy evaluations like
anything else. Anything more conditional than a list is written directly:

```yaml
- id: reciprocal-is-fine-outside-production
  when: finding.license_category == "reciprocal" && asset.environment != "production"
  then:
    decision: allow
    exempt: true
```

`finding.license` and `finding.license_category` are empty strings for findings
that are not about a licence, so a rule using them never errors — it simply
does not match.

## Accepting a finding you are not going to fix

Some findings cannot be closed. `GO-2026-5932` says
`golang.org/x/crypto/openpgp` is unmaintained: there is no fixed version, no
replacement, and no amount of upgrading makes it go away. Others could be
closed, but not yet — a deprecated dependency that the next major version
replaces.

Before `accept:`, the only controls for either were to turn the engine off or
to add the path to `ignore:`, and both of those say something untrue. Turning
the engine off stops looking. `ignore:` claims the path was never in scope.

```yaml
accept:
  - finding: GO-2026-5932
    reason: >-
      openpgp is unmaintained upstream with no replacement, and we neither sign
      nor verify PGP. Nothing to upgrade to.
    approved_by: the security team

  - package: left-pad
    finding: supply-chain/deprecated
    reason: >-
      Reviewed 2026-09. The publisher deprecated it, and the next major version
      of our app no longer uses it.
    approved_by: the security team
    expires: 2027-03-01
```

An accepted finding **stays in the report**, marked `accepted`, and stops
counting against the score and the gate. It is not deleted, for the reason
every other filter here reports itself: a suppression nobody can see is
indistinguishable from a scanner that stopped looking. The scan prints an
`accepted` line saying how many entries are in force and how many findings they
matched — and if that second number is zero, the register has outlived the
findings it was written for.

### Selectors

| Field | Matches |
| --- | --- |
| `finding` | an advisory id (`GO-2026-5932`, `GHSA-…`), a CVE, or an engine rule id (`supply-chain/deprecated`) |
| `package` | a dependency, as `name` or as the `name@version` the report prints |
| `fingerprint` | **one specific finding**, in full or abbreviated to at least 8 characters |

At least one is required. Give several and they must all match, which is how
you accept one advisory *in one dependency* rather than everywhere it appears.

`finding` matches the rule id **or** any CVE on the finding, because which
identifier a finding carries depends on the engine that reported it and you
should not have to know which one ran.

`package` accepts either form, because the report identifies a dependency as
`next-themes@0.4.6` and that is what anyone writing an acceptance copies:

```yaml
- package: next-themes            # any version
- package: next-themes@0.4.6      # that version only
- package: github.com/spf13/viper@v1.21.0   # the v is optional either way
```

Naming a version narrows the entry to it, which is usually right — a review was
of what was there, and the next bump is worth seeing. Omit it to accept the
dependency however it moves.

### `fingerprint` accepts one finding, not a whole rule

`finding:` matches a **rule**, which for a DAST result is almost never what
somebody means. Accepting a schema check that is wrong about `/auth/login` also
silences it on `/auth/{provider}/callback` — an endpoint nobody reviewed, whose
next real failure now goes unreported.

`fingerprint:` names the occurrence:

```yaml
- fingerprint: 09c9d574
  expires: 2027-03-05
  reason: >-
    POST /auth/login answers 429 once an account passes ten failed attempts,
    and the checker does not accept 429 for schema-compliant input. That is the
    brute-force lockout, not the rate limiter.
  approved_by: the security team
```

Abbreviations work, the way git taught everyone to expect, down to eight
characters — below that a prefix stops naming one finding and starts matching
whatever shares those digits.

Fingerprints are stable across scans as long as the finding is: they survive
the code moving down the file, reindentation, and the same advisory being
reported by a different engine. They are in the JSON report:

```sh
dragon scan --format json | jq -r '.findings[] | "\(.fingerprint)  \(.title)"'
```

### Which selector to use, and the trap in narrowing

`package:` alone accepts **any** finding about that dependency. That is usually
what "we reviewed this library and it is fine" means, and it keeps working when
the finding about it changes.

Adding `finding:` narrows the entry to one specific rule, and both must then
match. That is right when you have accepted one advisory in a dependency and
still want to hear about the next one. It is easy to get wrong, because the
report shows a finding's title and not always its rule id.

So prefer `package:` on its own unless you specifically mean one rule. When an
entry is in force and matches nothing, the scan says so by name:

```
  !!  accepted       1 acceptance(s) matched nothing: supply-chain/deprecated in left-pad
```

Named rather than counted, because the two causes want opposite responses: the
finding is genuinely gone and the entry can go with it, or the selector is
wrong and a decision somebody recorded is quietly not in effect.

Entries for `supply-chain/weak-upstream` and `supply-chain/quiet` can go: a low
Scorecard [is no longer a finding](#tuning-the-supply-chain-engine).

### `reason` and `approved_by` are both required

Same argument as the licence reason, one step further. An exception silences a
real finding, so the two questions anyone will ask about it in a year are why,
and who decided. A register that answers neither is a register nobody dares
delete from.

### `expires` is what makes it a register and not a graveyard

```yaml
    expires: 2027-03-01
```

Optional, and the most useful field here. An acceptance is written against a
situation — no fix available yet, a dependency under review — and situations
change without reminding anyone to look.

Past the date the acceptance stops applying and the finding counts again, which
is the point. It is also **reported**, on a highlighted `accepted` line, rather
than being dropped in silence: a lapsed expiry that said nothing would look
exactly like the acceptance never having been written, and the first anyone
would know is a posture drop with no cause.

Acceptances are desugared into ordinary policy rules like `licenses:`, so
`approved_by` shows up as the rule's description and the whole register stays
auditable rather than becoming a second hidden mechanism.

## Which Go dependencies actually ship

npm has `dependencies` and `devDependencies`. Python has extras and dev groups.
Go has `require`, and nothing else: the code-generation tool imported by a
package under `tools/` sits in the same list as the database driver the server
opens at startup.

The problem was not that the information was missing. It was that its absence
was reported as a fact — every Go dependency arrived with `dev_only: false`,
which is a claim, not a gap. The built-in policy rule written for exactly this
case could therefore never fire:

```
accept-dev-only-medium-risk        allow
  when: ((component.dev_only) && (risk.score < 75))
```

And a service was scored for the whole GCP and Spanner tree that reaches it
only through a schema-generation tool it does not link.

The toolchain can answer this exactly, given the one thing only the project
knows — what it ships:

```yaml
ships:
  - .
  - ./cmd/...
```

Ordinary `go list` patterns. Everything outside the closure of those packages
is build-only *by construction*: this is the same graph the linker walks, not a
guess about directory names. On a mid-sized service it typically moves a third
to a half of the module list out of production scope.

`ships:` also decides the other direction. Name `./tools/...` there and its
dependencies are shipped, because the list says what this project ships rather
than encoding an opinion about what a directory called `tools` means.

### It is computed for one platform

The closure is the one the scan itself resolves, so it is `GOOS`- and
`GOARCH`-specific. A dependency linked only on a platform you release for but
do not scan on reads as build-only — cobra's `mousetrap` is the usual example,
imported only on Windows.

That is correct when you do not ship that platform, and wrong when you do. If
you release for Windows from a Linux runner, either scan on the platform you
ship or treat the Windows-only entries as a known gap; a dependency that only
appears in one build is still in that build.

### When it cannot be determined

Leave `ships:` unset and the scan says so, on a `ships` line in the evidence
block, instead of continuing to assert that everything reaches production. The
same line reports a `go list` that failed — a pattern matching no packages is an
error rather than an empty closure, because a typo that silently marked every
dependency build-only would take the dependency dimension with it.

Nothing is guessed when it is unset: findings keep the behaviour they had
before, and the rule above stays inert. The difference is that you can now see
that it is.

An offline scan runs `go list` with `GOPROXY=off`. If the module cache is
incomplete it fails and reports undetermined, which is the right outcome: a
closure computed from half a module cache would mark real dependencies
build-only, and that is the one mistake this must not make.

## What the secret scanner actually reads

Both the working tree and the repository's history, and it says which on the
evidence line:

```
  OK  gitleaks       3 findings in 806ms
  ..                 rules: working tree, git history
```

They are different questions, and gitleaks answers only the one it is asked.
Given a `.git` it walks commit diffs and **never opens the working tree**; given
none it reads the tree. Choosing between them on whether `.git` happens to
exist made coverage a property of the checkout rather than of the project — the
same commit scanned on a developer's machine saw history only, and scanned from
a hosted clone with no `.git` saw the tree only. The two disagreed about the
same code and neither said so.

The tree is the half that must always run: it is what the gate is about, the
files this commit would ship. In a repository that was precisely the half being
skipped, so a credential written and not yet committed was invisible to the
scan standing between it and the remote.

History runs on top of it, because a credential that was committed and later
deleted is still disclosed and only that pass can see it. A secret in a tracked
file appears in both and is reported once.

## Scanning behind a login

An unauthenticated DAST run against an authenticated API tests the login wall
and nothing behind it. It comes back with a couple of header findings and a
clean-looking score, which is worse than not running it: the coverage is
missing and the report does not say so.

Both engines need the same credential and neither would take one. Schemathesis
took raw `args` and ZAP took nothing at all, and there was nowhere safe to put
the value either way.

```yaml
dast:
  headers:
    Authorization: "Bearer ${DAST_TOKEN}"
    X-Tenant: acme
```

One block for both engines, because they are pointed at the same running API.
Each translates it into its own dialect: Schemathesis gets `-H`, and ZAP gets
its Replacer add-on configured — six numbered properties per header, which is
not something anybody should write by hand in a YAML file.

The scan says what it sent, by name and never by value:

```
  ..  dast auth      2 header(s) sent with every request: Authorization, X-Tenant
```

### `${VAR}` reads the environment

`.dragon.yaml` is committed. A credential written into it is a disclosed
credential whatever the reason, and this tool's own secret scanner will flag it
— correctly. So the file names the variable and CI carries the value.

`${VAR}` works anywhere a value does, not only in `dast`.

**An unset variable removes the setting; it never empties it.**
`Authorization: Bearer ` is a header that is present, wrong, and
indistinguishable from an authenticated scan until somebody reads the findings
and wonders why everything behind the login looks clean. So the header is not
sent at all, and the removal is reported:

```
  !!  config         1 setting(s) dropped for want of DAST_TOKEN: dast.headers.Authorization
```

**Only that setting.** The rest of the file still applies. Rejecting the whole
document was the first design, and it was wrong in a way that took a while to
show: a missing DAST credential threw away the engine list and the `ignore:`
list too, so the scan quietly widened and then blocked the gate on the false
positives the discarded ignore list existed to suppress. Losing one header is a
small, visible gap; losing the file is a large, invisible one.

An exported-but-empty variable counts as unset, because that is the usual shape
of a secret that did not make it into CI. Every missing variable is named at
once, rather than one deploy at a time.

For a genuinely optional value, say so:

```yaml
    X-Debug: "${DEBUG_HEADER:-off}"
    X-Optional: "${MAYBE:-}"
```

Write `$${` for a literal `${`.

**Whose environment answers matters.** `dragon scan` resolves against the
process environment, which is right on the command line: you wrote the config
and you own the secrets. A *server* reading a `.dragon.yaml` out of a
repository it did not write must not do that — resolving `${VAR}` against its
own environment would hand any repository it can clone a read over every secret
it holds, and DAST configuration is an egress primitive in the same file. The
hosted scanner therefore resolves only variables scoped to that project, and
reports anything else as unset.

The same caution applies to your own CI if untrusted contributors can edit
`.dragon.yaml`: a reference decides *which* variable is read and where it is
sent. Fork pull requests do not receive secrets by default, which is what makes
that safe — do not undo it.

Substitution happens on parsed **values**, so a reference inside a comment is
not a reference: a block carrying one can be commented out, which is the
ordinary way to park configuration. A `#` inside a quoted value stays part of
the value.

### Where the secret actually goes

ZAP's headers are written to a properties file beside the report and passed
with `-configfile`, not as `-config` pairs on the command line. Both work; only
one keeps a bearer token out of the process table, where anything else on the
runner can read it out of `ps`.

Schemathesis has no equivalent — `-H` is a command-line flag and that is the
only interface it offers — so on a shared machine its header is visible in the
process list for the duration of the run. Worth knowing before pointing it at
production credentials.

Neither value is ever written to a report, a scorecard or a SARIF file. Only
the header names are.

### `args` is still there

`engines.zap.args` and `engines.schemathesis.args` are appended after the
generated authentication, so an engine-specific flag can still be the last
word. Appended, not substituted: adding one unrelated flag must not silently
drop every header.

(`engines.zap.args` was previously read by nothing at all. It works now.)

## Auditing GitHub Actions

`zizmor` reads `.github/workflows` and every composite `action.yml`, and scores
them as the `ci` dimension: actions not pinned to a commit SHA, `${{ }}`
expansions an outsider controls, dangerous triggers, broad permissions. Run it
alone with `dragon scan ci`.

**It is off until zizmor is installed.** Without the binary, or in a repository
with no workflows, `ci` is reported as not covered rather than as clean. To make
that gap blocking, require the dimension in the baseline:

```yaml
dimensions:
  ci:
    required: true
```

**Installing it does not trip the gate.** See [a new engine is reported
before it is gated](#a-new-engine-is-reported-before-it-is-gated): the first
scan shows everything zizmor finds and gates none of it, and the next
`dragon scan --record` on the default branch is what starts enforcement.

**Some audits need GitHub.** Known-vulnerable actions and impostor commits are
looked up online, which zizmor does when `GH_TOKEN`, `GITHUB_TOKEN` or
`ZIZMOR_GITHUB_TOKEN` is set and the scan is not `offline`. The evidence section
says which set ran. If GitHub refuses, or a workflow does not parse, the
findings that could be had are kept and the scan is reported as degraded.

**Forgejo Actions are covered too.** `.forgejo/workflows` is audited as a
translated copy, because zizmor does not know the `forgejo` and `forge`
contexts or actions referenced by URL, and would underrate an injection it
could not recognise. Findings point at the original file and line. Three things
differ from GitHub:

- Token permissions are not assessed. Forgejo ignores `permissions:`, so
  `excessive-permissions` and `undocumented-permissions` are dropped: following
  them would change nothing. A clean `ci` score says nothing about token scope.
- Only offline audits run, since GitHub cannot answer for an action hosted
  elsewhere.
- An action referenced by URL keeps its host in the package name, as in
  `data.forgejo.org/actions/checkout`, so a rule trusting `actions/` does not
  extend to every host.

A composite `action.yml` is treated as Forgejo's when it uses one of those
contexts or a URL reference.

### Actions from other repositories

For `uses: owner/repo@ref`, zizmor checks that line and not what it runs. To
audit the actions and reusable workflows behind it as well, and the ones those
use:

```yaml
engines:
  zizmor:
    composite:
      enabled: true
      depth: 9
```

An action your workflow names is level 1, and one it uses is level 2. The limit
is 9, which is how deep GitHub lets composite actions nest. Actions inside your
own repository are always audited and do not count.

- **Only the files named are fetched, from github.com.** Public ones are read
  without a token. The token zizmor gets is used for the rest, such as your
  organization's private actions, so it has to be able to read them.
- **A finding points at the line in your repository that leads to the action,**
  and its message says which file and line has the problem. You cannot fix
  somebody else's action: update it, replace it, or
  [accept the finding](#accepting-a-finding-you-are-not-going-to-fix).
- **An action that uses another without pinning it** warns and does not block
  in `dragon-recommended`. A policy of your own that denies
  `zizmor/unpinned-uses` applies to these too, unless it also asks for
  `component.direct`.
- **The first scan shows what it finds without gating it.** See [a new engine
  is reported before it is gated](#a-new-engine-is-reported-before-it-is-gated).
  After that, an action you name by tag can bring new findings on any day,
  because its publisher can move the tag.
- **An action that cannot be read degrades the scan.** The `composite` line in
  the evidence section lists what was audited, and what was not followed.

Your `zizmor.yml` does not apply to other repositories' files. A
`# zizmor: ignore` comment in one does, because zizmor honours it there. Only
the YAML is read, not the scripts or images an action runs. At most 200 files
are followed. Actions used by Forgejo workflows are not followed.

An action is recorded as a package, so policies and acceptances can name one:

```yaml
accept:
  - package: example-org/example-action
    finding: zizmor/unpinned-uses
    reason: We publish this action ourselves.
    approved_by: the platform team
```

## Scanning container images

There are three ways, for three questions:

| Question | How |
| --- | --- |
| Is what we build on vulnerable? | `images.used: true`, then any `dragon scan` |
| Is what we released vulnerable? | `images.published`, then `dragon scan --published` |
| Is this one image vulnerable? | `dragon scan --image <name>` |

### Images the repository uses

```yaml
images:
  used: true
```

Every scan then reads the Dockerfiles, workflows and `action.yml` files, and
scans each image they name for vulnerable packages. A finding points at the line
that names the image. Off by default, because it downloads them.

**Images that ship are told apart from images that build.** An image ships when
a final stage is based on it, and a final stage is one no other stage uses, so a
Dockerfile publishing three targets has three. Everything else -- a compiler
stage, a CI container -- is marked build-only and scores half as much.

- Compose files are not read.
- `FROM $BASE` uses the default of an `ARG` above the first `FROM`. An image
  with no fixed name is listed as not scanned.
- `ignore:` and `.gitignore` apply to the files that name images.
- An image that cannot be downloaded degrades the scan. It does not pass as clean.
- At most 25 images are scanned, those that ship first.

Turning it on does not gate what was already in those images: see [a new engine
is reported before it is gated](#a-new-engine-is-reported-before-it-is-gated).
**A `container` minimum in the baseline does apply at once.** One set before
images were scanned measured very little, so lower or remove it first.

### Images the project publishes

```yaml
images:
  published:
    - ghcr.io/example/api:${IMAGE_TAG:-latest}
    - ghcr.io/example/worker:${IMAGE_TAG:-latest}
```

`dragon scan --published` scans them all as one scan with one verdict, and fails
if any cannot be read. An ordinary scan leaves them out: they were built from an
earlier commit, so their problems are not the current change's. Run it after a
release and on a schedule.

Names need their registry. A bare `api` is somebody else's image on Docker Hub,
so it is refused.

The project's baseline applies, and floors set for source code rarely suit an
image. Give images their own file: `dragon scan --published --baseline
.dragon-images-baseline.yaml`.

### Private registries

`docker login` works for all three. `TRIVY_USERNAME`, `TRIVY_PASSWORD` and
`TRIVY_REGISTRY_TOKEN` are used only with `--image`: Trivy offers them to
whichever registry the image is on, and a pull request can change the names in
these files.

### One image

```sh
dragon scan --image ghcr.io/example/api:1.4.0
```

The rest of this section applies to `--published` too.

The image is scanned and the directory is not. Trivy pulls it from the registry,
so no Docker daemon is needed, and engines that read source code are skipped.
If the image cannot be read, the scan exits `2` rather than passing.

The project's `asset`, `policies`, `licenses`, `accept` and baseline file still
apply. What describes the repository does not:

- `ignore:` and `.gitignore` name paths in the repository, so nothing in the
  image is excluded by them. To skip a directory inside the image, pass Trivy
  its own flag: `engines.trivy.args: ["--skip-dirs", "/opt/vendor"]`. That
  applies to directory scans too, so keep it in a separate file for `--config`.
- `ships:` is not consulted. Everything in an image has shipped.
- A dimension the baseline marks `required` is not required of an image when no
  engine can assess it from one, such as `code`.

**An image has its own snapshot.** `--record` saves one per image name, without
the tag, so `api:1.5.0` is compared with the last recorded `api`. The
repository's snapshot is neither used nor replaced.

## Tuning the supply-chain engine

The `supply_chain` dimension covers the dependencies your manifest names
directly. One its publisher has marked **deprecated** is a `high` finding,
because it will not be fixed.

A low [OpenSSF Scorecard](https://scorecard.dev) is not a finding. It rates how
a project is run, such as whether it has a fuzzer or branch protection, and
small finished libraries score low without being risky. The scan lists those
dependencies under the evidence, and nothing scores or gates them:

```
  OK  supplychain    0 findings in 640ms
  ..                 4 direct dependencies score low on OpenSSF Scorecard, which rates how a project is run: github.com/libp2p/go-reuseport 3.1, go4.org/netipx 3.6, github.com/ncruces/go-dns 3.6, 1 more
```

`--format json` has all of them, with the weakest checks, under `upstream` in
the `supplychain` entry of `engines`. Two thresholds decide which are listed:

```yaml
supply_chain:
  min_scorecard: 4.0   # list a dependency scoring below this
  quiet_below: 5.0     # and one below this with no recent commits or releases
```

Those are the defaults, and an unset or empty `supply_chain:` block means them.
Most of the ecosystem sits between four and seven, so raising them makes a long
list.

A policy of your own can still use `analysis.scorecard_score`, on a dependency
that has another finding such as a vulnerability.

For a decision about one specific dependency rather than about the whole
ecosystem, use `accept:` above.

## `rules:` replaces, it does not extend

Naming a ruleset for an engine replaces its default. That is deliberate -- a
project that says which rules it wants should get those rules -- but it has a
consequence worth stating outright: setting `engines.opengrep.rules` switches
DragonGuard's own pack **off**.

`builtin` is how you keep it:

```yaml
engines:
  opengrep:
    rules:
      - builtin           # DragonGuard's pack, embedded in the binary
      - p/security-audit  # and a registry pack alongside it
```

It needs a name because it has no path: the pack is extracted to a temporary
directory at scan time, so there is nothing stable to write in a config file.

The order is preserved, because OpenGrep applies configs in order.

**A scan says which sources it used**, in the evidence table, so this is never
a guess:

```
  OK  opengrep       6 findings in 3074ms
  ..                 rules: built-in pack, p/security-audit
```

With nothing configured it reads `built-in pack (engines.opengrep.rules not
set)` -- which is the answer to "why does running the engine by hand disagree
with the scan".

## What the regression gate compares against

The **default branch**, always -- not the branch being scanned.

The question a gate is asked on a pull request is *does merging this make main
worse*, and only main's baseline can answer it. A branch measured against its
own last scan answers a different question -- *is this worse than it was an
hour ago* -- which a branch that is already below main passes trivially. A
five-point drop against main reads as `+0` against itself, and
`maximum_regression: 3` never fires.

So `dragon scan` on a feature branch loads the snapshot recorded for the
default branch. `dragon scan --record` still writes a snapshot named after the
branch it ran on, and says so when that is not the default branch, because
recording on a feature branch looks like it has set the bar and does not.

When no snapshot exists for the default branch, every configured regression
rule is reported as `--  not evaluated: no baseline recorded` rather than as a
passing check. It does not block -- a first scan cannot regress -- but a
constraint that has never once run must not read as a green tick.

## A new engine is reported before it is gated

An engine absent from `engines` still runs, so installing one -- or upgrading
to a release that adds one -- starts assessing a dimension nobody has looked at
before. What it finds the first time was already there. It is not what the
change under review did, and gating on it would turn better coverage into a
blocked merge on every project at once.

So a dimension the recorded snapshot never assessed is **reported, not gated**,
until a snapshot that includes it is recorded:

```
  --  newly assessed ci              recorded snapshot      6 finding(s) reported, not yet gated
  OK  overall score                  >= 95                  100, not counting newly assessed ci
  OK  policy denials                 0                      0, 1 more in newly assessed ci
```

Its findings are on the page, risk-scored and marked new, and the dimension has
a score. They are left out of the overall floor (`minimum_score`), the overall
regression, the `critical`/`high`/`medium` limits and policy denials. The next
`dragon scan --record` on the default branch includes the dimension, and from
then on it is gated like any other.

Two things apply from the first scan regardless:

- **Mandatory conditions.** They hold at any score and are not grandfathered:
  a live credential is no less live because the engine that found it is new.
- **A rule for the dimension by name**, such as `dimensions.ci.minimum`.
  Somebody wrote it for exactly this case.

With nothing recorded at all there is nothing to be new against, and every
dimension is gated from the start.

## The baseline is a separate file

`.dragon.yaml` describes what is being scanned. `.dragon-baseline.yaml`
describes what is acceptable, and it is the file that decides whether a build
passes. `dragon init` writes both. See `dragon baseline --help`, and
`dragon scan --record` to capture where a project currently sits before
setting a floor.

A floor guessed in advance is a floor somebody disables in a week. Run a few
scans first, then set one just below where you actually are, and raise it.

## A setting that does nothing now says so

YAML ignores a key it does not recognise, in silence. For a configuration file
that is the worst of the available behaviours, and it has two causes that look
identical from the outside:

- a typo — `licenses.alow`, `acccept`
- a block copied from the documentation of a **newer release** than the
  `dragon` binary actually running

In both cases the setting is plainly there in the file, the scan behaves
exactly as though it were absent, and nothing says which. That is an afternoon
spent on a block that was discarded at load.

So an unrecognised key is now reported, on a highlighted `config` line:

```
  !!  config         2 setting(s) this build does not understand were ignored: alow, teleport
```

**Reported, never refused.** Both causes want the same answer. Refusing would
mean a config written for a newer DragonGuard cannot run on an older one at
all, which turns a warning into an outage — and the version skew is exactly
when you most want the scan to still run.

If a setting you have written is listed there and is not a typo, check
`dragon version` against the release the setting was added in.

## Validation, and why it is strict

`asset.environment` and `asset.criticality` are checked against their allowed
values and a typo is rejected outright rather than ignored. A misspelled
`prodution` that quietly reads as "not production" would downgrade every
finding in the repository — which is exactly the failure this tool exists to
prevent.
