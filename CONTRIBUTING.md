# Contributing

## Before Editing

1. Read [`AGENTS.md`](AGENTS.md) and the affected module's docs.
2. Run the standalone Go baseline below for the affected module.
3. Preserve unrelated work and generated/corpus provenance.

## Changes

Keep commits focused and conventional. Update every affected changelog with
the behavior and migration impact. Public API changes require compatibility
evidence and documentation. Specification behavior requires a decision record,
fixture coverage, and interoperability evidence.

New direct dependencies and dependency updates must follow the
[dependency governance policy](AGENTS.md#dependencies-and-supply-chain). Package-local
update bots are forbidden; the root policy owns every module and action update.

Specification-backed changes must follow the
[specification governance contract](AGENTS.md#design), update
the affected stable decision entries, and complete the Specification Decisions
section of the pull request template. An unresolved interpretation or stale
source pin is release-blocking; peer behavior cannot silently select policy.

Mutation testing is optional and local, not a required PR status.

Do not add machine-specific paths, bypass flags, broad mutation exclusions, or
aggregate quality metrics that hide a failing package.

## Verification

Use the declared Go 1.27.2 producer; both module minima remain Go 1.27.0.
Test each affected module independently of the workspace and sibling checkouts:

```bash
GOWORK=off go test ./...
(cd postgres && GOWORK=off go test ./...)
```

These ordinary tests run deterministic fuzz seeds and saved corpus regressions,
not active exploration. Neither module needs a shared service, but the
PostgreSQL module's tests use the `integration` tag. Its tagged tests start
digest-pinned PostgreSQL fixtures through `postgrestest` and require Docker,
including for `scripts/check.sh`, which sets that tag for every module. The
untagged adapter command above does not run that live boundary. Root v2 and the
independently released PostgreSQL v1 adapter remain separate type and
compatibility contracts.

`scripts/check.sh` runs the same checks as CI: `go vet`, `go test -race`, the
glippy lint configured in `.glippy.toml`, govulncheck and gosec. Tool versions
are pinned in `tools/go.mod`, so the Go toolchain is the only prerequisite.
Run one step with `scripts/check.sh test` (or `vet`, `lint`, `vuln`, `gosec`).
`API_BASE=<commit> scripts/check.sh api` fails on incompatible API changes
since that commit; CI runs it against the pull request's base.

CI also runs the memory adapter's 100-count duplicate stress and 25-count
high-cardinality soak, `scripts/check-clean-consumer.sh` for the published
clean consumers, `scripts/check-docs.sh` for the required-doc/link and
false-compliance claim refusal guard plus package documentation, and a
10000-iteration fuzz smoke for each fuzz target. `make docs-local` runs the
offline documentation guard alone. Short active exploration selects one
target:

```bash
GOMAXPROCS=2 GOWORK=off go test -run '^$' -fuzz '^FuzzCanonicalRecord$' -fuzztime=2s -parallel=1 -timeout=2m .
```

glippy accepts the existing findings recorded in each module's `.glippy-baseline.json`; new
findings fail. Fix a finding, or suppress it inline with
`//glippy:ignore <rule> <reason>`. Regenerate the baseline after fixing
findings with:

```bash
GOWORK=off go tool -modfile=tools/go.mod glippy lint --config=.glippy.toml --generate-baseline=.glippy-baseline.json ./...
```

Secret scanning runs gitleaks with `.gitleaks.toml`. Reviewed false positives
go in `.gitleaksignore` as exact finding fingerprints.

Persistence, delivery, retention and integrity changes still need their
affected fault and real-database tests; API changes need compatibility and
direct consumers. Report skipped, unavailable and failed boundaries; local
checks are not hosted-CI or release proof.

## Adding A Module

Follow [repository structure policy](AGENTS.md#repository-structure). New modules
require an explicit purpose, ownership boundary, dependency review, full
quality gates, documentation, changelog, license, security policy and
compatibility plan.
