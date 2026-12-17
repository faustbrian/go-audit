# Changelog

All notable changes to this module will be documented here. The format follows
Keep a Changelog, and releases follow Semantic Versioning.

## Unreleased

### Changed

- Run CI with this repository's own `scripts/check.sh` and standard tools
  pinned in `tools/go.mod`: `go vet`, race-enabled tests, glippy, govulncheck,
  gosec, gitleaks and apidiff. The repository no longer depends on
  go-library-tools; `.golib.yaml`, `modules.json`, `packages.json`, the
  Makefile, the cspell setup and the `.verification` evidence are removed.

## 2.1.0 - 2026-10-22

### Changed

- Publish the current source and documentation with a fresh immutable tag.
- Build with Go 1.27.3 to address GO-2026-6809 in `crypto/x509`.
  Consumers should use Go 1.27.3 or newer.
- Publish independently versioned modules from the same source snapshot:
  - `postgres/v1.1.0`.

## [Unreleased]

### Changed

- List every integrity algorithm and append outcome explicitly in their
  switches for the Golib lint floor. Integrity and sink results are
  unchanged.

### Documentation

- Clarify default versus injected record identities, canonical parsing and
  redaction state, delivery acknowledgement exceptions, synchronous ownership,
  and independently trusted integrity/archive boundaries in source contracts.

## [2.0.2] - 2026-10-07

### Changed

- Refresh shared CI and pinned tooling to support root-only release
  rehearsals while retaining the root v2 API and runtime dependencies.
  The independent PostgreSQL adapter remains on v1.0.1.

## [2.0.1] - 2026-10-02

### Changed

- Refresh test dependencies and shared CI without changing root v2 APIs or
  runtime behavior.

## [2.0.0] - 2026-09-30

The root module uses `/v2` imports and bounded integrity operations. The
independent PostgreSQL adapter remains on root v1 and cannot accept v2 records.
See `COMPATIBILITY.md` for migration; do not bridge major module paths with
local `replace` directives.

### Added

- Add `MaxIntegrityRecords` as the common public ceiling for chain verification
  and Merkle-root construction.

### Security

- Reject oversized integrity batches before allocation or caller key lookup,
  and reject checkpoint sequence overflow before range verification.
- Reject oversized record text and map inputs before scanning or allocating
  normalization and encoding buffers, including permissive field budgets.
- Document conditional resource, privacy, callback, and database risks with
  explicit owners, mitigations, and review conditions.
- Record ownership, mitigation, and review conditions for synchronous key,
  observation, and export-consumer callbacks.

### Changed

- Require Go 1.27.0 for both modules and repository verification.

- Adopt the checksum-verified `go-library-tools` v1.4.0 CLI and immutable
  reusable workflow so both modules resolve public module identities before
  using the standalone bootstrap fallback.
- Adopt schema-v2 cohesion metadata and a local cohesion gate for both public
  modules, backed by the checksum-verified `go-library-tools` v1.3.0 release.
- Replace copied repository tooling with the pinned `go-library-tools` v1.3.0
  contract while retaining module-owned API and mutation evidence.
- Keep package-owned documentation and clean-consumer checks as typed
  verification operations; shared documentation tooling now owns its runtime.

### Documentation

- Document stable-v1 and Go support, canonical root and PostgreSQL installation,
  caller-owned lifecycle boundaries, unambiguous tag forms, compiler-checked
  examples, complete navigation, and live support and security routes.
- Correct the security policy to identify the independently published root and
  PostgreSQL v1 support lines.
- Link both modules to the immutable v1.4.0 Golib ecosystem guidance.
- Remove completed implementation plans from the release tree and retain
  package-owned documentation as the maintained reference.

## [1.0.0] - 2026-08-26

### Changed

- Upgrade PostgreSQL adapter archive and cryptography dependencies to current
  security-fixed releases.

- Keep root fuzzing scoped to the root module; the standalone CI matrix owns
  the PostgreSQL adapter's independent fuzz gate.
- Verify clean consumers against versioned standalone modules without local
  replacements or sibling checkouts.
- Align the PostgreSQL adapter with the current standalone root archive
  checksum used by repository-local and CI verification.
- Make CodeQL resolve nested modules through that same current root archive.

- Exclude intentional nested modules from root local-proxy archives so local,
  bootstrap, CI, and public module checksums describe the same source
  boundary.

- Track the pinned documentation-tool lockfile so clean CI checkouts install
  the exact validated cspell dependency.

- Reconcile standalone dependency checksums against deterministic current
  module archives so CI, local verification, and release consumers resolve
  identical content.

- Harden standalone documentation validation with deterministic spelling and
  link checks, package-specific documentation gates, and repository-local
  contributor guidance.

### Changed

- Publish the module from its standalone `github.com/faustbrian/go-audit` identity while preserving its documented API and behavior.

### Added

- Immutable-by-contract bounded audit record construction and canonical JSON.
- Explicit actor, subject, context, outcome, change, privacy, delivery,
  integrity, query, export, retention, and observation contracts.
- Bounded concurrency-safe in-memory test adapter.
- Separately releasable PostgreSQL append-only adapter with least-privilege
  roles, stable pagination, transaction staging, and legal-hold-aware retention.
- SHA-256 and HMAC-SHA-256 chain verification, checkpoints, and Merkle anchors
  using standard-library primitives and external key-provider contracts.
- Explicit finite record, batch, and persisted-byte limits for durable buffers,
  plus golden integrity, leak, stress, benchmark, and PostgreSQL version-matrix
  release evidence.
- Canonical UTC microsecond timestamps and mandatory stable IDs for system
  actors, preserving ordering across durable adapters.

### Security

- Reject secret-bearing namespaces and unrestricted request or response bodies.
- Redact before persistence and expose identifier-free observation events.
- Keep arbitrary redactor failures opaque and give PostgreSQL writers only the
  append-function privilege rather than direct table read access.
- Reject redactor field injection and post-validation aliasing, sanitize every
  dependency boundary including builder clocks and ID generators, and require
  explicit bounded recovery for fail-open and durable-buffer policies.
- Verify canonical bytes, persisted digests, historical HMAC key IDs, stable
  acceptance snapshots, deterministic retention plans, and cross-adapter field
  ceilings before use.
- Reject arbitrary and credential-shaped authentication-method values; the
  field accepts only the closed `AuthenticationMethod*` vocabulary.
- Reject NUL in every durable text field and map entry so every accepted core
  record remains representable by the PostgreSQL adapter.
- Reject separator-obfuscated credential and API-key field names at every
  validated persistence boundary.

### Fixed

- Preserve cursor round trips for newline-bearing durable record IDs and reject
  timestamps whose UTC canonicalization leaves the supported year range.

[Unreleased]: https://github.com/faustbrian/go-audit/compare/v2.0.2...HEAD
[2.0.2]: https://github.com/faustbrian/go-audit/releases/tag/v2.0.2
[2.0.1]: https://github.com/faustbrian/go-audit/releases/tag/v2.0.1
[2.0.0]: https://github.com/faustbrian/go-audit/releases/tag/v2.0.0
[1.0.0]: https://github.com/faustbrian/go-audit/releases/tag/v1.0.0
