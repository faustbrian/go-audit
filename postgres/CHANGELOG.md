# Changelog

## [Unreleased]

### Changed

- `RequireSCIMConnectionDeletionRetainedAudit` and
  `SealSCIMConnectionDeletionAcknowledgement` accept the organization
  deletion service actor's SCIM connection deletion admission as retained
  original audit, beside the administrator's: its record operation, a
  service actor with no user, its operation as audit action and a service
  audit actor.

### Added

- `UserAnonymizeAuditContributor`, the audit user anonymization consumer
  (migration 000017). It erases the free text migration 000016 keeps about
  the user, stays pending and held while any of those records is held, and
  commits one signed acknowledgement: Applied when it erased text or found
  retained records, NotApplicable when there was neither.
  `ReadUserAnonymizeAuditCompletion` is the kernel owner application's
  completion source. Records written before 000016 that hold the reason
  inside the digest-bound record are counted (`RetainedRecords`, kept in the
  checkpoint and returned by `Status`) and leave only through policy
  retention deletion. The identity kernel's command and request-key
  fingerprints are keyed HMACs retained as replay evidence, outside this
  consumer. The composition supplies the user's credential IDs.
  `UserAnonymizeAuditPrivilegeSQL` grants the eraser role the progress table
  and `audit.count_retained_admin_reasons`, a definer function that counts
  those records, so the role never reads `audit.records`.
- Migration 000016 adds `audit.record_free_text`, the erasable side store for
  free text that identity writers keep out of digest-bound records. A record
  holds `free-text:v1` for the attribute instead. `IdentityContributor` now
  implements the kernel `AuditFreeTextContributor` and writes each staged
  free text with its fresh record; an exact replay keeps the original text.
  `EraseSubjectFreeText` erases a subject's texts in batches, skipping
  records under an active legal hold, and pruning a record removes its text.
  `FreeTextPrivilegeSQL` grants the Writer the append and a separate eraser
  role the erasure.
- `IdentityContributor.ApplyOrganizationDeletionAcknowledgement` is the
  audit consumer of an organization deletion. Inside the organization
  owner's closure Work, run by its reconciler service account, it recomputes
  the admission command's audit binding digest from the kept admission
  binding and requires the retained record (slot zero, policy one). It then
  seals audit's signed acknowledgement and keeps it in the new immutable
  `audit.organization_deletion_acknowledgements` table (migration 000015).
  A retry of the same cascade generation returns the kept acknowledgement.
  `OrganizationDeletionAcknowledgementPrivilegeSQL` returns the receipt
  table grant for the role the closure Work runs as.

### Fixed

- Retention now follows the retention policy, both online
  (`PlanRetention`, `ApplyRetention`) and offline (`PlanDeletion`,
  `DeleteRecords`). A record is planned only if it was recorded before both
  the requested cutoff and its class's retention boundary on database
  time. A missing class or `standard` uses the standard duration and
  `protected` the protected one. Any other class is never eligible. A
  cutoff later than database time, or an uninitialized policy, is refused.
  Application and deletion recheck every candidate against the policy, so a
  stale or forged plan cannot remove a record still in its retention
  period.

### Changed

- Retention planning and application now require an initialized retention
  policy and refuse with `ErrRetentionPolicyNotInitialized` without one.
- `RetentionPolicyRevisionPrivilegeSQL` now grants the Retention role reads
  of the active policy. Re-apply it before upgrading a process that plans or
  applies retention; without it planning fails on the policy read.
- Check identity recovery plan order against the previous plan's event index
  instead of indexing back into the slice, for the Golib lint floor. Plan
  validation is unchanged.

### Added

- `RetentionAdmin.ApplyRetentionReport` applies a retention plan like
  `ApplyRetention` and reports candidates skipped by the retention policy
  separately as `NotEligible`.
- Add offline retention deletion for one exact tenant. Migration 14 stores
  plans and their candidates, single-use distinct-principal confirmations and
  append-only batch receipts. `DeleteRecords` reads candidates only from
  storage and refuses a batch after the policy version or legal-hold
  checkpoint moves. The retention role appends only its two deletion audit
  actions, through a dedicated function.

- Add audit legal holds. Migration 13 adds immutable hold revisions scoped to
  listed records or a recording window, and retention planning and pruning
  skip records under an active, unexpired hold. `LegalHoldContributor` extends
  the policy-update owner with create, update and release. Planning now needs
  migration 13; apply `LegalHoldPrivilegeSQL` for the retention role and the
  hold updater.

- Stage encrypted, bounded audit export results with their protected Identity
  command. Migration 12 adds exact linked custody with inherited expiry and
  optional role grants; it does not change ordinary audit records or grants.

- Keep a resumable snapshot for a nonempty export page, even when it is the
  last page. A consumer can stop at its byte limit and resume after the last
  record it consumed without changing ordinary Search or List pagination.

- Commit sealed investigation intent and its original protected search/list
  audit atomically. Migration 11 adds only a new custody table and explicit
  optional commit/read/prune grants; exact retries preserve the 24-hour expiry.

- Add exact multi-value filters to commit-visible search, with a
  continuation bound to the normalized filters and original snapshot.

- Offer commit-visible pagination with `QueryCommitted`. Migration 10 stamps
  new records without rewriting history and adds optional snapshot grants.

- Offer an exact native authority guard for online retention policy updates.
  The original caller is checked before policy writes and again at commit.

- Append versioned audit-retention policy revisions through the existing
  Identity transaction. A future revision becomes effective only when the
  primary clock reaches its boundary. Migration 9 preserves the bootstrap
  policy and adds optional grants for a separate online updater.

- Initialize the durable audit retention policy once through an explicitly
  privileged startup store. The policy and its protected bootstrap event
  commit together; later startups load the existing policy without replacing
  it with configuration defaults.

- Seal the native SCIM connection deletion audit acknowledgement only after
  verifying the original protected audit identity in borrowed Work. The
  SCIM owner persists the returned signed checkpoint atomically.

- Permit the exact provider-bound SSO settlement command to verify its
  retained audit acknowledgement inside the original transaction.

- Add an optional native SSO provider-deletion audit checkpoint, signed with
  independently retained audit evidence keys. Exact original command/index
  evidence survives payload pruning; immutable receipt migration 7 requires
  explicit composition-only INSERT/SELECT grants before adoption.

- Append optional native SCIM Bulk reconciliation events without adding
  bindings to the original command audit plan.

- Append native SCIM Bulk cutoff events under each skipped child's own
  command binding in the existing protected identity transaction.
- Add an identity transaction contributor for immutable command/index audit
  bindings and retained participant recovery evidence. Audit effects stage only
  through the owning coordinator; no independent transaction or commit is added.
- Add forward migrations 5 and 6 and writer-only function execution grants.
  Apply both migrations before regenerating deployment grants. Existing audit
  records, migrations 1–4 and root-v1 record compatibility remain unchanged.

### Documentation

- Clarify root-v1 adapter compatibility, caller resource ownership, staging and
  rollback exceptions, streaming connection lifetime, privilege generation and
  archive-before-delete responsibilities in source contracts.

## [1.0.1] - 2026-10-02

### Changed

- Require Go 1.27.0, up from Go 1.26.6 in the previous release. Upgrade
  application toolchains before adopting this version.
- Refresh PostgreSQL integration-test helpers and their SSH test dependencies
  without changing the adapter API, SQL, or migrations.

- Update runtime pgx to v5.11.0. Custom implementations of `pgx.Rows`
  must add `TypeMap`; review upstream connection-string and date/time
  changes before upgrading caller-created pools.

- Resolve the released `go-audit` v1.0.0 and `go-postgres` v1.0.1
  dependencies through their public proxy and SumDB identities.
- Adopt schema-v2 cohesion metadata and the checksum-verified shared cohesion
  gate without changing the PostgreSQL adapter API or runtime behavior.

### Documentation

- Document the canonical module path, exact Go support claim, executable quick
  start, package selection, ownership, lifecycle, error, security, operations,
  and ecosystem-navigation contracts in the module entry point.
- Link the adapter to the immutable v1.4.0 Golib ecosystem guidance.
- Add a module documentation index for direct navigation.
- Use human-oriented section names and package-owned documentation links.

## [1.0.0] - 2026-08-26

### Documentation

- Link the package README to package-owned documentation.

### Changed

- Publish the module from its standalone `github.com/faustbrian/go-audit/postgres` identity while preserving its documented API and behavior.
- Refresh local `v0.0.0` owned-module checksums after dependency manifests and
  release notes were normalized; runtime behavior and public APIs are
  unchanged.

### Added

- Append-only PostgreSQL schema, least-privilege roles, deterministic indexes,
  idempotent atomic append, bounded cursor queries and streaming export.
- Caller-owned transaction staging and separately privileged legal-hold-aware
  two-phase retention.
- Digest-pinned PostgreSQL 14 through 18 compatibility, transactional migration
  interruption, backup/restore, connection-loss recovery, fault-classification,
  and leak exercises.
- Security-definer idempotent append without ordinary-writer table read,
  update, or delete authority.
- Forward-only hardening migration with canonical digest enforcement,
  acceptance-order snapshot pagination, deterministic retention ordering, and
  revocation of historical fixed-role privileges before deployment-owned role
  grants generated by `PrivilegeSQL`.
- Batch-atomic transaction staging, immutable record-ID digest tombstones after
  retention, and exact canonical/schema validation at the security-definer
  append boundary, including the canonical UTC year range.
- Migration-safe identity capture for protocol-compatible writers already in
  flight while the durability migration commits.
- Atomic full-table legacy validation before the durability migration accepts
  and backfills existing history.
- Preserve the published migration 1 and 2 checksums while migration 3 commits
  fixed-role neutralization, including stored-password removal, before
  migration 4 validates legacy history and installs the durable acceptance
  boundary.
- Add a fresh-install preflight that atomically reserves fixed `NOLOGIN` roles,
  rejecting existing and concurrent name collisions before migration 1 can
  grant temporary access.
- Pin the retention trigger's trusted search path so a retention writer cannot
  shadow its ordering and locking dependencies.
- Bind fixed-role neutralization directly to the PostgreSQL catalog so a
  hostile migration search path cannot hide reserved-role memberships.
- Enforce unique per-record retention acceptance order and reject ambiguous
  historical orders atomically during durability migration.
- Reject non-UTF-8 databases before canonical validation or persistence can
  accept only an encoding-dependent subset of records.
- Enforce the core closed authentication-method vocabulary during legacy
  validation and every new append so credential-shaped custom values cannot
  cross the persistence boundary.
- Bound durability-migration lock acquisition at 30 seconds so active writers
  cause a visible deployment failure instead of an unbounded wait.
- Atomic digest-bound evidence for each digest-pinned PostgreSQL 14 through 18
  matrix result.

[Unreleased]: https://github.com/faustbrian/go-audit/compare/postgres%2Fv1.0.1...HEAD
[1.0.1]: https://github.com/faustbrian/go-audit/releases/tag/postgres%2Fv1.0.1
[1.0.0]: https://github.com/faustbrian/go-audit/releases/tag/postgres%2Fv1.0.0
