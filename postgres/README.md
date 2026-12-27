# audit/postgres

[Documentation map](../docs/index.md) · [Repository README](../README.md)
[Next: Documentation map](../docs/index.md)

`audit/postgres` is the separately releasable PostgreSQL persistence adapter
for the core [`audit`](https://pkg.go.dev/github.com/faustbrian/go-audit)
contracts. It owns append-only storage, bounded queries and exports,
caller-owned transaction staging, and legal-hold-aware retention. It does not
own PostgreSQL pools, commit caller transactions, manage deployment role
lifecycles, replace the core record and delivery policy, or establish
regulatory compliance.

## Status and compatibility

The module is stable and released independently with `postgres/v*` repository
tags. Its canonical module path is
`github.com/faustbrian/go-audit/postgres`.

The minimum supported Go version is **Go 1.27.0**, matching this module's
`go.mod` and the repository support policy. Repository verification declares
Go 1.27.2 as its producer; the minimum is unchanged. The adapter supports
PostgreSQL 14 through 18. See
[compatibility and assurance](../docs/assurance.md) for the exact evidence and
deployment-owned boundaries.

Add the latest compatible release to an application:

```sh
go get github.com/faustbrian/go-audit/postgres@v1.0.1
```

Applications import the package using its conventional identifier:

```go
import auditpostgres "github.com/faustbrian/go-audit/postgres"
```

## Identity transaction contributor (unreleased)

`NewIdentityContributor` supplies the identity coordinator's audit and recovery
phases using the existing root-v1 record contract. It owns no pool or transaction
and cannot commit a protected command. Apply all embedded migrations, including
5 and 6, before applying `PrivilegeSQL` with deployment-owned role names. Only
the writer receives execution on the two identity routines; direct binding-table
reads or mutations are not granted.

The immutable tenant/command/index binding preserves the original event ID,
canonical digest and retention-policy version across retries and payload
pruning. Conflicts fail closed; failed prefixes require coordinator rollback
or reconciliation. Recovery is participant evidence, never a command receipt.
Its positive-evidence profile is single-audit: extra or conflicting bindings
remain unknown; multi-slot recovery can prove unanimous absence, not fabricate
completion. These additions are not included in the published postgres/v1.0.1.

### SSO provider deletion audit acknowledgement

Apply migration 7 before enabling the optional native SSO audit-ack command.
It adds only a new immutable receipt table and guard; existing records, roles
and independently deployed audit users are unchanged. No backfill is required.
Grant only `INSERT, SELECT ON audit.sso_provider_deletion_acknowledgements` to
the protected composition's deployment-owned role in addition to its existing
`identity_record_status` execution grant. `PrivilegeSQL` deliberately does not
add these rights to generic writers, readers or retention roles.

`ApplySSOProviderDeletionAcknowledgement` borrows the exact native SSO Work.
Its pinned SSO participant must first lock and validate the original provider
cascade, owning organization, frozen audit contract and signed trigger, and
derive `OriginalBinding` from the protected original `command_effects` row.
Never populate that evidence from request data or the current retry actor.
The contributor independently derives the original feature-audit digest and
requires an exact positive retained slot-zero, retention-policy-one binding,
even after the record payload has been pruned. The first receipt, original
command ID and digest are immutable; a competing checkpoint conflicts.

The current audit-only signing key and version are separate Apply arguments;
retain old audit keys in the verification map supplied to observation and
recovery. Do not reuse another consumer's key. The verified InWork read and
coordinator recovery expose only signed evidence, not audit payloads, and
cannot authorize or terminalize a provider. The SSO owner must compare the
retained trigger, contract, original command and digest before applying it.
The same Work read accepts the registered provider-bound SSO settlement
command for that exact cascade and generation. It does not extend receipt
writes or recovery to the settlement operation.
After known commit or replay, `Store.ObserveSSOProviderDeletionAcknowledgement`
performs the same verified read through the existing caller-owned pool. Enforce
current provider authorization before calling it or disclosing its result.

## Sealed investigation custody (unreleased)

Apply migration 11 before enabling `CommitInvestigationIntent`, then apply
`InvestigationIntentPrivilegeSQL` for the deployment's dedicated audit writer,
reader and retention roles. This new-table-only migration does not rewrite,
alter or backfill existing audit history; default grants remain unchanged.
Code rollback leaves the table in place. The Down migration refuses to delete
retained custody; schema recovery is roll-forward-only.

The caller encrypts and authenticates a bounded query descriptor; this adapter
accepts only opaque ciphertext. Its original successful protected search/list
audit and the descriptor commit together, with an exact human actor, tenant,
investigation, query digest and audit-record identity. The selected profile
uses the original audit record's ID as its investigation ID, so the existing
immutable audit identity also prevents handle reuse after descriptor pruning.
Existing audit-only
records cannot acquire custody later. Identical retries preserve the first
database-clock 24-hour expiry. `ReadInvestigationIntent` requires the exact
original scope and a live matching audit record; mismatches and expiry are
uniformly not found. Authorization and decryption remain the caller's duty.
`PruneExpiredInvestigationIntents` is a retention-only, indexed skip-locked
batch of 1..128 expired descriptors, not a scheduler or an audit-record prune.


### Organization deletion audit acknowledgement

Apply migration 15 before composing the organization deletion audit
consumer. It adds only a new immutable receipt table and guard; existing
records and roles are unchanged and no backfill is required. The consumer
runs inside the organization owner's closure Work, so the role that Work
connects as needs `INSERT, SELECT ON audit.organization_deletion_acknowledgements`
beside its `identity_record_status` execution grant from `PrivilegeSQL`.
`OrganizationDeletionAcknowledgementPrivilegeSQL(role)` returns exactly that
grant; `PrivilegeSQL` deliberately leaves it out of generic writers, readers
and retention roles. Without it every organization deletion stays open.

### Sealed export results (unreleased)

Apply migration 12 and provision `AuditExportArtifactPrivilegeSQL` for the
selected Identity command writer, dedicated artifact reader, and retention
role. Existing default grants and audit history are unchanged. Keep the
schema in place on code rollback; Down refuses to drop artifact custody.

Stage one caller-encrypted manifest and at most 128 ordered encrypted chunks
inside the original `identity.audit.export` Work. Call
`CheckAuditExportArtifact` after the required protected export audit is staged
and before committing. Staging alone is not acknowledgement. The original
investigator, query, command and distinct export audit are bound to all reads.
Only a complete artifact with matching protected evidence can be read, and
expiry is inherited from the original investigation without extension on
retry. Authenticate and reauthorize the investigator before disclosure;
this adapter does not grant authorization or encrypt content. The explicit
retention operation removes expired artifacts in bounded batches without
pruning audit history or starting a background job.

## Five-minute quick start

The example assumes the embedded migrations and deployment-specific grants
described in [PostgreSQL operations](../docs/postgresql.md) have already been
applied and `DATABASE_URL` contains writer credentials.

```go
package main

import (
	"context"
	"errors"
	"os"
	"time"

	"github.com/faustbrian/go-audit"
	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	if err := run(context.Background()); err != nil {
		// Report through an application-owned, credential-safe diagnostic path.
		os.Exit(1)
	}
}

func run(ctx context.Context) error {
	dsn, ok := os.LookupEnv("DATABASE_URL")
	if !ok {
		return errors.New("DATABASE_URL is required")
	}

	pool, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer pool.Close()

	sink, err := auditpostgres.New(pool, auditpostgres.Config{})
	if err != nil {
		return err
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{})
	if err != nil {
		return err
	}
	recorder, err := audit.NewRecorder(audit.RecorderConfig{
		Sink: sink, Redactor: redactor, Mode: audit.DeliveryFailClosed,
	})
	if err != nil {
		return err
	}

	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		return err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: time.Now(),
		Action:     "invoice.approved",
		Outcome:    audit.OutcomeSucceeded,
		Actor:      audit.ActorInput{Kind: audit.ActorService, ID: "billing"},
		Subject:    audit.SubjectInput{Type: "invoice", ID: "invoice-42"},
		Changes:    audit.ChangeSetInput{NoChange: true},
	})
	if err != nil {
		return err
	}

	_, err = recorder.Submit(ctx, record)
	return err
}
```

Empty `Config` selects the bounded core defaults. Construction validates the
pool and all non-zero overrides before use. The recorder applies explicit
caller-owned redaction before the adapter receives a record; empty redaction
allowlists remove all extensible attributes and change values.

## Package map and selection

This module contains one public `postgres` package:

- `Store` implements durable append, bounded stable query, and streaming
  export over a caller-owned `pgxpool.Pool`.
- `TxWriter` stages an atomic bounded batch in a caller-owned `pgx.Tx`.
  Only the caller commits; stage failures may require or attempt outer rollback.
- `RetentionAdmin` provides separately privileged legal-hold and
  archive-before-delete operations.
- `Migrations`, `FreshInstallPreflightSQL`, and `PrivilegeSQL` expose the
  deployment inputs without performing hidden I/O or role discovery.

Use this module when audit records require durable PostgreSQL persistence and
the deployment can own migrations, credentials, backup, recovery, and role
separation. Use the core `audit` module without this adapter for storage-neutral
contracts, or its `memory` package for bounded process-local tests. Do not use
this adapter as a general event store, log database, migration runner, pool
manager, authorization layer, or partition-management framework.

## Construction, ownership, and lifecycle

`New`, `NewTx`, and `NewRetentionAdmin` validate configuration and retain no
caller-mutable collection aliases. They start no goroutines. Pools and
transactions remain caller-owned, so the adapter has no `Close` or `Shutdown`
method: callers close pools and finish transactions after all adapter calls
return. Values may be used concurrently where their caller-owned pgx resource
permits it; a `TxWriter` remains bound to the ownership and concurrency rules
of its single transaction.

Application-facing database work takes `context.Context` first and observes
caller cancellation and deadlines. Rollback cleanup is the deliberate
exception: once a transaction or savepoint must be aborted, the adapter uses
`context.WithoutCancel` and a fresh five-second timeout so an already-canceled
operation cannot strand database resources. That detached context performs
cleanup only; it does not retry or continue the canceled operation. The
adapter otherwise performs no hidden retry. An unknown append outcome must be
reconciled by record ID and canonical bytes before a caller decides whether to
retry. Stable categories support `errors.Is`, while `audit.AppendOutcomeOf`
distinguishes rejected, committed, and unknown durability outcomes.
`errors.Is(err, auditpostgres.ErrRetryableTransaction)` identifies a
transaction that must be retried in full. Database diagnostics are deliberately
sanitized.

`NewTx` stages each bounded batch behind a savepoint. Ordinary failures attempt
rollback of that batch; deadlock, serialization or failed savepoint cleanup
attempts rollback of the whole caller transaction. Cleanup success is not
guaranteed; callers must finish or discard an unusable transaction. Query
results and export callbacks are bounded, ordered, and
closed before return. See the [package API](https://pkg.go.dev/github.com/faustbrian/go-audit/postgres)
and [adapter documentation index](docs/README.md) for the detailed contracts.

Use `QueryCommitted` for exact-tenant pagination that excludes records not
committed when the first page opened. Start with a zero handle; on each
continuation pass the returned handle, `Page.Next`, and unchanged filters and
page limit. The five-minute snapshot does not keep a transaction open, and
retention can still remove records. An expired or unavailable handle requires
a new traversal. `Query` retains its existing allocation-watermark behavior.

Use `QueryCommittedIndexed` for searches with explicit bounded recording
times. Each filter family matches any of its distinct values; multiple
families must all match. User-subject filters match only records whose
canonical subject type is `user`; resource filters match the canonical
audited target regardless of type. An actor or an unrelated attribute is
never treated as the audited user. Authorize the exact filters before the
query and check result-field grants before disclosure.

Apply migration 10 before calling either committed query, then provision only the
selected audit-reader role with `CommittedQueryPrivilegeSQL`. It grants
execution of the two lease routines, not their table, audit writes, or
authorization. Use a primary pool that can open a read-write transaction to
save a lease; a read-only replica cannot serve this API. Existing readers
and writers continue using their prior grants.

## PostgreSQL setup and operations

For a fresh database, execute `FreshInstallPreflightSQL()` and every embedded
migration in one outer transaction with the deployment's migration owner. The
preflight reserves the three fixed roles as `NOLOGIN`; a collision fails
instead of granting temporary access. For an existing installation, commit
migration 3's role neutralization before migration 4 so poisoned legacy
history cannot roll the role safety change back.

Create distinct deployment-specific writer, reader, and retention roles, then
generate and review their grants:

```go
sql, err := auditpostgres.PrivilegeSQL(auditpostgres.RoleNames{
	Writer:    "billing_audit_writer",
	Reader:    "security_audit_reader",
	Retention: "privacy_audit_retention",
})
```

The writer can execute the idempotent append function but cannot directly
select, update, or delete audit rows or retained identity tombstones. Reserve
`RetentionAdmin` for an independently controlled retention pool. The database
encoding must be UTF-8, and migration 4 requires an exclusive enough window to
validate legacy rows and install the durable acceptance boundary within its
30-second lock-acquisition bound.

After migration 8, deployments that need a durable runtime retention policy
can provision a separate startup credential using
`RetentionPolicyBootstrapPrivilegeSQL(roles, bootstrapRole)` and explicitly
grant it membership in the audit Writer role. Construct
`NewRetentionPolicyStore` from its caller-owned pool and call `Initialize`
with valid startup defaults. The initial policy and its protected audit event
commit together. Later starts keep and return that policy even if valid
defaults change. A commit-unknown result is not success; use `Load` or retry
`Initialize` to read durable state. The startup grant provides neither update
nor reset permission, and it should not be used by ordinary requests.

After migration 9, apply
`RetentionPolicyRevisionPrivilegeSQL(roles, bootstrapRole, "")` before using
the updated adapter with an existing startup credential. This grants only
revision reads and does not require an online updater. The adapter will not
fall back to the bootstrap settings when it cannot read revisions.

To select online updates, pass a separate updater role instead of the empty
string. The generator does not grant Writer membership; provision it for the
updater's required audit. Revisions commit through the Identity coordinator,
not through the startup store. Ordinary audit roles cannot append, update or
erase revisions through these grants.

An authenticated native workflow can register
`NewGuardedRetentionPolicyUpdateContributor` as the exact audit and feature
owner. Its guard rechecks current authority on the original command in the
same PostgreSQL transaction, before the revision insert and again before
commit. Guard failures roll back provisional effects. The callback receives
borrowed Work; it must not retain it, renew the original proof, make network
calls, or write policy state itself.

Upgrade every process that reads or applies retention policy before enabling
an online updater. Older adapters read only bootstrap version 1 and would
ignore accepted revisions. Once a revision is accepted, even if it is not
active yet, do not roll readers back to a bootstrap-only adapter.

### Legal holds

Migration 13 adds immutable legal-hold revisions. A hold protects records in
its command tenant, either a list of up to 100 record IDs or a recording-time
window with an optional action filter, until it is released or its optional
expiry passes. Retention planning and pruning skip records under an active,
unexpired hold. An expired hold stops protecting records only when a plan or
prune checks it. Hold writers and pruning share one lock per tenant, so a
prune never commits around a new hold in its tenant. Pruning runs only under
READ COMMITTED: `ApplyRetention` selects it, and a direct `prune_record` call
at another isolation level fails. Through this package that failure is
`ErrRetentionIsolation`; a raw SQL caller sees SQLSTATE 25001.

Apply migration 13 before upgrading any process that plans or applies
retention, because planning now reads the hold function. Then apply
`LegalHoldPrivilegeSQL(roles, updaterRole)`. It lets the retention role
evaluate holds and gives a separate online updater only hold-revision reads
and inserts. A plan or apply that cannot evaluate holds because either step
is missing fails with `ErrLegalHoldsUnavailable`.

To accept hold changes, register `NewLegalHoldContributor` in place of the
policy-update contributor. Its guard is required. It keeps the policy update and adds create,
update and release, each with one protected audit. The guard rechecks fresh
privacy-administrator authority before the insert and again before commit.
Update and release are fenced by the expected version, and a released hold
cannot change again. For repeatable release, derive one command ID per hold,
version, administrator and session: that session's repeat replays the
original receipt, while a refused attempt still leaves the version
releasable by another session or administrator.

Retention follows the active policy. Both `PlanRetention` and the offline
path plan a record only once its retention period has passed: it must be
recorded before the requested cutoff and before database time minus its
class's duration. A record without a `retention.class` attribute, or with
exactly `standard`, uses the standard duration and `protected` uses the
protected one. Any other class is never planned, so an unrecognised class
cannot fall back to the shorter period. A cutoff later than database time,
or an uninitialized policy, is refused. `ApplyRetentionReport` checks each
candidate against the policy active at application and counts one still
inside its retention period, or of an unknown class, as `NotEligible`
without pruning it. `ApplyRetention`, which implements the
`audit.RetentionStore` contract, folds that count into `Changed`. The retention
role reads the policy through the grant that
`RetentionPolicyRevisionPrivilegeSQL` now includes; re-apply it before
upgrading a process that plans or applies retention.

### Free text beside records

Migration 000016 keeps free text, such as an administrator's reason, out of
the digest-bound record. The record holds `free-text:v1` for the attribute
and the text lives in `audit.record_free_text`, written by the Writer in the
record's own transaction and once per record and key. `EraseSubjectFreeText`
clears a subject's texts in READ COMMITTED, sharing the tenant hold lock with
pruning, and keeps every text whose record is under an active legal hold.
Erasure never changes the record, so integrity checks still pass. Apply
`FreeTextPrivilegeSQL` after `PrivilegeSQL`.

### User anonymization consumer

`UserAnonymizeAuditContributor` is the `audit` consumer of identity user
anonymization (migration 000017). It erases the free text that migration
000016 keeps about the user, in bounded batches, and stays pending while any
of those records is held. Records written before 000016 that hold an
administrator's reason inside the digest-bound record cannot be changed: the
consumer counts them in its checkpoint (`RetainedRecords`) and they leave only
through policy retention deletion under the active retention policy. The
identity kernel's command-claim, command-plan and request-key fingerprints are
keyed HMACs over the command fields, reversible only with the fingerprint key
and needed for exact replay; they leave only through key retirement or
retention, outside this consumer. Apply `UserAnonymizeAuditPrivilegeSQL`
beside `FreeTextPrivilegeSQL` for the eraser role. It grants the progress
table and the `audit.count_retained_admin_reasons` definer function, which
counts the retained records, and no read of `audit.records`.

### Offline retention deletion

Migration 14 adds an offline plan, confirm and delete path for retention, for
one exact tenant at a time. Candidates follow the policy rule above.
`PlanDeletion`
freezes a bounded request's candidates, the active policy version and the tenant's legal-hold checkpoint
under one repeatable snapshot, and stores the plan and its candidates under a
digest. `ConfirmDeletion` records the plan's single confirmation by a
principal other than its planner, valid for at most seven days after the
database time. `DeleteRecords` runs the next batch of up to 100 stored
candidates. It refuses with `ErrRetentionDeletionConflict` when the policy
version or hold checkpoint moved since planning, refuses a candidate outside
the plan's tenant or cutoff, still skips any held or changed record, and
writes an append-only receipt recording the checkpoint it saw. Each
confirmation and batch writes a protected audit record through
`audit.append_retention_deletion_record`, which appends only those two
actions about an existing plan.

The planner, confirmer and executor names must come from the authenticated
caller; this package records them but does not authenticate them. Apply
migration 14 and `RetentionDeletionPrivilegeSQL(roles)` before use. It does
not grant the retention role `append_record`.

## Security, performance, and operational boundaries

Redact records before persistence; never store credentials, unrestricted
request or response bodies, or secret-bearing fields. Deployers own transport
security, database credentials, role membership, authorization, tenancy,
backup and restore, legal holds, archive verification, alerting, and incident
response. Report vulnerabilities through the repository's private
[security process](../SECURITY.md).

Queries, exports, batches, decoded records, callbacks, and retention plans are
bounded. The supported schema is intentionally unpartitioned so PostgreSQL can
enforce global record-ID uniqueness; partition rollover is not a supported
tuning option. Benchmark results are comparative evidence, not deployment
capacity promises. Review the [operations guide](../docs/postgresql.md),
[assurance evidence and caveats](../docs/assurance.md), and
[FAQ and troubleshooting](../docs/faq.md) before production adoption.

## Documentation and ecosystem navigation

The adapter exposes no separate testing-helper package. Use the core `memory`
package for process-local unit tests and a deployment-owned PostgreSQL instance
for integration evidence.

- [Adapter documentation index](docs/README.md)
- [PostgreSQL operations and migration guidance](../docs/postgresql.md)
- [Core adoption examples](../docs/adoption.md)
- [API reference](https://pkg.go.dev/github.com/faustbrian/go-audit/postgres)
- [Testing and contributor guidance](../CONTRIBUTING.md)
- [FAQ and troubleshooting](../docs/faq.md)
- [Changelog](CHANGELOG.md)
- [Support](../SUPPORT.md)
- [Security reporting](../SECURITY.md)
- [License](LICENSE)
