package postgres

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// ErrRetentionPolicyNotInitialized reports that no durable runtime policy exists.
// Load never initializes or changes the bootstrap defaults implicitly.
var ErrRetentionPolicyNotInitialized = errors.New("audit/postgres: retention policy is not initialized")

const (
	retentionPolicyDay        = 24 * time.Hour
	retentionPolicyMinimum    = 90 * retentionPolicyDay
	retentionProtectedMinimum = 365 * retentionPolicyDay
	retentionPolicyMaximum    = 7 * 365 * retentionPolicyDay
	retentionPolicySubject    = "deployment"
)

// RetentionPolicyDefaults supplies startup-only durations. Standard is between
// 90 days and seven 365-day years; Protected is between 365 days and that same
// maximum. A day is exactly 24 hours. Every integer nanosecond is preserved;
// these are elapsed durations, not calendar intervals or PostgreSQL intervals.
// Neither zero, unset nor reset is supported. Initializing an existing policy
// validates these defaults but does not apply them or change durable state.
type RetentionPolicyDefaults struct {
	// Standard is the default retention duration for standard records.
	Standard time.Duration
	// Protected is the default retention duration for protected records.
	Protected time.Duration
}

// RetentionPolicy is one database's durable runtime authority, returned by value.
// Version is positive; initialization creates version 1 only. InitializedAt and
// InitializationAuditID identify the original atomic protected bootstrap event,
// not the most recent read. No reset, hold or record-delete authority is exposed.
type RetentionPolicy struct {
	// Version is the durable policy revision, initially 1.
	Version uint64
	// Standard is the durable retention duration for standard records.
	Standard time.Duration
	// Protected is the durable retention duration for protected records.
	Protected time.Duration
	// InitializedAt is the original database initialization time in UTC.
	InitializedAt time.Time
	// InitializationAuditID identifies the original protected bootstrap event.
	InitializationAuditID string
}

// RetentionPolicyStore borrows a pool and starts no goroutines. The pool remains
// caller-owned; methods may run concurrently, and callers own context deadlines.
// Use a separately configured startup bootstrap credential with explicit policy
// SELECT/INSERT grants and existing audit Writer membership. Ordinary Writer,
// Reader and Retention roles are not policy authority. Apply the runtime-policy
// migration before use; construction neither grants privileges nor proves them.
type RetentionPolicyStore struct{ pool database }

// NewRetentionPolicyStore constructs the native runtime-policy owner without I/O.
// No policy is cached; Load and Initialize observe the durable database state.
func NewRetentionPolicyStore(pool *pgxpool.Pool) (*RetentionPolicyStore, error) {
	if pool == nil {
		return nil, ErrPoolRequired
	}
	return &RetentionPolicyStore{pool: pool}, nil
}

const loadRetentionPolicySQL = `WITH evaluation AS MATERIALIZED (SELECT clock_timestamp() AS evaluated_at),
 active AS (
 SELECT revision.version,revision.standard_nanoseconds,revision.protected_nanoseconds
 FROM audit.retention_policy_revisions AS revision
 WHERE revision.effective_at<=(SELECT evaluated_at FROM evaluation)
 ORDER BY revision.effective_at DESC,revision.version DESC LIMIT 1
 )
 SELECT COALESCE(active.version,bootstrap.version)::text,
 COALESCE(active.standard_nanoseconds,bootstrap.standard_nanoseconds),
 COALESCE(active.protected_nanoseconds,bootstrap.protected_nanoseconds),
 bootstrap.initialized_at,bootstrap.initialization_audit_id
 FROM audit.retention_policy AS bootstrap LEFT JOIN active ON true WHERE bootstrap.singleton`

const insertRetentionPolicySQL = `INSERT INTO audit.retention_policy
 (singleton, version, standard_nanoseconds, protected_nanoseconds, initialized_at, initialization_audit_id)
 VALUES (true, 1, $1, $2, $3, $4)
 ON CONFLICT (singleton) DO NOTHING RETURNING singleton`

// Load selects the active durable policy with one primary-clock evaluation.
// Future accepted revisions do not apply before their exact effective boundary.
// Changes affect new evaluations after commit, never records already retained.
// Initialize and this reader require the revision migration before use.
// Missing state returns ErrRetentionPolicyNotInitialized. Storage errors expose
// safe fixed text and errors.Is classifications, never driver diagnostics.
func (store *RetentionPolicyStore) Load(ctx context.Context) (RetentionPolicy, error) {
	if store == nil || store.pool == nil || ctx == nil {
		return RetentionPolicy{}, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return RetentionPolicy{}, err
	}
	return readRetentionPolicy(ctx, store.pool)
}

// Initialize inserts version 1 exactly once with its required protected system
// bootstrap event in the same transaction. Concurrent starts converge on one
// committed row; losing starts and every later call return that exact policy
// without an event or configuration overwrite. Existing online revisions are
// selected by primary time, never overwritten from defaults. Invalid defaults fail closed.
//
// The event is constructed only by this owner with a random identity retained in
// the policy, database transition time, exact defaults and initialization reason.
// Native TxWriter stages it; no application callback, sink, outbox, private policy
// cache or independent transaction participates. Every pre-commit failure rolls
// the transaction back. A commit error returns zero policy and AppendUnknown,
// never fabricated success. Retry Initialize or Load to observe current durable
// state; a retry does not force the earlier defaults over another committed row.
func (store *RetentionPolicyStore) Initialize(ctx context.Context, defaults RetentionPolicyDefaults) (RetentionPolicy, error) {
	if store == nil || store.pool == nil || ctx == nil || !validRetentionPolicyDefaults(defaults) {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, &databaseError{operation: "begin retention policy initialization", cause: err})
	}
	defer func() { _ = rollback(ctx, tx) }()
	policy, err := readRetentionPolicy(ctx, tx)
	if err == nil {
		return policy, nil
	}
	if !errors.Is(err, ErrRetentionPolicyNotInitialized) {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	var initializedAt time.Time
	if err := tx.QueryRow(ctx, `SELECT transaction_timestamp()`).Scan(&initializedAt); err != nil {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, &databaseError{operation: "read retention policy transition time", cause: err})
	}
	initializedAt = initializedAt.UTC()
	event, err := retentionPolicyBootstrapEvent(ctx, defaults, initializedAt)
	if err != nil {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	var inserted bool
	err = tx.QueryRow(ctx, insertRetentionPolicySQL, int64(defaults.Standard), int64(defaults.Protected), initializedAt, event.ID()).Scan(&inserted)
	if errors.Is(err, pgx.ErrNoRows) {
		// READ COMMITTED gives this next statement a fresh snapshot after the
		// unique-key wait, including the winning initializer's committed event.
		policy, err = readRetentionPolicy(ctx, tx)
		if err != nil {
			return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, err)
		}
		return policy, nil
	}
	if err != nil {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, &databaseError{operation: "insert retention policy", cause: err})
	}
	if !inserted {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, audit.ErrIntegrityInvalid)
	}
	writer, err := NewTx(tx, Config{Limits: retentionPolicyAuditLimits(), MaxBatchRecords: 1, MaxBatchBytes: 16384})
	if err != nil {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	if _, err := writer.Stage(ctx, []audit.Record{event}); err != nil {
		return RetentionPolicy{}, err
	}
	if err := tx.Commit(ctx); err != nil {
		return RetentionPolicy{}, audit.NewAppendError(audit.AppendUnknown, &databaseError{operation: "commit retention policy initialization", cause: err})
	}
	return RetentionPolicy{Version: 1, Standard: defaults.Standard, Protected: defaults.Protected, InitializedAt: initializedAt, InitializationAuditID: event.ID()}, nil
}

type retentionPolicyReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func readRetentionPolicy(ctx context.Context, reader retentionPolicyReader) (RetentionPolicy, error) {
	var policy RetentionPolicy
	var version string
	var standard, protected int64
	err := reader.QueryRow(ctx, loadRetentionPolicySQL).Scan(&version, &standard, &protected, &policy.InitializedAt, &policy.InitializationAuditID)
	if errors.Is(err, pgx.ErrNoRows) {
		return RetentionPolicy{}, ErrRetentionPolicyNotInitialized
	}
	if err != nil {
		return RetentionPolicy{}, &databaseError{operation: "load retention policy", cause: err}
	}
	policy.Version, err = strconv.ParseUint(version, 10, 64)
	policy.Standard, policy.Protected = time.Duration(standard), time.Duration(protected)
	policy.InitializedAt = policy.InitializedAt.UTC()
	if err != nil || policy.Version == 0 || !validRetentionPolicyDefaults(RetentionPolicyDefaults{policy.Standard, policy.Protected}) || policy.InitializedAt.IsZero() || policy.InitializedAt.Year() < 1 || policy.InitializedAt.Year() > 9999 || policy.InitializationAuditID == "" {
		return RetentionPolicy{}, audit.ErrIntegrityInvalid
	}
	return policy, nil
}

func validRetentionPolicyDefaults(defaults RetentionPolicyDefaults) bool {
	// REFERENCE_CONFIGURATION.md defines duration:nanoseconds, with standard
	// 90 days..7 years and protected 365 days..7 years. No precision is discarded.
	return defaults.Standard >= retentionPolicyMinimum && defaults.Standard <= retentionPolicyMaximum &&
		defaults.Protected >= retentionProtectedMinimum && defaults.Protected <= retentionPolicyMaximum
}

func retentionPolicyAuditLimits() audit.Limits {
	return audit.Limits{MaxRecordBytes: 16384, MaxFieldBytes: 256, MaxDescriptionBytes: 1, MaxAttributeEntries: 32, MaxAttributeBytes: 8192, MaxChangeEntries: 32, MaxChangeBytes: 8192, MaxIntegrityBytes: 32}
}

func retentionPolicyBootstrapEvent(ctx context.Context, defaults RetentionPolicyDefaults, at time.Time) (audit.Record, error) {
	var identity [16]byte
	if _, err := rand.Read(identity[:]); err != nil {
		return audit.Record{}, audit.ErrRecordIDUnavailable
	}
	id := base64.RawURLEncoding.EncodeToString(identity[:])
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return at }, IDGenerator: func() (string, error) { return id, nil }, Limits: retentionPolicyAuditLimits()})
	if err != nil {
		return audit.Record{}, err
	}
	// SECURITY_EVENTS.md requires a protected change_policy event, the system
	// bootstrap actor, selected defaults and initialization reason atomically.
	// The common completed reason and closed safe Changes avoid inventing a
	// reason-code extension or admitting arbitrary caller-owned attributes.
	event, err := builder.Build(audit.RecordInput{
		OccurredAt: at, Action: "identity.audit_retention.change_policy", Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor:   audit.ActorInput{Kind: audit.ActorSystem, ID: "audit-retention-bootstrap"},
		Subject: audit.SubjectInput{Type: "audit_retention_policy", ID: retentionPolicySubject},
		Context: audit.ContextInput{CorrelationID: id}, Policy: audit.PolicyMetadata{PolicyID: "audit-retention-policy", Version: "1"},
		Changes:    audit.ChangeSetInput{After: map[string]string{"standard_nanoseconds": strconv.FormatInt(int64(defaults.Standard), 10), "protected_nanoseconds": strconv.FormatInt(int64(defaults.Protected), 10), "initialization": "bootstrap_defaults"}},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": id, "retention.class": "protected", "aggregate.type": "audit_retention_policy", "aggregate.id": retentionPolicySubject, "aggregate.before_version": "0", "aggregate.after_version": "1"},
	})
	if err != nil {
		return audit.Record{}, err
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{DropDescription: true, DropNetworkOrigin: true, DropUserAgent: true,
		AllowedAttributes: []string{"identity.profile", "command.id", "retention.class", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version"},
		AllowedChanges:    []string{"standard_nanoseconds", "protected_nanoseconds", "initialization"}})
	if err != nil {
		return audit.Record{}, err
	}
	return redactor.Redact(ctx, event)
}
