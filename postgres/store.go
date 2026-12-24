// Package postgres provides the separately releasable PostgreSQL adapter for
// audit without adding pgx or database dependencies to the core module.
// This independently versioned module consumes github.com/faustbrian/go-audit
// v1 records, not root-v2 records. Applications own pools, authorization,
// migrations, deployment-specific roles and archive/retention policy.
//
// Store commits atomic batches; TxWriter only stages in a caller transaction.
// RetentionAdmin is a separately privileged boundary, not an archive verifier.
// Calls start no background workers. Cancellation is cooperative; rollback
// attempts deliberately retain context values while detaching cancellation
// under a five-second timeout. Driver diagnostics are hidden behind safe text
// and errors.Is classifications, rather than exposed through unwrapping.
package postgres

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

const rollbackTimeout = time.Duration(5_000_000_000)

const (
	// DefaultMaxBatchBytes is the 16 MiB canonical payload budget selected by a zero
	// override.
	DefaultMaxBatchBytes = 16 << 20
	// MaxBatchBytes is the absolute 64 MiB canonical payload ceiling for one append or
	// stage.
	MaxBatchBytes = 64 << 20
)

var (
	// ErrPoolRequired reports construction without a PostgreSQL pool.
	ErrPoolRequired = errors.New("audit/postgres: pool is required")
	// ErrTransactionRequired reports transaction-writer construction without a
	// caller-owned transaction.
	ErrTransactionRequired = errors.New("audit/postgres: transaction is required")
	// ErrRetryableTransaction reports a PostgreSQL deadlock or serialization
	// failure. The complete transaction must be retried with identical IDs.
	ErrRetryableTransaction = errors.New("audit/postgres: transaction must be retried")
)

// Config bounds decoded records and append batches. Zero values select core
// defaults and the absolute core batch ceiling.
type Config struct {
	// Limits bounds canonical decoding; an entirely zero value selects root-v1 defaults.
	// Root-v1 callers must also retain the pre-construction work bounds in SECURITY.md.
	Limits audit.Limits
	// MaxBatchRecords selects a positive count ceiling up to audit.MaxAppendBatchRecords;
	// zero uses that ceiling.
	MaxBatchRecords int
	// MaxBatchBytes caps total canonical payload bytes; zero uses DefaultMaxBatchBytes.
	// It does not measure driver, SQL protocol or heap overhead.
	MaxBatchBytes int
}

type database interface {
	BeginTx(context.Context, pgx.TxOptions) (pgx.Tx, error)
	Query(context.Context, string, ...any) (pgx.Rows, error)
	QueryRow(context.Context, string, ...any) pgx.Row
}

// Store owns no pool and starts no goroutines. Append batches are atomic;
// query and export ordering is always recorded_at then record_id.
type Store struct {
	pool            database
	limits          audit.Limits
	maxBatchRecords int
	maxBatchBytes   int
}

// TxWriter stages records in one caller-owned pgx transaction. It deliberately
// does not implement audit.Sink because a successful Stage is not durable until
// the caller commits. A retryable failure or failed savepoint cleanup attempts
// rollback of the complete caller transaction. The caller must finish or discard
// an unusable transaction if cleanup fails; rollback success is not guaranteed.
type TxWriter struct {
	tx              pgx.Tx
	limits          audit.Limits
	maxBatchRecords int
	maxBatchBytes   int
}

// New constructs a durable adapter over an existing pool. The pool remains
// caller-owned; Store starts no goroutines and Close is unnecessary.
func New(pool *pgxpool.Pool, config Config) (*Store, error) {
	limits, maximum, maximumBytes, err := validateConfig(config)
	if err != nil {
		return nil, err
	}
	if pool == nil {
		return nil, ErrPoolRequired
	}
	return &Store{pool: pool, limits: limits, maxBatchRecords: maximum, maxBatchBytes: maximumBytes}, nil
}

// NewTx constructs a staging writer over a caller-owned transaction. The
// caller commits the business transaction and owns its concurrency/lifecycle.
// Stage may roll back the whole transaction after retryable errors or failed
// savepoint cleanup; it never commits the outer transaction.
func NewTx(tx pgx.Tx, config Config) (*TxWriter, error) {
	limits, maximum, maximumBytes, err := validateConfig(config)
	if err != nil {
		return nil, err
	}
	if tx == nil {
		return nil, ErrTransactionRequired
	}
	return &TxWriter{tx: tx, limits: limits, maxBatchRecords: maximum, maxBatchBytes: maximumBytes}, nil
}

func validateConfig(config Config) (audit.Limits, int, int, error) {
	limits := config.Limits
	if limits == (audit.Limits{}) {
		limits = audit.DefaultLimits()
	}
	if err := limits.Validate(); err != nil {
		return audit.Limits{}, 0, 0, err
	}
	maximum := config.MaxBatchRecords
	if maximum == 0 {
		maximum = audit.MaxAppendBatchRecords
	}
	if maximum < 1 {
		return audit.Limits{}, 0, 0, fmt.Errorf("%w: PostgreSQL batch limit", audit.ErrInvalidArgument)
	}
	if maximum > audit.MaxAppendBatchRecords {
		return audit.Limits{}, 0, 0, fmt.Errorf("%w: PostgreSQL batch limit", audit.ErrInvalidArgument)
	}
	maximumBytes := config.MaxBatchBytes
	if maximumBytes == 0 {
		maximumBytes = DefaultMaxBatchBytes
	}
	if maximumBytes < 1 || maximumBytes > MaxBatchBytes {
		return audit.Limits{}, 0, 0, fmt.Errorf("%w: PostgreSQL batch byte limit", audit.ErrInvalidArgument)
	}
	return limits, maximum, maximumBytes, nil
}

// Stage inserts an atomic bounded batch without committing the caller-owned
// transaction. Ordinary stage failures roll back only the batch savepoint; a
// deadlock or serialization failure rolls back the complete transaction, which
// must be retried with identical record IDs. Failed savepoint rollback also
// triggers an outer rollback attempt. All rollback attempts use a fresh detached
// five-second timeout; errors still require the caller to finish/discard an
// unusable transaction. A successful result acknowledges staging, not durability.
func (writer *TxWriter) Stage(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	if writer == nil || writer.tx == nil || ctx == nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	if len(records) == 0 || len(records) > writer.maxBatchRecords {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrBatchTooLarge)
	}
	preparer := &Store{limits: writer.limits, maxBatchBytes: writer.maxBatchBytes}
	prepared, err := preparer.prepare(records)
	if err != nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	stage, err := writer.tx.Begin(ctx)
	if err != nil {
		failure := &databaseError{operation: "begin stage", cause: err}
		if errors.Is(failure, ErrRetryableTransaction) {
			_ = rollback(ctx, writer.tx)
		}
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, failure)
	}
	results := make([]audit.AppendResult, len(prepared))
	for index, value := range prepared {
		status, err := insert(ctx, stage, value)
		if err != nil {
			stageRollbackErr := rollback(ctx, stage)
			if errors.Is(err, ErrRetryableTransaction) || stageRollbackErr != nil {
				_ = rollback(ctx, writer.tx)
			}
			return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, err)
		}
		results[index] = audit.AppendResult{RecordID: value.record.ID(), Status: status}
	}
	if err := stage.Commit(ctx); err != nil {
		failure := &databaseError{operation: "commit stage", cause: err}
		stageRollbackErr := rollback(ctx, stage)
		if errors.Is(failure, ErrRetryableTransaction) || stageRollbackErr != nil {
			_ = rollback(ctx, writer.tx)
		}
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, failure)
	}
	return audit.BatchResult{Results: results}, nil
}

// Append inserts one record atomically. An identical existing ID is a
// successful duplicate; a commit error is classified as unknown.
func (store *Store) Append(ctx context.Context, record audit.Record) (audit.AppendResult, error) {
	result, err := store.AppendBatch(ctx, []audit.Record{record})
	if err != nil {
		return audit.AppendResult{}, err
	}
	return result.Results[0], nil
}

// AppendBatch atomically inserts a bounded input-order batch. A commit error
// is unknown; every earlier validation, begin, or statement error is a
// confirmed rejection. Retrying identical IDs and canonical bytes is idempotent,
// including after pruning because identity tombstones remain. Every input must
// have crossed an explicit redaction boundary. Preparation revalidates canonical
// bytes against configured decode limits; it does not verify a chain or authorize
// the supplied actor/tenant. The input slice must remain unchanged during use.
func (store *Store) AppendBatch(ctx context.Context, records []audit.Record) (audit.BatchResult, error) {
	if store == nil || store.pool == nil || ctx == nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	if len(records) == 0 || len(records) > store.maxBatchRecords {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, audit.ErrBatchTooLarge)
	}
	prepared, err := store.prepare(records)
	if err != nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, err)
	}
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{})
	if err != nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, &databaseError{operation: "begin", cause: err})
	}
	defer func() { _ = rollback(ctx, tx) }()
	results := make([]audit.AppendResult, len(prepared))
	for index, value := range prepared {
		status, err := insert(ctx, tx, value)
		if err != nil {
			return audit.BatchResult{}, audit.NewAppendError(audit.AppendRejected, err)
		}
		results[index] = audit.AppendResult{RecordID: value.record.ID(), Status: status}
	}
	if err := tx.Commit(ctx); err != nil {
		return audit.BatchResult{}, audit.NewAppendError(audit.AppendUnknown, &databaseError{operation: "commit", cause: err})
	}
	return audit.BatchResult{Results: results}, nil
}

type preparedRecord struct {
	record            audit.Record
	canonical, digest []byte
}

func (store *Store) prepare(records []audit.Record) ([]preparedRecord, error) {
	result := make([]preparedRecord, len(records))
	maximumBytes := store.maxBatchBytes
	if maximumBytes == 0 {
		maximumBytes = DefaultMaxBatchBytes
	}
	totalBytes := 0
	for index, record := range records {
		if record.ID() == "" {
			return nil, audit.ErrInvalidArgument
		}
		if !record.RedactionApplied() {
			return nil, audit.ErrRedactionRequired
		}
		canonical, _ := audit.CanonicalJSON(record)
		totalBytes += len(canonical)
		if totalBytes > maximumBytes {
			return nil, audit.ErrBatchTooLarge
		}
		validated, err := audit.ParseCanonicalJSON(canonical, store.limits)
		if err != nil {
			return nil, err
		}
		digest := sha256.Sum256(canonical)
		result[index] = preparedRecord{record: validated, canonical: canonical, digest: digest[:]}
	}
	return result, nil
}

const appendRecordSQL = `
		SELECT audit.append_record(
			$1::text, $2::timestamptz, $3::timestamptz, NULLIF($4::text, ''),
			$5::smallint, NULLIF($6::text, ''), $7::text, $8::text,
			$9::text, $10::smallint, NULLIF($11::text, ''), $12::bytea, $13::bytea
		)`

func insert(ctx context.Context, tx pgx.Tx, value preparedRecord) (audit.AppendStatus, error) {
	record := value.record
	var status int16
	err := tx.QueryRow(ctx, appendRecordSQL,
		record.ID(), record.OccurredAt(), record.RecordedAt(), record.Context().TenantID(),
		record.Actor().Kind(), record.Actor().ID(), record.Subject().Type(), record.Subject().ID(),
		record.Action(), record.Outcome(), record.Context().CorrelationID(), value.canonical, value.digest,
	).Scan(&status)
	if err != nil {
		return 0, &databaseError{operation: "append", cause: err}
	}
	switch status {
	case 1:
		return audit.AppendAccepted, nil
	case 2:
		return audit.AppendDuplicate, nil
	case 3:
		return 0, audit.ErrDuplicateConflict
	default:
		return 0, &databaseError{operation: "append status", cause: audit.ErrInvalidArgument}
	}
}

// Query returns one bounded page ordered by recording time then record ID. It
// conveys no read authorization and closes database rows on every path. Fresh
// queries capture a sequence allocation watermark, not commit visibility. Use
// QueryCommitted for pagination that excludes initially uncommitted rows.
// Persisted canonical SHA-256 and schema-v1 bytes are checked before exposure,
// but this unkeyed digest is not chain authentication. Page slices are caller-owned.
func (store *Store) Query(ctx context.Context, query audit.Query) (audit.Page, error) {
	if store == nil || store.pool == nil || ctx == nil || !query.Valid() {
		return audit.Page{}, fmt.Errorf("%w: PostgreSQL query", audit.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return audit.Page{}, err
	}
	return store.queryPage(ctx, store.pool, query, nil, nil)
}

func (store *Store) queryPage(ctx context.Context, db queryExecutor, query audit.Query, cut *committedQueryCut, indexed *IndexedQueryPredicates) (audit.Page, error) {
	rows, err := fetchQueryRows(ctx, db, query, int(query.Limit())+1, cut, indexed)
	if err != nil {
		return audit.Page{}, err
	}
	defer rows.Close()
	var records []audit.Record
	var snapshot uint64
	for rows.Next() {
		var canonical, digest []byte
		var watermark int64
		if err := rows.Scan(&canonical, &digest, &watermark); err != nil {
			return audit.Page{}, &databaseError{operation: "scan query", cause: err}
		}
		if watermark <= 0 {
			return audit.Page{}, audit.ErrIntegrityInvalid
		}
		snapshot = uint64(watermark)
		if !persistedDigestValid(canonical, digest) {
			return audit.Page{}, audit.ErrIntegrityInvalid
		}
		record, err := parsePersistedRecord(ctx, canonical, store.limits)
		if err != nil {
			return audit.Page{}, err
		}
		records = append(records, record)
	}
	if err := rows.Err(); err != nil {
		return audit.Page{}, &databaseError{operation: "iterate query", cause: err}
	}
	page := audit.Page{Records: records}
	if len(records) > int(query.Limit()) {
		page.Records = records[:query.Limit()]
		last := page.Records[len(page.Records)-1]
		page.Next, _ = audit.NewSnapshotCursor(last.RecordedAt(), last.ID(), snapshot)
	}
	return page, nil
}

// Export streams at most Query.Limit records without collecting the full result
// set. The callback runs in recording-time/ID order while rows and their database
// connection remain open, but no adapter transaction lock is held. Persisted
// digests/canonical bytes are checked. Consumer side effects before a failure are
// not undone; ordinary callback errors/panics become audit.ErrExportConsumerFailed,
// while cancellation/deadline classifications remain public. Callbacks are synchronous.
func (store *Store) Export(ctx context.Context, query audit.Query, consume func(audit.Record) error) error {
	if store == nil {
		return fmt.Errorf("%w: PostgreSQL export", audit.ErrInvalidArgument)
	}
	if store.pool == nil {
		return fmt.Errorf("%w: PostgreSQL export", audit.ErrInvalidArgument)
	}
	if ctx == nil {
		return fmt.Errorf("%w: PostgreSQL export", audit.ErrInvalidArgument)
	}
	if consume == nil {
		return fmt.Errorf("%w: PostgreSQL export", audit.ErrInvalidArgument)
	}
	if !query.Valid() {
		return fmt.Errorf("%w: PostgreSQL export", audit.ErrInvalidArgument)
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	rows, err := store.queryRows(ctx, query, int(query.Limit()))
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		var canonical, digest []byte
		var watermark int64
		if err := rows.Scan(&canonical, &digest, &watermark); err != nil {
			return &databaseError{operation: "scan export", cause: err}
		}
		if watermark <= 0 {
			return audit.ErrIntegrityInvalid
		}
		if !persistedDigestValid(canonical, digest) {
			return audit.ErrIntegrityInvalid
		}
		record, err := parsePersistedRecord(ctx, canonical, store.limits)
		if err != nil {
			return err
		}
		if err := consumeSafely(consume, record); err != nil {
			return err
		}
	}
	if err := rows.Err(); err != nil {
		return &databaseError{operation: "iterate export", cause: err}
	}
	return nil
}

func consumeSafely(consume func(audit.Record) error, record audit.Record) (err error) {
	defer func() {
		if recover() != nil {
			err = audit.ErrExportConsumerFailed
		}
	}()
	err = consume(record)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.Is(err, context.DeadlineExceeded):
		return context.DeadlineExceeded
	default:
		return audit.ErrExportConsumerFailed
	}
}

func (store *Store) queryRows(ctx context.Context, query audit.Query, limit int) (pgx.Rows, error) {
	return fetchQueryRows(ctx, store.pool, query, limit, nil, nil)
}

type queryExecutor interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}

func fetchQueryRows(ctx context.Context, db queryExecutor, query audit.Query, limit int, cut *committedQueryCut, indexed *IndexedQueryPredicates) (pgx.Rows, error) {
	var statement strings.Builder
	args := make([]any, 0, 13)
	switch {
	case cut != nil:
		// NULL is reserved for rows already committed at migration cutover.
		statement.WriteString("SELECT canonical_record, canonical_sha256, $1::bigint FROM audit.records WHERE accepted_order <= $1 AND (accepted_xid IS NULL OR pg_visible_in_snapshot(accepted_xid, $2::pg_snapshot))")
		args = append(args, cut.watermark, cut.visibility)
	case query.After().Snapshot() == 0:
		statement.WriteString("SELECT canonical_record, canonical_sha256, snapshot.watermark FROM audit.records CROSS JOIN (SELECT COALESCE(MAX(accepted_order), 0) AS watermark FROM audit.records) AS snapshot WHERE accepted_order <= snapshot.watermark")
	default:
		statement.WriteString("SELECT canonical_record, canonical_sha256, snapshot.watermark FROM audit.records CROSS JOIN (SELECT $1::bigint AS watermark) AS snapshot WHERE accepted_order <= snapshot.watermark")
		args = append(args, query.After().Snapshot())
	}
	add := func(fragment string, values ...any) { statement.WriteString(fragment); args = append(args, values...) }
	placeholder := func() string { return "$" + strconv.Itoa(len(args)+1) }
	switch query.Tenant().Mode() {
	case audit.TenantScopeExact:
		mark := placeholder()
		id, _ := query.Tenant().TenantID()
		add(" AND tenant_id = "+mark, id)
	case audit.TenantScopeAbsent:
		statement.WriteString(" AND tenant_id IS NULL")
	case audit.TenantScopeAll:
	default:
		return nil, fmt.Errorf("%w: tenant scope", audit.ErrInvalidArgument)
	}
	filters := []struct{ column, value string }{{"record_id", query.RecordID()}, {"actor_id", query.ActorID()}, {"subject_type", query.SubjectType()}, {"subject_id", query.SubjectID()}, {"action", query.Action()}, {"correlation_id", query.CorrelationID()}}
	for _, filter := range filters {
		if filter.value != "" {
			mark := placeholder()
			add(" AND "+filter.column+" = "+mark, filter.value)
		}
	}
	if indexed != nil {
		if len(indexed.Actions) != 0 {
			add(" AND action = ANY("+placeholder()+"::text[])", indexed.Actions)
		}
		if len(indexed.ActorIDs) != 0 {
			add(" AND actor_id = ANY("+placeholder()+"::text[])", indexed.ActorIDs)
		}
		if len(indexed.SubjectIDs) != 0 {
			add(" AND subject_type = 'user' AND subject_id = ANY("+placeholder()+"::text[])", indexed.SubjectIDs)
		}
		if len(indexed.ResourceIDs) != 0 {
			add(" AND subject_id = ANY("+placeholder()+"::text[])", indexed.ResourceIDs)
		}
	}
	if query.Outcome() != 0 {
		mark := placeholder()
		if indexed != nil {
			add(" AND outcome = "+mark, int16(query.Outcome()))
		} else {
			add(" AND outcome = "+mark, query.Outcome())
		}
	}
	if !query.From().IsZero() {
		mark := placeholder()
		add(" AND recorded_at >= "+mark, query.From())
	}
	if !query.Through().IsZero() {
		mark := placeholder()
		add(" AND recorded_at <= "+mark, query.Through())
	}
	if !query.After().IsZero() {
		first := placeholder()
		second := "$" + strconv.Itoa(len(args)+2)
		add(" AND (recorded_at, record_id) > ("+first+", "+second+")", query.After().RecordedAt(), query.After().RecordID())
	}
	mark := placeholder()
	add(" ORDER BY recorded_at, record_id LIMIT "+mark, limit)
	if indexed != nil {
		// Prepared generic plans cannot see the indexed arrays' selectivity.
		// Use a single unnamed extended query for each indexed page so a
		// rare target does not scan the tenant to satisfy a generic plan.
		args = append([]any{pgx.QueryExecModeExec}, args...)
	}
	rows, err := db.Query(ctx, statement.String(), args...)
	if err != nil {
		return nil, &databaseError{operation: "query", cause: err}
	}
	return rows, nil
}

func persistedDigestValid(canonical, digest []byte) bool {
	expected := sha256.Sum256(canonical)
	return bytes.Equal(expected[:], digest)
}

func parsePersistedRecord(ctx context.Context, canonical []byte, limits audit.Limits) (audit.Record, error) {
	record, err := audit.ParseCanonicalJSON(canonical, limits)
	if err != nil {
		return audit.Record{}, err
	}
	return audit.RedactorFunc(func(context.Context, audit.Record) (audit.Record, error) {
		return record, nil
	}).Redact(ctx, record)
}

type databaseError struct {
	operation string
	cause     error
}

// Error returns only a fixed operation label, never the retained driver diagnostic.
func (failure *databaseError) Error() string {
	return "audit/postgres: " + failure.operation + " failed"
}

// Is preserves cause classification and maps deadlock/serialization SQLSTATEs
// to ErrRetryableTransaction. It contains panicking classifiers and exposes no
// raw cause through an Unwrap method.
func (failure *databaseError) Is(target error) (matches bool) {
	defer func() {
		if recover() != nil {
			matches = false
		}
	}()
	if target == ErrLegalHoldsUnavailable || target == ErrRetentionIsolation {
		var postgresError *pgconn.PgError
		if !errors.As(failure.cause, &postgresError) {
			return false
		}
		if target == ErrRetentionIsolation {
			return postgresError.Code == "25001" && strings.Contains(postgresError.Message, "READ COMMITTED")
		}
		return (postgresError.Code == "42883" || postgresError.Code == "42501") && strings.Contains(postgresError.Message, "record_legally_held")
	}
	if target == ErrRetryableTransaction {
		var postgresError *pgconn.PgError
		return errors.As(failure.cause, &postgresError) &&
			(postgresError.Code == "40P01" || postgresError.Code == "40001")
	}
	return errors.Is(failure.cause, target)
}

// Keep cleanup possible after caller cancellation without detaching it into a
// background worker. The timeout bounds the context, not an uncooperative driver.
func rollback(parent context.Context, tx pgx.Tx) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), rollbackTimeout)
	defer cancel()
	return tx.Rollback(ctx)
}
