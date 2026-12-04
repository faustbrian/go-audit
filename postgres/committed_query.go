package postgres

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgtype"
)

var (
	// ErrQuerySnapshotInvalid denies an unknown, expired, changed or invalid continuation.
	ErrQuerySnapshotInvalid = errors.New("audit/postgres: query snapshot is invalid")
	// ErrQuerySnapshotUnavailable means no committed snapshot could be retained.
	ErrQuerySnapshotUnavailable = errors.New("audit/postgres: query snapshot is unavailable")
)

// QuerySnapshotHandle identifies a short-lived, database-owned commit snapshot.
// The zero value starts a traversal. This value and the page position grant no
// read authority; a consumer exposing them must bind both to its caller and query.
type QuerySnapshotHandle [16]byte

type committedQueryCut struct {
	visibility string
	watermark  int64
}

type committedQueryPurpose uint8

const (
	committedQueryOrdinary committedQueryPurpose = iota
	committedQueryExport
)

const captureCommittedQueryCut = `WITH cut AS (SELECT pg_current_snapshot()::text AS visibility)
SELECT CASE WHEN octet_length(visibility) <= 65536 THEN visibility END,
       COALESCE((SELECT MAX(accepted_order) FROM audit.records), 0), pg_postmaster_start_time()
FROM cut`

// QueryCommitted returns one exact-tenant page of records visible when the
// traversal started, ordered by recording time then record ID. Later commits
// cannot enter it, including previously staged rows. Retention may still remove
// records. No transaction or connection is retained between calls.
//
// Start with an empty handle and position. Continue within five minutes with
// the returned handle, Page.Next, and otherwise identical query and limit. A
// terminal page has an empty handle. Provision CommittedQueryPrivilegeSQL
// after its migration; Query and Export do not need those grants.
func (store *Store) QueryCommitted(ctx context.Context, query audit.Query, handle QuerySnapshotHandle) (audit.Page, QuerySnapshotHandle, error) {
	return store.queryCommitted(ctx, query, handle, nil)
}

func (store *Store) queryCommitted(ctx context.Context, query audit.Query, handle QuerySnapshotHandle, indexed *IndexedQueryPredicates) (audit.Page, QuerySnapshotHandle, error) {
	result, err := store.queryCommittedPage(ctx, query, handle, indexed, committedQueryOrdinary)
	return result.Page, result.Handle, err
}

func (store *Store) queryCommittedPage(ctx context.Context, query audit.Query, handle QuerySnapshotHandle, indexed *IndexedQueryPredicates, purpose committedQueryPurpose) (CommittedExportPage, error) {
	if store == nil || store.pool == nil || ctx == nil || !query.Valid() || query.Tenant().Mode() != audit.TenantScopeExact {
		return CommittedExportPage{}, fmt.Errorf("%w: committed PostgreSQL query", audit.ErrInvalidArgument)
	}
	first := handle == (QuerySnapshotHandle{})
	if first != query.After().IsZero() || !first && query.After().Snapshot() == 0 {
		return CommittedExportPage{}, ErrQuerySnapshotInvalid
	}
	if err := ctx.Err(); err != nil {
		return CommittedExportPage{}, err
	}
	binding, err := committedQueryBinding(query)
	if err != nil {
		return CommittedExportPage{}, err
	}
	if indexed != nil {
		binding, err = committedIndexedQueryBinding(binding, *indexed)
		if err != nil {
			return CommittedExportPage{}, err
		}
	}
	if purpose == committedQueryExport {
		digest := sha256.New()
		_, _ = digest.Write([]byte("audit/postgres/query-committed-export/v1\x00"))
		_, _ = digest.Write(binding[:])
		binding = [32]byte(digest.Sum(nil))
	}
	// Keep each page on one primary. READ COMMITTED gives the lease admission
	// function an up-to-date view after it obtains its short admission lock.
	tx, err := store.pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return CommittedExportPage{}, &databaseError{operation: "begin committed query", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	var cut committedQueryCut
	var epoch time.Time
	if first {
		var visible *string
		if err := tx.QueryRow(ctx, captureCommittedQueryCut).Scan(&visible, &cut.watermark, &epoch); err != nil {
			return CommittedExportPage{}, &databaseError{operation: "capture committed query", cause: err}
		}
		if visible == nil {
			return CommittedExportPage{}, ErrQuerySnapshotUnavailable
		}
		cut.visibility = *visible
	} else {
		row := tx.QueryRow(ctx, "SELECT visibility, watermark FROM audit.read_committed_query_snapshot($1, $2)", snapshotUUID(handle), binding[:])
		if err := row.Scan(&cut.visibility, &cut.watermark); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return CommittedExportPage{}, ErrQuerySnapshotInvalid
			}
			return CommittedExportPage{}, &databaseError{operation: "load committed query", cause: err}
		}
		if cut.watermark < 1 || uint64(cut.watermark) != query.After().Snapshot() {
			return CommittedExportPage{}, ErrQuerySnapshotInvalid
		}
	}
	page, err := store.queryPage(ctx, tx, query, &cut, indexed)
	if err != nil {
		return CommittedExportPage{}, err
	}
	retainSnapshot := !page.Next.IsZero()
	if purpose == committedQueryExport {
		// An exporter can reach its byte or record ceiling before consuming a
		// terminal page, so every returned row still needs a resumable cut.
		retainSnapshot = len(page.Records) > 0
	}
	var watermark uint64
	if retainSnapshot {
		accepted := cut.watermark
		if accepted < 1 {
			return CommittedExportPage{}, ErrQuerySnapshotUnavailable
		}
		watermark = uint64(accepted)
	}
	if !retainSnapshot {
		handle = QuerySnapshotHandle{}
	} else if first {
		if _, err := rand.Read(handle[:]); err != nil || handle == (QuerySnapshotHandle{}) {
			return CommittedExportPage{}, ErrQuerySnapshotUnavailable
		}
		var saved bool
		if err := tx.QueryRow(ctx, "SELECT audit.save_committed_query_snapshot($1, $2, $3::pg_snapshot, $4, $5)",
			snapshotUUID(handle), binding[:], cut.visibility, cut.watermark, epoch).Scan(&saved); err != nil {
			return CommittedExportPage{}, &databaseError{operation: "retain committed query", cause: err}
		}
		if !saved {
			return CommittedExportPage{}, ErrQuerySnapshotUnavailable
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return CommittedExportPage{}, &databaseError{operation: "finish committed query", cause: err}
	}
	return CommittedExportPage{Page: page, Handle: handle, Watermark: watermark}, nil
}

func snapshotUUID(handle QuerySnapshotHandle) pgtype.UUID {
	return pgtype.UUID{Bytes: [16]byte(handle), Valid: true}
}

func committedQueryBinding(query audit.Query) ([32]byte, error) {
	tenant, _ := query.Tenant().TenantID()
	encoded, err := json.Marshal(struct {
		Tenant, Record, Actor, SubjectType, Subject, Action, Correlation string
		From, Through                                                    time.Time
		Outcome                                                          audit.Outcome
		Limit                                                            uint32
	}{tenant, query.RecordID(), query.ActorID(), query.SubjectType(), query.SubjectID(), query.Action(), query.CorrelationID(),
		query.From(), query.Through(), query.Outcome(), query.Limit()})
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: committed query scope", audit.ErrInvalidArgument)
	}
	return sha256.Sum256(encoded), nil
}
