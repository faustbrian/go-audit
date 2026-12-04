package postgres

import (
	"context"
	"fmt"

	"github.com/faustbrian/go-audit"
)

// CommittedExportPage retains the native snapshot for resuming after any
// returned record, even when Page.Next is zero. For a consumed record, construct
// audit.NewSnapshotCursor(record.RecordedAt(), record.ID(), Watermark) and use
// that cursor with Handle and the unchanged query on QueryCommittedExport.
// An empty page has a zero Handle and Watermark. Neither grants read authority.
type CommittedExportPage struct {
	// Page contains records in native recording order and an ordinary page
	// boundary, which may be after the export consumer's last consumed record.
	Page audit.Page
	// Handle identifies the original cut for a continuation inside Page.
	Handle QuerySnapshotHandle
	// Watermark is the original cut's acceptance bound for a snapshot cursor.
	Watermark uint64
}

// QueryCommittedExport returns a bounded exact-tenant page at the same native
// commit-visible cut as QueryCommitted, retaining its Handle and Watermark on
// every nonempty page so a consumer can stop within a terminal page. It does
// not encode, redact or stream an export, or enforce consumer byte ceilings.
//
// Start with a zero handle and cursor; resume within five minutes using the
// returned handle and a snapshot cursor after the last consumed record. Keep
// the query, limit and predicates unchanged. A nil predicates selects ordinary
// scalar filters; nonnil predicates uses QueryCommittedIndexed's normalization
// and bounded recording-time range. Export handles cannot continue an ordinary
// query, or vice versa. The existing CommittedQueryPrivilegeSQL grants apply.
// No transaction or connection is retained between calls; retention may remove
// records. The caller owns authorization and must not mutate supplied slices
// during a call.
func (store *Store) QueryCommittedExport(ctx context.Context, query audit.Query, handle QuerySnapshotHandle, predicates *IndexedQueryPredicates) (CommittedExportPage, error) {
	if predicates == nil {
		return store.queryCommittedPage(ctx, query, handle, nil, committedQueryExport)
	}
	from, through := query.From(), query.Through()
	if from.IsZero() || through.IsZero() || through.Sub(from) > indexedSearchMaxRange {
		return CommittedExportPage{}, fmt.Errorf("%w: indexed recording-time range", audit.ErrInvalidArgument)
	}
	normalized, err := normalizeIndexedPredicates(*predicates)
	if err != nil {
		return CommittedExportPage{}, err
	}
	return store.queryCommittedPage(ctx, query, handle, &normalized, committedQueryExport)
}
