//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpostgres "github.com/faustbrian/go-audit/postgres"
)

func TestPostgreSQLQueryCommittedExportRetainsExactResumePosition(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	base := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	records := []audit.Record{
		postgresRecord(t, "export-first", "export-tenant", "record.viewed", base),
		postgresRecord(t, "export-second", "export-tenant", "record.viewed", base.Add(2*time.Second)),
		postgresRecord(t, "export-tie-a", "export-tenant", "record.viewed", base.Add(3*time.Second)),
		postgresRecord(t, "export-tie-b", "export-tenant", "record.viewed", base.Add(3*time.Second)),
	}
	owner, roles := committedQueryFixture(t, ctx, records[0])
	privileges, err := auditpostgres.CommittedQueryPrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, privileges); err != nil {
		t.Fatal(err)
	}
	reader, err := auditpostgres.New(committedQueryRolePool(t, ctx, owner.Config(), roles.Reader), auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := auditpostgres.New(committedQueryRolePool(t, ctx, owner.Config(), roles.Writer), auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	appendRecord := func(record audit.Record) {
		t.Helper()
		if receipt, err := writer.Append(ctx, record); err != nil || receipt.Status != audit.AppendAccepted {
			t.Fatal("append export fixture", err)
		}
	}
	for _, record := range records[1:] {
		appendRecord(record)
	}
	tenant, err := audit.Tenant("export-tenant")
	if err != nil {
		t.Fatal(err)
	}
	query := func(limit uint32, after audit.Cursor, action string) audit.Query {
		t.Helper()
		q, err := audit.NewQuery(audit.QueryInput{
			Tenant: tenant, From: base, Through: base.Add(time.Minute), Action: action, Limit: limit, After: after,
		})
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	resumeAfter := func(page auditpostgres.CommittedExportPage, index int) audit.Cursor {
		t.Helper()
		if page.Handle == (auditpostgres.QuerySnapshotHandle{}) || page.Watermark == 0 {
			t.Fatal("nonempty export page lost its native snapshot")
		}
		record := page.Page.Records[index]
		cursor, err := audit.NewSnapshotCursor(record.RecordedAt(), record.ID(), page.Watermark)
		if err != nil {
			t.Fatal(err)
		}
		return cursor
	}
	leaseCount := func() int {
		t.Helper()
		var count int
		if err := owner.QueryRow(ctx, "SELECT count(*) FROM audit.committed_query_snapshots").Scan(&count); err != nil {
			t.Fatal(err)
		}
		return count
	}

	t.Run("first terminal page resumes after a consumed row without admitting a later backdated append", func(t *testing.T) {
		first, err := reader.QueryCommittedExport(ctx, query(8, audit.Cursor{}, "record.viewed"), auditpostgres.QuerySnapshotHandle{}, nil)
		if err != nil || !first.Page.Next.IsZero() {
			t.Fatal("read short terminal export page", err)
		}
		assertCommittedQueryIDs(t, first.Page.Records, []string{records[0].ID(), records[1].ID(), records[2].ID(), records[3].ID()})
		position := resumeAfter(first, 0)
		appendRecord(postgresRecord(t, "export-backdated", "export-tenant", "record.viewed", base.Add(time.Second)))
		remainder, err := reader.QueryCommittedExport(ctx, query(8, position, "record.viewed"), first.Handle, nil)
		if err != nil || !remainder.Page.Next.IsZero() || remainder.Handle != first.Handle || remainder.Watermark != first.Watermark {
			t.Fatal("resume terminal export page at its original cut", err)
		}
		assertCommittedQueryIDs(t, remainder.Page.Records, []string{records[1].ID(), records[2].ID(), records[3].ID()})
		empty, err := reader.QueryCommittedExport(ctx, query(8, resumeAfter(remainder, 2), "record.viewed"), remainder.Handle, nil)
		if err != nil || len(empty.Page.Records) != 0 || !empty.Page.Next.IsZero() || empty.Handle != (auditpostgres.QuerySnapshotHandle{}) || empty.Watermark != 0 {
			t.Fatal("exhausted export did not terminate cleanly", err)
		}
	})

	t.Run("later terminal page keeps a position for each returned row", func(t *testing.T) {
		first, err := reader.QueryCommittedExport(ctx, query(3, audit.Cursor{}, "record.viewed"), auditpostgres.QuerySnapshotHandle{}, nil)
		if err != nil || first.Page.Next.IsZero() || first.Page.Next.Snapshot() != first.Watermark {
			t.Fatal("read nonterminal export page", err)
		}
		assertCommittedQueryIDs(t, first.Page.Records, []string{records[0].ID(), "export-backdated", records[1].ID()})
		terminal, err := reader.QueryCommittedExport(ctx, query(3, first.Page.Next, "record.viewed"), first.Handle, nil)
		if err != nil || !terminal.Page.Next.IsZero() || terminal.Handle != first.Handle || terminal.Watermark != first.Watermark {
			t.Fatal("later terminal export page lost its snapshot", err)
		}
		assertCommittedQueryIDs(t, terminal.Page.Records, []string{records[2].ID(), records[3].ID()})
		remainder, err := reader.QueryCommittedExport(ctx, query(3, resumeAfter(terminal, 0), "record.viewed"), terminal.Handle, nil)
		if err != nil || !remainder.Page.Next.IsZero() {
			t.Fatal("resume within later terminal export page", err)
		}
		assertCommittedQueryIDs(t, remainder.Page.Records, []string{records[3].ID()})
	})

	t.Run("ordinary and export continuations cannot cross modes", func(t *testing.T) {
		ordinary, ordinaryHandle, err := reader.QueryCommitted(ctx, query(1, audit.Cursor{}, "record.viewed"), auditpostgres.QuerySnapshotHandle{})
		if err != nil || ordinary.Next.IsZero() {
			t.Fatal("read ordinary nonterminal page", err)
		}
		deniedExport, err := reader.QueryCommittedExport(ctx, query(1, ordinary.Next, "record.viewed"), ordinaryHandle, nil)
		if !errors.Is(err, auditpostgres.ErrQuerySnapshotInvalid) || len(deniedExport.Page.Records) != 0 || deniedExport.Handle != (auditpostgres.QuerySnapshotHandle{}) || deniedExport.Watermark != 0 {
			t.Fatal("ordinary handle entered export traversal", err)
		}
		export, err := reader.QueryCommittedExport(ctx, query(1, audit.Cursor{}, "record.viewed"), auditpostgres.QuerySnapshotHandle{}, nil)
		if err != nil || export.Page.Next.IsZero() {
			t.Fatal("read export nonterminal page", err)
		}
		deniedOrdinary, deniedHandle, err := reader.QueryCommitted(ctx, query(1, export.Page.Next, "record.viewed"), export.Handle)
		if !errors.Is(err, auditpostgres.ErrQuerySnapshotInvalid) || len(deniedOrdinary.Records) != 0 || deniedHandle != (auditpostgres.QuerySnapshotHandle{}) {
			t.Fatal("export handle entered ordinary traversal", err)
		}
		before := leaseCount()
		terminal, terminalHandle, err := reader.QueryCommitted(ctx, query(8, audit.Cursor{}, "record.viewed"), auditpostgres.QuerySnapshotHandle{})
		if err != nil || !terminal.Next.IsZero() || terminalHandle != (auditpostgres.QuerySnapshotHandle{}) || leaseCount() != before {
			t.Fatal("ordinary terminal query changed its handle or allocated a snapshot", err)
		}
	})

	t.Run("indexed export retains normalized predicates and rejects changed scope", func(t *testing.T) {
		filter := auditpostgres.IndexedQueryPredicates{Actions: []string{"record.viewed", "record.changed"}}
		first, err := reader.QueryCommittedExport(ctx, query(8, audit.Cursor{}, ""), auditpostgres.QuerySnapshotHandle{}, &filter)
		if err != nil || !first.Page.Next.IsZero() {
			t.Fatal("read indexed terminal export page", err)
		}
		assertCommittedQueryIDs(t, first.Page.Records, []string{records[0].ID(), "export-backdated", records[1].ID(), records[2].ID(), records[3].ID()})
		position := resumeAfter(first, 0)
		reordered := auditpostgres.IndexedQueryPredicates{Actions: []string{"record.changed", "record.viewed"}}
		remainder, err := reader.QueryCommittedExport(ctx, query(8, position, ""), first.Handle, &reordered)
		if err != nil || remainder.Handle != first.Handle || remainder.Watermark != first.Watermark {
			t.Fatal("normalized indexed export lost its snapshot", err)
		}
		assertCommittedQueryIDs(t, remainder.Page.Records, []string{"export-backdated", records[1].ID(), records[2].ID(), records[3].ID()})
		changed := auditpostgres.IndexedQueryPredicates{Actions: []string{"record.viewed"}}
		for _, predicates := range []*auditpostgres.IndexedQueryPredicates{&changed, nil} {
			denied, err := reader.QueryCommittedExport(ctx, query(8, position, ""), first.Handle, predicates)
			if !errors.Is(err, auditpostgres.ErrQuerySnapshotInvalid) || len(denied.Page.Records) != 0 || denied.Handle != (auditpostgres.QuerySnapshotHandle{}) || denied.Watermark != 0 {
				t.Fatal("changed indexed export scope reused the snapshot", err)
			}
		}
		denied, handle, err := reader.QueryCommittedIndexed(ctx, query(8, position, ""), reordered, first.Handle)
		if !errors.Is(err, auditpostgres.ErrQuerySnapshotInvalid) || len(denied.Records) != 0 || handle != (auditpostgres.QuerySnapshotHandle{}) {
			t.Fatal("indexed export handle entered ordinary indexed traversal", err)
		}
	})

	t.Run("empty first export result does not allocate a snapshot", func(t *testing.T) {
		before := leaseCount()
		page, err := reader.QueryCommittedExport(ctx, query(8, audit.Cursor{}, "record.absent"), auditpostgres.QuerySnapshotHandle{}, nil)
		if err != nil || len(page.Page.Records) != 0 || !page.Page.Next.IsZero() || page.Handle != (auditpostgres.QuerySnapshotHandle{}) || page.Watermark != 0 || leaseCount() != before {
			t.Fatal("empty export allocated or exposed a snapshot", err)
		}
	})
}
