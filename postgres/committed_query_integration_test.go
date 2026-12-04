//go:build integration

package postgres_test

import (
	"context"
	"crypto/rand"
	"errors"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpostgres "github.com/faustbrian/go-audit/postgres"
	"github.com/faustbrian/go-postgres/postgrestest"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgtype"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestPostgreSQLQueryCommittedExcludesLaterCommitWithEarlierAcceptanceOrder(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	base := time.Date(2026, time.December, 4, 12, 0, 0, 0, time.UTC)
	legacy := postgresRecord(t, "visible-first", "snapshot-tenant", "record.viewed", base)
	owner, roles := committedQueryFixture(t, ctx, legacy)
	privileges, err := auditpostgres.CommittedQueryPrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, privileges); err != nil {
		t.Fatal(err)
	}
	writerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Writer)
	readerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	var readPrivate int
	err = readerPool.QueryRow(ctx, "SELECT count(*) FROM audit.committed_query_snapshots").Scan(&readPrivate)
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "42501" {
		t.Fatal("runtime audit reader was not denied direct lease-table access", err)
	}
	writerStore, err := auditpostgres.New(writerPool, auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	readerStore, err := auditpostgres.New(readerPool, auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	held := postgresRecord(t, "held-earlier-ordinal", "snapshot-tenant", "record.viewed", base.Add(time.Second))
	heldTx, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = heldTx.Rollback(cleanup)
	}()
	if _, err := heldTx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{roles.Writer}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	stagingWriter, err := auditpostgres.NewTx(heldTx, auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	staged, err := stagingWriter.Stage(ctx, []audit.Record{held})
	if err != nil || len(staged.Results) != 1 || staged.Results[0].Status != audit.AppendAccepted {
		t.Fatalf("stage held outer transaction = %#v, %v", staged, err)
	}
	var heldOrdinal int64
	var stampedTopLevel bool
	if _, err := heldTx.Exec(ctx, "RESET ROLE"); err != nil {
		t.Fatal(err)
	}
	if err := heldTx.QueryRow(ctx, "SELECT accepted_order, accepted_xid = pg_current_xact_id() FROM audit.records WHERE record_id = $1", held.ID()).Scan(&heldOrdinal, &stampedTopLevel); err != nil || !stampedTopLevel {
		t.Fatal("savepoint append did not retain the outer transaction ID", err)
	}
	if _, err := heldTx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{roles.Writer}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	visible := []audit.Record{
		legacy,
		postgresRecord(t, "visible-tie-a", "snapshot-tenant", "record.viewed", base.Add(2*time.Second)),
		postgresRecord(t, "visible-tie-b", "snapshot-tenant", "record.viewed", base.Add(2*time.Second)),
	}
	for _, record := range visible[1:] {
		result, err := writerStore.Append(ctx, record)
		if err != nil || result.Status != audit.AppendAccepted {
			t.Fatalf("independent append %s = %#v, %v", record.ID(), result, err)
		}
	}
	var firstCommittedOrdinal int64
	if err := owner.QueryRow(ctx, "SELECT accepted_order FROM audit.records WHERE record_id = $1", visible[1].ID()).Scan(&firstCommittedOrdinal); err != nil {
		t.Fatal(err)
	}
	if heldOrdinal >= firstCommittedOrdinal {
		t.Fatalf("fixture did not invert acceptance and commit order: held=%d committed=%d", heldOrdinal, firstCommittedOrdinal)
	}
	tenant, err := audit.Tenant("snapshot-tenant")
	if err != nil {
		t.Fatal(err)
	}
	input := audit.QueryInput{Tenant: tenant, Action: "record.viewed", Limit: 1}
	query, err := audit.NewQuery(input)
	if err != nil {
		t.Fatal(err)
	}
	page, snapshot, err := readerStore.QueryCommitted(ctx, query, auditpostgres.QuerySnapshotHandle{})
	if err != nil {
		t.Fatal(err)
	}
	assertCommittedQueryIDs(t, page.Records, []string{visible[0].ID()})
	if page.Next.IsZero() || snapshot == (auditpostgres.QuerySnapshotHandle{}) {
		t.Fatal("first page did not return a continuation and snapshot handle")
	}
	firstHandle, firstNext := snapshot, page.Next
	if err := heldTx.Commit(ctx); err != nil {
		t.Fatal(err)
	}

	t.Run("snapshot is bound to the original filters and tenant", func(t *testing.T) {
		otherTenant, err := audit.Tenant("other-tenant")
		if err != nil {
			t.Fatal(err)
		}
		for _, changed := range []audit.QueryInput{
			{Tenant: tenant, Action: "record.changed", Limit: 1, After: page.Next},
			{Tenant: otherTenant, Action: input.Action, Limit: 1, After: page.Next},
		} {
			query, err := audit.NewQuery(changed)
			if err != nil {
				t.Fatal(err)
			}
			denied, _, err := readerStore.QueryCommitted(ctx, query, snapshot)
			if err == nil || len(denied.Records) != 0 {
				t.Fatalf("changed query reused snapshot: records=%d error=%v", len(denied.Records), err)
			}
		}
	})

	oldRecords := append([]audit.Record(nil), page.Records...)
	for pages := 0; !page.Next.IsZero(); pages++ {
		if pages >= 4 {
			t.Fatal("old snapshot traversal did not terminate")
		}
		input.After = page.Next
		query, err := audit.NewQuery(input)
		if err != nil {
			t.Fatal(err)
		}
		page, snapshot, err = readerStore.QueryCommitted(ctx, query, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		oldRecords = append(oldRecords, page.Records...)
	}
	assertCommittedQueryIDs(t, oldRecords, []string{visible[0].ID(), visible[1].ID(), visible[2].ID()})
	if _, err := owner.Exec(ctx, "UPDATE audit.committed_query_snapshots SET expires_at = clock_timestamp() - interval '1 second' WHERE snapshot_id = $1",
		pgtype.UUID{Bytes: [16]byte(firstHandle), Valid: true}); err != nil {
		t.Fatal(err)
	}
	input.After = firstNext
	expiredQuery, err := audit.NewQuery(input)
	if err != nil {
		t.Fatal(err)
	}
	denied, expiredHandle, err := readerStore.QueryCommitted(ctx, expiredQuery, firstHandle)
	if !errors.Is(err, auditpostgres.ErrQuerySnapshotInvalid) || len(denied.Records) != 0 || !denied.Next.IsZero() || expiredHandle != (auditpostgres.QuerySnapshotHandle{}) {
		t.Fatal("expired lease permitted continuation", err)
	}

	input.After = audit.Cursor{}
	var freshRecords []audit.Record
	snapshot = auditpostgres.QuerySnapshotHandle{}
	for pages := 0; ; pages++ {
		if pages >= 5 {
			t.Fatal("fresh snapshot traversal did not terminate")
		}
		query, err := audit.NewQuery(input)
		if err != nil {
			t.Fatal(err)
		}
		page, snapshot, err = readerStore.QueryCommitted(ctx, query, snapshot)
		if err != nil {
			t.Fatal(err)
		}
		freshRecords = append(freshRecords, page.Records...)
		if page.Next.IsZero() {
			break
		}
		input.After = page.Next
	}
	assertCommittedQueryIDs(t, freshRecords, []string{visible[0].ID(), held.ID(), visible[1].ID(), visible[2].ID()})
}

func assertCommittedQueryIDs(t *testing.T, records []audit.Record, want []string) {
	t.Helper()
	got := make([]string, len(records))
	for i, record := range records {
		got[i] = record.ID()
	}
	if !slices.Equal(got, want) {
		t.Fatalf("committed query record order = %v, want %v", got, want)
	}
}

func committedQueryRolePool(t *testing.T, ctx context.Context, config *pgxpool.Config, role string) *pgxpool.Pool {
	t.Helper()
	config = config.Copy()
	config.MaxConns = 3
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, "SET ROLE "+pgx.Identifier{role}.Sanitize())
		return err
	}
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var currentRole string
	if err := pool.QueryRow(ctx, "SELECT current_user").Scan(&currentRole); err != nil || currentRole != role {
		t.Fatalf("selected database role = %q, want %q: %v", currentRole, role, err)
	}
	return pool
}

func committedQueryFixture(t *testing.T, ctx context.Context, legacy audit.Record) (*pgxpool.Pool, auditpostgres.RoleNames) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_AUDIT_TEST_DSN")
	if dsn == "" {
		fixture, err := postgrestest.Start(ctx, postgresTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 2*time.Minute)
			defer stop()
			if err := fixture.Close(cleanup); err != nil {
				t.Error("close committed query fixture:", err)
			}
		})
		dsn = fixture.DSN()
		pool, err := pgxpool.New(ctx, dsn)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		applyCommittedQueryUpgrade(t, ctx, pool, legacy)
		return pool, configureTestRoles(t, ctx, pool, dsn)
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil || config.ConnConfig.Database != "identity_test" ||
		(config.ConnConfig.Host != "127.0.0.1" && config.ConnConfig.Host != "localhost" && config.ConnConfig.Host != "::1") {
		t.Fatal("explicit disposable loopback identity_test database required")
	}
	admin, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := "audit_committed_" + strings.ToLower(rand.Text())
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	config = config.Copy()
	config.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	var roles auditpostgres.RoleNames
	migrated := false
	t.Cleanup(func() {
		pool.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("drop committed query database:", err)
			return
		}
		if migrated {
			for _, role := range []string{roles.Writer, roles.Reader, roles.Retention, "audit_writer", "audit_reader", "audit_retention"} {
				if role != "" {
					if _, err := admin.Exec(cleanup, "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
						t.Error("drop committed query role:", err)
					}
				}
			}
		}
	})
	applyCommittedQueryUpgrade(t, ctx, pool, legacy)
	migrated = true
	roles = configureTestRoles(t, ctx, pool, name)
	return pool, roles
}

func applyCommittedQueryUpgrade(t *testing.T, ctx context.Context, pool *pgxpool.Pool, legacy audit.Record) {
	t.Helper()
	upgrade := migrationUpSQLFile(t, "000010_committed_query_snapshots.sql")
	previous, suffix, found := strings.Cut(migrationUpSQL(t), upgrade)
	if !found {
		t.Fatal("expected the committed snapshot migration to follow the legacy schema")
	}
	if _, err := pool.Exec(ctx, previous); err != nil {
		t.Fatal("install legacy audit schema", err)
	}
	store, err := auditpostgres.New(pool, auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if result, err := store.Append(ctx, legacy); err != nil || result.Status != audit.AppendAccepted {
		t.Fatal("commit a legacy audit record before the new schema", err)
	}
	var before uint32
	if err := pool.QueryRow(ctx, "SELECT pg_relation_filenode('audit.records'::regclass)").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, upgrade); err != nil {
		t.Fatal("apply the committed snapshot migration", err)
	}
	var after uint32
	var retainedLegacy bool
	if err := pool.QueryRow(ctx, "SELECT pg_relation_filenode('audit.records'::regclass), accepted_xid IS NULL FROM audit.records WHERE record_id = $1", legacy.ID()).Scan(&after, &retainedLegacy); err != nil || !retainedLegacy || after != before {
		t.Fatal("migration rewrote existing records or changed their legacy provenance", err)
	}
	if strings.TrimSpace(suffix) != "" {
		if _, err := pool.Exec(ctx, suffix); err != nil {
			t.Fatal("apply forward audit migrations", err)
		}
	}
}
