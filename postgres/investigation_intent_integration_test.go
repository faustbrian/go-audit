//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"sync"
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

func TestPostgreSQLInvestigationIntentCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	owner, roles := investigationIntentFixture(t, ctx)
	writerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Writer)
	readerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	retentionPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Retention)
	writer, _ := auditpostgres.New(writerPool, auditpostgres.Config{})
	reader, _ := auditpostgres.New(readerPool, auditpostgres.Config{})
	retention, _ := auditpostgres.New(retentionPool, auditpostgres.Config{})
	intent := auditpostgres.InvestigationIntent{TenantID: "tenant-a", InvestigationID: "case-a", ActorID: "investigator-a", AuditRecordID: "case-a", QueryDigest: sha256.Sum256([]byte("opaque query binding")), Sealed: []byte("opaque encrypted descriptor")}
	record := investigationAccessRecord(t, intent, "identity.audit.search", "protected")
	result, err := writer.CommitInvestigationIntent(ctx, record, intent)
	if err != nil || result.Status != audit.AppendAccepted || result.RecordID != intent.AuditRecordID {
		t.Fatalf("atomic access/intent commit = %#v, %v", result, err)
	}
	var expiry time.Time
	var lifetime time.Duration
	if err := owner.QueryRow(ctx, `SELECT expires_at, (extract(epoch FROM expires_at - opened_at) * 1000000000)::bigint FROM audit.investigation_intents WHERE tenant_id=$1 AND investigation_id=$2`, intent.TenantID, intent.InvestigationID).Scan(&expiry, &lifetime); err != nil || lifetime != 24*time.Hour {
		t.Fatalf("first-write database lifetime = %v, %v", lifetime, err)
	}
	// A new Store/pool must resolve durable custody, without process-local state.
	reopenedPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	reopened, _ := auditpostgres.New(reopenedPool, auditpostgres.Config{})
	got, err := reopened.ReadInvestigationIntent(ctx, intent.TenantID, intent.InvestigationID, intent.ActorID, intent.QueryDigest)
	if err != nil || got.TenantID != intent.TenantID || got.InvestigationID != intent.InvestigationID || got.ActorID != intent.ActorID || got.AuditRecordID != intent.AuditRecordID || got.QueryDigest != intent.QueryDigest || !bytes.Equal(got.Sealed, intent.Sealed) {
		t.Fatalf("reopened exact lookup = %#v, %v", got, err)
	}
	result, err = writer.CommitInvestigationIntent(ctx, record, intent)
	if err != nil || result.Status != audit.AppendDuplicate {
		t.Fatalf("identical replay = %#v, %v", result, err)
	}
	var replayExpiry time.Time
	if err := owner.QueryRow(ctx, `SELECT expires_at FROM audit.investigation_intents WHERE tenant_id=$1 AND investigation_id=$2`, intent.TenantID, intent.InvestigationID).Scan(&replayExpiry); err != nil || replayExpiry != expiry {
		t.Fatalf("replay extended expiry: %v", err)
	}
	for name, changed := range map[string]auditpostgres.InvestigationIntent{
		"actor":      withIntentActor(intent, "other-investigator"),
		"ciphertext": withIntentSeal(intent, []byte("other ciphertext")),
		"digest":     withIntentDigest(intent, sha256.Sum256([]byte("different query"))),
	} {
		t.Run("replay rejects "+name, func(t *testing.T) {
			_, err := writer.CommitInvestigationIntent(ctx, record, changed)
			if err == nil {
				t.Fatal("mismatched replay accepted")
			}
		})
	}
	changedRecord := investigationAccessRecord(t, intent, "identity.audit.list", "protected")
	if _, err := writer.CommitInvestigationIntent(ctx, changedRecord, intent); !errors.Is(err, audit.ErrDuplicateConflict) {
		t.Fatalf("changed original audit bytes = %v", err)
	}
	for _, lookup := range []auditpostgres.InvestigationIntent{
		{TenantID: "tenant-b", InvestigationID: intent.InvestigationID, ActorID: intent.ActorID, QueryDigest: intent.QueryDigest},
		{TenantID: intent.TenantID, InvestigationID: "case-b", ActorID: intent.ActorID, QueryDigest: intent.QueryDigest},
		withIntentActor(intent, "other-investigator"), withIntentDigest(intent, sha256.Sum256([]byte("different query"))),
	} {
		if _, err := reader.ReadInvestigationIntent(ctx, lookup.TenantID, lookup.InvestigationID, lookup.ActorID, lookup.QueryDigest); !errors.Is(err, auditpostgres.ErrInvestigationIntentNotFound) {
			t.Fatalf("mismatched lookup disclosed custody: %v", err)
		}
	}
	for _, rolePool := range []*pgxpool.Pool{writerPool, readerPool, retentionPool} {
		var count int
		err := rolePool.QueryRow(ctx, "SELECT count(*) FROM audit.investigation_intents").Scan(&count)
		if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "42501" {
			t.Fatalf("raw table access not denied: %v", err)
		}
	}
	if _, err := writer.ReadInvestigationIntent(ctx, intent.TenantID, intent.InvestigationID, intent.ActorID, intent.QueryDigest); err == nil {
		t.Fatal("writer may read intent")
	}
	if _, err := reader.PruneExpiredInvestigationIntents(ctx, 1); err == nil {
		t.Fatal("reader may prune intent")
	}
	if _, err := retention.ReadInvestigationIntent(ctx, intent.TenantID, intent.InvestigationID, intent.ActorID, intent.QueryDigest); err == nil {
		t.Fatal("retention may read intent")
	}
	for _, denied := range []*auditpostgres.Store{reader, retention} {
		if _, err := denied.CommitInvestigationIntent(ctx, record, intent); err == nil {
			t.Fatal("non-writer may commit custody")
		}
	}

	// A separately appended protected audit is not eligible for retrofitted custody.
	orphan := intent
	orphan.InvestigationID, orphan.AuditRecordID = "orphan", "orphan"
	orphanRecord := investigationAccessRecord(t, orphan, "identity.audit.list", "protected")
	if _, err := writer.Append(ctx, orphanRecord); err != nil {
		t.Fatal(err)
	}
	if _, err := writer.CommitInvestigationIntent(ctx, orphanRecord, orphan); !errors.Is(err, auditpostgres.ErrInvestigationIntentConflict) {
		t.Fatalf("retrofitted orphan = %v", err)
	}
	legacy := auditpostgres.InvestigationIntent{TenantID: "legacy-tenant", InvestigationID: "migration-legacy", ActorID: "legacy-actor", AuditRecordID: "migration-legacy", QueryDigest: intent.QueryDigest, Sealed: intent.Sealed}
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, legacy, "identity.audit.list", "protected"), legacy); !errors.Is(err, auditpostgres.ErrInvestigationIntentConflict) {
		t.Fatalf("legacy retrofit = %v", err)
	}

	// An alternative original audit ID must be rejected before persistence.
	conflict := intent
	conflict.AuditRecordID = "rolled-back-audit"
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, conflict, "identity.audit.search", "protected"), conflict); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("association conflict = %v", err)
	}
	var count int
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM audit.record_identities WHERE record_id=$1", conflict.AuditRecordID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed custody left audit identity: %d, %v", count, err)
	}
	// A real statement failure, after append, has the same atomic rollback boundary.
	if _, err := owner.Exec(ctx, `REVOKE EXECUTE ON FUNCTION audit.commit_investigation_intent(text,text,text,text,bytea,bytea,bytea) FROM `+pgx.Identifier{roles.Writer}.Sanitize()); err != nil {
		t.Fatal(err)
	}
	failed := intent
	failed.InvestigationID, failed.AuditRecordID = "denied-write", "denied-write"
	_, err = writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, failed, "identity.audit.list", "protected"), failed)
	if failure, ok := errors.AsType[*audit.AppendError](err); !ok || failure.AppendOutcome() != audit.AppendRejected {
		t.Fatalf("denied writer did not preserve confirmed rejection: %v", err)
	}
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM audit.record_identities WHERE record_id=$1", failed.AuditRecordID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("statement failure left audit: %d, %v", count, err)
	}
	grants, _ := auditpostgres.InvestigationIntentPrivilegeSQL(roles)
	if _, err := owner.Exec(ctx, grants); err != nil {
		t.Fatal(err)
	}
	// Deferred failure exercises the native commit boundary, not a mock.
	if _, err := owner.Exec(ctx, `CREATE FUNCTION public.reject_intent_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'private diagnostic payload'; END; $$;
		CREATE CONSTRAINT TRIGGER reject_intent_commit AFTER INSERT ON audit.investigation_intents DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_intent_commit()`); err != nil {
		t.Fatal(err)
	}
	unknown := intent
	unknown.InvestigationID, unknown.AuditRecordID = "commit-failed", "commit-failed"
	_, err = writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, unknown, "identity.audit.list", "protected"), unknown)
	if failure, ok := errors.AsType[*audit.AppendError](err); !ok || failure.AppendOutcome() != audit.AppendUnknown || strings.Contains(err.Error(), "private diagnostic") {
		t.Fatalf("commit failure did not preserve unknown/redaction: %v", err)
	}
	if err := owner.QueryRow(ctx, "SELECT count(*) FROM audit.record_identities WHERE record_id=$1", unknown.AuditRecordID).Scan(&count); err != nil || count != 0 {
		t.Fatalf("failed commit left audit identity: %d %v", count, err)
	}
	if _, err := owner.Exec(ctx, "DROP TRIGGER reject_intent_commit ON audit.investigation_intents; DROP FUNCTION public.reject_intent_commit()"); err != nil {
		t.Fatal(err)
	}
	linked := intent
	linked.InvestigationID, linked.AuditRecordID = "linked-record", "linked-record"
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, linked, "identity.audit.list", "protected"), linked); err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, "DELETE FROM audit.records WHERE record_id=$1", linked.AuditRecordID); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadInvestigationIntent(ctx, linked.TenantID, linked.InvestigationID, linked.ActorID, linked.QueryDigest); !errors.Is(err, auditpostgres.ErrInvestigationIntentNotFound) {
		t.Fatalf("missing linked record disclosed intent: %v", err)
	}

	if _, err := owner.Exec(ctx, `UPDATE audit.investigation_intents SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND investigation_id=$2`, intent.TenantID, intent.InvestigationID); err != nil {
		t.Fatal(err)
	}
	if _, err := reader.ReadInvestigationIntent(ctx, intent.TenantID, intent.InvestigationID, intent.ActorID, intent.QueryDigest); !errors.Is(err, auditpostgres.ErrInvestigationIntentNotFound) {
		t.Fatalf("expired lookup = %v", err)
	}
	if _, err := writer.CommitInvestigationIntent(ctx, record, intent); !errors.Is(err, auditpostgres.ErrInvestigationIntentConflict) {
		t.Fatalf("expired replay revived custody: %v", err)
	}
	if n, err := retention.PruneExpiredInvestigationIntents(ctx, 1); err != nil || n != 1 {
		t.Fatalf("bounded expiry prune = %d, %v", n, err)
	}
	if n, err := retention.PruneExpiredInvestigationIntents(ctx, 128); err != nil || n != 0 {
		t.Fatalf("empty expiry prune = %d, %v", n, err)
	}
	for _, limit := range []uint32{0, 129} {
		if _, err := retention.PruneExpiredInvestigationIntents(ctx, limit); !errors.Is(err, audit.ErrInvalidArgument) {
			t.Fatalf("invalid prune limit = %v", err)
		}
	}
	if _, err := writer.CommitInvestigationIntent(ctx, record, intent); !errors.Is(err, auditpostgres.ErrInvestigationIntentConflict) {
		t.Fatalf("pruned replay retrofitted custody = %v", err)
	}
	rebound := intent
	rebound.AuditRecordID = "fresh-audit-for-pruned-handle"
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, rebound, "identity.audit.search", "protected"), rebound); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("pruned handle rebound through a new original audit: %v", err)
	}
	if _, err := reader.ReadInvestigationIntent(ctx, intent.TenantID, intent.InvestigationID, intent.ActorID, intent.QueryDigest); !errors.Is(err, auditpostgres.ErrInvestigationIntentNotFound) {
		t.Fatalf("pruned handle reappeared: %v", err)
	}
	raw, err := writerPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer raw.Rollback(context.Background())
	stage, _ := auditpostgres.NewTx(raw, auditpostgres.Config{})
	reboundRecord := investigationAccessRecord(t, rebound, "identity.audit.search", "protected")
	if _, err := stage.Stage(ctx, []audit.Record{reboundRecord}); err != nil {
		t.Fatal(err)
	}
	canonical, _ := audit.CanonicalJSON(reboundRecord)
	digest := sha256.Sum256(canonical)
	var accepted bool
	if err := raw.QueryRow(ctx, `SELECT audit.commit_investigation_intent($1::text,$2::text,$3::text,$4::text,$5::bytea,$6::bytea,$7::bytea)`, rebound.TenantID, rebound.InvestigationID, rebound.ActorID, rebound.AuditRecordID, rebound.QueryDigest[:], digest[:], rebound.Sealed).Scan(&accepted); err != nil || accepted {
		t.Fatalf("raw new audit ID resurrected pruned handle: %t %v", accepted, err)
	}
	if err := raw.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	ordinary := postgresRecord(t, "ordinary-after-intent", "tenant-a", "record.viewed", time.Now().UTC())
	if result, err := writer.Append(ctx, ordinary); err != nil || result.Status != audit.AppendAccepted {
		t.Fatalf("ordinary append changed: %#v %v", result, err)
	}
}

func TestPostgreSQLInvestigationIntentBoundedPrune(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner, roles := investigationIntentFixture(t, ctx)
	retentionPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Retention)
	retention, _ := auditpostgres.New(retentionPool, auditpostgres.Config{})
	// Synthetic owner-only rows isolate expiry work without fabricating audits.
	if _, err := owner.Exec(ctx, `INSERT INTO audit.investigation_intents (tenant_id,investigation_id,actor_id,audit_record_id,query_digest,audit_record_sha256,sealed,opened_at,expires_at)
		SELECT 'tenant', 'case-'||n, 'actor', 'case-'||n, sha256('query'::bytea), sha256('audit'::bytea), 'opaque'::bytea, clock_timestamp()-interval '25 hours', clock_timestamp()-interval '1 hour' FROM generate_series(1,260) n`); err != nil {
		t.Fatal(err)
	}
	held, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer held.Rollback(context.Background())
	if _, err := held.Exec(ctx, `SELECT 1 FROM audit.investigation_intents WHERE investigation_id='case-1' FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if n, err := retention.PruneExpiredInvestigationIntents(ctx, 128); err != nil || n != 127 {
		t.Fatalf("bounded skip-locked batch = %d %v", n, err)
	}
	var heldExists bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit.investigation_intents WHERE investigation_id='case-1')`).Scan(&heldExists); err != nil || !heldExists {
		t.Fatalf("locked intent removed: %v", err)
	}
	if err := held.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if n, err := retention.PruneExpiredInvestigationIntents(ctx, 128); err != nil || n != 128 {
		t.Fatalf("second bounded batch = %d %v", n, err)
	}
	if n, err := retention.PruneExpiredInvestigationIntents(ctx, 128); err != nil || n != 5 {
		t.Fatalf("bounded remainder = %d %v", n, err)
	}
}

func TestPostgreSQLInvestigationIntentDownPreservesCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner, roles := investigationIntentFixture(t, ctx)
	writerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Writer)
	readerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	writer, _ := auditpostgres.New(writerPool, auditpostgres.Config{})
	reader, _ := auditpostgres.New(readerPool, auditpostgres.Config{})
	intent := auditpostgres.InvestigationIntent{TenantID: "tenant", InvestigationID: "retained-original", ActorID: "investigator", AuditRecordID: "retained-original", QueryDigest: sha256.Sum256([]byte("query")), Sealed: []byte("opaque")}
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, intent, "identity.audit.search", "protected"), intent); err != nil {
		t.Fatal(err)
	}
	// This is the same latest-Down boundary as the ordinary append/role
	// regression, with this feature's retained custody present as well.
	_, err := owner.Exec(ctx, migrationDownSQL(t))
	if pgErr, ok := errors.AsType[*pgconn.PgError](err); !ok || pgErr.Code != "55000" {
		t.Fatalf("destructive latest Down was not refused: %v", err)
	}
	got, err := reader.ReadInvestigationIntent(ctx, intent.TenantID, intent.InvestigationID, intent.ActorID, intent.QueryDigest)
	if err != nil || !bytes.Equal(got.Sealed, intent.Sealed) || got.AuditRecordID != intent.AuditRecordID {
		t.Fatalf("rejected Down lost retained custody: %#v %v", got, err)
	}
	var retained bool
	if err := owner.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM audit.records WHERE record_id=$1)`, intent.AuditRecordID).Scan(&retained); err != nil || !retained {
		t.Fatalf("rejected Down lost original audit: %v", err)
	}
}

func TestPostgreSQLInvestigationIntentRoutineRejectsSubstitutedAudit(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner, roles := investigationIntentFixture(t, ctx)
	intent := auditpostgres.InvestigationIntent{TenantID: "tenant", InvestigationID: "case", ActorID: "investigator", AuditRecordID: "case", QueryDigest: sha256.Sum256([]byte("query")), Sealed: []byte("opaque")}
	for _, test := range []struct {
		name, action, retention, actor string
		zeroDigest, badAuditDigest     bool
	}{
		{name: "standard", action: "identity.audit.list", retention: "standard", actor: intent.ActorID},
		{name: "wrong operation", action: "identity.audit.export", retention: "protected", actor: intent.ActorID},
		{name: "wrong actor", action: "identity.audit.list", retention: "protected", actor: "substituted"},
		{name: "zero query digest", action: "identity.audit.list", retention: "protected", actor: intent.ActorID, zeroDigest: true},
		{name: "wrong audit digest", action: "identity.audit.list", retention: "protected", actor: intent.ActorID, badAuditDigest: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			tx, err := owner.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback(context.Background())
			if _, err := tx.Exec(ctx, "SET LOCAL ROLE "+pgx.Identifier{roles.Writer}.Sanitize()); err != nil {
				t.Fatal(err)
			}
			record := investigationAccessRecord(t, intent, test.action, test.retention)
			writer, err := auditpostgres.NewTx(tx, auditpostgres.Config{})
			if err != nil {
				t.Fatal(err)
			}
			if _, err := writer.Stage(ctx, []audit.Record{record}); err != nil {
				t.Fatal(err)
			}
			canonical, _ := audit.CanonicalJSON(record)
			auditDigest := sha256.Sum256(canonical)
			queryDigest := intent.QueryDigest
			if test.zeroDigest {
				queryDigest = [32]byte{}
			}
			if test.badAuditDigest {
				auditDigest = sha256.Sum256([]byte("substituted"))
			}
			var accepted bool
			err = tx.QueryRow(ctx, `SELECT audit.commit_investigation_intent($1::text,$2::text,$3::text,$4::text,$5::bytea,$6::bytea,$7::bytea)`, intent.TenantID, intent.InvestigationID, test.actor, intent.AuditRecordID, queryDigest[:], auditDigest[:], intent.Sealed).Scan(&accepted)
			if err != nil || accepted {
				t.Fatalf("raw routine accepted substituted protected scope: %t %v", accepted, err)
			}
		})
	}
}

func TestPostgreSQLInvestigationIntentQueryBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	owner, _ := investigationIntentFixture(t, ctx)
	template := auditpostgres.InvestigationIntent{TenantID: "tenant", InvestigationID: "case", ActorID: "investigator", AuditRecordID: "case", QueryDigest: sha256.Sum256([]byte("query")), Sealed: []byte("opaque")}
	canonical, _ := audit.CanonicalJSON(investigationAccessRecord(t, template, "identity.audit.search", "protected"))
	// This finite, synthetic fixture exercises a dense tenant (19k of 20k)
	// and sparse tenants, linked history, and expired/live distribution. It is
	// not a claim about a deployment's unknown volume or encryption payloads.
	// Each independent batch releases append_record's per-record advisory
	// locks; the fixture must not change server lock-memory configuration.
	for first := int32(1); first <= 20000; first += 1000 {
		if _, err := owner.Exec(ctx, `WITH bodies AS MATERIALIZED (
		SELECT n, CASE WHEN n<=19000 THEN 'dense' ELSE 'tenant-'||n END AS tenant,
		audit.canonical_record(jsonb_set(jsonb_set(jsonb_set($1::jsonb,'{id}',to_jsonb('case-'||n)),
		'{subject,id}',to_jsonb('case-'||n)), '{context,tenant_id}',to_jsonb(CASE WHEN n<=19000 THEN 'dense' ELSE 'tenant-'||n END))) AS canonical
		FROM generate_series($3::integer,$4::integer) n
	), records AS (
		INSERT INTO audit.records(record_id,occurred_at,recorded_at,tenant_id,actor_kind,actor_id,subject_type,subject_id,action,outcome,canonical_record,canonical_sha256)
		SELECT 'case-'||n,'2026-12-04T12:00:00Z'::timestamptz,'2026-12-04T12:00:00Z'::timestamptz,tenant,1,'investigator','audit_investigation','case-'||n,'identity.audit.search',1,canonical,sha256(canonical) FROM bodies
		RETURNING record_id
	)
	INSERT INTO audit.investigation_intents(tenant_id,investigation_id,actor_id,audit_record_id,query_digest,audit_record_sha256,sealed,opened_at,expires_at)
	SELECT tenant,'case-'||n,'investigator',b.record_id,$2::bytea,sha256(canonical),'opaque'::bytea,clock_timestamp()-interval '2 hours',
		CASE WHEN n<=200 THEN clock_timestamp()-interval '1 hour' ELSE clock_timestamp()+interval '22 hours' END
	FROM bodies JOIN records b ON b.record_id='case-'||n`, string(canonical), template.QueryDigest[:], first, first+999); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(ctx, "ANALYZE audit.investigation_intents; ANALYZE audit.records"); err != nil {
		t.Fatal(err)
	}
	var version string
	var rows, denseRows, tableBytes, indexBytes int64
	if err := owner.QueryRow(ctx, `SELECT current_setting('server_version'),count(*),count(*) FILTER(WHERE tenant_id='dense'),pg_table_size('audit.investigation_intents'),pg_indexes_size('audit.investigation_intents') FROM audit.investigation_intents`).Scan(&version, &rows, &denseRows, &tableBytes, &indexBytes); err != nil {
		t.Fatal(err)
	}
	t.Logf("synthetic PostgreSQL %s: %d intents/%d dense, heap+toast=%d bytes, indexes=%d bytes; warm isolated loopback, no concurrent load", version, rows, denseRows, tableBytes, indexBytes)
	trace := &investigationQueryTrace{}
	config := owner.Config().Copy()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store, _ := auditpostgres.New(pool, auditpostgres.Config{})
	for _, sample := range []struct {
		tenant, investigation string
		digest                [32]byte
		found                 bool
	}{
		{"dense", "case-19000", template.QueryDigest, true}, {"tenant-20000", "case-20000", template.QueryDigest, true},
		{"dense", "absent", template.QueryDigest, false}, {"dense", "case-19000", sha256.Sum256([]byte("other")), false}, {"dense", "case-1", template.QueryDigest, false},
	} {
		var samples []time.Duration
		for range 16 {
			start := time.Now()
			got, err := store.ReadInvestigationIntent(ctx, sample.tenant, sample.investigation, "investigator", sample.digest)
			samples = append(samples, time.Since(start))
			if sample.found && (err != nil || got.AuditRecordID != sample.investigation) {
				t.Fatalf("measured lookup returned wrong record: %v", err)
			}
			if !sample.found && !errors.Is(err, auditpostgres.ErrInvestigationIntentNotFound) {
				t.Fatalf("measured mismatch disclosed custody: %v", err)
			}
		}
		slices.Sort(samples)
		t.Logf("native lookup tenant=%s case=%s found=%t: n=16 client min/median/max=%s/%s/%s", sample.tenant, sample.investigation, sample.found, samples[0], samples[8], samples[15])
	}
	var commits, duplicates []time.Duration
	for n := range 16 {
		intent := template
		intent.InvestigationID = fmt.Sprintf("new-%d", n)
		intent.AuditRecordID = intent.InvestigationID
		record := investigationAccessRecord(t, intent, "identity.audit.list", "protected")
		start := time.Now()
		result, err := store.CommitInvestigationIntent(ctx, record, intent)
		commits = append(commits, time.Since(start))
		if err != nil || result.Status != audit.AppendAccepted {
			t.Fatalf("measured first commit = %#v %v", result, err)
		}
		start = time.Now()
		result, err = store.CommitInvestigationIntent(ctx, record, intent)
		duplicates = append(duplicates, time.Since(start))
		if err != nil || result.Status != audit.AppendDuplicate {
			t.Fatalf("measured replay = %#v %v", result, err)
		}
	}
	for name, samples := range map[string][]time.Duration{"first commit": commits, "exact replay": duplicates} {
		slices.Sort(samples)
		t.Logf("native %s: n=16 client min/median/max=%s/%s/%s", name, samples[0], samples[8], samples[15])
	}
	start := time.Now()
	removed, err := store.PruneExpiredInvestigationIntents(ctx, 1)
	if err != nil || removed != 1 {
		t.Fatalf("measured prune = %d %v", removed, err)
	}
	t.Logf("native one-row prune client=%s", time.Since(start))
	// Explain the exact SQL routine bodies with their native typed arguments;
	// a Function Scan alone would hide the actual index/lock work.
	var readBody, pruneBody string
	if err := owner.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid='audit.read_investigation_intent(text,text,text,bytea)'::regprocedure`).Scan(&readBody); err != nil {
		t.Fatal(err)
	}
	readBody = strings.NewReplacer("supplied_tenant", "$1::text", "supplied_investigation", "$2::text", "supplied_actor", "$3::text", "supplied_query_digest", "$4::bytea").Replace(readBody)
	for name, args := range map[string][]any{"dense hit": {"dense", "case-19000", "investigator", template.QueryDigest[:]}, "sparse hit": {"tenant-20000", "case-20000", "investigator", template.QueryDigest[:]}, "missing": {"dense", "absent", "investigator", template.QueryDigest[:]}} {
		logInvestigationPlan(t, ctx, owner, name, readBody, args...)
	}
	if err := owner.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid='audit.prune_expired_investigation_intents(integer)'::regprocedure`).Scan(&pruneBody); err != nil {
		t.Fatal(err)
	}
	_, candidates, _ := strings.Cut(pruneBody, "FOR candidate IN")
	candidates, _, _ = strings.Cut(candidates, "LOOP")
	logInvestigationPlan(t, ctx, owner, "expiry candidate bound128", strings.ReplaceAll(candidates, "supplied_limit", "$1::integer"), int32(128))
	var expiredTuple pgtype.TID
	if err := owner.QueryRow(ctx, `SELECT ctid FROM audit.investigation_intents WHERE expires_at<=statement_timestamp() ORDER BY expires_at,tenant_id,investigation_id LIMIT 1`).Scan(&expiredTuple); err != nil {
		t.Fatal(err)
	}
	_, lockProbe, _ := strings.Cut(pruneBody, "SELECT ctid INTO locked_tid")
	lockProbe, _, _ = strings.Cut(lockProbe, ";")
	lockProbe = "SELECT ctid" + strings.ReplaceAll(lockProbe, "candidate.row_tid", "$1::tid")
	logInvestigationPlan(t, ctx, owner, "expiry exact tuple lock", lockProbe, expiredTuple)
	_, deleteProbe, _ := strings.Cut(pruneBody, "DELETE FROM")
	deleteProbe, _, _ = strings.Cut(deleteProbe, ";")
	deleteProbe = "DELETE FROM" + strings.ReplaceAll(deleteProbe, "locked_tid", "$1::tid")
	logInvestigationPlan(t, ctx, owner, "expiry exact tuple delete", deleteProbe, expiredTuple)
	start = time.Now()
	removed, err = store.PruneExpiredInvestigationIntents(ctx, 128)
	if err != nil || removed != 128 {
		t.Fatalf("measured batch128 prune = %d %v", removed, err)
	}
	t.Logf("native bound128 candidate/TID prune client=%s", time.Since(start))
	logInvestigationPlan(t, ctx, owner, "commit linked record", `SELECT * FROM audit.records WHERE record_id=$1::text`, "case-19000")
	logInvestigationPlan(t, ctx, owner, "commit association", `SELECT * FROM audit.investigation_intents WHERE tenant_id=$1::text AND investigation_id=$2::text`, "dense", "case-19000")
	trace.mu.Lock()
	defer trace.mu.Unlock()
	for sql, types := range trace.statements {
		t.Logf("executed generated SQL: %s; Go binding types: %v", sql, types)
	}
	if len(trace.statements) != 4 {
		t.Fatalf("expected append,commit,read,prune SQL identities; got %d", len(trace.statements))
	}
}

type investigationQueryTrace struct {
	mu         sync.Mutex
	statements map[string][]string
}

func (trace *investigationQueryTrace) TraceQueryStart(ctx context.Context, _ *pgx.Conn, data pgx.TraceQueryStartData) context.Context {
	if !strings.Contains(data.SQL, "audit.") {
		return ctx
	}
	types := make([]string, len(data.Args))
	for n, arg := range data.Args {
		types[n] = fmt.Sprintf("%T", arg)
	}
	trace.mu.Lock()
	defer trace.mu.Unlock()
	if trace.statements == nil {
		trace.statements = make(map[string][]string)
	}
	trace.statements[data.SQL] = types
	return ctx
}

func (*investigationQueryTrace) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

func logInvestigationPlan(t *testing.T, ctx context.Context, pool *pgxpool.Pool, name, sql string, args ...any) {
	t.Helper()
	rows, err := pool.Query(ctx, "EXPLAIN (ANALYZE,BUFFERS) "+sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		plan.WriteString(line)
		plan.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	t.Logf("%s actual routine-body plan:\n%s", name, plan.String())
	if strings.Contains(plan.String(), "Seq Scan on investigation_intents") || strings.Contains(plan.String(), "Seq Scan on records") {
		t.Fatalf("%s unexpectedly scanned the complete custody/history relation", name)
	}
}

func TestPostgreSQLInvestigationIntentValidation(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner, _ := investigationIntentFixture(t, ctx)
	store, _ := auditpostgres.New(owner, auditpostgres.Config{})
	valid := auditpostgres.InvestigationIntent{TenantID: "tenant-a", InvestigationID: "case-a", ActorID: "investigator-a", AuditRecordID: "case-a", QueryDigest: sha256.Sum256([]byte("query")), Sealed: []byte("opaque")}
	for name, change := range map[string]func(*auditpostgres.InvestigationIntent){
		"empty tenant":   func(i *auditpostgres.InvestigationIntent) { i.TenantID = "" },
		"long case":      func(i *auditpostgres.InvestigationIntent) { i.InvestigationID = strings.Repeat("a", 129) },
		"space actor":    func(i *auditpostgres.InvestigationIntent) { i.ActorID = "actor with space" },
		"unicode record": func(i *auditpostgres.InvestigationIntent) { i.AuditRecordID = "é" },
		"zero digest":    func(i *auditpostgres.InvestigationIntent) { i.QueryDigest = [32]byte{} },
		"empty seal":     func(i *auditpostgres.InvestigationIntent) { i.Sealed = nil },
		"oversized seal": func(i *auditpostgres.InvestigationIntent) { i.Sealed = make([]byte, (1<<20)+1) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := valid
			change(&changed)
			_, err := store.CommitInvestigationIntent(ctx, investigationAccessRecord(t, valid, "identity.audit.search", "protected"), changed)
			if !errors.Is(err, audit.ErrInvalidArgument) {
				t.Fatalf("invalid descriptor = %v", err)
			}
		})
	}
	for _, action := range []string{"identity.audit.export", "unregistered"} {
		if _, err := store.CommitInvestigationIntent(ctx, investigationAccessRecord(t, valid, action, "protected"), valid); !errors.Is(err, audit.ErrInvalidArgument) {
			t.Fatalf("non-access action = %v", err)
		}
	}
	if _, err := store.CommitInvestigationIntent(ctx, investigationAccessRecord(t, valid, "identity.audit.search", "standard"), valid); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("unprotected access = %v", err)
	}
	canceled, stop := context.WithCancel(ctx)
	stop()
	if _, err := store.CommitInvestigationIntent(canceled, investigationAccessRecord(t, valid, "identity.audit.search", "protected"), valid); !errors.Is(err, context.Canceled) {
		t.Fatalf("commit cancellation = %v", err)
	}
	if _, err := store.ReadInvestigationIntent(canceled, valid.TenantID, valid.InvestigationID, valid.ActorID, valid.QueryDigest); !errors.Is(err, context.Canceled) {
		t.Fatalf("read cancellation = %v", err)
	}
	maximum := valid
	maximum.TenantID, maximum.InvestigationID, maximum.ActorID, maximum.AuditRecordID = strings.Repeat("t", 128), strings.Repeat("i", 128), strings.Repeat("a", 128), strings.Repeat("i", 128)
	maximum.Sealed = bytes.Repeat([]byte{0xa5}, 1<<20)
	if result, err := store.CommitInvestigationIntent(ctx, investigationAccessRecord(t, maximum, "identity.audit.list", "protected"), maximum); err != nil || result.Status != audit.AppendAccepted {
		t.Fatalf("inclusive maximum custody = %#v %v", result, err)
	}
	if got, err := store.ReadInvestigationIntent(ctx, maximum.TenantID, maximum.InvestigationID, maximum.ActorID, maximum.QueryDigest); err != nil || !bytes.Equal(got.Sealed, maximum.Sealed) {
		t.Fatalf("maximum ciphertext read = %v", err)
	}
}

func investigationAccessRecord(t *testing.T, intent auditpostgres.InvestigationIntent, action, retention string) audit.Record {
	t.Helper()
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return intent.AuditRecordID, nil }, Clock: func() time.Time { return time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC) }})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{Action: action, OccurredAt: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC), Outcome: audit.OutcomeSucceeded, ReasonCode: "investigation", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: intent.ActorID}, Subject: audit.SubjectInput{Type: "audit_investigation", ID: intent.InvestigationID}, Context: audit.ContextInput{TenantID: intent.TenantID}, Changes: audit.ChangeSetInput{NoChange: true}, Attributes: map[string]string{"retention.class": retention}})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class"}})
	if err != nil {
		t.Fatal(err)
	}
	record, err = redactor.Redact(t.Context(), record)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func withIntentActor(i auditpostgres.InvestigationIntent, actor string) auditpostgres.InvestigationIntent {
	i.ActorID = actor
	return i
}
func withIntentSeal(i auditpostgres.InvestigationIntent, sealed []byte) auditpostgres.InvestigationIntent {
	i.Sealed = sealed
	return i
}
func withIntentDigest(i auditpostgres.InvestigationIntent, digest [32]byte) auditpostgres.InvestigationIntent {
	i.QueryDigest = digest
	return i
}

func investigationIntentFixture(t *testing.T, ctx context.Context) (*pgxpool.Pool, auditpostgres.RoleNames) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_AUDIT_TEST_DSN")
	explicit := dsn != ""
	if dsn == "" {
		fixture, err := postgrestest.Start(ctx, postgresTestConfig())
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), time.Minute)
			defer stop()
			if err := fixture.Close(cleanup); err != nil {
				t.Error(err)
			}
		})
		dsn = fixture.DSN()
	}
	config, err := pgxpool.ParseConfig(dsn)
	if err != nil || (explicit && (config.ConnConfig.Database != "identity_test" || (config.ConnConfig.Host != "127.0.0.1" && config.ConnConfig.Host != "localhost" && config.ConnConfig.Host != "::1"))) {
		t.Fatal("explicit disposable loopback identity_test database required")
	}
	admin, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(admin.Close)
	name := "audit_investigation_" + strings.ToLower(rand.Text())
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
	t.Cleanup(func() {
		pool.Close()
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error(err)
			return
		}
		for _, role := range []string{roles.Writer, roles.Reader, roles.Retention, "audit_writer", "audit_reader", "audit_retention"} {
			if role != "" {
				if _, err := admin.Exec(cleanup, "DROP ROLE "+pgx.Identifier{role}.Sanitize()); err != nil {
					t.Error(err)
				}
			}
		}
	})
	// Populate historical storage before both expansions. Migration 11 must
	// neither rewrite these bytes nor take provenance ownership of legacy rows.
	upgrade10 := migrationUpSQLFile(t, "000010_committed_query_snapshots.sql")
	upgrade11 := migrationUpSQLFile(t, "000011_investigation_intents.sql")
	prior, _, found := strings.Cut(migrationUpSQL(t), upgrade10)
	if !found {
		t.Fatal("committed query migration missing")
	}
	if _, err := pool.Exec(ctx, prior); err != nil {
		t.Fatal(err)
	}
	legacy := investigationAccessRecord(t, auditpostgres.InvestigationIntent{TenantID: "legacy-tenant", InvestigationID: "migration-legacy", ActorID: "legacy-actor", AuditRecordID: "migration-legacy"}, "identity.audit.list", "protected")
	legacyStore, _ := auditpostgres.New(pool, auditpostgres.Config{})
	if _, err := legacyStore.Append(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, upgrade10); err != nil {
		t.Fatal(err)
	}
	var before uint32
	if err := pool.QueryRow(ctx, "SELECT pg_relation_filenode('audit.records'::regclass)").Scan(&before); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, upgrade11); err != nil {
		t.Fatal(err)
	}
	var after uint32
	var retainedLegacy bool
	var canonical []byte
	if err := pool.QueryRow(ctx, "SELECT pg_relation_filenode('audit.records'::regclass), accepted_xid IS NULL, canonical_record FROM audit.records WHERE record_id=$1", legacy.ID()).Scan(&after, &retainedLegacy, &canonical); err != nil || !retainedLegacy || after != before {
		t.Fatalf("migration changed populated legacy history: %v", err)
	}
	expected, _ := audit.CanonicalJSON(legacy)
	if !bytes.Equal(canonical, expected) {
		t.Fatal("migration changed historical audit bytes")
	}
	roles = configureTestRoles(t, ctx, pool, name)
	grants, err := auditpostgres.InvestigationIntentPrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, grants); err != nil {
		t.Fatal(err)
	}
	return pool, roles
}
