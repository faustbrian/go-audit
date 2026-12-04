//go:build integration

package postgres_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpostgres "github.com/faustbrian/go-audit/postgres"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This first regression deliberately uses the SQL boundary so it can observe
// the missing routine before the new public Go declarations exist.
func TestPostgreSQLAuditExportArtifactRequiresCompleteProtectedLink(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	owner, _ := auditExportArtifactFixture(t, ctx)
	query := sha256.Sum256([]byte("opaque keyed query"))
	request := sha256.Sum256([]byte("opaque keyed request"))
	command, err := base64.RawURLEncoding.DecodeString("AQEBAQEBAQEBAQEBAQEBAQ")
	if err != nil {
		t.Fatal(err)
	}
	var staged bool
	err = owner.QueryRow(ctx, `SELECT audit.stage_audit_export_artifact(
		$1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text,$8::integer,$9::bytea)`,
		"tenant-a", command, "investigator-a", "case-a", query[:], request[:], "export-a", int32(1), []byte("sealed manifest")).Scan(&staged)
	if err != nil {
		t.Fatalf("stage bounded export artifact routine unavailable: %v", err)
	}
	if staged {
		t.Fatal("artifact without original investigation was staged")
	}
}

func TestPostgreSQLAuditExportArtifactCustody(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	owner, roles := auditExportArtifactFixture(t, ctx)
	writerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Writer)
	readerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	retentionPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Retention)
	writer, _ := auditpostgres.New(writerPool, auditpostgres.Config{})
	reader, _ := auditpostgres.New(readerPool, auditpostgres.Config{})
	retention, _ := auditpostgres.New(retentionPool, auditpostgres.Config{})
	intent := auditpostgres.InvestigationIntent{TenantID: "tenant-a", InvestigationID: "case-a", ActorID: "investigator-a", AuditRecordID: "case-a", QueryDigest: sha256.Sum256([]byte("opaque keyed query")), Sealed: []byte("sealed descriptor")}
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, intent, "identity.audit.search", "protected"), intent); err != nil {
		t.Fatal(err)
	}
	command, _ := identity.ParseCommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	scope := auditpostgres.AuditExportArtifactScope{TenantID: intent.TenantID, CommandID: command, ActorID: intent.ActorID, InvestigationID: intent.InvestigationID, QueryDigest: intent.QueryDigest, RequestDigest: sha256.Sum256([]byte("opaque keyed request")), AuditRecordID: "export-a"}
	manifest := []byte("sealed manifest")
	chunks := [][]byte{[]byte("sealed first chunk"), []byte("sealed final chunk")}
	stage := func(q artifactQueryer, changed auditpostgres.AuditExportArtifactScope, count int32, sealed []byte) bool {
		t.Helper()
		args := append(artifactScopeArgs(t, changed), count, sealed)
		var matched bool
		if err := q.QueryRow(ctx, artifactStageSQL, args...).Scan(&matched); err != nil {
			t.Fatal(err)
		}
		return matched
	}
	stageChunk := func(changed auditpostgres.AuditExportArtifactScope, index int32, sealed []byte) bool {
		t.Helper()
		var matched bool
		args := append(artifactScopeArgs(t, changed), index, sealed)
		if err := writerPool.QueryRow(ctx, artifactChunkSQL, args...).Scan(&matched); err != nil {
			t.Fatal(err)
		}
		return matched
	}
	ready := func() bool {
		t.Helper()
		var matched bool
		if err := writerPool.QueryRow(ctx, artifactReadySQL, artifactScopeArgs(t, scope)...).Scan(&matched); err != nil {
			t.Fatal(err)
		}
		return matched
	}
	assertHidden := func(scope auditpostgres.AuditExportArtifactScope) {
		t.Helper()
		if _, err := reader.ReadAuditExportArtifact(ctx, scope); !errors.Is(err, auditpostgres.ErrAuditExportArtifactNotFound) {
			t.Fatalf("unavailable manifest disclosed: %v", err)
		}
		if _, err := reader.ReadAuditExportArtifactChunk(ctx, scope, 0); !errors.Is(err, auditpostgres.ErrAuditExportArtifactNotFound) {
			t.Fatalf("unavailable chunk disclosed: %v", err)
		}
	}
	if !stage(writerPool, scope, 2, manifest) || ready() {
		t.Fatal("manifest rejected or incomplete artifact accepted")
	}
	assertHidden(scope)
	var expiry, originalExpiry time.Time
	if err := owner.QueryRow(ctx, `SELECT artifact.expires_at,intent.expires_at FROM audit.audit_export_artifacts artifact JOIN audit.investigation_intents intent USING(tenant_id,investigation_id) WHERE artifact.command_id=$1`, artifactScopeArgs(t, scope)[1]).Scan(&expiry, &originalExpiry); err != nil || expiry != originalExpiry {
		t.Fatalf("artifact did not inherit exact original expiry: %v", err)
	}
	if !stage(writerPool, scope, 2, manifest) || !stageChunk(scope, 0, chunks[0]) || !stageChunk(scope, 0, chunks[0]) {
		t.Fatal("exact stage replay rejected")
	}
	if stage(writerPool, scope, 2, []byte("different manifest")) || stageChunk(scope, 0, []byte("different chunk")) || stageChunk(scope, 2, chunks[0]) {
		t.Fatal("changed or out-of-range artifact accepted")
	}
	if ready() {
		t.Fatal("partial artifact is ready")
	}
	assertHidden(scope)
	if !stageChunk(scope, 1, chunks[1]) || ready() {
		t.Fatal("chunk rejected or complete unlinked artifact released")
	}
	assertHidden(scope)
	// Raw writer append is not enough: command ownership is a separate immutable
	// relation, and neither an original search event nor an orphan export grants it.
	export := artifactExportRecord(t, scope, "protected", artifactEvidenceDigest(scope))
	if _, err := writer.Append(ctx, export); err != nil {
		t.Fatal(err)
	}
	assertHidden(scope)
	appendArtifactExportBinding(t, ctx, writerPool, scope, 0, export)
	if !ready() {
		t.Fatal("complete protected command-linked artifact not ready")
	}
	// No process-local state or retained transaction is needed for ciphertext.
	reopenedPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	reopened, _ := auditpostgres.New(reopenedPool, auditpostgres.Config{})
	got, err := reopened.ReadAuditExportArtifact(ctx, scope)
	if err != nil || got.Scope != scope || got.ChunkCount != 2 || !bytes.Equal(got.SealedManifest, manifest) {
		t.Fatalf("reconnected exact manifest = %#v, %v", got, err)
	}
	if _, err := owner.Exec(ctx, migrationDownSQL(t)); err == nil {
		t.Fatal("destructive latest migration Down was accepted")
	} else if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != "55000" {
		t.Fatalf("latest migration Down did not use established refusal: %v", err)
	}
	if retained, err := reopened.ReadAuditExportArtifact(ctx, scope); err != nil || !bytes.Equal(retained.SealedManifest, manifest) {
		t.Fatalf("rejected Down lost retained artifact: %v", err)
	}
	for index, expected := range chunks {
		sealed, err := reopened.ReadAuditExportArtifactChunk(ctx, scope, uint32(index))
		if err != nil || !bytes.Equal(sealed, expected) {
			t.Fatalf("reconnected chunk %d = %q, %v", index, sealed, err)
		}
	}
	if _, err := reader.ReadAuditExportArtifactChunk(ctx, scope, 2); !errors.Is(err, auditpostgres.ErrAuditExportArtifactNotFound) {
		t.Fatalf("nonexistent chunk = %v", err)
	}
	for name, changed := range map[string]auditpostgres.AuditExportArtifactScope{
		"tenant":        artifactScopeChanged(scope, "tenant"),
		"command":       artifactScopeChanged(scope, "command"),
		"actor":         artifactScopeChanged(scope, "actor"),
		"investigation": artifactScopeChanged(scope, "investigation"),
		"query":         artifactScopeChanged(scope, "query"),
		"request":       artifactScopeChanged(scope, "request"),
		"audit":         artifactScopeChanged(scope, "audit"),
	} {
		t.Run("exact "+name, func(t *testing.T) { assertHidden(changed) })
	}
	if !stage(writerPool, scope, 2, manifest) {
		t.Fatal("completed exact replay rejected")
	}
	var replayExpiry time.Time
	if err := owner.QueryRow(ctx, `SELECT expires_at FROM audit.audit_export_artifacts WHERE tenant_id=$1 AND command_id=$2`, artifactScopeArgs(t, scope)[:2]...).Scan(&replayExpiry); err != nil || replayExpiry != expiry {
		t.Fatalf("replay refreshed expiry: %v", err)
	}
	for _, pool := range []*pgxpool.Pool{writerPool, readerPool, retentionPool} {
		for _, table := range []string{"audit.audit_export_artifacts", "audit.audit_export_artifact_chunks"} {
			var count int
			err := pool.QueryRow(ctx, "SELECT count(*) FROM "+table).Scan(&count)
			if failure, ok := errors.AsType[*pgconn.PgError](err); !ok || failure.Code != "42501" {
				t.Fatalf("raw artifact table not denied: %v", err)
			}
		}
	}
	if _, err := writer.ReadAuditExportArtifact(ctx, scope); err == nil {
		t.Fatal("writer has ciphertext read grant")
	}
	if _, err := retention.ReadAuditExportArtifact(ctx, scope); err == nil {
		t.Fatal("retention has ciphertext read grant")
	}
	if _, err := reader.PruneExpiredAuditExportArtifacts(ctx, 1); err == nil {
		t.Fatal("reader has prune grant")
	}
	// Neither Go entry point accepts a zero Work; the primary owns real Work
	// composition and verifies these same helpers in its feature transaction.
	artifact := auditpostgres.AuditExportArtifact{Scope: scope, SealedManifest: manifest, ChunkCount: 2}
	if err := auditpostgres.StageAuditExportArtifact(ctx, kernel.Work{}, artifact); err == nil {
		t.Fatal("zero Work staged manifest")
	}
	if err := auditpostgres.StageAuditExportArtifactChunk(ctx, kernel.Work{}, scope, 0, chunks[0]); err == nil {
		t.Fatal("zero Work staged chunk")
	}
	if err := auditpostgres.CheckAuditExportArtifact(ctx, kernel.Work{}, scope); err == nil {
		t.Fatal("zero Work passed final check")
	}
	// Original intent expiry is authoritative, even if artifact bytes remain.
	if _, err := owner.Exec(ctx, `UPDATE audit.investigation_intents SET expires_at=statement_timestamp()-interval '1 second' WHERE tenant_id=$1 AND investigation_id=$2`, scope.TenantID, scope.InvestigationID); err != nil {
		t.Fatal(err)
	}
	assertHidden(scope)
	if ready() || stage(writerPool, scope, 2, manifest) || stageChunk(scope, 0, chunks[0]) {
		t.Fatal("expired original intent resurrected export")
	}
	if _, err := owner.Exec(ctx, `UPDATE audit.audit_export_artifacts SET expires_at=statement_timestamp()-interval '1 second' WHERE tenant_id=$1 AND command_id=$2`, artifactScopeArgs(t, scope)[:2]...); err != nil {
		t.Fatal(err)
	}
	if count, err := retention.PruneExpiredAuditExportArtifacts(ctx, 1); err != nil || count != 1 {
		t.Fatalf("bounded artifact prune = %d, %v", count, err)
	}
	var remaining int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM audit.audit_export_artifact_chunks WHERE tenant_id=$1 AND command_id=$2`, artifactScopeArgs(t, scope)[:2]...).Scan(&remaining); err != nil || remaining != 0 {
		t.Fatalf("prune left chunks: %d, %v", remaining, err)
	}
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE record_id IN ($1,$2)`, scope.InvestigationID, scope.AuditRecordID).Scan(&remaining); err != nil || remaining != 2 {
		t.Fatalf("prune removed immutable access/export audit: %d, %v", remaining, err)
	}
}

func TestPostgreSQLAuditExportArtifactBoundsRollbackAndProtectedEvidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	owner, roles := auditExportArtifactFixture(t, ctx)
	writerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Writer)
	readerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	writer, _ := auditpostgres.New(writerPool, auditpostgres.Config{})
	reader, _ := auditpostgres.New(readerPool, auditpostgres.Config{})
	intent := auditpostgres.InvestigationIntent{TenantID: "tenant-a", InvestigationID: "case-a", ActorID: "investigator-a", AuditRecordID: "case-a", QueryDigest: sha256.Sum256([]byte("opaque query")), Sealed: []byte("sealed descriptor")}
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, intent, "identity.audit.list", "protected"), intent); err != nil {
		t.Fatal(err)
	}
	newScope := func(name string) auditpostgres.AuditExportArtifactScope {
		t.Helper()
		command, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		return auditpostgres.AuditExportArtifactScope{TenantID: intent.TenantID, CommandID: command, ActorID: intent.ActorID, InvestigationID: intent.InvestigationID, QueryDigest: intent.QueryDigest, RequestDigest: sha256.Sum256([]byte("opaque request")), AuditRecordID: "export-" + name}
	}
	stage := func(q artifactQueryer, scope auditpostgres.AuditExportArtifactScope, count int32, manifest []byte) bool {
		t.Helper()
		var matched bool
		args := append(artifactScopeArgs(t, scope), count, manifest)
		if err := q.QueryRow(ctx, artifactStageSQL, args...).Scan(&matched); err != nil {
			t.Fatal(err)
		}
		return matched
	}
	for _, name := range []string{"standard", "wrong-evidence", "wrong-human", "wrong-event-slot", "empty-complete"} {
		t.Run(name, func(t *testing.T) {
			scope := newScope(name)
			if !stage(writerPool, scope, 0, []byte("sealed empty manifest")) {
				t.Fatal("zero-chunk manifest rejected")
			}
			class, evidence, eventScope := "protected", artifactEvidenceDigest(scope), scope
			var eventIndex int32
			switch name {
			case "standard":
				class = "standard"
			case "wrong-evidence":
				evidence = hex.EncodeToString(make([]byte, 32))
			case "wrong-human":
				eventScope.ActorID = "other-human"
			case "wrong-event-slot":
				eventIndex = 1
			}
			appendArtifactExportBinding(t, ctx, writerPool, eventScope, eventIndex, artifactExportRecord(t, eventScope, class, evidence))
			got, err := reader.ReadAuditExportArtifact(ctx, scope)
			if name == "empty-complete" {
				if err != nil || got.ChunkCount != 0 {
					t.Fatalf("complete zero-chunk manifest = %#v, %v", got, err)
				}
				return
			}
			if !errors.Is(err, auditpostgres.ErrAuditExportArtifactNotFound) {
				t.Fatalf("invalid protected export link released manifest: %v", err)
			}
		})
	}
	maximum := newScope("maximum")
	if !stage(writerPool, maximum, 128, bytes.Repeat([]byte{7}, 128<<10)) {
		t.Fatal("inclusive manifest/count maximum rejected")
	}
	for _, test := range []struct {
		name  string
		index int32
		size  int
		want  bool
	}{
		{name: "inclusive chunk maximum", index: 127, size: (512 << 10) + 1024, want: true},
		{name: "chunk too large", index: 0, size: (512 << 10) + 1025},
		{name: "empty chunk", index: 0},
		{name: "negative index", index: -1, size: 1},
		{name: "index above ceiling", index: 128, size: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			var matched bool
			args := append(artifactScopeArgs(t, maximum), test.index, bytes.Repeat([]byte{3}, test.size))
			if err := writerPool.QueryRow(ctx, artifactChunkSQL, args...).Scan(&matched); err != nil || matched != test.want {
				t.Fatalf("chunk boundary = %t, %v", matched, err)
			}
		})
	}
	for _, test := range []struct {
		name  string
		count int32
		size  int
	}{
		{name: "manifest-too-large", count: 1, size: (128 << 10) + 1},
		{name: "empty-manifest", count: 1},
		{name: "count-too-large", count: 129, size: 1},
		{name: "negative-count", count: -1, size: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			if stage(writerPool, newScope(test.name), test.count, bytes.Repeat([]byte{4}, test.size)) {
				t.Fatal("out-of-bound manifest accepted")
			}
		})
	}
	rolledBack := newScope("rollback")
	tx, err := writerPool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if !stage(tx, rolledBack, 0, []byte("sealed rollback")) {
		t.Fatal("transactional stage rejected")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM audit.audit_export_artifacts WHERE tenant_id=$1 AND command_id=$2`, artifactScopeArgs(t, rolledBack)[:2]...).Scan(&count); err != nil || count != 0 {
		t.Fatalf("rollback retained manifest: %d, %v", count, err)
	}
}

func TestPostgreSQLAuditExportArtifactPruneBoundsLockedPrefix(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
	defer cancel()
	owner, roles := auditExportArtifactFixture(t, ctx)
	retentionPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Retention)
	retention, _ := auditpostgres.New(retentionPool, auditpostgres.Config{})
	// This owner-only fixture deliberately needs no decryptable payload or
	// linked audit. Expired orphan custody must be prunable, never readable.
	if _, err := owner.Exec(ctx, `INSERT INTO audit.audit_export_artifacts
		(tenant_id,command_id,actor_id,investigation_id,query_digest,request_digest,audit_record_id,chunk_count,sealed_manifest,expires_at)
		SELECT 'tenant',decode(lpad(to_hex(n),32,'0'),'hex'),'human','case',sha256('query'::bytea),sha256('request'::bytea),'prune-'||n,2,'sealed'::bytea,statement_timestamp()-interval '1 hour' FROM generate_series(1,130) n;
		INSERT INTO audit.audit_export_artifact_chunks(tenant_id,command_id,chunk_index,sealed)
		SELECT tenant_id,command_id,n,'sealed'::bytea FROM audit.audit_export_artifacts CROSS JOIN generate_series(0,1) n`); err != nil {
		t.Fatal(err)
	}
	held, err := owner.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = held.Rollback(ctx) }()
	if _, err := held.Exec(ctx, `SELECT 1 FROM audit.audit_export_artifacts WHERE tenant_id='tenant' AND command_id=decode(lpad('1',32,'0'),'hex') FOR UPDATE`); err != nil {
		t.Fatal(err)
	}
	if removed, err := retention.PruneExpiredAuditExportArtifacts(ctx, 1); err != nil || removed != 0 {
		t.Fatalf("prune walked beyond locked one-row candidate prefix: %d, %v", removed, err)
	}
	if err := held.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for _, want := range []uint32{128, 2, 0} {
		if removed, err := retention.PruneExpiredAuditExportArtifacts(ctx, 128); err != nil || removed != want {
			t.Fatalf("bounded manifest batch = %d, %v; want %d", removed, err, want)
		}
	}
	var chunks int
	if err := owner.QueryRow(ctx, `SELECT count(*) FROM audit.audit_export_artifact_chunks`).Scan(&chunks); err != nil || chunks != 0 {
		t.Fatalf("bounded prune retained children: %d, %v", chunks, err)
	}
}

func TestPostgreSQLAuditExportArtifactQueryBounds(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Minute)
	defer cancel()
	owner, roles := auditExportArtifactFixture(t, ctx)
	writerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Writer)
	readerPool := committedQueryRolePool(t, ctx, owner.Config(), roles.Reader)
	writer, _ := auditpostgres.New(writerPool, auditpostgres.Config{})
	reader, _ := auditpostgres.New(readerPool, auditpostgres.Config{})
	intent := auditpostgres.InvestigationIntent{TenantID: "dense", InvestigationID: "measure-case", ActorID: "human", AuditRecordID: "measure-case", QueryDigest: sha256.Sum256([]byte("opaque query")), Sealed: []byte("sealed descriptor")}
	if _, err := writer.CommitInvestigationIntent(ctx, investigationAccessRecord(t, intent, "identity.audit.list", "protected"), intent); err != nil {
		t.Fatal(err)
	}
	command, _ := identity.ParseCommandID("AQEBAQEBAQEBAQEBAQEBAQ")
	scope := auditpostgres.AuditExportArtifactScope{TenantID: intent.TenantID, CommandID: command, ActorID: intent.ActorID, InvestigationID: intent.InvestigationID, QueryDigest: intent.QueryDigest, RequestDigest: sha256.Sum256([]byte("opaque request")), AuditRecordID: "measure-export"}
	export := artifactExportRecord(t, scope, "protected", artifactEvidenceDigest(scope))
	canonical, _ := audit.CanonicalJSON(export)
	// Finite synthetic scale: 20k unrelated artifacts/history, 19k in one dense
	// tenant, sparse tenants, expired/live records and a separate 128-chunk
	// 64 MiB-class target. This does not claim unknown deployment volumes.
	for first := int32(1); first <= 20000; first += 1000 {
		if _, err := owner.Exec(ctx, `WITH bodies AS MATERIALIZED (
			SELECT n,CASE WHEN n<=19000 THEN 'dense' ELSE 'sparse-'||n END AS tenant,
			decode(lpad(to_hex(n),32,'0'),'hex') AS command,
			audit.canonical_record(jsonb_set(jsonb_set($1::jsonb,'{id}',to_jsonb('noise-'||n)),
			'{context,tenant_id}',to_jsonb(CASE WHEN n<=19000 THEN 'dense' ELSE 'sparse-'||n END))) AS canonical
			FROM generate_series($4::integer,$5::integer) n
		), records AS (
			INSERT INTO audit.records(record_id,occurred_at,recorded_at,tenant_id,actor_kind,actor_id,subject_type,subject_id,action,outcome,canonical_record,canonical_sha256)
			SELECT 'noise-'||n,'2026-12-04T12:00:00Z'::timestamptz,'2026-12-04T12:00:00Z'::timestamptz,tenant,1,'human','audit_investigation','measure-case','identity.audit.export',1,canonical,sha256(canonical) FROM bodies RETURNING record_id
		)
		INSERT INTO audit.audit_export_artifacts(tenant_id,command_id,actor_id,investigation_id,query_digest,request_digest,audit_record_id,chunk_count,sealed_manifest,expires_at)
		SELECT tenant,command,'human','measure-case',$2::bytea,$3::bytea,b.record_id,2,'sealed'::bytea,
		CASE WHEN n<=200 THEN statement_timestamp()-interval '1 hour' ELSE statement_timestamp()+interval '22 hours' END
		FROM bodies JOIN records b ON b.record_id='noise-'||n`, string(canonical), scope.QueryDigest[:], scope.RequestDigest[:], first, first+999); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := owner.Exec(ctx, `INSERT INTO audit.audit_export_artifact_chunks(tenant_id,command_id,chunk_index,sealed)
		SELECT tenant_id,command_id,n,'sealed'::bytea FROM audit.audit_export_artifacts CROSS JOIN generate_series(0,1) n;
		ANALYZE audit.audit_export_artifacts; ANALYZE audit.audit_export_artifact_chunks; ANALYZE audit.records; ANALYZE audit.identity_command_bindings`); err != nil {
		t.Fatal(err)
	}
	trace := &investigationQueryTrace{}
	writerPool = artifactTracePool(t, ctx, writerPool, trace)
	readerPool = artifactTracePool(t, ctx, readerPool, trace)
	reader, _ = auditpostgres.New(readerPool, auditpostgres.Config{})
	args := artifactScopeArgs(t, scope)
	var staged bool
	if err := writerPool.QueryRow(ctx, artifactStageSQL, append(args, int32(128), []byte("sealed manifest"))...).Scan(&staged); err != nil || !staged {
		t.Fatalf("measured manifest stage = %t, %v", staged, err)
	}
	chunk := make([]byte, (512<<10)+1024)
	if _, err := rand.Read(chunk); err != nil {
		t.Fatal(err)
	}
	stageStart := time.Now()
	for index := range 128 {
		if err := writerPool.QueryRow(ctx, artifactChunkSQL, append(args, int32(index), chunk)...).Scan(&staged); err != nil || !staged {
			t.Fatalf("measured chunk stage %d = %t, %v", index, staged, err)
		}
	}
	t.Logf("native maximum128 chunk stage: 128 one-chunk statements, ciphertext=%d bytes, client=%s", 128*len(chunk), time.Since(stageStart))
	appendArtifactExportBinding(t, ctx, writerPool, scope, 0, export)
	if err := writerPool.QueryRow(ctx, artifactReadySQL, args...).Scan(&staged); err != nil || !staged {
		t.Fatalf("measured ready = %t, %v", staged, err)
	}
	if _, err := owner.Exec(ctx, `ANALYZE audit.identity_command_bindings`); err != nil {
		t.Fatal(err)
	}
	var version string
	var parents, children, heap, indexes int64
	if err := owner.QueryRow(ctx, `SELECT current_setting('server_version'),(SELECT count(*) FROM audit.audit_export_artifacts),(SELECT count(*) FROM audit.audit_export_artifact_chunks),pg_table_size('audit.audit_export_artifact_chunks'),pg_indexes_size('audit.audit_export_artifact_chunks')`).Scan(&version, &parents, &children, &heap, &indexes); err != nil {
		t.Fatal(err)
	}
	t.Logf("synthetic PostgreSQL %s: parents=%d, chunks=%d, child heap+toast=%d bytes indexes=%d bytes; warm isolated loopback, no concurrent load", version, parents, children, heap, indexes)
	for name, lookup := range map[string]auditpostgres.AuditExportArtifactScope{"dense-found": scope, "dense-absent": artifactScopeChanged(scope, "command"), "sparse-absent": artifactScopeChanged(scope, "tenant"), "wrong-request": artifactScopeChanged(scope, "request")} {
		var samples []time.Duration
		for range 8 {
			start := time.Now()
			_, err := reader.ReadAuditExportArtifact(ctx, lookup)
			samples = append(samples, time.Since(start))
			if name == "dense-found" && err != nil || name != "dense-found" && !errors.Is(err, auditpostgres.ErrAuditExportArtifactNotFound) {
				t.Fatalf("measured manifest %s = %v", name, err)
			}
		}
		slices.Sort(samples)
		t.Logf("native %s manifest n=8 client min/median/max=%s/%s/%s", name, samples[0], samples[4], samples[7])
	}
	for sample := range 3 {
		start := time.Now()
		for index := range 128 {
			sealed, err := reader.ReadAuditExportArtifactChunk(ctx, scope, uint32(index))
			if err != nil || !bytes.Equal(sealed, chunk) {
				t.Fatalf("maximum stream chunk %d: %v", index, err)
			}
		}
		t.Logf("native full maximum128 stream sample=%d: 128 ready checks + 128 exact reads, ciphertext=%d bytes, client=%s", sample, 128*len(chunk), time.Since(start))
	}
	var readyBody, readBody, chunkBody string
	for signature, target := range map[string]*string{
		"audit.audit_export_artifact_ready(text,bytea,text,text,bytea,bytea,text)":              &readyBody,
		"audit.read_audit_export_artifact(text,bytea,text,text,bytea,bytea,text)":               &readBody,
		"audit.read_audit_export_artifact_chunk(text,bytea,text,text,bytea,bytea,text,integer)": &chunkBody,
	} {
		if err := owner.QueryRow(ctx, `SELECT prosrc FROM pg_proc WHERE oid=$1::regprocedure`, signature).Scan(target); err != nil {
			t.Fatal(err)
		}
	}
	replace := strings.NewReplacer("supplied_tenant", "$1::text", "supplied_command", "$2::bytea", "supplied_actor", "$3::text", "supplied_investigation", "$4::text", "supplied_query", "$5::bytea", "supplied_request", "$6::bytea", "supplied_audit_id", "$7::text", "supplied_index", "$8::integer")
	logInvestigationPlan(t, ctx, owner, "complete ready exact relation", replace.Replace(readyBody), args...)
	assertArtifactIndexedReadyPlan(t, ctx, owner, replace.Replace(readyBody), args...)
	logInvestigationPlan(t, ctx, owner, "manifest exact relation", replace.Replace(readBody), args...)
	logInvestigationPlan(t, ctx, owner, "maximum chunk127 exact relation", replace.Replace(chunkBody), append(args, int32(127))...)
	logInvestigationPlan(t, ctx, owner, "manifest exact replay statement", artifactStageSQL, append(args, int32(128), []byte("sealed manifest"))...)
	logInvestigationPlan(t, ctx, owner, "chunk exact replay statement", artifactChunkSQL, append(args, int32(127), chunk)...)
	logInvestigationPlan(t, ctx, owner, "prune candidate128", `SELECT ctid,tenant_id,command_id FROM audit.audit_export_artifacts WHERE expires_at<=statement_timestamp() ORDER BY expires_at,tenant_id,command_id LIMIT $1::integer`, int32(128))
	logInvestigationPlan(t, ctx, owner, "prune exact parent children", `SELECT chunk_index FROM audit.audit_export_artifact_chunks WHERE tenant_id=$1::text AND command_id=$2::bytea`, "dense", bytes.Repeat([]byte{0}, 16))
	start := time.Now()
	var removed int
	measuredOwner := artifactTracePool(t, ctx, owner, trace)
	if err := measuredOwner.QueryRow(ctx, `SELECT audit.prune_expired_audit_export_artifacts($1::integer)`, int32(128)).Scan(&removed); err != nil || removed != 128 {
		t.Fatalf("measured prune batch = %d, %v", removed, err)
	}
	t.Logf("native expired128 manifests +256 children prune client=%s", time.Since(start))
	trace.mu.Lock()
	defer trace.mu.Unlock()
	for sql, types := range trace.statements {
		t.Logf("executed generated SQL: %s; Go binding types: %v", sql, types)
	}
}

func artifactTracePool(t *testing.T, ctx context.Context, base *pgxpool.Pool, trace *investigationQueryTrace) *pgxpool.Pool {
	t.Helper()
	config := base.Config()
	config.ConnConfig.Tracer = trace
	pool, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func assertArtifactIndexedReadyPlan(t *testing.T, ctx context.Context, pool *pgxpool.Pool, sql string, args ...any) {
	t.Helper()
	rows, err := pool.Query(ctx, "EXPLAIN (ANALYZE,BUFFERS) "+sql, args...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"record_identities", "records", "audit_export_artifacts", "audit_export_artifact_chunks"} {
			if strings.Contains(line, "Seq Scan on "+table+" ") {
				t.Fatalf("exact artifact readiness scanned complete scaled relation: %s", strings.TrimSpace(line))
			}
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
}

const artifactStageSQL = `SELECT audit.stage_audit_export_artifact($1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text,$8::integer,$9::bytea)`
const artifactChunkSQL = `SELECT audit.stage_audit_export_artifact_chunk($1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text,$8::integer,$9::bytea)`
const artifactReadySQL = `SELECT audit.audit_export_artifact_ready($1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text)`

type artifactQueryer interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func artifactScopeArgs(t *testing.T, scope auditpostgres.AuditExportArtifactScope) []any {
	t.Helper()
	command, err := base64.RawURLEncoding.DecodeString(string(scope.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	return []any{scope.TenantID, command, scope.ActorID, scope.InvestigationID, scope.QueryDigest[:], scope.RequestDigest[:], scope.AuditRecordID}
}

func auditExportArtifactFixture(t *testing.T, ctx context.Context) (*pgxpool.Pool, auditpostgres.RoleNames) {
	t.Helper()
	owner, roles := investigationIntentFixture(t, ctx)
	if _, err := owner.Exec(ctx, migrationUpSQLFile(t, "000012_audit_export_artifacts.sql")); err != nil {
		t.Fatal(err)
	}
	grants, err := auditpostgres.AuditExportArtifactPrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, grants); err != nil {
		t.Fatal(err)
	}
	return owner, roles
}

func artifactEvidenceDigest(scope auditpostgres.AuditExportArtifactScope) string {
	hash := sha256.New()
	_, _ = hash.Write([]byte("identity.audit.export/evidence/v1\x00"))
	_, _ = hash.Write(scope.QueryDigest[:])
	_, _ = hash.Write(scope.RequestDigest[:])
	return hex.EncodeToString(hash.Sum(nil))
}

func artifactExportRecord(t *testing.T, scope auditpostgres.AuditExportArtifactScope, class, evidence string) audit.Record {
	t.Helper()
	now := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return scope.AuditRecordID, nil }, Clock: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{Action: "identity.audit.export", OccurredAt: now, Outcome: audit.OutcomeSucceeded, ReasonCode: "investigation", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: scope.ActorID}, Subject: audit.SubjectInput{Type: "audit_investigation", ID: scope.InvestigationID}, Context: audit.ContextInput{TenantID: scope.TenantID}, Changes: audit.ChangeSetInput{NoChange: true}, Attributes: map[string]string{"retention.class": class, "command.id": string(scope.CommandID), "identity.profile": "identity.security.v1", "query_projection_digest": evidence}})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"retention.class", "command.id", "identity.profile", "query_projection_digest"}})
	if err != nil {
		t.Fatal(err)
	}
	record, err = redactor.Redact(t.Context(), record)
	if err != nil {
		t.Fatal(err)
	}
	return record
}

func appendArtifactExportBinding(t *testing.T, ctx context.Context, pool *pgxpool.Pool, scope auditpostgres.AuditExportArtifactScope, eventIndex int32, record audit.Record) {
	t.Helper()
	canonical, err := audit.CanonicalJSON(record)
	if err != nil {
		t.Fatal(err)
	}
	var status int16
	command := artifactScopeArgs(t, scope)[1]
	digest := sha256.Sum256([]byte("opaque command binding"))
	if err := pool.QueryRow(ctx, `SELECT audit.append_identity_record($1::text,$2::bytea,$3::integer,1,$4::bytea,$5::bytea)`, scope.TenantID, command, eventIndex, digest[:], canonical).Scan(&status); err != nil || status != 1 && status != 2 {
		t.Fatalf("protected command export append = %d, %v", status, err)
	}
}

func artifactScopeChanged(scope auditpostgres.AuditExportArtifactScope, field string) auditpostgres.AuditExportArtifactScope {
	switch field {
	case "tenant":
		scope.TenantID = "other-tenant"
	case "command":
		scope.CommandID = "AgICAgICAgICAgICAgICAg"
	case "actor":
		scope.ActorID = "other-human"
	case "investigation":
		scope.InvestigationID = "other-case"
	case "query":
		scope.QueryDigest[0] ^= 1
	case "request":
		scope.RequestDigest[0] ^= 1
	case "audit":
		scope.AuditRecordID = "other-export"
	}
	return scope
}
