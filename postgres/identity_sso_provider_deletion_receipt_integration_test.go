//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	identity "github.com/faustbrian/go-identity"
	"github.com/jackc/pgx/v5"
)

// The primary composition runner supplies its existing disposable service; this
// bounded test never starts services or shares application schemas.
func TestSSOProviderDeletionAuditReceiptStorage(t *testing.T) {
	dsn := os.Getenv("IDENTITY_AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("explicit disposable loopback identity_test DSN required; no service startup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	config, err := pgx.ParseConfig(dsn)
	if err != nil || config.Database != "identity_test" || config.Host != "127.0.0.1" && config.Host != "localhost" && config.Host != "::1" {
		t.Fatal("disposable loopback identity_test database required")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close(context.Background())
	id, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "audit_receipt_" + string(id)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	defer func() {
		if _, err := admin.Exec(context.Background(), "DROP DATABASE "+quoted); err != nil {
			t.Error("disposable database cleanup", err)
		}
	}()
	config.Database = name
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close(context.Background())
	if _, err := conn.Exec(ctx, "CREATE SCHEMA audit"); err != nil {
		t.Fatal(err)
	}
	source, err := fs.ReadFile(Migrations(), "000007_identity_sso_provider_deletion_acknowledgements.sql")
	if err != nil {
		t.Fatal(err)
	}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(context.Background())
	if _, err := tx.Exec(ctx, strings.Split(string(source), "-- +migrations Down")[0]); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	scope, proof := providerDeletionAuditProof()
	key, _ := identity.NewLifecycleAcknowledgementEvidenceKey(2, [32]byte{2})
	stamp := time.UnixMicro(12)
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "audit", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: proof.EventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: stamp.UnixMicro()}, key)
	if err != nil {
		t.Fatal(err)
	}
	wire, _ := ack.MarshalBinary()
	rawCascade, _ := scope.cascadeBytes()
	command, _ := providerDeletionCommandBytes(proof.OriginalBinding.CommandID)
	checkpointID, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	checkpoint, _ := providerDeletionCommandBytes(checkpointID)
	digest, _ := proof.bindingDigest(scope, "tenant-a")
	if _, err := conn.Exec(ctx, insertSSOProviderDeletionAcknowledgement, "tenant-a", scope.OrganizationID, scope.ProviderID, rawCascade, "1", checkpoint, command, digest[:], stamp, int64(2), wire); err != nil {
		t.Fatal(err)
	}
	store := &Store{pool: conn}
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{2: key}
	if got, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, "tenant-a", scope, keys); err != nil || got.CommandID != checkpointID || got.OriginalCommandID != proof.OriginalBinding.CommandID || got.BindingDigest != digest {
		t.Fatal("committed retained observation", err)
	}
	if _, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, "tenant-b", scope, keys); err != ErrSSOProviderDeletionAcknowledgementAbsent {
		t.Fatal("cross-tenant receipt disclosed", err)
	}
	if _, err := store.ObserveSSOProviderDeletionAcknowledgement(ctx, "tenant-a", scope, nil); err == nil {
		t.Fatal("missing retained signing key accepted")
	}
	if _, err := conn.Exec(ctx, `INSERT INTO audit.sso_provider_deletion_acknowledgements
 (tenant_id,organization_id,provider_id,cascade_id,generation,command_id,original_command_id,binding_digest,occurred_at,key_version,acknowledgement)
 SELECT CASE WHEN n<=90000 THEN 'hot' ELSE 'sparse' END,'organization','provider',decode(md5(n::text),'hex'),1,
 decode(md5(('command-'||n)::text),'hex'),decode(md5(('original-'||n)::text),'hex'),decode(repeat('ab',32),'hex'),clock_timestamp(),1,decode('01','hex')
 FROM generate_series(1,100000) n;
 ANALYZE audit.sso_provider_deletion_acknowledgements`); err != nil {
		t.Fatal(err)
	}
	for _, scope := range []struct {
		tenant       string
		n            int
		organization string
		want         int
	}{
		{"hot", 1, "organization", 1}, {"sparse", 99999, "organization", 1}, {"missing", 1, "organization", 0}, {"hot", 1, "wrong", 0},
	} {
		var cascade []byte
		if err := conn.QueryRow(ctx, "SELECT decode(md5($1::text),'hex')", strconv.Itoa(scope.n)).Scan(&cascade); err != nil {
			t.Fatal(err)
		}
		var raw []byte
		if err := conn.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+selectSSOProviderDeletionAcknowledgement, scope.tenant, scope.organization, "provider", cascade, "1").Scan(&raw); err != nil {
			t.Fatal(err)
		}
		var plan []struct {
			Plan struct {
				Node     string  `json:"Node Type"`
				Rows     float64 `json:"Actual Rows"`
				Scans    float64 `json:"Actual Loops"`
				Filtered float64 `json:"Rows Removed by Filter"`
			}
			Execution float64 `json:"Execution Time"`
		}
		if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
			t.Fatal("invalid plan", err)
		}
		if plan[0].Plan.Node != "Index Scan" || plan[0].Plan.Rows != float64(scope.want) || plan[0].Plan.Scans != 1 || plan[0].Plan.Filtered > 1 {
			t.Fatalf("unbounded or incorrect point lookup: %s", raw)
		}
		t.Logf("100000 retained receipts tenant=%s rows=%g execution_ms=%f", scope.tenant, plan[0].Plan.Rows, plan[0].Execution)
		var samples [5]time.Duration
		for sample := range samples {
			started := time.Now()
			rows, err := conn.Query(ctx, selectSSOProviderDeletionAcknowledgement, scope.tenant, scope.organization, "provider", cascade, "1")
			if err != nil {
				t.Fatal(err)
			}
			count := 0
			for rows.Next() {
				var stored storedSSOProviderDeletionAcknowledgement
				if err := stored.scan(rows); err != nil {
					rows.Close()
					t.Fatal(err)
				}
				count++
			}
			readErr := rows.Err()
			rows.Close()
			samples[sample] = time.Since(started)
			if readErr != nil || count != scope.want {
				t.Fatalf("native retained read rows=%d want=%d: %v", count, scope.want, readErr)
			}
		}
		t.Logf("native prepared SELECT tenant=%s organization=%s rows=%d five_client_samples=%v", scope.tenant, scope.organization, scope.want, samples)
	}
	prepared, err := conn.Prepare(ctx, "provider_deletion_receipt_insert", insertSSOProviderDeletionAcknowledgement)
	if err != nil {
		t.Fatal(err)
	}
	wantOIDs := []uint32{25, 25, 25, 17, 1700, 17, 17, 17, 1184, 20, 17}
	if len(prepared.ParamOIDs) != len(wantOIDs) {
		t.Fatal("production INSERT parameter count", prepared.ParamOIDs)
	}
	for index, oid := range wantOIDs {
		if prepared.ParamOIDs[index] != oid {
			t.Fatalf("production INSERT parameter %d OID=%d want=%d", index+1, prepared.ParamOIDs[index], oid)
		}
	}
	// The measured row has the same typed production bindings as Apply, but a
	// separate tenant. Every sample is rolled back to its own savepoint, and the
	// outer transaction removes the conflict fixture as well.
	insertArgs := []any{"measure-a", scope.OrganizationID, scope.ProviderID, rawCascade, "1", checkpoint, command, digest[:], stamp, int64(2), wire}
	measured, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer measured.Rollback(context.Background())
	for _, conflict := range []bool{false, true} {
		wantInserted, wantConflicting := int64(1), float64(0)
		if conflict {
			if tag, err := measured.Exec(ctx, prepared.Name, insertArgs...); err != nil || tag.RowsAffected() != 1 {
				t.Fatal("prepare existing conflict receipt", err)
			}
			wantInserted, wantConflicting = 0, 1
		}
		var samples [5]time.Duration
		for sample := range samples {
			isolated, err := measured.Begin(ctx)
			if err != nil {
				t.Fatal(err)
			}
			started := time.Now()
			tag, insertErr := isolated.Exec(ctx, prepared.Name, insertArgs...)
			samples[sample] = time.Since(started)
			rollbackErr := isolated.Rollback(ctx)
			if insertErr != nil || rollbackErr != nil || tag.RowsAffected() != wantInserted {
				t.Fatalf("native INSERT conflict=%v rows=%d want=%d insert=%v rollback=%v", conflict, tag.RowsAffected(), wantInserted, insertErr, rollbackErr)
			}
		}
		isolated, err := measured.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var raw []byte
		explainErr := isolated.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+insertSSOProviderDeletionAcknowledgement, insertArgs...).Scan(&raw)
		rollbackErr := isolated.Rollback(ctx)
		if explainErr != nil || rollbackErr != nil {
			t.Fatal("INSERT plan sample", explainErr, rollbackErr)
		}
		var plan []struct {
			Plan struct {
				Node        string  `json:"Node Type"`
				Operation   string  `json:"Operation"`
				Inserted    float64 `json:"Tuples Inserted"`
				Conflicting float64 `json:"Conflicting Tuples"`
				SharedHits  float64 `json:"Shared Hit Blocks"`
				SharedReads float64 `json:"Shared Read Blocks"`
			}
			Execution float64 `json:"Execution Time"`
		}
		if err := json.Unmarshal(raw, &plan); err != nil || len(plan) != 1 {
			t.Fatal("invalid INSERT plan", err)
		}
		if plan[0].Plan.Node != "ModifyTable" || plan[0].Plan.Operation != "Insert" || plan[0].Plan.Inserted != float64(wantInserted) || plan[0].Plan.Conflicting != wantConflicting {
			t.Fatalf("incorrect INSERT outcome: %s", raw)
		}
		t.Logf("native prepared INSERT conflict=%v OIDs=%v five_client_samples=%v execution_ms=%f shared_hit_blocks=%g shared_read_blocks=%g", conflict, prepared.ParamOIDs, samples, plan[0].Execution, plan[0].Plan.SharedHits, plan[0].Plan.SharedReads)
	}
	if err := measured.Rollback(ctx); err != nil {
		t.Fatal("measured receipt cleanup", err)
	}
	for _, sql := range []string{
		"UPDATE audit.sso_provider_deletion_acknowledgements SET key_version=2 WHERE tenant_id='hot' AND cascade_id=decode(md5('1'),'hex') AND generation=1",
		"DELETE FROM audit.sso_provider_deletion_acknowledgements WHERE tenant_id='hot' AND cascade_id=decode(md5('1'),'hex') AND generation=1",
	} {
		if _, err := conn.Exec(ctx, sql); err == nil {
			t.Fatal("immutable receipt changed")
		}
	}
	if tag, err := conn.Exec(ctx, `INSERT INTO audit.sso_provider_deletion_acknowledgements SELECT * FROM audit.sso_provider_deletion_acknowledgements WHERE tenant_id='hot' AND cascade_id=decode(md5('1'),'hex') AND generation=1 ON CONFLICT DO NOTHING`); err != nil || tag.RowsAffected() != 0 {
		t.Fatal("first receipt uniqueness", err)
	}
}
