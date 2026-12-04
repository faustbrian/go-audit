//go:build integration

package postgres

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
)

// The native SQL runs unchanged, with the normal planner, against a large
// future suffix. Synthetic command bindings never escape this rollback-only
// transaction; the migrated, enabled deferred audit FK is not bypassed.
func TestRetentionPolicyUpdateQueryPlans(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	if _, err := retentionPolicyTestStore(t, pool).Initialize(ctx, retentionPolicyTestDefaults()); err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		if err := tx.Rollback(cleanup); err != nil && err != pgx.ErrTxClosed {
			t.Error(err)
		}
	}()
	if _, err := tx.Exec(ctx, `SET LOCAL statement_timeout='5s'; SET LOCAL lock_timeout='1s'`); err != nil {
		t.Fatal(err)
	}
	var enabled bool
	if err := tx.QueryRow(ctx, `SELECT condeferrable AND condeferred AND NOT EXISTS (
	 SELECT 1 FROM pg_trigger WHERE tgconstraint=pg_constraint.oid AND tgenabled='D')
	 FROM pg_constraint WHERE conrelid='audit.retention_policy_revisions'::regclass
	 AND conname='retention_policy_revision_audit'`).Scan(&enabled); err != nil || !enabled {
		t.Fatalf("native deferred audit FK enabled = %v, %v", enabled, err)
	}
	var at time.Time
	if err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&at); err != nil {
		t.Fatal(err)
	}
	const total, past = 20000, 100
	defaults := retentionPolicyTestDefaults()
	if _, err := tx.Exec(ctx, `INSERT INTO audit.retention_policy_revisions
	 (version,standard_nanoseconds,protected_nanoseconds,effective_at,accepted_at,tenant_id,command_id,audit_event_index,reason)
	 SELECT n+1,$1::bigint,$2::bigint,
	 CASE WHEN n<=$4::integer THEN $3::timestamptz-interval '1 day'+n*interval '1 second'
	 ELSE $3::timestamptz+interval '1 day'+n*interval '1 second' END,
	 $3::timestamptz,'plan-tenant',decode(md5(n::text),'hex'),0,'retention_alignment'
	 FROM generate_series(1,$5::integer) AS n`, int64(defaults.Standard), int64(defaults.Protected), at, int32(past), int32(total)); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, `ANALYZE audit.retention_policy_revisions`); err != nil {
		t.Fatal(err)
	}
	var rows, eligible, future int
	var first, last time.Time
	if err := tx.QueryRow(ctx, `SELECT count(*),count(*) FILTER(WHERE effective_at<=$1),
	 count(*) FILTER(WHERE effective_at>$1),min(effective_at),max(effective_at)
	 FROM audit.retention_policy_revisions`, at).Scan(&rows, &eligible, &future, &first, &last); err != nil || rows != total || eligible != past || future != total-past {
		t.Fatalf("representative distribution = %d/%d/%d, %v", rows, eligible, future, err)
	}
	var engine string
	if err := tx.QueryRow(ctx, `SHOW server_version`).Scan(&engine); err != nil {
		t.Fatal(err)
	}
	t.Logf("PostgreSQL %s; rollback-only revisions=%d past=%d future=%d effective range=[%s,%s]; normal planner, first and repeated same-session samples, no competing load injected", engine, rows, eligible, future, first.Format(time.RFC3339Nano), last.Format(time.RFC3339Nano))

	active, err := readRetentionPolicy(ctx, tx)
	if err != nil || active.Version != past+1 || active.Standard != defaults.Standard || active.Protected != defaults.Protected {
		t.Fatalf("active result = %#v, %v", active, err)
	}
	var version string
	var standard, protected int64
	var boundary, accepted time.Time
	if err := tx.QueryRow(ctx, latestPolicyRevisionSQL).Scan(&version, &standard, &protected, &boundary, &accepted); err != nil || version != "20001" || !boundary.Equal(last) || !accepted.Equal(at) || standard != int64(defaults.Standard) || protected != int64(defaults.Protected) {
		t.Fatalf("latest result = %s/%s/%s, %v", version, boundary, accepted, err)
	}
	for sample := range 3 {
		plan := explainPolicyQuery(t, ctx, tx, "active", sample, loadRetentionPolicySQL)
		index := policyPlanIndex(plan, "retention_policy_revisions_effective")
		if index == nil || !strings.Contains(index.IndexCondition, "effective_at") || index.Rows*index.Loops > 1 || index.RemovedFilter*index.Loops > 1 {
			t.Errorf("active bound must be Index Cond, not a future-suffix join/filter scan: %s", plan)
		}
		plan = explainPolicyQuery(t, ctx, tx, "latest", sample, latestPolicyRevisionSQL)
		if index := policyPlanIndex(plan, "retention_policy_revisions_pkey"); index == nil || index.Rows*index.Loops > 1 {
			t.Errorf("latest must read at most one primary-key index entry: %s", plan)
		}
		// EXPLAIN ANALYZE executes the exact native INSERT, including indexes,
		// checks and deferred FK trigger enqueueing. Each sample appends once.
		expected := total + 1 + sample
		args := []any{strconv.Itoa(expected), int64(defaults.Standard), int64(defaults.Protected), last.Add(time.Duration(sample+1) * time.Second), at, "plan-append", []byte{byte(sample + 1), 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0}, int32(0), "retention_alignment"}
		plan = explainPolicyQuery(t, ctx, tx, "append", sample, insertPolicyRevisionSQL, args...)
		if index := policyPlanIndex(plan, "retention_policy_revisions_pkey"); index == nil || index.Rows*index.Loops > 1 {
			t.Errorf("append CAS must read at most one latest primary-key index entry: %s", plan)
		}
		var inserted int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM audit.retention_policy_revisions WHERE version=$1::numeric AND tenant_id='plan-append'`, strconv.Itoa(expected+1)).Scan(&inserted); err != nil || inserted != 1 {
			t.Fatalf("executed append version %d count=%d, %v", expected+1, inserted, err)
		}
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit.retention_policy_revisions`).Scan(&rows); err != nil || rows != 0 {
		t.Fatalf("synthetic revisions escaped rollback: count=%d, %v", rows, err)
	}
}

type policyQueryPlanNode struct {
	Type           string                `json:"Node Type"`
	Index          string                `json:"Index Name"`
	IndexCondition string                `json:"Index Cond"`
	Rows           float64               `json:"Actual Rows"`
	Loops          float64               `json:"Actual Loops"`
	RemovedFilter  float64               `json:"Rows Removed by Filter"`
	Plans          []policyQueryPlanNode `json:"Plans"`
}

func explainPolicyQuery(t *testing.T, ctx context.Context, tx pgx.Tx, name string, sample int, sql string, args ...any) string {
	t.Helper()
	var raw []byte
	if err := tx.QueryRow(ctx, "EXPLAIN (ANALYZE,BUFFERS,FORMAT JSON) "+sql, args...).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	// Retain the executed timings, root buffer counters and every actual node
	// range/filter in normal verbose test output; inclusive counters are not summed.
	types := make([]string, len(args))
	for i, arg := range args {
		types[i] = fmt.Sprintf("%T", arg)
	}
	if sample == 0 {
		t.Logf("%s exact SQL=%s typed bindings=%v", name, sql, types)
	}
	t.Logf("%s sample=%d plan=%s", name, sample, raw)
	return string(raw)
}

func policyPlanIndex(raw, name string) *policyQueryPlanNode {
	var roots []struct{ Plan policyQueryPlanNode }
	if json.Unmarshal([]byte(raw), &roots) != nil {
		return nil
	}
	var find func(*policyQueryPlanNode) *policyQueryPlanNode
	find = func(node *policyQueryPlanNode) *policyQueryPlanNode {
		if node.Index == name {
			return node
		}
		for i := range node.Plans {
			if found := find(&node.Plans[i]); found != nil {
				return found
			}
		}
		return nil
	}
	for i := range roots {
		if found := find(&roots[i].Plan); found != nil {
			return found
		}
	}
	return nil
}
