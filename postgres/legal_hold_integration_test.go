//go:build integration

package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

type legalHoldTestGraph struct {
	policyUpdateTestGraph
	holds *LegalHoldContributor
	admin *RetentionAdmin
	store *Store
	pool  *pgxpool.Pool
}

func newLegalHoldTestGraph(t *testing.T, ctx context.Context, pool *pgxpool.Pool) legalHoldTestGraph {
	t.Helper()
	return newGuardedLegalHoldTestGraph(t, ctx, pool, allowLegalHold)
}

func newGuardedLegalHoldTestGraph(t *testing.T, ctx context.Context, pool *pgxpool.Pool, guard LegalHoldAuthority) legalHoldTestGraph {
	t.Helper()
	var holds *LegalHoldContributor
	graph := newPolicyUpdateTestGraphWith(t, ctx, pool, func(policy *RetentionPolicyUpdateContributor) kernel.Contributor {
		var err error
		holds, err = NewLegalHoldContributor(LegalHoldConfig{Policy: policy, Authorities: []string{"court_order"}, Reasons: []string{"litigation"}}, guard)
		if err != nil {
			t.Fatal(err)
		}
		return holds
	})
	admin, err := NewRetentionAdmin(pool, Config{})
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(pool, Config{})
	if err != nil {
		t.Fatal(err)
	}
	return legalHoldTestGraph{graph, holds, admin, store, pool}
}

func (g legalHoldTestGraph) run(ctx context.Context, binding identity.CommandBinding, command identity.Command, plan kernel.CommandPlan, err error) (identity.CommandResult, error) {
	if err != nil {
		return identity.CommandResult{}, err
	}
	plan, err = g.coordinator.PrepareCommandPlan(binding, command, plan)
	if err != nil {
		return identity.CommandResult{}, err
	}
	reservation, result, err := g.coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil || result.Outcome == identity.CommitOutcomeCommitted {
		return result, err
	}
	w, err := g.coordinator.Begin(ctx, reservation)
	if err != nil {
		return identity.CommandResult{}, err
	}
	defer g.coordinator.Abort(w, identity.UnavailableError{})
	result, err = g.coordinator.ApplyFeature(ctx, w, command)
	if err != nil {
		return g.coordinator.Abort(w, err)
	}
	return g.coordinator.Commit(w, result)
}

func (g legalHoldTestGraph) create(ctx context.Context, binding identity.CommandBinding, change LegalHoldChange) (identity.CommandResult, error) {
	command, plan, err := g.holds.PrepareCreate(ctx, binding, change, 1, g.registry.Descriptors())
	return g.run(ctx, binding, command, plan, err)
}

func (g legalHoldTestGraph) update(ctx context.Context, binding identity.CommandBinding, change LegalHoldChange) (identity.CommandResult, error) {
	command, plan, err := g.holds.PrepareUpdate(ctx, binding, change, 1, g.registry.Descriptors())
	return g.run(ctx, binding, command, plan, err)
}

func (g legalHoldTestGraph) release(ctx context.Context, binding identity.CommandBinding, release LegalHoldRelease) (identity.CommandResult, error) {
	command, plan, err := g.holds.PrepareRelease(ctx, binding, release, 1, g.registry.Descriptors())
	return g.run(ctx, binding, command, plan, err)
}

// appendHoldTestRecord appends one tenant-a record with the given action and
// returns it with its stored digest.
func (g legalHoldTestGraph) appendHoldTestRecord(t *testing.T, ctx context.Context, action string) (audit.Record, []byte) {
	t.Helper()
	// Recorded past the test policy's standard period, so it is eligible
	// for retention unless held.
	at := time.Now().UTC().Add(-expiredStandard).Truncate(time.Microsecond)
	builder, err := audit.NewBuilder(audit.BuilderConfig{Clock: func() time.Time { return at }})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{Action: action, OccurredAt: at, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed", Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "user-1"}, Subject: audit.SubjectInput{Type: "user", ID: "user-1"}, Context: audit.ContextInput{TenantID: "tenant-a"}, Changes: audit.ChangeSetInput{NoChange: true}})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{})
	if err != nil {
		t.Fatal(err)
	}
	if record, err = redactor.Redact(ctx, record); err != nil {
		t.Fatal(err)
	}
	if _, err := g.store.Append(ctx, record); err != nil {
		t.Fatal(err)
	}
	var digest []byte
	if err := g.pool.QueryRow(ctx, `SELECT canonical_sha256 FROM audit.records WHERE record_id=$1`, record.ID()).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	return record, digest
}

func (g legalHoldTestGraph) prune(t *testing.T, ctx context.Context, record audit.Record, digest []byte) bool {
	t.Helper()
	var deleted bool
	if err := g.pool.QueryRow(ctx, `SELECT audit.prune_record($1, $2)`, record.ID(), digest).Scan(&deleted); err != nil {
		t.Fatal(err)
	}
	return deleted
}

func (g legalHoldTestGraph) held(t *testing.T, ctx context.Context, record audit.Record, at time.Time) bool {
	t.Helper()
	var held bool
	if err := g.pool.QueryRow(ctx, `SELECT audit.record_legally_held(tenant_id, record_id, recorded_at, action, $2) FROM audit.records WHERE record_id=$1`, record.ID(), at).Scan(&held); err != nil {
		t.Fatal(err)
	}
	return held
}

func (g legalHoldTestGraph) planned(t *testing.T, ctx context.Context) map[string]bool {
	t.Helper()
	tenant, err := audit.Tenant("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenant, Before: time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond), Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := g.admin.PlanRetention(ctx, request)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for _, candidate := range plan.Candidates() {
		out[candidate.Record().ID()] = true
	}
	return out
}

func TestLegalHoldNativeLifecycle(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	created, createdDigest := g.appendHoldTestRecord(t, ctx, "identity.user.create")
	updated, updatedDigest := g.appendHoldTestRecord(t, ctx, "identity.user.update")
	other, _ := g.appendHoldTestRecord(t, ctx, "identity.user.delete")

	createBinding := legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-1")
	result, err := g.create(ctx, createBinding, LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{created.ID()}}, Authority: "court_order", Reason: "litigation"})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.BeforeVersion != 0 || result.Feature.AfterVersion != 1 || result.AuditEventID == "" {
		t.Fatalf("create = %#v, %v", result, err)
	}
	if planned := g.planned(t, ctx); planned[created.ID()] || !planned[updated.ID()] || !planned[other.ID()] {
		t.Fatalf("record-scoped hold plan = %v", planned)
	}
	if g.prune(t, ctx, created, createdDigest) {
		t.Fatal("a record under an active legal hold was pruned")
	}
	if _, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-1"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{other.ID()}}, Authority: "court_order", Reason: "litigation"}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatalf("second create of hold-1 = %v", err)
	}

	window := LegalHoldChange{ExpectedVersion: 1, Authority: "court_order", Reason: "litigation", Scope: LegalHoldScope{
		RecordedFrom: time.Now().UTC().Add(-expiredStandard - time.Hour).Truncate(time.Microsecond), RecordedBefore: time.Now().UTC().Add(-expiredStandard + time.Hour).Truncate(time.Microsecond),
		Actions: []string{"identity.user.create", "identity.user.update"},
	}}
	stale := window
	stale.ExpectedVersion = 2
	if _, err := g.update(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldUpdateRegistration(), "hold-1"), stale); !errors.As(err, new(identity.ConflictError)) {
		t.Fatalf("stale update = %v", err)
	}
	result, err = g.update(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldUpdateRegistration(), "hold-1"), window)
	if err != nil || result.Feature == nil || result.Feature.AfterVersion != 2 {
		t.Fatalf("update = %#v, %v", result, err)
	}
	if planned := g.planned(t, ctx); planned[created.ID()] || planned[updated.ID()] || !planned[other.ID()] {
		t.Fatalf("window hold plan = %v", planned)
	}

	releaseBinding := legalHoldBinding(t, kernel.AuditRetentionLegalHoldReleaseRegistration(), "hold-1")
	release := LegalHoldRelease{ExpectedVersion: 2, Authority: "court_order", Reason: "litigation"}
	released, err := g.release(ctx, releaseBinding, release)
	if err != nil || released.Feature == nil || released.Feature.AfterVersion != 3 {
		t.Fatalf("release = %#v, %v", released, err)
	}
	replayed, err := g.release(ctx, releaseBinding, release)
	if err != nil || replayed.Outcome != identity.CommitOutcomeCommitted || replayed.AuditEventID != released.AuditEventID {
		t.Fatalf("same-command release replay = %#v, %v", replayed, err)
	}
	if _, err := g.release(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldReleaseRegistration(), "hold-1"), release); !errors.As(err, new(identity.ConflictError)) {
		t.Fatalf("new release of a released version = %v", err)
	}
	if _, err := g.update(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldUpdateRegistration(), "hold-1"), LegalHoldChange{ExpectedVersion: 3, Scope: window.Scope, Authority: "court_order", Reason: "litigation"}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatalf("update of a released hold = %v", err)
	}
	if !g.prune(t, ctx, updated, updatedDigest) {
		t.Fatal("a record whose hold was released was not pruned")
	}

	var revisions int
	var state string
	if err := pool.QueryRow(ctx, `SELECT count(*), (SELECT state FROM audit.legal_hold_revisions WHERE hold_id='hold-1' ORDER BY version DESC LIMIT 1) FROM audit.legal_hold_revisions`).Scan(&revisions, &state); err != nil || revisions != 3 || state != "released" {
		t.Fatalf("revisions = %d %q, %v", revisions, state, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE audit.legal_hold_revisions SET state='active'`); err == nil {
		t.Fatal("hold history was editable")
	}
	query := identity.RecoveryQuery{CommandID: createBinding.CommandID, TenantID: createBinding.TenantID, UserID: createBinding.UserID, ActorID: createBinding.ActorID, ActorKind: createBinding.ActorKind, OperationID: createBinding.OperationID, RecordID: createBinding.RecordID}
	recovered, err := g.coordinator.RecoverFeatureCommand(ctx, query, policyUpdateCaller(createBinding))
	if err != nil || recovered.Feature == nil || recovered.Feature.AfterVersion != 1 {
		t.Fatalf("create recovery = %#v, %v", recovered, err)
	}
}

func TestLegalHoldExpiryIsEvaluatedWhenChecked(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	record, _ := g.appendHoldTestRecord(t, ctx, "identity.user.create")
	var now time.Time
	if err := pool.QueryRow(ctx, `SELECT now()`).Scan(&now); err != nil {
		t.Fatal(err)
	}
	expires := now.UTC().Add(time.Hour).Truncate(time.Microsecond)
	if _, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-expiring"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{record.ID()}}, Authority: "court_order", Reason: "litigation", ExpiresAt: expires}); err != nil {
		t.Fatal(err)
	}
	if !g.held(t, ctx, record, expires.Add(-time.Microsecond)) || g.held(t, ctx, record, expires) {
		t.Fatal("hold expiry was not evaluated at the checked instant")
	}
	if _, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-past"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{record.ID()}}, Authority: "court_order", Reason: "litigation", ExpiresAt: now.UTC().Add(-time.Second).Truncate(time.Microsecond)}); !errors.As(err, new(identity.ConflictError)) {
		t.Fatalf("already-expired hold = %v", err)
	}
	var tenantless bool
	if err := pool.QueryRow(ctx, `SELECT audit.record_legally_held(NULL, $1, now(), 'identity.user.create', now())`, record.ID()).Scan(&tenantless); err != nil || tenantless {
		t.Fatalf("tenant hold covered a record without that tenant: %v, %v", tenantless, err)
	}
}

func TestLegalHoldOwnerKeepsPolicyUpdate(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	result, err := g.execute(ctx, policyUpdateBinding(t), policyUpdateInput(), false)
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.AfterVersion != 2 {
		t.Fatalf("policy update through the hold owner = %#v, %v", result, err)
	}
}

func TestLegalHoldAbortLeavesNoRevision(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	binding := legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-aborted")
	command, plan, err := g.holds.PrepareCreate(ctx, binding, LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{"record-x"}}, Authority: "court_order", Reason: "litigation"}, 1, g.registry.Descriptors())
	if err != nil {
		t.Fatal(err)
	}
	plan, err = g.coordinator.PrepareCommandPlan(binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	reservation, _, err := g.coordinator.ReserveCommand(ctx, binding, command, plan)
	if err != nil {
		t.Fatal(err)
	}
	w, err := g.coordinator.Begin(ctx, reservation)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.coordinator.ApplyFeature(ctx, w, command); err != nil {
		t.Fatal(err)
	}
	if _, err := g.coordinator.Abort(w, identity.UnavailableError{}); err == nil {
		t.Fatal("abort reported success")
	}
	var count int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit.legal_hold_revisions`).Scan(&count); err != nil || count != 0 {
		t.Fatalf("aborted hold left %d revisions, %v", count, err)
	}
}

func TestLegalHoldPrivilegeBoundaries(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	prefix := pool.Config().ConnConfig.Database
	roles := RoleNames{Writer: prefix + "_writer", Reader: prefix + "_reader", Retention: prefix + "_retention"}
	updater := prefix + "_updater"
	for _, name := range []string{roles.Writer, roles.Reader, roles.Retention, updater} {
		if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
	}
	ordinarySQL, err := PrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	holdSQL, err := LegalHoldPrivilegeSQL(roles, updater)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, ordinarySQL+holdSQL+retentionPolicyReadSQL(t, ctx, pool, roles)); err != nil {
		t.Fatal(err)
	}
	for _, want := range []struct {
		role               string
		read, insert, eval bool
	}{
		{roles.Writer, false, false, false}, {roles.Reader, false, false, false},
		{roles.Retention, false, false, true}, {updater, true, true, false},
	} {
		var read, insert, tableInsert, update, erase, eval bool
		err := pool.QueryRow(ctx, `SELECT has_table_privilege($1,'audit.legal_hold_revisions','SELECT'),
 has_column_privilege($1,'audit.legal_hold_revisions','hold_id','INSERT'),
 has_table_privilege($1,'audit.legal_hold_revisions','INSERT'),
 has_any_column_privilege($1,'audit.legal_hold_revisions','UPDATE'),
 has_table_privilege($1,'audit.legal_hold_revisions','DELETE'),
 has_function_privilege($1,'audit.record_legally_held(text,text,timestamptz,text,timestamptz)','EXECUTE')`, want.role).Scan(&read, &insert, &tableInsert, &update, &erase, &eval)
		if err != nil || read != want.read || insert != want.insert || tableInsert || update || erase || eval != want.eval {
			t.Fatal("legal-hold grants exceeded or omitted their scope", want.role, read, insert, eval, err)
		}
	}
	retention := retentionPolicyTestRolePool(t, pool, roles.Retention)
	admin, err := NewRetentionAdmin(retention, Config{})
	if err != nil {
		t.Fatal(err)
	}
	tenant, err := audit.Tenant("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenant, Before: time.Now().UTC().Truncate(time.Microsecond), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := admin.PlanRetention(ctx, request); err != nil {
		t.Fatal("the retention role cannot plan with legal holds", err)
	}
}

// TestLegalHoldPruneWaitsForAnUncommittedHold holds a create open at its
// pre-commit authority check, after the revision insert, then proves a prune
// of the covered record blocks on the tenant lock and, once the hold commits,
// sees it and refuses to delete.
func TestLegalHoldPruneWaitsForAnUncommittedHold(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	reached, release := make(chan struct{}), make(chan struct{})
	calls := 0
	guard := func(ctx context.Context, _ kernel.Work, _ *LegalHoldContributor, _ identity.Command) error {
		calls++
		if calls == 2 { // CheckFeatureCommit: the insert is staged, the lock held.
			close(reached)
			select {
			case <-release:
			case <-ctx.Done():
				return ctx.Err()
			}
		}
		return nil
	}
	g := newGuardedLegalHoldTestGraph(t, ctx, pool, guard)
	record, digest := g.appendHoldTestRecord(t, ctx, "identity.user.create")
	created := make(chan error, 1)
	go func() {
		_, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-race"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{record.ID()}}, Authority: "court_order", Reason: "litigation"})
		created <- err
	}()
	select {
	case <-reached:
	case err := <-created:
		t.Fatal("create finished before its commit check", err)
	}
	pruned := make(chan struct {
		deleted bool
		err     error
	}, 1)
	go func() {
		var deleted bool
		err := pool.QueryRow(ctx, `SELECT audit.prune_record($1, $2)`, record.ID(), digest).Scan(&deleted)
		pruned <- struct {
			deleted bool
			err     error
		}{deleted, err}
	}()
	waiting := false
	for deadline := time.Now().Add(10 * time.Second); !waiting && time.Now().Before(deadline); time.Sleep(10 * time.Millisecond) {
		select {
		case outcome := <-pruned:
			close(release)
			t.Fatalf("prune finished while the hold was uncommitted: %#v", outcome)
		default:
		}
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE datname=current_database() AND wait_event_type='Lock' AND wait_event='advisory' AND query LIKE '%prune_record%')`).Scan(&waiting); err != nil {
			close(release)
			t.Fatal(err)
		}
	}
	close(release)
	if !waiting {
		t.Fatal("prune did not wait on the tenant legal-hold lock")
	}
	if err := <-created; err != nil {
		t.Fatal(err)
	}
	if outcome := <-pruned; outcome.err != nil || outcome.deleted {
		t.Fatalf("prune after the hold committed = %#v", outcome)
	}
}

func TestLegalHoldPruneRequiresReadCommitted(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	record, digest := g.appendHoldTestRecord(t, ctx, "identity.user.create")
	for _, level := range []pgx.TxIsoLevel{pgx.RepeatableRead, pgx.Serializable} {
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: level})
		if err != nil {
			t.Fatal(err)
		}
		var deleted bool
		err = tx.QueryRow(ctx, `SELECT audit.prune_record($1, $2)`, record.ID(), digest).Scan(&deleted)
		_ = tx.Rollback(ctx)
		if !errors.Is(&databaseError{operation: "prune", cause: err}, ErrRetentionIsolation) {
			t.Fatalf("%s prune = %v, %v", level, deleted, err)
		}
	}
	var absent bool
	if err := pool.QueryRow(ctx, `SELECT audit.prune_record('absent-record', '\x00'::bytea)`).Scan(&absent); err != nil || absent {
		t.Fatalf("prune of an absent record = %v, %v", absent, err)
	}
	// ApplyRetention selects READ COMMITTED even when the session default
	// is stricter.
	config := pool.Config()
	config.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, `SET default_transaction_isolation = 'repeatable read'`)
		return err
	}
	strict, err := pgxpool.NewWithConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(strict.Close)
	admin, err := NewRetentionAdmin(strict, Config{})
	if err != nil {
		t.Fatal(err)
	}
	tenant, _ := audit.Tenant("tenant-a")
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenant, Before: time.Now().UTC().Add(-time.Second).Truncate(time.Microsecond), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	plan, err := admin.PlanRetention(ctx, request)
	if err != nil || len(plan.Candidates()) != 1 {
		t.Fatalf("plan = %d, %v", len(plan.Candidates()), err)
	}
	result, err := admin.ApplyRetention(ctx, plan)
	if err != nil || result.Deleted != 1 {
		t.Fatalf("apply under a repeatable-read default = %#v, %v", result, err)
	}
}

func TestLegalHoldReadinessIsTyped(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	prefix := pool.Config().ConnConfig.Database
	roles := RoleNames{Writer: prefix + "_writer", Reader: prefix + "_reader", Retention: prefix + "_retention"}
	for _, name := range []string{roles.Writer, roles.Reader, roles.Retention} {
		if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" NOLOGIN"); err != nil {
			t.Fatal(err)
		}
	}
	ordinary, err := PrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, ordinary+retentionPolicyReadSQL(t, ctx, pool, roles)); err != nil {
		t.Fatal(err)
	}
	tenant, _ := audit.Tenant("tenant-a")
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenant, Before: time.Now().UTC().Truncate(time.Microsecond), Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	ungranted, err := NewRetentionAdmin(retentionPolicyTestRolePool(t, pool, roles.Retention), Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ungranted.PlanRetention(ctx, request); !errors.Is(err, ErrLegalHoldsUnavailable) {
		t.Fatalf("plan without LegalHoldPrivilegeSQL = %v", err)
	}
	if _, err := pool.Exec(ctx, `ALTER FUNCTION audit.record_legally_held(text, text, timestamptz, text, timestamptz) RENAME TO record_legally_held_removed`); err != nil {
		t.Fatal(err)
	}
	owner, err := NewRetentionAdmin(pool, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.PlanRetention(ctx, request); !errors.Is(err, ErrLegalHoldsUnavailable) {
		t.Fatalf("plan without migration 13 = %v", err)
	}
	if errors.Is(&databaseError{operation: "x", cause: errors.New("other")}, ErrLegalHoldsUnavailable) {
		t.Fatal("an unrelated failure was classified as missing legal holds")
	}
}

// retentionPolicyReadSQL initializes the test policy and returns the
// revision grants that let the Retention role read it, as planning requires.
func retentionPolicyReadSQL(t *testing.T, ctx context.Context, pool *pgxpool.Pool, roles RoleNames) string {
	t.Helper()
	bootstrap := pool.Config().ConnConfig.Database + "_bootstrap"
	if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{bootstrap}.Sanitize()+" NOLOGIN"); err != nil {
		t.Fatal(err)
	}
	store, err := NewRetentionPolicyStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.Initialize(ctx, retentionPolicyTestDefaults()); err != nil {
		t.Fatal(err)
	}
	sql, err := RetentionPolicyRevisionPrivilegeSQL(roles, bootstrap, "")
	if err != nil {
		t.Fatal(err)
	}
	return sql
}
