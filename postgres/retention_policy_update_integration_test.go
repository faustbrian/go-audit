//go:build integration

package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	"github.com/faustbrian/go-clock"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	pgdatabase "github.com/faustbrian/go-postgres"
	"github.com/jackc/pgx/v5/pgxpool"
)

func policyUpdateCaller(binding identity.CommandBinding) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Subject: authorization.Subject{Kind: binding.ActorKind, ID: authorization.SubjectID(binding.ActorID)},
		Tenant:  authorization.TenantID(binding.TenantID), Action: authorization.Action(binding.OperationID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)},
	}}
}

type policyUpdateTestGraph struct {
	store       *RetentionPolicyStore
	phase       *RetentionPolicyUpdateContributor
	coordinator *kernel.Coordinator
	registry    *kernel.ContributorRegistry
}

func newPolicyUpdateTestGraph(t *testing.T, ctx context.Context, pool *pgxpool.Pool) policyUpdateTestGraph {
	t.Helper()
	return newPolicyUpdateTestGraphWith(t, ctx, pool, nil)
}

// newPolicyUpdateTestGraphWith registers owner(phase) as the audit and feature
// contributor when owner is set, so an extending owner shares the graph.
func newPolicyUpdateTestGraphWith(t *testing.T, ctx context.Context, pool *pgxpool.Pool, owner func(*RetentionPolicyUpdateContributor) kernel.Contributor) policyUpdateTestGraph {
	t.Helper()
	history, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, migration := range history {
		if _, err := pool.Exec(ctx, migration.UpSQL()); err != nil {
			t.Fatal(err)
		}
	}
	// This is the existing controlled lifecycle storage seam. Domain policy
	// writes and protected audits below use their real native implementations.
	if _, err := pool.Exec(ctx, `CREATE TABLE public.audit_test_outbox(command_id text PRIMARY KEY)`); err != nil {
		t.Fatal(err)
	}
	selected := pool.Config().ConnConfig.Database
	native, err := pgdatabase.Connect(ctx, pgdatabase.Config{DSN: pool.Config().ConnString(), MaxConns: 4, Configure: func(config *pgdatabase.PoolConfig) error {
		config.ConnConfig.Database = selected
		return nil
	}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 3*time.Second)
		defer stop()
		if err := native.Close(cleanup); err != nil {
			t.Error(err)
		}
	})
	repository, err := kernel.NewRepository(native, kernel.Config{MaximumDuration: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	phase, err := NewRetentionPolicyUpdateContributor(RetentionPolicyUpdateConfig{Audit: Config{}, Reasons: []string{"retention_alignment"}})
	if err != nil {
		t.Fatal(err)
	}
	var registered kernel.Contributor = phase
	if owner != nil {
		registered = owner(phase)
	}
	registry, err := kernel.NewContributorRegistry([]kernel.Contributor{repository, registered, &auditLifecyclePhase{}})
	if err != nil {
		t.Fatal(err)
	}
	coordinator, err := kernel.NewCoordinator(native, registry, kernel.CoordinatorConfig{MaximumDuration: 5 * time.Second, LeaseDuration: time.Minute, CurrentFingerprintKeyVersion: 1, RetainedFingerprintKeys: map[uint32][32]byte{1: {1}}, QueryPolicy: &kernel.CommandQueryPolicy{Clock: clock.System{}, PolicyVersion: 9, Authorization: auditCompositionPolicy{}}})
	if err != nil {
		t.Fatal(err)
	}
	store := retentionPolicyTestStore(t, pool)
	if _, err := store.Initialize(ctx, retentionPolicyTestDefaults()); err != nil {
		t.Fatal(err)
	}
	return policyUpdateTestGraph{store, phase, coordinator, registry}
}

func (g policyUpdateTestGraph) execute(ctx context.Context, binding identity.CommandBinding, input RetentionPolicyUpdate, abort bool) (identity.CommandResult, error) {
	active, err := g.store.Load(ctx)
	if err != nil {
		return identity.CommandResult{}, err
	}
	command, plan, err := g.phase.PrepareUpdate(ctx, binding, input, active.Version, g.registry.Descriptors())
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
	if abort {
		return g.coordinator.Abort(w, identity.UnavailableError{})
	}
	return g.coordinator.Commit(w, result)
}

func TestRetentionPolicyUpdateNativeStorage(t *testing.T) {
	t.Run("past boundary affects new evaluations and survives reopen without changing bootstrap", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		graph := newPolicyUpdateTestGraph(t, ctx, pool)
		input := policyUpdateInput()
		binding := policyUpdateBinding(t)
		result, err := graph.execute(ctx, binding, input, false)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted || result.Feature == nil || result.Feature.AfterVersion != 2 || result.AuditEventID == "" {
			t.Fatalf("native policy commit = %#v, %v", result, err)
		}
		active, err := graph.store.Load(ctx)
		if err != nil || active.Version != 2 || active.Standard != input.Standard || active.Protected != input.Protected {
			t.Fatalf("active policy = %#v, %v", active, err)
		}
		reopened := retentionPolicyTestStore(t, pool)
		loaded, err := reopened.Initialize(ctx, RetentionPolicyDefaults{Standard: 180 * 24 * time.Hour, Protected: 500 * 24 * time.Hour})
		if err != nil || loaded != active {
			t.Fatalf("restart replaced runtime policy = %#v, %v", loaded, err)
		}
		latest, err := reopened.Latest(ctx)
		if err != nil || latest.Version != 2 || !latest.EffectiveBoundary.Equal(input.EffectiveBoundary) || latest.Standard != input.Standard || latest.Protected != input.Protected {
			t.Fatalf("latest accepted policy = %#v, %v", latest, err)
		}
		assertPolicyUpdateBootstrapUnchanged(t, ctx, pool)
		assertPolicyUpdateAudit(t, ctx, pool, binding, result.AuditEventID)
		// Replay after another accepted revision must retain the original result.
		next := input
		next.ExpectedVersion, next.Standard = 2, 200*24*time.Hour
		if changed, err := graph.execute(ctx, policyUpdateBinding(t), next, false); err != nil || changed.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("second update = %#v, %v", changed, err)
		}
		// Recovery reads the immutable existing journal, not current version 3.
		query := identity.RecoveryQuery{CommandID: binding.CommandID, TenantID: binding.TenantID, UserID: binding.UserID, ActorID: binding.ActorID, ActorKind: binding.ActorKind, OperationID: binding.OperationID, RecordID: binding.RecordID}
		caller := policyUpdateCaller(binding)
		recovered, err := graph.coordinator.RecoverFeatureCommand(ctx, query, caller)
		if err != nil || recovered.AuditEventID != result.AuditEventID || recovered.Feature == nil || recovered.Feature.AfterVersion != 2 {
			t.Fatalf("original result was reconstructed from current policy: %#v, %v", recovered, err)
		}
	})

	t.Run("future revision does not activate early or permit earlier reordering", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		graph := newPolicyUpdateTestGraph(t, ctx, pool)
		var now time.Time
		if err := pool.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
			t.Fatal(err)
		}
		input := policyUpdateInput()
		input.EffectiveBoundary = now.UTC().Add(5 * time.Second)
		result, err := graph.execute(ctx, policyUpdateBinding(t), input, false)
		if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
			t.Fatalf("scheduled revision = %#v, %v", result, err)
		}
		latest, err := graph.store.Latest(ctx)
		if err != nil || latest.Version != 2 || !latest.EffectiveBoundary.Equal(input.EffectiveBoundary) {
			t.Fatalf("future accepted revision = %#v, %v", latest, err)
		}
		active, err := graph.store.Load(ctx)
		if err != nil || active.Version != 1 {
			t.Fatalf("future policy activated before its declared boundary: %#v, %v", active, err)
		}
		earlier := policyUpdateInput()
		earlier.ExpectedVersion = 2
		if _, err := graph.execute(ctx, policyUpdateBinding(t), earlier, false); !policyUpdateIsConflict(err) {
			t.Fatalf("accepted future revision was reordered: %v", err)
		}
		ticker := time.NewTicker(20 * time.Millisecond)
		defer ticker.Stop()
		for {
			active, err = graph.store.Load(ctx)
			if err != nil {
				t.Fatal(err)
			}
			if active.Version == 2 {
				break
			}
			select {
			case <-ctx.Done():
				t.Fatal("primary time did not select the accepted future revision", ctx.Err())
			case <-ticker.C:
			}
		}
		if active.Standard != input.Standard || active.Protected != input.Protected {
			t.Fatal("activation lost exact nanosecond durations")
		}
		assertPolicyUpdateBootstrapUnchanged(t, ctx, pool)
	})

	t.Run("same expected version has one winner and one conflict", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		graph := newPolicyUpdateTestGraph(t, ctx, pool)
		type outcome struct {
			result identity.CommandResult
			err    error
		}
		results := make(chan outcome, 2)
		start := make(chan struct{})
		for index := range 2 {
			binding := policyUpdateBinding(t)
			input := policyUpdateInput()
			input.Standard += time.Duration(index) * time.Hour
			go func() {
				<-start
				result, err := graph.execute(ctx, binding, input, false)
				results <- outcome{result, err}
			}()
		}
		close(start)
		wins, conflicts := 0, 0
		for range 2 {
			observed := <-results
			if observed.err == nil && observed.result.Outcome == identity.CommitOutcomeCommitted {
				wins++
			} else if policyUpdateIsConflict(observed.err) {
				conflicts++
			} else {
				t.Errorf("concurrent update = %#v, %v", observed.result, observed.err)
			}
		}
		var revisions, published int
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.retention_policy_revisions), (SELECT count(*) FROM public.audit_test_outbox)`).Scan(&revisions, &published); err != nil || wins != 1 || conflicts != 1 || revisions != 1 || published != 1 {
			t.Fatalf("CAS outcome = winners %d conflicts %d revisions %d outbox %d: %v", wins, conflicts, revisions, published, err)
		}
		assertPolicyUpdateBootstrapUnchanged(t, ctx, pool)
	})

	t.Run("late failure rolls policy and successful audit back", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		graph := newPolicyUpdateTestGraph(t, ctx, pool)
		if _, err := pool.Exec(ctx, `CREATE FUNCTION public.reject_policy_outbox() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture outbox rejection'; END $$;
			CREATE TRIGGER reject_policy_outbox BEFORE INSERT ON public.audit_test_outbox FOR EACH ROW EXECUTE FUNCTION public.reject_policy_outbox()`); err != nil {
			t.Fatal(err)
		}
		binding := policyUpdateBinding(t)
		result, err := graph.execute(ctx, binding, policyUpdateInput(), false)
		if err == nil || result.Outcome == identity.CommitOutcomeCommitted {
			t.Fatalf("late failure claimed success = %#v, %v", result, err)
		}
		latest, err := graph.store.Latest(ctx)
		if err != nil || latest.Version != 1 {
			t.Fatalf("failed update changed accepted policy = %#v, %v", latest, err)
		}
		var revisions, succeeded int
		raw, _ := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
		if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.retention_policy_revisions), (SELECT count(*) FROM audit.records r JOIN audit.identity_command_bindings b ON b.event_id=r.record_id WHERE b.command_id=$1 AND r.outcome=1)`, raw).Scan(&revisions, &succeeded); err != nil || revisions != 0 || succeeded != 0 {
			t.Fatalf("late failure retained policy/success audit = %d/%d, %v", revisions, succeeded, err)
		}
		assertPolicyUpdateBootstrapUnchanged(t, ctx, pool)
	})
}

func policyUpdateIsConflict(err error) bool {
	var conflict identity.ConflictError
	return errors.As(err, &conflict)
}

func assertPolicyUpdateBootstrapUnchanged(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	var version string
	var standard, protected int64
	if err := pool.QueryRow(ctx, `SELECT version::text,standard_nanoseconds,protected_nanoseconds FROM audit.retention_policy WHERE singleton`).Scan(&version, &standard, &protected); err != nil || version != "1" || standard != int64(retentionPolicyTestDefaults().Standard) || protected != int64(retentionPolicyTestDefaults().Protected) {
		t.Fatalf("bootstrap version 1 changed: version %s durations %d/%d, %v", version, standard, protected, err)
	}
}

func assertPolicyUpdateAudit(t *testing.T, ctx context.Context, pool *pgxpool.Pool, binding identity.CommandBinding, eventID string) {
	t.Helper()
	var canonical []byte
	if err := pool.QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, eventID).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	record, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
	if err != nil || record.Action() != "identity.audit_retention.change_policy" || record.Actor().Kind() != audit.ActorHuman || record.Actor().ID() != string(binding.ActorID) || record.Attributes()["retention.class"] != "protected" || record.Attributes()["aggregate.before_version"] != "1" || record.Attributes()["aggregate.after_version"] != "2" {
		t.Fatalf("committed native policy audit = %s, %v", canonical, err)
	}
}
