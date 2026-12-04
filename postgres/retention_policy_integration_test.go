//go:build integration

package postgres

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

func TestRetentionPolicyBootstrapStorage(t *testing.T) {
	t.Run("initialize and reopen preserve exact defaults and one protected event", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		store := retentionPolicyTestStore(t, pool)
		if _, err := store.Load(ctx); !errors.Is(err, ErrRetentionPolicyNotInitialized) {
			t.Fatalf("Load before initialization = %v", err)
		}
		defaults := RetentionPolicyDefaults{Standard: 365*24*time.Hour + time.Nanosecond, Protected: 400*24*time.Hour + 3*time.Nanosecond}
		policy, err := store.Initialize(ctx, defaults)
		if err != nil {
			t.Fatal(err)
		}
		if policy.Version != 1 || policy.Standard != defaults.Standard || policy.Protected != defaults.Protected || policy.InitializedAt.IsZero() || policy.InitializationAuditID == "" {
			t.Fatalf("initialized policy = %#v", policy)
		}
		assertRetentionPolicyBootstrapEvent(t, ctx, pool, policy)
		// A new adapter has no process-local copy of the authoritative policy.
		reopened := retentionPolicyTestStore(t, pool)
		loaded, err := reopened.Load(ctx)
		if err != nil || loaded != policy {
			t.Fatalf("reopened Load = %#v, %v; want %#v", loaded, err, policy)
		}
		loaded, err = reopened.Initialize(ctx, RetentionPolicyDefaults{Standard: 90 * 24 * time.Hour, Protected: 365 * 24 * time.Hour})
		if err != nil || loaded != policy {
			t.Fatalf("configuration drift = %#v, %v; want %#v", loaded, err, policy)
		}
		assertRetentionPolicyBootstrapEvent(t, ctx, pool, policy)
	})

	t.Run("concurrent first starts converge without duplicate audit", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		first := RetentionPolicyDefaults{Standard: 365 * 24 * time.Hour, Protected: 400 * 24 * time.Hour}
		second := RetentionPolicyDefaults{Standard: 90 * 24 * time.Hour, Protected: 365 * 24 * time.Hour}
		type outcome struct {
			policy RetentionPolicy
			err    error
		}
		start := make(chan struct{})
		results := make(chan outcome, 8)
		for i := range 8 {
			defaults := first
			if i%2 != 0 {
				defaults = second
			}
			store := retentionPolicyTestStore(t, pool)
			go func() {
				<-start
				policy, err := store.Initialize(ctx, defaults)
				results <- outcome{policy, err}
			}()
		}
		close(start)
		var winner RetentionPolicy
		for range 8 {
			result := <-results
			if result.err != nil {
				t.Errorf("concurrent initialization = %v", result.err)
				continue
			}
			if winner.Version == 0 {
				winner = result.policy
			}
			if result.policy != winner {
				t.Errorf("concurrent policy = %#v, want %#v", result.policy, winner)
			}
		}
		if winner.Version != 1 || winner.Standard != first.Standard && winner.Standard != second.Standard || winner.Standard == first.Standard && winner.Protected != first.Protected || winner.Standard == second.Standard && winner.Protected != second.Protected {
			t.Fatalf("winning defaults were mixed or missing: %#v", winner)
		}
		assertRetentionPolicyBootstrapEvent(t, ctx, pool, winner)
	})

	t.Run("audit failure rolls policy and event back", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		if _, err := pool.Exec(ctx, `CREATE FUNCTION public.reject_policy_audit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture audit rejection'; END $$;
			CREATE TRIGGER reject_policy_audit BEFORE INSERT ON audit.records FOR EACH ROW EXECUTE FUNCTION public.reject_policy_audit()`); err != nil {
			t.Fatal(err)
		}
		store := retentionPolicyTestStore(t, pool)
		if policy, err := store.Initialize(ctx, retentionPolicyTestDefaults()); err == nil || audit.AppendOutcomeOf(err) != audit.AppendRejected || policy != (RetentionPolicy{}) {
			t.Fatalf("audit rejection = %#v, %v", policy, err)
		}
		assertRetentionPolicyStorageEmpty(t, ctx, pool)
		if _, err := pool.Exec(ctx, `DROP TRIGGER reject_policy_audit ON audit.records`); err != nil {
			t.Fatal(err)
		}
		policy, err := store.Initialize(ctx, retentionPolicyTestDefaults())
		if err != nil {
			t.Fatal(err)
		}
		assertRetentionPolicyBootstrapEvent(t, ctx, pool, policy)
	})

	t.Run("commit rejection rolls staged audit and policy back", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		if _, err := pool.Exec(ctx, `CREATE FUNCTION public.reject_policy_commit() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'fixture deferred rejection'; END $$;
			CREATE CONSTRAINT TRIGGER reject_policy_commit AFTER INSERT ON audit.retention_policy DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION public.reject_policy_commit()`); err != nil {
			t.Fatal(err)
		}
		store := retentionPolicyTestStore(t, pool)
		if policy, err := store.Initialize(ctx, retentionPolicyTestDefaults()); err == nil || audit.AppendOutcomeOf(err) != audit.AppendUnknown || policy != (RetentionPolicy{}) {
			t.Fatalf("commit rejection = %#v, %v", policy, err)
		}
		assertRetentionPolicyStorageEmpty(t, ctx, pool)
	})

	t.Run("lost commit acknowledgement is unknown and retry loads the committed policy", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		store := retentionPolicyTestStore(t, pool)
		store.pool = &retentionPolicyLostCommitDatabase{database: pool}
		if policy, err := store.Initialize(ctx, retentionPolicyTestDefaults()); err == nil || audit.AppendOutcomeOf(err) != audit.AppendUnknown || policy != (RetentionPolicy{}) {
			t.Fatalf("lost acknowledgement = %#v, %v", policy, err)
		}
		reopened := retentionPolicyTestStore(t, pool)
		committed, err := reopened.Load(ctx)
		if err != nil || committed.Version != 1 {
			t.Fatalf("committed state after lost acknowledgement = %#v, %v", committed, err)
		}
		loaded, err := reopened.Initialize(ctx, RetentionPolicyDefaults{Standard: 90 * 24 * time.Hour, Protected: 365 * 24 * time.Hour})
		if err != nil || loaded != committed {
			t.Fatalf("retry after lost acknowledgement = %#v, %v; want %#v", loaded, err, committed)
		}
		assertRetentionPolicyBootstrapEvent(t, ctx, pool, committed)
	})

	t.Run("only the separately authorized bootstrap credential initializes policy", func(t *testing.T) {
		ctx, pool := retentionPolicyTestDatabase(t)
		prefix := pool.Config().ConnConfig.Database
		roles := RoleNames{Writer: prefix + "_writer", Reader: prefix + "_reader", Retention: prefix + "_retention"}
		bootstrapRole := prefix + "_bootstrap"
		for _, name := range []string{roles.Writer, roles.Reader, roles.Retention, bootstrapRole} {
			if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" NOLOGIN"); err != nil {
				t.Fatal(err)
			}
		}
		grants, err := PrivilegeSQL(roles)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, grants); err != nil {
			t.Fatal(err)
		}
		for _, name := range []string{roles.Writer, roles.Reader, roles.Retention} {
			unauthorized := retentionPolicyTestRolePool(t, pool, name)
			store := retentionPolicyTestStore(t, unauthorized)
			if policy, err := store.Initialize(ctx, retentionPolicyTestDefaults()); err == nil || policy != (RetentionPolicy{}) {
				t.Fatalf("unauthorized %s initialization = %#v, %v", name, policy, err)
			}
			if _, err := store.Load(ctx); err == nil {
				t.Fatalf("unauthorized %s read succeeded", name)
			}
		}
		assertRetentionPolicyStorageEmpty(t, ctx, pool)
		// Policy custody is explicitly assigned to this startup credential only.
		grants, err = RetentionPolicyBootstrapPrivilegeSQL(roles, bootstrapRole)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, grants); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "GRANT "+pgx.Identifier{roles.Writer}.Sanitize()+" TO "+pgx.Identifier{bootstrapRole}.Sanitize()); err != nil {
			t.Fatal(err)
		}
		bootstrap := retentionPolicyTestStore(t, retentionPolicyTestRolePool(t, pool, bootstrapRole))
		// Once revision storage is installed, an older credential must not
		// silently fall back to bootstrap settings it can no longer verify.
		if stale, err := bootstrap.Initialize(ctx, retentionPolicyTestDefaults()); err == nil || stale != (RetentionPolicy{}) {
			t.Fatal("startup silently ignored revision read authority")
		}
		grants, err = RetentionPolicyRevisionPrivilegeSQL(roles, bootstrapRole, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, grants); err != nil {
			t.Fatal(err)
		}
		policy, err := bootstrap.Initialize(ctx, retentionPolicyTestDefaults())
		if err != nil {
			t.Fatal(err)
		}
		assertRetentionPolicyBootstrapEvent(t, ctx, pool, policy)
		if err := bootstrap.pool.QueryRow(ctx, `UPDATE audit.retention_policy SET standard_nanoseconds=standard_nanoseconds RETURNING version::text`).Scan(new(string)); err == nil {
			t.Fatal("bootstrap credential can update runtime policy")
		}
		if err := bootstrap.pool.QueryRow(ctx, `DELETE FROM audit.retention_policy RETURNING version::text`).Scan(new(string)); err == nil {
			t.Fatal("bootstrap credential can reset runtime policy")
		}
	})
}

func retentionPolicyTestDefaults() RetentionPolicyDefaults {
	return RetentionPolicyDefaults{Standard: 365 * 24 * time.Hour, Protected: 400 * 24 * time.Hour}
}

func TestRetentionPolicyRevisionPrivilegeBoundaries(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	prefix := pool.Config().ConnConfig.Database
	roles := RoleNames{Writer: prefix + "_writer", Reader: prefix + "_reader", Retention: prefix + "_retention"}
	bootstrap, updater := prefix+"_bootstrap", prefix+"_updater"
	for _, name := range []string{roles.Writer, roles.Reader, roles.Retention, bootstrap, updater} {
		if _, err := pool.Exec(ctx, "CREATE ROLE "+pgx.Identifier{name}.Sanitize()+" NOLOGIN"); err != nil {
			t.Fatal("create disposable policy role", err)
		}
	}
	ordinarySQL, err := PrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	startupSQL, err := RetentionPolicyBootstrapPrivilegeSQL(roles, bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	revisionSQL, err := RetentionPolicyRevisionPrivilegeSQL(roles, bootstrap, updater)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, ordinarySQL+startupSQL+revisionSQL); err != nil {
		t.Fatal("install distinct policy grants on migrated PostgreSQL", err)
	}
	for _, want := range []struct {
		role      string
		read      bool
		appendRow bool
	}{
		{roles.Writer, false, false}, {roles.Reader, false, false}, {roles.Retention, false, false},
		{bootstrap, true, false}, {updater, true, true},
	} {
		var read, appendRow, tableInsert, update, erase, writerMember bool
		err := pool.QueryRow(ctx, `SELECT has_table_privilege($1,'audit.retention_policy_revisions','SELECT'),
 has_column_privilege($1,'audit.retention_policy_revisions','version','INSERT'),
 has_table_privilege($1,'audit.retention_policy_revisions','INSERT'),
 has_any_column_privilege($1,'audit.retention_policy_revisions','UPDATE'),
 has_table_privilege($1,'audit.retention_policy_revisions','DELETE'),
 pg_has_role($1,$2,'MEMBER')`, want.role, roles.Writer).Scan(&read, &appendRow, &tableInsert, &update, &erase, &writerMember)
		if err != nil || read != want.read || appendRow != want.appendRow || tableInsert || update || erase ||
			writerMember != (want.role == roles.Writer) {
			t.Fatal("migration grants exceeded or omitted the scoped policy authority", want.role, err)
		}
	}
}

func retentionPolicyTestStore(t *testing.T, pool *pgxpool.Pool) *RetentionPolicyStore {
	t.Helper()
	store, err := NewRetentionPolicyStore(pool)
	if err != nil {
		t.Fatal(err)
	}
	return store
}

func assertRetentionPolicyBootstrapEvent(t *testing.T, ctx context.Context, pool *pgxpool.Pool, policy RetentionPolicy) {
	t.Helper()
	var policies, records int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.retention_policy), (SELECT count(*) FROM audit.records)`).Scan(&policies, &records); err != nil || policies != 1 || records != 1 {
		t.Fatalf("policy/event counts = %d/%d, %v", policies, records, err)
	}
	var canonical []byte
	if err := pool.QueryRow(ctx, `SELECT canonical_record FROM audit.records WHERE record_id=$1`, policy.InitializationAuditID).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	event, err := audit.ParseCanonicalJSON(canonical, audit.DefaultLimits())
	if err != nil {
		t.Fatal(err)
	}
	if event.Action() != "identity.audit_retention.change_policy" || event.Outcome() != audit.OutcomeSucceeded || event.Actor().Kind() != audit.ActorSystem || event.Actor().ID() != "audit-retention-bootstrap" || event.Subject().Type() != "audit_retention_policy" || event.Context().TenantID() != "" || event.Attributes()["identity.profile"] != "identity.security.v1" || event.Attributes()["retention.class"] != "protected" || event.Attributes()["aggregate.before_version"] != "0" || event.Attributes()["aggregate.after_version"] != "1" || event.ReasonCode() != "completed" {
		t.Fatalf("bootstrap event does not describe the protected system transition: %s", canonical)
	}
	changes := event.Changes().After()
	if changes["standard_nanoseconds"] != strconv.FormatInt(int64(policy.Standard), 10) || changes["protected_nanoseconds"] != strconv.FormatInt(int64(policy.Protected), 10) || changes["initialization"] != "bootstrap_defaults" || event.OccurredAt() != policy.InitializedAt || event.RecordedAt() != policy.InitializedAt {
		t.Fatalf("bootstrap event lost exact initialization inputs: %s", canonical)
	}
}

func assertRetentionPolicyStorageEmpty(t *testing.T, ctx context.Context, pool *pgxpool.Pool) {
	t.Helper()
	var policies, records, identities int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM audit.retention_policy), (SELECT count(*) FROM audit.records), (SELECT count(*) FROM audit.record_identities)`).Scan(&policies, &records, &identities); err != nil || policies != 0 || records != 0 || identities != 0 {
		t.Fatalf("rejected initialization retained policy/event/identity = %d/%d/%d, %v", policies, records, identities, err)
	}
}

// Reuse the primary's explicit disposable service, never start PostgreSQL here.
func retentionPolicyTestDatabase(t *testing.T) (context.Context, *pgxpool.Pool) {
	t.Helper()
	dsn := os.Getenv("IDENTITY_AUDIT_TEST_DSN")
	if dsn == "" {
		t.Skip("explicit disposable loopback identity_test DSN required; no service startup")
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	t.Cleanup(cancel)
	config, err := pgx.ParseConfig(dsn)
	if err != nil || config.Database != "identity_test" || config.Host != "127.0.0.1" && config.Host != "localhost" && config.Host != "::1" {
		t.Fatal("disposable loopback identity_test database required")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		t.Fatal(err)
	}
	name := "audit_policy_" + hex.EncodeToString(suffix[:])
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		if _, err := admin.Exec(cleanup, "DROP DATABASE "+quoted); err != nil {
			t.Error("disposable policy database cleanup", err)
		}
		// Only this database's unique test-owned roles are removed.
		roles := []string{name + "_bootstrap", name + "_writer", name + "_reader", name + "_retention", name + "_updater"}
		quotedRoles := make([]string, len(roles))
		for index, role := range roles {
			quotedRoles[index] = pgx.Identifier{role}.Sanitize()
		}
		if _, err := admin.Exec(cleanup, "DROP ROLE IF EXISTS "+strings.Join(quotedRoles, ", ")); err != nil {
			t.Error("disposable policy role cleanup", err)
		}
		_ = admin.Close(cleanup)
	})
	poolConfig, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		t.Fatal(err)
	}
	// ConnString retains the original parsed input, not later Database edits.
	// Select the child database on the exact config handed to the native pool.
	poolConfig.ConnConfig.Database = name
	pool, err := pgxpool.NewWithConfig(ctx, poolConfig)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	var selectedDatabase string
	if err := pool.QueryRow(ctx, `SELECT current_database()`).Scan(&selectedDatabase); err != nil || selectedDatabase != name {
		t.Fatalf("policy fixture selected database %q, want %q: %v", selectedDatabase, name, err)
	}
	files, err := fs.ReadDir(Migrations(), ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range files {
		contents, err := fs.ReadFile(Migrations(), file.Name())
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, strings.SplitN(string(contents), "-- +migrations Down", 2)[0]); err != nil {
			t.Fatal("policy test migration", file.Name(), err)
		}
	}
	return ctx, pool
}

func retentionPolicyTestRolePool(t *testing.T, pool *pgxpool.Pool, role string) *pgxpool.Pool {
	t.Helper()
	config := pool.Config()
	config.AfterConnect = func(ctx context.Context, connection *pgx.Conn) error {
		_, err := connection.Exec(ctx, "SET ROLE "+pgx.Identifier{role}.Sanitize())
		return err
	}
	limited, err := pgxpool.NewWithConfig(context.Background(), config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(limited.Close)
	return limited
}

type retentionPolicyLostCommitDatabase struct{ database }

func (d *retentionPolicyLostCommitDatabase) BeginTx(ctx context.Context, options pgx.TxOptions) (pgx.Tx, error) {
	tx, err := d.database.BeginTx(ctx, options)
	if err != nil {
		return nil, err
	}
	return &retentionPolicyLostCommitTransaction{Tx: tx}, nil
}

type retentionPolicyLostCommitTransaction struct{ pgx.Tx }

func (tx *retentionPolicyLostCommitTransaction) Commit(ctx context.Context) error {
	if err := tx.Tx.Commit(ctx); err != nil {
		return err
	}
	return errors.New("fixture lost commit acknowledgement")
}
