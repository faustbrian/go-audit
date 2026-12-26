//go:build integration

package postgres

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	identitypostgres "github.com/faustbrian/go-identity/postgres"
	"github.com/faustbrian/go-postgres/postgrestest"
	"github.com/jackc/pgx/v5"
)

// organizationDeletionDatabase opens a fresh migrated audit database on the
// explicit task-owned DSN, or on the digest-pinned disposable fixture.
func organizationDeletionDatabase(t *testing.T, ctx context.Context) *pgx.Conn {
	t.Helper()
	dsn := os.Getenv("IDENTITY_AUDIT_TEST_DSN")
	if dsn == "" {
		version := os.Getenv("POSTGRES_VERSION")
		if version == "" {
			version = "18"
		}
		matrix, err := os.ReadFile("testdata/postgres-images.tsv")
		if err != nil {
			t.Fatal("PostgreSQL image matrix unavailable")
		}
		var image string
		for _, line := range strings.Split(string(matrix), "\n") {
			fields := strings.Fields(line)
			if len(fields) == 2 && fields[0] == version && strings.Contains(fields[1], "@sha256:") {
				image = fields[1]
			}
		}
		if image == "" {
			t.Fatal("selected PostgreSQL image is not pinned")
		}
		fixture, err := postgrestest.Start(ctx, postgrestest.Config{Image: image, Database: "identity_test", CleanupTimeout: 2 * time.Minute})
		if err != nil {
			t.Fatal("disposable PostgreSQL fixture unavailable")
		}
		t.Cleanup(func() {
			cleanup, stop := context.WithTimeout(context.Background(), 2*time.Minute)
			defer stop()
			if err := fixture.Close(cleanup); err != nil {
				t.Error("PostgreSQL fixture cleanup failed")
			}
		})
		dsn = fixture.DSN()
	}
	config, err := pgx.ParseConfig(dsn)
	if err != nil || config.Database != "identity_test" || config.Host != "127.0.0.1" && config.Host != "localhost" && config.Host != "::1" {
		t.Fatal("explicit disposable loopback identity_test database required")
	}
	admin, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal("disposable cluster unavailable")
	}
	suffix, err := identity.NewSubjectID()
	if err != nil {
		t.Fatal(err)
	}
	name := "audit_org_deletion_" + string(suffix)
	quoted := pgx.Identifier{name}.Sanitize()
	if _, err = admin.Exec(ctx, "CREATE DATABASE "+quoted); err != nil {
		t.Fatal(err)
	}
	config.Database = name
	conn, err := pgx.ConnectConfig(ctx, config)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cleanup, stop := context.WithTimeout(context.Background(), 5*time.Second)
		defer stop()
		_ = conn.Close(cleanup)
		if _, e := admin.Exec(cleanup, "DROP DATABASE "+quoted); e != nil {
			t.Error("test database cleanup failed")
		}
		// Task-owned cluster: these roles were created by this test only.
		if _, e := admin.Exec(cleanup, "DROP ROLE IF EXISTS audit_writer, audit_reader, audit_retention, identity_audit_writer, identity_audit_reader, identity_audit_retention, org_deletion_writer, org_deletion_reader, org_deletion_retention"); e != nil {
			t.Error("test role cleanup failed")
		}
		_ = admin.Close(cleanup)
	})
	migration, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer migration.Rollback(ctx)
	if _, err = migration.Exec(ctx, FreshInstallPreflightSQL()); err != nil {
		t.Fatal(err)
	}
	files := Migrations()
	names, err := fs.ReadDir(files, ".")
	if err != nil {
		t.Fatal(err)
	}
	for _, file := range names {
		contents, e := fs.ReadFile(files, file.Name())
		if e != nil {
			t.Fatal(e)
		}
		if _, e = migration.Exec(ctx, strings.Split(string(contents), "-- +migrations Down")[0]); e != nil {
			t.Fatal("migration", file.Name(), e)
		}
	}
	if err = migration.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return conn
}

// commitOrganizationAdmissionAudit commits the admission command's retained
// audit record through the contributor's own persistence, as the admission
// Work would.
func commitOrganizationAdmissionAudit(t *testing.T, ctx context.Context, conn *pgx.Conn, scope OrganizationDeletionAcknowledgementScope) {
	t.Helper()
	b := scope.Admission
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { id, e := identity.NewSubjectID(); return string(id), e }})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{OccurredAt: time.Now().UTC(), Action: "organization.deletion_admitted", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "organization", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "organization", "aggregate.id": b.RecordID, "aggregate.before_version": "4", "aggregate.after_version": "5", "retention.class": "protected", "identity.profile": "identity.security.v1"}})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"command.id", "identity.profile", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version", "retention.class"}})
	if err != nil {
		t.Fatal(err)
	}
	if record, err = redactor.Redact(ctx, record); err != nil {
		t.Fatal(err)
	}
	digest, err := identitypostgres.FeatureAuditBindingDigest(b, organizationDeleteOperation, "organization", record)
	if err != nil {
		t.Fatal(err)
	}
	contributor, err := NewIdentityContributor(Config{})
	if err != nil {
		t.Fatal(err)
	}
	entry := identitypostgres.StagedAudit{Record: record, Feature: organizationDeleteOperation, SubjectType: "organization", Plan: identitypostgres.AuditPlan{EventType: record.Action(), SchemaVersion: 1,
		BindingDigest: digest, RetentionPolicyVersion: 1, RetentionClass: "protected", RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true}}
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if err = contributor.persist(ctx, func(ctx context.Context, sql string, args ...any) (int16, error) {
		var status int16
		e := tx.QueryRow(ctx, sql, args...).Scan(&status)
		return status, e
	}, b, []identitypostgres.StagedAudit{entry}); err != nil {
		t.Fatal("commit the admission audit", err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func organizationDeletionTxStatements(tx pgx.Tx) organizationDeletionStatements {
	return organizationDeletionStatements{
		query: func(ctx context.Context, sql string, args ...any) (organizationDeletionRows, error) {
			rows, err := tx.Query(ctx, sql, args...)
			if err != nil {
				return nil, err
			}
			return rows, nil
		},
		status: func(ctx context.Context, sql string, args ...any) (int16, error) {
			var status int16
			err := tx.QueryRow(ctx, sql, args...).Scan(&status)
			return status, err
		},
		exec: func(ctx context.Context, sql string, args ...any) (int64, error) {
			tag, err := tx.Exec(ctx, sql, args...)
			return tag.RowsAffected(), err
		},
		now: func(ctx context.Context) (time.Time, error) {
			var now time.Time
			err := tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now)
			return now, err
		},
	}
}

func TestOrganizationDeletionAcknowledgementStorage(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	conn := organizationDeletionDatabase(t, ctx)
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{3})
	if err != nil {
		t.Fatal(err)
	}
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: key}
	apply := func(scope OrganizationDeletionAcknowledgementScope) (identity.LifecycleAcknowledgementV1, error) {
		t.Helper()
		closure, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		ack, err := applyOrganizationDeletionAcknowledgement(ctx, organizationDeletionTxStatements(tx), "tenant", closure, scope, 3, keys)
		if err != nil {
			return ack, err
		}
		return ack, tx.Commit(ctx)
	}
	rows := func() (n int) {
		t.Helper()
		if err := conn.QueryRow(ctx, `SELECT count(*)::int FROM audit.organization_deletion_acknowledgements`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return
	}
	scope := organizationDeletionTestScope(t)
	// Without the admission's retained record nothing is proven or kept.
	if _, err := apply(scope); !errors.As(err, new(identity.UnavailableError)) || rows() != 0 {
		t.Fatal("an unretained admission was acknowledged", err, rows())
	}
	commitOrganizationAdmissionAudit(t, ctx, conn, scope)
	first, err := apply(scope)
	if err != nil || first.Record().ConsumerID != "audit" || first.Record().Status != identity.LifecycleAcknowledgementApplied || rows() != 1 {
		t.Fatal("the retained admission was not acknowledged once", err, rows())
	}
	second, err := apply(scope)
	firstWire, _ := first.MarshalBinary()
	secondWire, _ := second.MarshalBinary()
	if err != nil || !bytes.Equal(firstWire, secondWire) || rows() != 1 {
		t.Fatal("a retry did not return the kept acknowledgement without a new row", err, rows())
	}
	// Another retained admission for the same cascade generation conflicts.
	other := organizationDeletionTestScope(t)
	other.CascadeID, other.Generation = scope.CascadeID, scope.Generation
	commitOrganizationAdmissionAudit(t, ctx, conn, other)
	if _, err := apply(other); !errors.As(err, new(identity.ConflictError)) || rows() != 1 {
		t.Fatal("another admission replaced the kept acknowledgement", err, rows())
	}
	// A mismatched admission binding (another correlation) is not retained.
	mismatched := organizationDeletionTestScope(t)
	commitOrganizationAdmissionAudit(t, ctx, conn, mismatched)
	mismatched.Admission.CorrelationID = "another"
	if _, err := apply(mismatched); !errors.As(err, new(identity.UnavailableError)) {
		t.Fatal("a mismatched admission binding was acknowledged", err)
	}
	for name, statement := range map[string]string{
		"update":   `UPDATE audit.organization_deletion_acknowledgements SET key_version=key_version`,
		"delete":   `DELETE FROM audit.organization_deletion_acknowledgements`,
		"truncate": `TRUNCATE audit.organization_deletion_acknowledgements`,
	} {
		if _, err := conn.Exec(ctx, statement); err == nil || !strings.Contains(err.Error(), "immutable") {
			t.Fatal("a kept acknowledgement was changed by", name, err)
		}
	}
	// A least-privilege deployment role works only with the receipt grant.
	roles := RoleNames{Writer: "org_deletion_writer", Reader: "org_deletion_reader", Retention: "org_deletion_retention"}
	if _, err := conn.Exec(ctx, `CREATE ROLE org_deletion_writer NOLOGIN; CREATE ROLE org_deletion_reader NOLOGIN; CREATE ROLE org_deletion_retention NOLOGIN`); err != nil {
		t.Fatal(err)
	}
	base, err := PrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, base); err != nil {
		t.Fatal(err)
	}
	asWriter := func(scope OrganizationDeletionAcknowledgementScope) error {
		t.Helper()
		closure, err := identity.NewCommandID()
		if err != nil {
			t.Fatal(err)
		}
		tx, err := conn.Begin(ctx)
		if err != nil {
			t.Fatal(err)
		}
		defer tx.Rollback(ctx)
		if _, err := tx.Exec(ctx, `SET LOCAL ROLE org_deletion_writer`); err != nil {
			t.Fatal(err)
		}
		if _, err = applyOrganizationDeletionAcknowledgement(ctx, organizationDeletionTxStatements(tx), "tenant", closure, scope, 3, keys); err != nil {
			return err
		}
		return tx.Commit(ctx)
	}
	writerScope := organizationDeletionTestScope(t)
	commitOrganizationAdmissionAudit(t, ctx, conn, writerScope)
	if err := asWriter(writerScope); err == nil || !strings.Contains(err.Error(), "permission denied") {
		t.Fatal("the writer reached the receipt table without its grant", err)
	}
	grant, err := OrganizationDeletionAcknowledgementPrivilegeSQL(roles.Writer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := conn.Exec(ctx, grant); err != nil {
		t.Fatal(err)
	}
	if err := asWriter(writerScope); err != nil || rows() != 2 {
		t.Fatal("the granted writer could not keep the acknowledgement", err, rows())
	}
}
