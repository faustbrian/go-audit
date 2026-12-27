//go:build integration

package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

// TestUserAnonymizeAuditErasesFreeTextAndCountsRetainedReasons proves the
// audit consumer erases the subject's free text, stays pending and held while
// a record is held, counts a pre-000016 reason kept inside its record, leaves
// other subjects alone, and acknowledges once.
func TestUserAnonymizeAuditErasesFreeTextAndCountsRetainedReasons(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	original := auditAnonymizationOriginal(t, ctx, g)
	execAudit(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-1','active',1),('tenant-a','user-2','active',1)`)

	erasable := freeTextRecord(t, ctx, "free-text:v1")
	eventHeld := freeTextRecord(t, ctx, "free-text:v1")
	foreign := freeTextRecord(t, ctx, "free-text:v1")
	writeFreeText(t, ctx, pool, erasable, "user-1", "called from jane@example.com")
	writeFreeText(t, ctx, pool, eventHeld, "user-1", "Jane Doe, +358 40 1234567")
	writeFreeText(t, ctx, pool, foreign, "user-2", "another subject")
	hold, err := audit.NewRetentionEvent(audit.RetentionEventInput{ID: "consumer-hold", RecordID: eventHeld.ID(), ReasonCode: "legal_case", Kind: audit.RetentionHold, OccurredAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.admin.AppendRetentionEvent(ctx, hold); err != nil {
		t.Fatal(err)
	}
	// A record written before migration 000016 keeps its reason inside; it
	// names one of user-1's credentials as subject.
	legacy := freeTextRecord(t, ctx, "reset after a call from Jane")
	if _, err := g.store.Append(ctx, legacy); err != nil {
		t.Fatal(err)
	}
	config := auditAnonymizationConfig(t)
	scope := auditAnonymizationAdmission(t, ctx, pool, "user-1", original, config)
	// The consumer runs as a least-privileged eraser role: the identity
	// primary's own kernel rights plus only the audit grants this package
	// issues. It can neither read nor change audit.records.
	eraser := auditEraserPool(t, ctx, pool)
	if _, err := eraser.Exec(ctx, `SELECT 1 FROM audit.records LIMIT 1`); err == nil {
		t.Fatal("the eraser role can read audit records directly")
	}
	worker, err := NewUserAnonymizeAuditContributor(eraser, config)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := worker.ReadUserAnonymizeAuditCompletion(ctx, tx, scope); !errors.Is(err, kernel.ErrUserAnonymizeCompletionPending) {
		t.Fatal("an incomplete scope was not reported as pending completion", err)
	}
	_ = tx.Rollback(ctx)

	result, err := worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != AuditAnonymizationPending || !result.Held {
		t.Fatal("contribution with a held record", string(result.State), result.Held, err)
	}
	if text, _ := freeText(t, ctx, pool, erasable); text != "" {
		t.Fatal("the unheld text was not erased")
	}
	if text, _ := freeText(t, ctx, pool, eventHeld); text == "" {
		t.Fatal("the held text was erased")
	}
	release, err := audit.NewRetentionEvent(audit.RetentionEventInput{ID: "consumer-release", RecordID: eventHeld.ID(), ReasonCode: "legal_case", Kind: audit.RetentionRelease, OccurredAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.admin.AppendRetentionEvent(ctx, release); err != nil {
		t.Fatal(err)
	}
	result, err = worker.Contribute(ctx, scope, 100)
	if err != nil || result.State != AuditAnonymizationApplied || result.RetainedRecords != 1 {
		t.Fatal("final contribution", string(result.State), result.Held, result.RetainedRecords, err)
	}
	if text, _ := freeText(t, ctx, pool, eventHeld); text != "" {
		t.Fatal("the released text was not erased")
	}
	if text, _ := freeText(t, ctx, pool, foreign); text != "another subject" {
		t.Fatal("another subject's text was erased")
	}
	ack := result.Acknowledgement.Record()
	if ack.ConsumerID != "audit" || ack.Status != identity.LifecycleAcknowledgementApplied || ack.LimitationCode != "" {
		t.Fatalf("acknowledgement = %#v", ack)
	}
	again, err := worker.Contribute(ctx, scope, 100)
	status, statusErr := worker.Status(ctx, scope)
	if err != nil || statusErr != nil || again.Acknowledgement.Record() != ack || status.Acknowledgement.Record() != ack || status.RetainedRecords != 1 {
		t.Fatal("retry or Status did not return the original acknowledgement", err, statusErr)
	}
}

func TestUserAnonymizeAuditNotApplicableWithoutFreeText(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	original := auditAnonymizationOriginal(t, ctx, g)
	execAudit(t, ctx, pool, `INSERT INTO identity.users(tenant_id,user_id,status,version) VALUES('tenant-a','user-1','active',1)`)
	config := auditAnonymizationConfig(t)
	scope := auditAnonymizationAdmission(t, ctx, pool, "user-1", original, config)
	worker, err := NewUserAnonymizeAuditContributor(pool, config)
	if err != nil {
		t.Fatal(err)
	}
	result, err := worker.Contribute(ctx, scope, 10)
	if err != nil || result.State != AuditAnonymizationNotApplicable || result.RetainedRecords != 0 {
		t.Fatal("contribution without free text", string(result.State), result.Held, result.RetainedRecords, err)
	}
}

func execAudit(t *testing.T, ctx context.Context, pool *pgxpool.Pool, query string, args ...any) {
	t.Helper()
	if _, err := pool.Exec(ctx, query, args...); err != nil {
		t.Fatal(err)
	}
}

// auditAnonymizationOriginal commits one genuine kernel command, a legal hold,
// whose command row the lifecycle admission copies.
func auditAnonymizationOriginal(t *testing.T, ctx context.Context, g legalHoldTestGraph) identity.CommandID {
	t.Helper()
	// The seed is an ordinary user record, not an admin password set, so it
	// never counts as a retained reason.
	seed, _ := g.appendHoldTestRecord(t, ctx, "identity.user.update")
	result, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-original"),
		LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{seed.ID()}}, Authority: "court_order", Reason: "litigation"})
	if err != nil || result.Outcome != identity.CommitOutcomeCommitted {
		t.Fatal("commit a genuine kernel command", err)
	}
	return result.Binding.CommandID
}

func auditAnonymizationConfig(t *testing.T) UserAnonymizeAuditConfig {
	t.Helper()
	key, err := identity.NewLifecycleAcknowledgementEvidenceKey(5, [32]byte{5})
	if err != nil {
		t.Fatal(err)
	}
	return UserAnonymizeAuditConfig{MaximumDuration: 3 * time.Second, Credentials: auditCredentialFixture{"user-1": {"credential-1"}},
		ConsumerContract: kernel.StatusConsumerContract{Version: 1, Fingerprint: [32]byte{37}}, RetentionPolicyVersion: 1,
		CurrentKeyVersion: 5, RetainedKeys: map[uint32]identity.LifecycleAcknowledgementEvidenceKey{5: key}}
}

// Only lifecycle admission is fixture-owned, copied from a genuine committed
// command, as the identity/i18n fixture does.
func auditAnonymizationAdmission(t *testing.T, ctx context.Context, pool *pgxpool.Pool, user identity.UserID, original identity.CommandID, config UserAnonymizeAuditConfig) kernel.UserAnonymizeCascadeScope {
	t.Helper()
	installed := map[uint64]bool{}
	base, err := (kernel.MigrationSource{}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range base {
		installed[uint64(m.Version())] = true
	}
	privacy := kernel.PrivacyExportMigrationSource{Base: kernel.StatusMigrationSource{Base: kernel.MigrationSource{}, Version: 10}, Version: 500}
	fence := kernel.UserAnonymizeFenceMigrationSource{Base: privacy, Version: 501, ValidationVersion: 502}
	chain, err := (kernel.UserAnonymizeCascadeMigrationSource{Base: fence, Version: 503}).Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range chain {
		if !installed[uint64(m.Version())] {
			execAudit(t, ctx, pool, m.UpSQL())
		}
	}
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	command, _ := base64.RawURLEncoding.DecodeString(string(id))
	prior, _ := base64.RawURLEncoding.DecodeString(string(original))
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	event := sha256.Sum256([]byte("\xa4eclassilifecycleeindex\x00gprofileuidentity-effect-id-v1jcommand_idv" + string(id)))
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	for _, statement := range []struct {
		sql  string
		args []any
	}{
		{`INSERT INTO identity.identity_command_id_claims(command_id,tenant_id,purpose,fingerprint,fingerprint_key_version,safe_fields)
 SELECT $1,tenant_id,'identity.user.anonymize',fingerprint,fingerprint_key_version,safe_fields FROM identity.identity_command_id_claims WHERE command_id=$2`, []any{command, prior}},
		{`INSERT INTO identity.commands(command_id,tenant_id,purpose,state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at)
 SELECT $1,tenant_id,'identity.user.anonymize',state,generation,attempt,lease_owner,lease_until,heartbeat_at,created_at,updated_at,command_plan,result_version,terminal_class,result,terminal_at FROM identity.commands WHERE command_id=$2`, []any{command, prior}},
		{`UPDATE identity.users SET status='suspended',privacy_disposition='anonymization-pending',version=version+1,authority_version=authority_version+1,privacy_epoch=privacy_epoch+1
 WHERE tenant_id='tenant-a' AND user_id=$1`, []any{string(user)}},
		{`INSERT INTO identity.user_anonymize_cascades(tenant_id,cascade_id,generation,user_id,command_key,operation,manifest_version,manifest_fingerprint,before_user_version,user_version,before_authority_version,authority_version,before_privacy_epoch,privacy_epoch,legal_hold,legal_hold_version,retention_policy_version,trigger_event_id,trigger_event_type,trigger_schema_version,requested_at,deadline,state)
 SELECT tenant_id,$2,1,user_id,$3,'identity.user.anonymize','identity-lifecycle-consumers-v1',$4,version-1,version,authority_version-1,authority_version,privacy_epoch-1,privacy_epoch,legal_hold,legal_hold_version,1,$5,'identity.anonymization_requested.v1',1,transaction_timestamp(),transaction_timestamp()+interval '1 hour','pending'
 FROM identity.users WHERE tenant_id='tenant-a' AND user_id=$1`, []any{string(user), string(cascade), command, config.ConsumerContract.Fingerprint[:], hex.EncodeToString(event[:])}},
		{`INSERT INTO identity.user_anonymize_consumers(tenant_id,cascade_id,generation,ordinal,consumer_id,contract_version,contract_fingerprint)
 VALUES('tenant-a',$1,1,0,'audit',1,$2)`, []any{string(cascade), config.ConsumerContract.Fingerprint[:]}},
	} {
		if _, err := tx.Exec(ctx, statement.sql, statement.args...); err != nil {
			t.Fatal("seed exact primary lifecycle admission", err)
		}
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return kernel.UserAnonymizeCascadeScope{TenantID: "tenant-a", UserID: user, CascadeID: cascade, Generation: 1}
}

// auditCredentialFixture stands in for the composition's password store.
type auditCredentialFixture map[identity.UserID][]string

func (f auditCredentialFixture) UserAnonymizeAuditCredentialIDs(_ context.Context, _ pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]string, error) {
	return f[scope.UserID], nil
}

// auditEraserPool provisions the test database's own roles: the audit Writer,
// Reader and Retention roles and an eraser standing in for the identity
// primary, with the kernel schema rights that role owns in a deployment and
// only FreeTextPrivilegeSQL and UserAnonymizeAuditPrivilegeSQL for audit.
func auditEraserPool(t *testing.T, ctx context.Context, pool *pgxpool.Pool) *pgxpool.Pool {
	t.Helper()
	prefix := pool.Config().ConnConfig.Database
	roles := RoleNames{Writer: prefix + "_writer", Reader: prefix + "_reader", Retention: prefix + "_retention"}
	eraser := prefix + "_updater"
	for _, role := range []string{roles.Writer, roles.Reader, roles.Retention, eraser} {
		execAudit(t, ctx, pool, "CREATE ROLE "+pgx.Identifier{role}.Sanitize()+" NOLOGIN")
	}
	quoted := pgx.Identifier{eraser}.Sanitize()
	execAudit(t, ctx, pool, "GRANT USAGE ON SCHEMA identity TO "+quoted+"; GRANT ALL ON ALL TABLES IN SCHEMA identity TO "+quoted+"; GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA identity TO "+quoted)
	for _, build := range []func() (string, error){
		func() (string, error) { return FreeTextPrivilegeSQL(roles, eraser) },
		func() (string, error) { return UserAnonymizeAuditPrivilegeSQL(roles, eraser) },
	} {
		sql, err := build()
		if err != nil {
			t.Fatal(err)
		}
		execAudit(t, ctx, pool, sql)
	}
	return retentionPolicyTestRolePool(t, pool, eraser)
}
