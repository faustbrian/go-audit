package postgres

import (
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const userAnonymizeAuditConsumer = "audit"

// ErrAuditAnonymizationCheckpointAbsent means no completed checkpoint is
// retained for this exact scope; it proves neither absence nor erasure.
var ErrAuditAnonymizationCheckpointAbsent = errors.New("audit/postgres: audit anonymization checkpoint absent")

// ErrAuditAnonymizationOutcomeUnknown requires Status or an exact retry before
// treating the attempted batch as committed or rolled back.
var ErrAuditAnonymizationOutcomeUnknown = errors.New("audit/postgres: audit anonymization outcome unknown")

// AuditAnonymizationState is this consumer's result, not account closure.
type AuditAnonymizationState string

const (
	// AuditAnonymizationApplied carries the original durable checkpoint.
	AuditAnonymizationApplied AuditAnonymizationState = "applied"
	// AuditAnonymizationNotApplicable proves the subject had no free text and
	// no retained pre-000016 reason.
	AuditAnonymizationNotApplicable AuditAnonymizationState = "not-applicable"
	// AuditAnonymizationPending retains a hold or unfinished erasure.
	AuditAnonymizationPending AuditAnonymizationState = "pending"
	// AuditAnonymizationOutcomeUnknown never carries an acknowledgement.
	AuditAnonymizationOutcomeUnknown AuditAnonymizationState = "outcome-unknown"
)

// AuditAnonymizationResult exposes evidence only after a known commit. Held is
// meaningful only for pending results. RetainedRecords counts records written
// before migration 000016 whose admin.reason stays inside the digest-bound
// record; they leave only through retention deletion. No result grants
// authority over records, another consumer or the account's terminal state.
type AuditAnonymizationResult struct {
	State           AuditAnonymizationState
	Held            bool
	RetainedRecords int
	Acknowledgement identity.LifecycleAcknowledgementV1
}

func (AuditAnonymizationResult) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.AuditAnonymizationResult(redacted)"))
}

// UserAnonymizeAuditConfig is trusted composition input. The frozen manifest
// must select this exact contract and retention revision. Keep original
// evidence keys while their checkpoints remain readable. MaximumDuration is
// 1ms..5s; the earlier caller deadline always wins.
type UserAnonymizeAuditConfig struct {
	MaximumDuration        time.Duration
	ConsumerContract       kernel.StatusConsumerContract
	RetentionPolicyVersion uint64
	CurrentKeyVersion      uint32
	RetainedKeys           map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	// Credentials names the user's password credentials, whose admin password
	// set records written before migration 000016 may hold a retained reason.
	Credentials UserAnonymizeAuditCredentialSource
}

// UserAnonymizeAuditCredentialSource is the composition's trusted read of a
// user's password credential IDs, in the contributor's transaction. It must
// include credentials the user no longer holds, so retained records are
// counted after a credential is replaced.
type UserAnonymizeAuditCredentialSource interface {
	UserAnonymizeAuditCredentialIDs(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) ([]string, error)
}

func (UserAnonymizeAuditConfig) Format(s fmt.State, _ rune) {
	_, _ = s.Write([]byte("postgres.UserAnonymizeAuditConfig(redacted)"))
}

// UserAnonymizeAuditContributor is the audit user anonymization consumer. It
// erases the free text about the user that migration 000016 keeps beside
// records, keeping every text whose record is held. It never changes a record.
//
// What it does not erase, by design:
//   - records written before migration 000016 whose admin.reason is inside the
//     digest-bound record; it counts them as RetainedRecords, and they leave
//     only through policy retention deletion;
//   - the identity kernel's command-claim, command-plan and request-key
//     fingerprints, keyed HMACs over the command fields that are reversible
//     only with the fingerprint key and are needed for exact replay; they leave
//     only through key retirement or retention, outside this consumer.
//
// It borrows the identity primary and owns no background work.
type UserAnonymizeAuditContributor struct {
	pool              *pgxpool.Pool
	maximumDuration   time.Duration
	selection         kernel.UserAnonymizeConsumerSelection
	currentKeyVersion uint32
	keys              map[uint32]identity.LifecycleAcknowledgementEvidenceKey
	credentials       UserAnonymizeAuditCredentialSource
}

// NewUserAnonymizeAuditContributor copies immutable contract and key selection
// without I/O. Install migrations through 000017 and the identity user
// anonymization schema before enabling it. The pool's role needs
// FreeTextPrivilegeSQL's eraser grant and the 000017 table grants.
func NewUserAnonymizeAuditContributor(pool *pgxpool.Pool, config UserAnonymizeAuditConfig) (*UserAnonymizeAuditContributor, error) {
	if pool == nil || config.Credentials == nil || config.MaximumDuration < time.Millisecond || config.MaximumDuration > 5*time.Second ||
		config.ConsumerContract.Version == 0 || config.ConsumerContract.Fingerprint == ([32]byte{}) || config.RetentionPolicyVersion == 0 ||
		config.CurrentKeyVersion == 0 || len(config.RetainedKeys) == 0 || len(config.RetainedKeys) > 64 {
		return nil, audit.ErrInvalidArgument
	}
	keys := make(map[uint32]identity.LifecycleAcknowledgementEvidenceKey, len(config.RetainedKeys))
	for version, key := range config.RetainedKeys {
		if version == 0 || key == (identity.LifecycleAcknowledgementEvidenceKey{}) {
			return nil, audit.ErrInvalidArgument
		}
		sample, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
			CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1, ConsumerID: userAnonymizeAuditConsumer, ContractVersion: 1,
			EventProfile: identity.LifecycleEventCanonicalEnvelopeV1, EventID: "AgICAgICAgICAgICAgICAg", EventSchemaMajor: 1,
			Status: identity.LifecycleAcknowledgementPending, LimitationCode: identity.LifecycleLimitationDependencyUnavailable,
		}, key)
		if err != nil || sample.Record().EvidenceKeyVersion != version {
			return nil, audit.ErrInvalidArgument
		}
		keys[version] = key
	}
	if _, ok := keys[config.CurrentKeyVersion]; !ok {
		return nil, audit.ErrInvalidArgument
	}
	return &UserAnonymizeAuditContributor{pool: pool, maximumDuration: config.MaximumDuration,
		selection:         kernel.UserAnonymizeConsumerSelection{ID: userAnonymizeAuditConsumer, Contract: config.ConsumerContract, RetentionPolicyVersion: config.RetentionPolicyVersion},
		currentKeyVersion: config.CurrentKeyVersion, keys: keys, credentials: config.Credentials}, nil
}

// Contribute erases at most limit (1..1000) free texts about the admitted
// subject. A held subject, or any held record, keeps the consumer pending and
// held; unheld texts beyond the batch keep it pending. Partial work commits
// only progress. The final batch and the sole audit acknowledgement commit
// together; exact retries return the original evidence. Unknown commit
// results disclose no acknowledgement.
func (c *UserAnonymizeAuditContributor) Contribute(ctx context.Context, scope kernel.UserAnonymizeCascadeScope, limit int) (AuditAnonymizationResult, error) {
	var zero AuditAnonymizationResult
	if c == nil || c.pool == nil || !validAuditAnonymizationScope(ctx, scope) || limit < 1 || limit > 1000 {
		return zero, audit.ErrInvalidArgument
	}
	call, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	tx, err := c.pool.BeginTx(call, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return zero, &databaseError{operation: "begin audit anonymization", cause: err}
	}
	defer func() { _ = rollback(ctx, tx) }()
	result, changed, err := c.stage(call, tx, scope, limit)
	if err != nil {
		return zero, err
	}
	if changed || result.State == AuditAnonymizationApplied || result.State == AuditAnonymizationNotApplicable {
		if err := tx.Commit(call); err != nil || call.Err() != nil {
			return AuditAnonymizationResult{State: AuditAnonymizationOutcomeUnknown}, ErrAuditAnonymizationOutcomeUnknown
		}
	}
	return result, nil
}

func validAuditAnonymizationScope(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) bool {
	user := identity.User{TenantID: scope.TenantID, ID: scope.UserID, Status: identity.StatusActive, Version: 1}
	_, err := identity.ParseCascadeID(string(scope.CascadeID))
	return ctx != nil && scope.Generation != 0 && err == nil && user.Validate(scope.TenantID) == nil
}

func (c *UserAnonymizeAuditContributor) stage(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, limit int) (AuditAnonymizationResult, bool, error) {
	var zero AuditAnonymizationResult
	admission, err := kernel.LockUserAnonymizeConsumerAdmission(ctx, tx, scope, c.selection)
	if err != nil {
		return zero, false, err
	}
	if admission.Held {
		return AuditAnonymizationResult{State: AuditAnonymizationPending, Held: true}, false, nil
	}
	prior, priorRetained, err := c.read(ctx, tx, scope)
	if err == nil {
		return auditAnonymizationCompleted(prior, priorRetained), false, nil
	}
	if !errors.Is(err, ErrAuditAnonymizationCheckpointAbsent) {
		return zero, false, err
	}
	created, erasedBefore, err := c.lockProgress(ctx, tx, scope, admission)
	if err != nil {
		return zero, false, err
	}
	erasure, err := EraseSubjectFreeText(ctx, tx, string(scope.TenantID), string(scope.UserID), limit)
	if err != nil {
		return zero, false, err
	}
	if erasure.Erased > 0 {
		tag, err := tx.Exec(ctx, `UPDATE audit.user_anonymize_audit SET erased=erased+$4 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending'`,
			string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), erasure.Erased)
		if err != nil || tag.RowsAffected() != 1 {
			return zero, false, &databaseError{operation: "record audit anonymization progress", cause: err}
		}
	}
	changed := created || erasure.Erased > 0
	if erasure.Held > 0 || erasure.Remaining {
		return AuditAnonymizationResult{State: AuditAnonymizationPending, Held: erasure.Held > 0}, changed, nil
	}
	credentials, err := c.credentials.UserAnonymizeAuditCredentialIDs(ctx, tx, scope)
	if err != nil {
		return zero, false, err
	}
	retained, err := retainedAuditReasonRecords(ctx, tx, scope, credentials)
	if err != nil {
		return zero, false, err
	}
	result, err := c.complete(ctx, tx, scope, admission, erasedBefore+erasure.Erased, retained)
	return result, true, err
}

func (c *UserAnonymizeAuditContributor) lockProgress(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission) (bool, int, error) {
	var erased int
	err := tx.QueryRow(ctx, `SELECT erased FROM audit.user_anonymize_audit
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND subject_id=$4 AND command_id=$5
 AND manifest_version=$6 AND privacy_epoch=$7::text::numeric AND state='pending' FOR UPDATE`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID),
		string(admission.CommandID), admission.ManifestVersion, strconv.FormatUint(admission.PrivacyEpoch, 10)).Scan(&erased)
	if err == nil {
		return false, erased, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return false, 0, &databaseError{operation: "lock audit anonymization progress", cause: err}
	}
	tag, err := tx.Exec(ctx, `INSERT INTO audit.user_anonymize_audit (tenant_id,subject_id,cascade_id,generation,manifest_version,command_id,privacy_epoch,state)
 VALUES($1,$2,$3,$4::text::numeric,$5,$6,$7::text::numeric,'pending')`,
		string(scope.TenantID), string(scope.UserID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10),
		admission.ManifestVersion, string(admission.CommandID), strconv.FormatUint(admission.PrivacyEpoch, 10))
	if err != nil || tag.RowsAffected() != 1 {
		return false, 0, &databaseError{operation: "insert audit anonymization progress", cause: err}
	}
	return true, 0, nil
}

// AdminPasswordSetAction is the identity kernel's admin password set audit
// action, the only action whose records held an administrator's reason inside
// the digest-bound record before migration 000017's count function. The
// identity side pins it to its operation ID.
const AdminPasswordSetAction = "identity.admin.user-password-set"

// retainedAuditReasonRecords counts admin password set records written before
// migration 000016 about the user's credentials whose admin.reason is still a
// value inside the record, through migration 000017's definer function.
func retainedAuditReasonRecords(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, credentials []string) (int, error) {
	if len(credentials) == 0 {
		return 0, nil
	}
	var count int
	if err := tx.QueryRow(ctx, `SELECT audit.count_retained_admin_reasons($1, $2::text[])`, string(scope.TenantID), credentials).Scan(&count); err != nil {
		if ctx.Err() != nil {
			return 0, ctx.Err()
		}
		return 0, &databaseError{operation: "count retained audit reasons", cause: err}
	}
	if count < 0 {
		return 0, audit.ErrIntegrityInvalid
	}
	return count, nil
}

func (c *UserAnonymizeAuditContributor) complete(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope, admission kernel.UserAnonymizeConsumerAdmission, erased, retained int) (AuditAnonymizationResult, error) {
	var zero AuditAnonymizationResult
	var now time.Time
	if err := tx.QueryRow(ctx, `SELECT pg_catalog.clock_timestamp()`).Scan(&now); err != nil {
		return zero, &databaseError{operation: "read audit anonymization time", cause: err}
	}
	now = now.Truncate(time.Microsecond)
	status := identity.LifecycleAcknowledgementApplied
	if erased == 0 && retained == 0 {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: userAnonymizeAuditConsumer, ContractVersion: c.selection.Contract.Version,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: admission.EventID, EventSchemaMajor: admission.EventSchemaVersion,
		CheckpointVersion: 1, MutationVersion: 1, Status: status, OccurredAtMicroseconds: now.UnixMicro(),
	}, c.keys[c.currentKeyVersion])
	if err != nil || ack.Record().EvidenceKeyVersion != c.currentKeyVersion {
		return zero, audit.ErrIntegrityInvalid
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, audit.ErrIntegrityInvalid
	}
	tag, err := tx.Exec(ctx, `UPDATE audit.user_anonymize_audit SET state=$4,occurred_at=$5,key_version=$6,acknowledgement=$7,retained_records=$8
 WHERE tenant_id=$1 AND cascade_id=$2 AND generation=$3::text::numeric AND state='pending' AND acknowledgement IS NULL`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(status), now.UTC(), int64(c.currentKeyVersion), wire, retained)
	if err != nil || tag.RowsAffected() != 1 || ctx.Err() != nil {
		return zero, &databaseError{operation: "complete audit anonymization", cause: err}
	}
	return auditAnonymizationCompleted(ack, retained), nil
}

func auditAnonymizationCompleted(ack identity.LifecycleAcknowledgementV1, retained int) AuditAnonymizationResult {
	return AuditAnonymizationResult{State: AuditAnonymizationState(ack.Record().Status), RetainedRecords: retained, Acknowledgement: ack}
}

// Status authenticates completed historical evidence against its original
// retained key and frozen native admission, without mutation or authority.
func (c *UserAnonymizeAuditContributor) Status(ctx context.Context, scope kernel.UserAnonymizeCascadeScope) (AuditAnonymizationResult, error) {
	if c == nil || c.pool == nil || !validAuditAnonymizationScope(ctx, scope) {
		return AuditAnonymizationResult{}, audit.ErrInvalidArgument
	}
	call, cancel := context.WithTimeout(ctx, c.maximumDuration)
	defer cancel()
	ack, retained, err := c.read(call, c.pool, scope)
	if err != nil {
		return AuditAnonymizationResult{}, err
	}
	return auditAnonymizationCompleted(ack, retained), nil
}

// ReadUserAnonymizeAuditCompletion is the trusted same-primary completion
// source for the identity/postgres owner application. Before completion it
// wraps kernel.ErrUserAnonymizeCompletionPending.
func (c *UserAnonymizeAuditContributor) ReadUserAnonymizeAuditCompletion(ctx context.Context, tx pgx.Tx, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, error) {
	if c == nil || tx == nil || !validAuditAnonymizationScope(ctx, scope) {
		return identity.LifecycleAcknowledgementV1{}, audit.ErrInvalidArgument
	}
	ack, _, err := c.read(ctx, tx, scope)
	if errors.Is(err, ErrAuditAnonymizationCheckpointAbsent) {
		return identity.LifecycleAcknowledgementV1{}, fmt.Errorf("%w: %w", kernel.ErrUserAnonymizeCompletionPending, err)
	}
	return ack, err
}

type auditAnonymizationReader interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func (c *UserAnonymizeAuditContributor) read(ctx context.Context, reader auditAnonymizationReader, scope kernel.UserAnonymizeCascadeScope) (identity.LifecycleAcknowledgementV1, int, error) {
	var zero identity.LifecycleAcknowledgementV1
	var wire, commandKey, fingerprint []byte
	var occurred time.Time
	var keyVersion, contractVersion int64
	var state, commandID, manifest, event string
	var eventSchema uint16
	var erased, retained int
	err := reader.QueryRow(ctx, `SELECT a.acknowledgement,a.occurred_at,a.key_version,a.state,a.erased,a.retained_records,a.command_id,a.manifest_version,
 k.command_key,k.trigger_event_id,k.trigger_schema_version,m.contract_version,m.contract_fingerprint
 FROM audit.user_anonymize_audit a
 JOIN identity.user_anonymize_consumers m ON (m.tenant_id,m.cascade_id,m.generation,m.consumer_id)=(a.tenant_id,a.cascade_id,a.generation,'audit')
 JOIN identity.user_anonymize_cascades k ON (k.tenant_id,k.cascade_id,k.generation)=(a.tenant_id,a.cascade_id,a.generation)
 JOIN identity.commands j ON (j.tenant_id,j.purpose,j.command_id)=(k.tenant_id,k.operation,k.command_key)
 WHERE a.tenant_id=$1 AND a.cascade_id=$2 AND a.generation=$3::text::numeric AND a.subject_id=$4 AND k.user_id=a.subject_id
 AND k.retention_policy_version=$5::text::numeric AND a.acknowledgement IS NOT NULL
 AND a.manifest_version=k.manifest_version AND a.privacy_epoch=k.privacy_epoch AND j.state='committed'`,
		string(scope.TenantID), string(scope.CascadeID), strconv.FormatUint(scope.Generation, 10), string(scope.UserID),
		strconv.FormatUint(c.selection.RetentionPolicyVersion, 10)).Scan(
		&wire, &occurred, &keyVersion, &state, &erased, &retained, &commandID, &manifest, &commandKey, &event, &eventSchema, &contractVersion, &fingerprint)
	if ctx.Err() != nil {
		return zero, 0, ctx.Err()
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, 0, ErrAuditAnonymizationCheckpointAbsent
	}
	if err != nil {
		return zero, 0, &databaseError{operation: "read audit anonymization checkpoint", cause: err}
	}
	command, commandErr := identity.ParseCommandID(commandID)
	if commandErr != nil || string(command) != base64.RawURLEncoding.EncodeToString(commandKey) || manifest != "identity-lifecycle-consumers-v1" ||
		keyVersion <= 0 || keyVersion > math.MaxUint32 || contractVersion != int64(c.selection.Contract.Version) ||
		subtle.ConstantTimeCompare(fingerprint, c.selection.Contract.Fingerprint[:]) != 1 || eventSchema != 1 || occurred.IsZero() || occurred.Nanosecond()%1000 != 0 {
		return zero, 0, audit.ErrIntegrityInvalid
	}
	key, ok := c.keys[uint32(keyVersion)]
	if !ok {
		return zero, 0, audit.ErrIntegrityInvalid
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(wire, key)
	if err != nil {
		return zero, 0, audit.ErrIntegrityInvalid
	}
	status := identity.LifecycleAcknowledgementApplied
	if erased == 0 && retained == 0 {
		status = identity.LifecycleAcknowledgementNotApplicable
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != userAnonymizeAuditConsumer || r.ContractVersion != c.selection.Contract.Version ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventID != event || r.EventSchemaMajor != eventSchema || r.EventSchemaMinor != 0 ||
		r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.Status != status || state != string(status) || r.LimitationCode != "" ||
		r.EvidenceKeyVersion != uint32(keyVersion) || r.OccurredAtMicroseconds != occurred.UnixMicro() {
		return zero, 0, audit.ErrIntegrityInvalid
	}
	return ack, retained, nil
}
