package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// SSOProviderDeletionAcknowledgementOperation identifies the native SSO command
// that records audit's retained original-deletion evidence, not provider closure.
func SSOProviderDeletionAcknowledgementOperation() identity.FeatureOperation {
	return identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.audit-ack", SchemaID: "sso-provider-deletion-audit-ack-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
}

// SSOProviderDeletionAcknowledgementDescriptor pins the SSO participant which
// locks the original cascade, manifest, trigger and original command binding.
func SSOProviderDeletionAcknowledgementDescriptor() kernel.ContributorDescriptor {
	return kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-audit-ack", Version: 1}
}

// SSOProviderDeletionAcknowledgementTransition is audit's first exact checkpoint.
func SSOProviderDeletionAcknowledgementTransition() kernel.LifecyclePlan {
	return kernel.LifecyclePlan{EventType: "sso.provider_audit.acknowledged.v1", BeforeVersion: 0, AfterVersion: 1}
}

// SSOProviderDeletionAcknowledgementScope identifies one frozen provider cascade.
// The borrowed Work supplies the tenant and current actor, not this input.
type SSOProviderDeletionAcknowledgementScope struct {
	// OrganizationID identifies the organization owning the provider.
	OrganizationID string
	// ProviderID identifies the exact admitted provider, not an issuer alias.
	ProviderID string
	// CascadeID identifies the original provider deletion request.
	CascadeID identity.CascadeID
	// Generation is the frozen consumer generation in that cascade.
	Generation uint64
}

// Fields returns the exact immutable native-command scope.
func (s SSOProviderDeletionAcknowledgementScope) Fields() []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "provider.organization", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.OrganizationID}},
		{Name: "provider.id", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: s.ProviderID}},
		{Name: "provider.cascade", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: string(s.CascadeID)}},
		{Name: "provider.generation", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: s.Generation}},
	}
}

// SSOProviderDeletionAcknowledgementEvidence is privileged participant evidence,
// never request bytes. The pinned SSO participant must derive OriginalBinding
// from the locked command_effects row joined to this exact cascade and prove
// EventID and ContractVersion against the original signed trigger and manifest.
// BindingDigest is independently recomputed before retained audit lookup.
type SSOProviderDeletionAcknowledgementEvidence struct {
	// EventID is the exact native trigger stored at deletion admission.
	EventID string
	// EventSchemaMajor is the admitted trigger's major schema version.
	EventSchemaMajor uint16
	// EventSchemaMinor is the admitted trigger's minor schema version.
	EventSchemaMinor uint16
	// ContractVersion is the frozen audit consumer contract version.
	ContractVersion uint32
	// OriginalBinding identifies the original deletion command and actor.
	OriginalBinding identity.CommandBinding
	// BindingDigest is the expected immutable audit binding for that command.
	BindingDigest [32]byte
}

func providerDeletionScopeID(id string) bool {
	return len(id) > 0 && len(id) <= 64 && utf8.ValidString(id) && !strings.ContainsAny(id, "\x00\r\n")
}

func providerDeletionCommandBytes(id identity.CommandID) ([]byte, error) {
	if _, err := identity.ParseCommandID(string(id)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	return base64.RawURLEncoding.Strict().DecodeString(string(id))
}

func (s SSOProviderDeletionAcknowledgementScope) cascadeBytes() ([]byte, error) {
	if !providerDeletionScopeID(s.OrganizationID) || !providerDeletionScopeID(s.ProviderID) || s.Generation == 0 {
		return nil, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	return base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
}

func (s SSOProviderDeletionAcknowledgementScope) matchesFields(fields []identity.FeatureField) bool {
	for _, expected := range s.Fields() {
		found := false
		for _, field := range fields {
			if field.Name == expected.Name && field.Value.Kind == expected.Value.Kind && field.Value.Text == expected.Value.Text && field.Value.Uint64 == expected.Value.Uint64 {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

func (s SSOProviderDeletionAcknowledgementScope) matchesWork(b identity.CommandBinding, f kernel.FeatureRegistration, t kernel.LifecyclePlan) bool {
	return f.Contributor == SSOProviderDeletionAcknowledgementDescriptor() && f.Operation == SSOProviderDeletionAcknowledgementOperation() && t == SSOProviderDeletionAcknowledgementTransition() &&
		providerDeletionScopeID(string(b.TenantID)) && b.ActorKind == authorization.SubjectUser && b.UserID != "" && b.ActorID == identity.ActorID(b.UserID) && b.RecordID == string(s.CascadeID)
}

func (s SSOProviderDeletionAcknowledgementScope) matchesObservationWork(b identity.CommandBinding, f kernel.FeatureRegistration, t kernel.LifecyclePlan, fields []identity.FeatureField) bool {
	if f.Operation.Owner != "sso" || f.Contributor.Owner != "sso/postgres" || !s.matchesFields(fields) {
		return false
	}
	if b.RecordID == string(s.CascadeID) {
		return true
	}

	// The kernel's terminal settlement targets the provider, unlike legacy
	// cascade-targeted reads. Only its exact native contract may use that target.
	operation := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.settle",
		SchemaID: "sso-provider-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
	descriptor := kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-settlement", Version: 1}
	if f.Operation != operation || f.Contributor != descriptor || b.RecordID != s.ProviderID || s.Generation != 1 {
		return false
	}
	return t.EventType == "enterprise_provider.deleted.v1" && t.BeforeVersion > 0 && operation.ValidateRecordVersions(t.BeforeVersion, t.AfterVersion) == nil
}

func (p SSOProviderDeletionAcknowledgementEvidence) bindingDigest(scope SSOProviderDeletionAcknowledgementScope, tenant identity.TenantID) ([32]byte, error) {
	b := p.OriginalBinding
	op := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider.delete", SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	if b.TenantID != tenant || b.RecordID != scope.ProviderID || b.ValidateFor(op) != nil || b.ActorKind != authorization.SubjectUser || b.ActorID != identity.ActorID(b.UserID) {
		return [32]byte{}, identity.ForbiddenError{}
	}
	// FeatureAuditBindingDigest hashes immutable command, actor and target scope.
	// A local no-change seed validates those fields without reading prunable data;
	// timestamps, event identity and aggregate versions are not digest inputs.
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "provider-deletion-scope", nil }})
	if err != nil {
		return [32]byte{}, err
	}
	record, err := builder.Build(audit.RecordInput{Action: op.OperationID, OccurredAt: time.Unix(1, 0).UTC(), Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "sso_provider", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{NoChange: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "sso_provider", "aggregate.id": b.RecordID, "aggregate.before_version": "0", "aggregate.after_version": "1"}})
	if err != nil {
		return [32]byte{}, identity.ForbiddenError{}
	}
	return kernel.FeatureAuditBindingDigest(b, op, "sso_provider", record)
}

func (p SSOProviderDeletionAcknowledgementEvidence) requireRetainedAudit(ctx context.Context, scope SSOProviderDeletionAcknowledgementScope, tenant identity.TenantID, execute identityAuditExecute) error {
	digest, err := p.bindingDigest(scope, tenant)
	if err != nil || digest == ([32]byte{}) || p.BindingDigest != digest {
		return identity.ForbiddenError{}
	}
	original, err := providerDeletionCommandBytes(p.OriginalBinding.CommandID)
	if err != nil {
		return err
	}
	status, err := execute(ctx, identityRecoverySQL, string(tenant), original, int32(0), "1", digest[:])
	if err != nil {
		return err
	}
	if status != 1 {
		return identity.UnavailableError{}
	}
	return nil
}

// ApplySSOProviderDeletionAcknowledgement checks compact retained original audit
// evidence (slot zero, policy one), then stages audit's immutable signed receipt
// in the same borrowed Work. Only exact positive evidence is accepted, including
// after lawful payload pruning. No cache, transaction, network or raw payload
// is owned or exposed. The caller must abort Work on any error. The dedicated
// signing key must be independent of other consumers and retained for read-back.
func (c *IdentityContributor) ApplySSOProviderDeletionAcknowledgement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	scope SSOProviderDeletionAcknowledgementScope, proof SSOProviderDeletionAcknowledgementEvidence, version uint32, key identity.LifecycleAcknowledgementEvidenceKey,
) (identity.FeatureReceipt, error) {
	var zero identity.FeatureReceipt
	if c == nil || c.maximum == 0 || ctx == nil {
		return zero, audit.ErrInvalidArgument
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	b, f, t, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	if err != nil || !ok || spec.Binding != b || spec.Operation != f.Operation || !scope.matchesWork(b, f, t) || !scope.matchesFields(spec.Fields) {
		return zero, identity.ForbiddenError{}
	}
	raw, err := scope.cascadeBytes()
	if err != nil || proof.ContractVersion == 0 || proof.EventSchemaMajor != 1 || proof.EventSchemaMinor != 0 {
		return zero, identity.ForbiddenError{}
	}
	original, err := providerDeletionCommandBytes(proof.OriginalBinding.CommandID)
	if err != nil {
		return zero, err
	}
	current, err := providerDeletionCommandBytes(b.CommandID)
	if err != nil {
		return zero, err
	}
	if b.CommandID == proof.OriginalBinding.CommandID {
		return zero, identity.ForbiddenError{}
	}
	if err := proof.requireRetainedAudit(ctx, scope, b.TenantID, func(ctx context.Context, sql string, args ...any) (int16, error) {
		return identityAuditStatus(w.Query(ctx, sql, args...))
	}); err != nil {
		return zero, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "audit", ContractVersion: proof.ContractVersion,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: proof.EventID, EventSchemaMajor: proof.EventSchemaMajor, EventSchemaMinor: proof.EventSchemaMinor,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro()}, key)
	if err != nil || version == 0 || ack.Record().EvidenceKeyVersion != version {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	n, err := w.Exec(ctx, insertSSOProviderDeletionAcknowledgement, string(b.TenantID), scope.OrganizationID, scope.ProviderID, raw,
		strconv.FormatUint(scope.Generation, 10), current, original, proof.BindingDigest[:], now, int64(version), wire)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: f.Operation, BeforeVersion: t.BeforeVersion, AfterVersion: t.AfterVersion}, nil
}

const insertSSOProviderDeletionAcknowledgement = `INSERT INTO audit.sso_provider_deletion_acknowledgements
 (tenant_id,organization_id,provider_id,cascade_id,generation,command_id,original_command_id,binding_digest,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3,$4,$5::numeric,$6,$7,$8,$9,$10,$11)
 ON CONFLICT (tenant_id,cascade_id,generation) DO NOTHING`

// SSOProviderDeletionAcknowledgementReceipt contains verified retained evidence
// only. The provider owner must compare its trigger and contract to the original
// manifest before applying it; this receipt never grants provider authority.
type SSOProviderDeletionAcknowledgementReceipt struct {
	// Acknowledgement is the verified signed audit checkpoint.
	Acknowledgement identity.LifecycleAcknowledgementV1
	// CommandID identifies the command that recorded this checkpoint.
	CommandID identity.CommandID
	// OriginalCommandID identifies the distinct deletion command it proves.
	OriginalCommandID identity.CommandID
	// BindingDigest binds the retained audit effect to OriginalCommandID.
	BindingDigest [32]byte
}

type storedSSOProviderDeletionAcknowledgement struct {
	command, original, digest, wire []byte
	version                         int64
	occurred                        time.Time
}

func (s *storedSSOProviderDeletionAcknowledgement) scan(row pgx.Row) error {
	return row.Scan(&s.command, &s.original, &s.digest, &s.wire, &s.occurred, &s.version)
}

func (s storedSSOProviderDeletionAcknowledgement) verify(scope SSOProviderDeletionAcknowledgementScope, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (SSOProviderDeletionAcknowledgementReceipt, error) {
	var zero SSOProviderDeletionAcknowledgementReceipt
	if len(s.digest) != 32 || bytes.Equal(s.digest, make([]byte, 32)) || s.version <= 0 || s.version > math.MaxUint32 {
		return zero, identity.UnavailableError{}
	}
	command, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.command))
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	original, err := identity.ParseCommandID(base64.RawURLEncoding.EncodeToString(s.original))
	if err != nil || original == command {
		return zero, identity.UnavailableError{}
	}
	key, ok := keys[uint32(s.version)]
	if !ok {
		return zero, identity.UnavailableError{}
	}
	ack, err := identity.ParseLifecycleAcknowledgementV1(s.wire, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	r := ack.Record()
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != "audit" || r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 1 || r.MutationVersion != 1 ||
		r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 || r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.OccurredAtMicroseconds != s.occurred.UnixMicro() || r.EvidenceKeyVersion != uint32(s.version) {
		return zero, identity.UnavailableError{}
	}
	out := SSOProviderDeletionAcknowledgementReceipt{Acknowledgement: ack, CommandID: command, OriginalCommandID: original}
	copy(out.BindingDigest[:], s.digest)
	return out, nil
}

// ErrSSOProviderDeletionAcknowledgementAbsent means no audit checkpoint exists
// for the exact provider cascade scope. Absence never proves acknowledgement.
var ErrSSOProviderDeletionAcknowledgementAbsent = errors.New("audit: provider deletion acknowledgement absent")

const selectSSOProviderDeletionAcknowledgement = `SELECT command_id,original_command_id,binding_digest,acknowledgement,occurred_at,key_version
 FROM audit.sso_provider_deletion_acknowledgements
 WHERE tenant_id=$1 AND organization_id=$2 AND provider_id=$3 AND cascade_id=$4 AND generation=$5::numeric`

func readSSOProviderDeletionAcknowledgement(ctx context.Context, query func(context.Context, string, ...any) (*kernel.WorkRows, error), tenant identity.TenantID, scope SSOProviderDeletionAcknowledgementScope, raw []byte) (storedSSOProviderDeletionAcknowledgement, error) {
	var stored storedSSOProviderDeletionAcknowledgement
	rows, err := query(ctx, selectSSOProviderDeletionAcknowledgement, string(tenant), scope.OrganizationID, scope.ProviderID, raw, strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		return stored, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return stored, err
		}
		return stored, ErrSSOProviderDeletionAcknowledgementAbsent
	}
	if err := stored.scan(rows); err != nil {
		return stored, err
	}
	if rows.Next() || rows.Err() != nil {
		return stored, identity.UnavailableError{}
	}
	return stored, nil
}

// ObserveSSOProviderDeletionAcknowledgement verifies a durable receipt through
// the Store's existing caller-owned primary pool after commit or replay. The
// caller must enforce current provider authorization and validate the original
// manifest/trigger before disclosure or use. This method grants no authority,
// starts no transaction, and returns no audit payload. Missing evidence is
// ErrSSOProviderDeletionAcknowledgementAbsent; driver diagnostics are redacted.
// Keys is an immutable retained audit-signing-key snapshot, not the latest key.
func (s *Store) ObserveSSOProviderDeletionAcknowledgement(ctx context.Context, tenant identity.TenantID, scope SSOProviderDeletionAcknowledgementScope, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (SSOProviderDeletionAcknowledgementReceipt, error) {
	var zero SSOProviderDeletionAcknowledgementReceipt
	raw, err := scope.cascadeBytes()
	if s == nil || s.pool == nil || ctx == nil || err != nil || !providerDeletionScopeID(string(tenant)) {
		return zero, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return zero, err
	}
	var stored storedSSOProviderDeletionAcknowledgement
	err = stored.scan(s.pool.QueryRow(ctx, selectSSOProviderDeletionAcknowledgement, string(tenant), scope.OrganizationID, scope.ProviderID, raw, strconv.FormatUint(scope.Generation, 10)))
	if errors.Is(err, pgx.ErrNoRows) {
		return zero, ErrSSOProviderDeletionAcknowledgementAbsent
	}
	if err != nil {
		return zero, &databaseError{operation: "provider deletion acknowledgement read", cause: err}
	}
	return stored.verify(scope, keys)
}

// ObserveSSOProviderDeletionAcknowledgementInWork reads and verifies immutable retained
// audit evidence in the provider owner's protected native invocation. Missing
// evidence returns ErrSSOProviderDeletionAcknowledgementAbsent; missing keys or corrupt data fail
// unavailable. It performs no policy decision and returns no audit payload.
func (c *IdentityContributor) ObserveSSOProviderDeletionAcknowledgementInWork(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command, scope SSOProviderDeletionAcknowledgementScope, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (SSOProviderDeletionAcknowledgementReceipt, error) {
	var zero SSOProviderDeletionAcknowledgementReceipt
	if c == nil || c.maximum == 0 || ctx == nil {
		return zero, audit.ErrInvalidArgument
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	b, f, t, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	raw, invalid := scope.cascadeBytes()
	if err != nil || invalid != nil || !ok || spec.Binding != b || spec.Operation != f.Operation || !scope.matchesObservationWork(b, f, t, spec.Fields) {
		return zero, identity.ForbiddenError{}
	}
	stored, err := readSSOProviderDeletionAcknowledgement(ctx, w.Query, b.TenantID, scope, raw)
	if err != nil {
		return zero, err
	}
	return stored.verify(scope, keys)
}

// RecoverSSOProviderDeletionAcknowledgement uses the coordinator's original
// claim to prove this exact audit checkpoint command committed. Another command
// in the same generation, a forged receipt or missing signer remains unknown.
func (c *IdentityContributor) RecoverSSOProviderDeletionAcknowledgement(ctx context.Context, w kernel.RecoveryWork, owner kernel.FeatureExecutionContributor, scope SSOProviderDeletionAcknowledgementScope, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (kernel.RecoveryStatus, error) {
	if c == nil || c.maximum == 0 || ctx == nil {
		return kernel.RecoveryUnknown, audit.ErrInvalidArgument
	}
	b, f, t, err := w.FeatureScope(owner)
	raw, invalid := scope.cascadeBytes()
	if err != nil || invalid != nil || !scope.matchesWork(b, f, t) {
		return kernel.RecoveryUnknown, identity.ForbiddenError{}
	}
	stored, err := readSSOProviderDeletionAcknowledgement(ctx, w.Query, b.TenantID, scope, raw)
	if errors.Is(err, ErrSSOProviderDeletionAcknowledgementAbsent) {
		return kernel.RecoveryNotCommitted, nil
	}
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	receipt, err := stored.verify(scope, keys)
	if err != nil || receipt.CommandID != b.CommandID {
		return kernel.RecoveryUnknown, identity.UnavailableError{}
	}
	return kernel.RecoveryCommitted, nil
}
