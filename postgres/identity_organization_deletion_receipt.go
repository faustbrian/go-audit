package postgres

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

// The organization owner's deletion operations, named here so an installed
// audit does not depend on the organization module. The closure is the
// reconciler service account's record-subject command; the deletion is the
// user's admission whose retained audit this consumer proves.
var (
	organizationDeletionCloseRegistration = kernel.FeatureRegistration{
		Contributor: kernel.ContributorDescriptor{Owner: "organization/postgres", ContractID: "organization.membership", Version: 1},
		Operation: identity.FeatureOperation{Owner: "organization", OperationID: "organization.deletion.close", SchemaID: "organization-deletion-closure", SchemaVersion: 1,
			RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectRecord},
	}
	organizationDeleteOperation = identity.FeatureOperation{Owner: "organization", OperationID: "identity.organization.delete", SchemaID: "organization-deletion", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
)

const organizationDeletionClosedEvent = "organization.deletion-closed.v1"

// OrganizationDeletionAcknowledgementScope identifies one frozen organization
// deletion cascade and the facts its owner proved from it: the admission's
// lifecycle event, the audit consumer's frozen contract version and the
// admission command's kept binding.
type OrganizationDeletionAcknowledgementScope struct {
	// OrganizationID identifies the organization being deleted.
	OrganizationID string
	// CascadeID identifies the admitted deletion.
	CascadeID identity.CascadeID
	// Generation is the frozen consumer generation in that cascade.
	Generation uint64
	// EventID is the admission's lifecycle event the acknowledgement cites.
	EventID string
	// ContractVersion is the frozen audit consumer contract version.
	ContractVersion uint32
	// Admission is the admission command's binding the owner kept with the
	// cascade; its retained audit is what this consumer proves.
	Admission identity.CommandBinding
}

func (s OrganizationDeletionAcknowledgementScope) cascadeBytes() ([]byte, error) {
	if !providerDeletionScopeID(s.OrganizationID) || s.Generation == 0 || s.ContractVersion == 0 || s.EventID == "" {
		return nil, identity.ForbiddenError{}
	}
	if _, err := identity.ParseCascadeID(string(s.CascadeID)); err != nil {
		return nil, identity.ForbiddenError{}
	}
	return base64.RawURLEncoding.Strict().DecodeString(string(s.CascadeID))
}

// matchesWork accepts only the organization owner's closure command, issued
// by its deletion reconciler's service account for this organization.
func (s OrganizationDeletionAcknowledgementScope) matchesWork(b identity.CommandBinding, f kernel.FeatureRegistration, t kernel.LifecyclePlan) bool {
	return f == organizationDeletionCloseRegistration && t.EventType == organizationDeletionClosedEvent && t.AfterVersion == t.BeforeVersion+1 &&
		providerDeletionScopeID(string(b.TenantID)) && b.ActorKind == authorization.SubjectServiceAccount && b.ActorID != "" && b.UserID == "" && b.RecordID == s.OrganizationID
}

// admissionDigest recomputes the admission's audit binding digest from its
// kept binding. Like the SSO and SCIM adapters, the seed only carries the
// immutable FeatureAuditBindingDigest inputs, not the prunable payload.
func (s OrganizationDeletionAcknowledgementScope) admissionDigest(tenant identity.TenantID) ([32]byte, error) {
	b := s.Admission
	if b.ValidateFor(organizationDeleteOperation) != nil || b.TenantID != tenant || b.RecordID != s.OrganizationID || b.ActorKind != authorization.SubjectUser ||
		b.UserID == "" || b.ActorID != identity.ActorID(b.UserID) {
		return [32]byte{}, identity.ForbiddenError{}
	}
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "organization-deletion-scope", nil }})
	if err != nil {
		return [32]byte{}, identity.UnavailableError{}
	}
	record, err := builder.Build(audit.RecordInput{Action: organizationDeleteOperation.OperationID, OccurredAt: time.Unix(1, 0).UTC(), Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)}, Subject: audit.SubjectInput{Type: "organization", ID: b.RecordID},
		Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{NoChange: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "organization", "aggregate.id": b.RecordID,
			"aggregate.before_version": "1", "aggregate.after_version": "2", "retention.class": "protected"}})
	if err != nil {
		return [32]byte{}, identity.ForbiddenError{}
	}
	return kernel.FeatureAuditBindingDigest(b, organizationDeleteOperation, "organization", record)
}

// ApplyOrganizationDeletionAcknowledgement proves, inside the organization
// owner's closure Work, that the admission's audit record is retained (slot
// zero, policy one, including after lawful payload pruning), then seals and
// keeps audit's signed acknowledgement and returns it for the owner to record.
// Keys is the retained signing-key snapshot and Version its current key. A
// retry of the same cascade generation returns the kept acknowledgement and
// writes nothing; one bound to another admission is refused. The caller must
// abort Work on any error, so a refusal leaves the deletion unclosed.
func (c *IdentityContributor) ApplyOrganizationDeletionAcknowledgement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	scope OrganizationDeletionAcknowledgementScope, version uint32, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if c == nil || c.maximum == 0 || ctx == nil {
		return zero, audit.ErrInvalidArgument
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	b, f, t, err := w.FeatureScope(owner)
	spec, ok := command.Feature()
	if err != nil || !ok || spec.Binding != b || spec.Operation != f.Operation || !scope.matchesWork(b, f, t) {
		return zero, identity.ForbiddenError{}
	}
	return applyOrganizationDeletionAcknowledgement(ctx, organizationDeletionStatements{
		query: func(ctx context.Context, sql string, args ...any) (organizationDeletionRows, error) {
			rows, err := w.Query(ctx, sql, args...)
			if err != nil {
				return nil, err
			}
			return rows, nil
		},
		status: func(ctx context.Context, sql string, args ...any) (int16, error) {
			return identityAuditStatus(w.Query(ctx, sql, args...))
		},
		exec: w.Exec,
		now:  w.DatabaseTime,
	}, b.TenantID, b.CommandID, scope, version, keys)
}

// organizationDeletionRows is the row cursor a Work and a test transaction
// both return.
type organizationDeletionRows interface {
	Next() bool
	Scan(...any) error
	Err() error
	Close()
}

// organizationDeletionStatements is the private SQL seam that lets database
// tests run the owned receipt algorithm without manufacturing Work authority.
// Production supplies only the Work-backed statements above.
type organizationDeletionStatements struct {
	query  func(context.Context, string, ...any) (organizationDeletionRows, error)
	status func(context.Context, string, ...any) (int16, error)
	exec   func(context.Context, string, ...any) (int64, error)
	now    func(context.Context) (time.Time, error)
}

func applyOrganizationDeletionAcknowledgement(ctx context.Context, st organizationDeletionStatements, tenant identity.TenantID, closure identity.CommandID,
	scope OrganizationDeletionAcknowledgementScope, version uint32, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey,
) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	raw, err := scope.cascadeBytes()
	if err != nil {
		return zero, err
	}
	original, err := providerDeletionCommandBytes(scope.Admission.CommandID)
	if err != nil {
		return zero, err
	}
	current, err := providerDeletionCommandBytes(closure)
	if err != nil || bytes.Equal(original, current) {
		return zero, identity.ForbiddenError{}
	}
	digest, err := scope.admissionDigest(tenant)
	if err != nil {
		return zero, err
	}
	status, err := st.status(ctx, identityRecoverySQL, string(tenant), original, int32(0), "1", digest[:])
	if err != nil {
		return zero, err
	}
	if status != 1 {
		return zero, identity.UnavailableError{}
	}
	stored, err := readOrganizationDeletionAcknowledgement(ctx, st, tenant, scope, raw)
	if err == nil {
		return stored.verify(scope, original, digest, keys)
	}
	if !errors.Is(err, errOrganizationDeletionAcknowledgementAbsent) {
		return zero, err
	}
	key, ok := keys[version]
	if !ok || version == 0 {
		return zero, identity.UnavailableError{}
	}
	now, err := st.now(ctx)
	if err != nil {
		return zero, err
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "audit", ContractVersion: scope.ContractVersion,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.EventID, EventSchemaMajor: 1, EventSchemaMinor: 0,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro()}, key)
	if err != nil || ack.Record().EvidenceKeyVersion != version {
		return zero, identity.UnavailableError{}
	}
	wire, err := ack.MarshalBinary()
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	n, err := st.exec(ctx, `INSERT INTO audit.organization_deletion_acknowledgements
 (tenant_id,organization_id,cascade_id,generation,command_id,original_command_id,binding_digest,occurred_at,key_version,acknowledgement)
 VALUES($1,$2,$3,$4::numeric,$5,$6,$7,$8,$9,$10) ON CONFLICT (tenant_id,cascade_id,generation) DO NOTHING`,
		string(tenant), scope.OrganizationID, raw, strconv.FormatUint(scope.Generation, 10), current, original, digest[:], now, int64(version), wire)
	if err != nil {
		return zero, err
	}
	if n != 1 {
		return zero, identity.ConflictError{}
	}
	return ack, nil
}

var errOrganizationDeletionAcknowledgementAbsent = errors.New("audit: organization deletion acknowledgement absent")

type storedOrganizationDeletionAcknowledgement struct {
	original, digest, wire []byte
	version                int64
	occurred               time.Time
}

func readOrganizationDeletionAcknowledgement(ctx context.Context, st organizationDeletionStatements, tenant identity.TenantID, scope OrganizationDeletionAcknowledgementScope, raw []byte) (storedOrganizationDeletionAcknowledgement, error) {
	var stored storedOrganizationDeletionAcknowledgement
	rows, err := st.query(ctx, `SELECT original_command_id,binding_digest,acknowledgement,occurred_at,key_version FROM audit.organization_deletion_acknowledgements
 WHERE tenant_id=$1 AND organization_id=$2 AND cascade_id=$3 AND generation=$4::numeric`, string(tenant), scope.OrganizationID, raw, strconv.FormatUint(scope.Generation, 10))
	if err != nil {
		return stored, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return stored, err
		}
		return stored, errOrganizationDeletionAcknowledgementAbsent
	}
	if err := rows.Scan(&stored.original, &stored.digest, &stored.wire, &stored.occurred, &stored.version); err != nil {
		return stored, err
	}
	if rows.Next() || rows.Err() != nil {
		return stored, identity.UnavailableError{}
	}
	return stored, nil
}

// verify returns a kept acknowledgement only when it proves the same
// admission with the same digest for this exact cascade generation.
func (s storedOrganizationDeletionAcknowledgement) verify(scope OrganizationDeletionAcknowledgementScope, original []byte, digest [32]byte, keys map[uint32]identity.LifecycleAcknowledgementEvidenceKey) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if !bytes.Equal(s.original, original) || subtle.ConstantTimeCompare(s.digest, digest[:]) != 1 {
		return zero, identity.ConflictError{}
	}
	if s.version <= 0 || s.version > math.MaxUint32 {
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
	if r.CascadeID != scope.CascadeID || r.Generation != scope.Generation || r.ConsumerID != "audit" || r.ContractVersion != scope.ContractVersion || r.EventID != scope.EventID ||
		r.Status != identity.LifecycleAcknowledgementApplied || r.CheckpointVersion != 1 || r.MutationVersion != 1 || r.EventProfile != identity.LifecycleEventKernelLifecycleSHA256V1 ||
		r.EventSchemaMajor != 1 || r.EventSchemaMinor != 0 || r.OccurredAtMicroseconds != s.occurred.UnixMicro() || r.EvidenceKeyVersion != uint32(s.version) {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

// OrganizationDeletionAcknowledgementPrivilegeSQL grants the role the
// organization owner's closure Work runs as the receipt table rights the
// audit consumer needs: INSERT and SELECT on
// audit.organization_deletion_acknowledgements. Apply it after migration 15
// and PrivilegeSQL, whose identity_record_status grant the role also needs.
// As for the SSO receipt, PrivilegeSQL leaves these rights out of generic
// writers, readers and retention roles. SQL is only returned, never executed.
func OrganizationDeletionAcknowledgementPrivilegeSQL(role string) (string, error) {
	if err := validateDeploymentRoles(role); err != nil {
		return "", err
	}
	return fmt.Sprintf("GRANT INSERT, SELECT ON audit.organization_deletion_acknowledgements TO %s;\n", pgx.Identifier{role}.Sanitize()), nil
}
