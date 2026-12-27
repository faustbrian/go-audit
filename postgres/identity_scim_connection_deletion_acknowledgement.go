package postgres

import (
	"context"
	"crypto/subtle"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// SealSCIMConnectionDeletionAcknowledgement checks retained original audit and
// seals audit's first acknowledgement inside the exact native SCIM Apply Work.
// It neither persists the acknowledgement nor changes the original audit receipt.
// The selected native consumer must independently lock and validate the pending
// admission and signing configuration, then atomically persist this signed proof
// in its owned checkpoint. The dedicated evidence key must be retained unchanged
// for read-back. On any error the acknowledgement is zero and Work must abort.
// Work remains caller-owned, serial-use and invocation-bound; no handle is kept.
func (c *IdentityContributor) SealSCIMConnectionDeletionAcknowledgement(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	scope kernel.SCIMConnectionDeletionOriginalAuditScope, key identity.LifecycleAcknowledgementEvidenceKey,
) (identity.LifecycleAcknowledgementV1, error) {
	var zero identity.LifecycleAcknowledgementV1
	if c == nil || c.maximum == 0 || ctx == nil {
		return zero, audit.ErrInvalidArgument
	}
	if err := w.RequireFeatureCommand(ctx, owner, command); err != nil {
		return zero, err
	}
	if err := c.RequireSCIMConnectionDeletionRetainedAudit(ctx, w, owner, command, scope); err != nil {
		return zero, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return zero, err
	}
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{
		CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "audit", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: scope.TriggerEventID, EventSchemaMajor: 1, EventSchemaMinor: 0,
		CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: now.UnixMicro(),
	}, key)
	if err != nil {
		return zero, identity.UnavailableError{}
	}
	return ack, nil
}

// RequireSCIMConnectionDeletionRetainedAudit proves the original committed
// deletion's exact retained audit identity, including after lawful payload prune.
// Only the registered native SCIM consumer's Apply and final commit check may
// borrow Work; this is not detached lookup, admission or authorization. The
// original command binding comes from the kernel, never caller-supplied proof.
// No live audit payload, transaction, checkpoint or Work handle is owned or
// exposed. The caller must abort Work on any error.
func (c *IdentityContributor) RequireSCIMConnectionDeletionRetainedAudit(ctx context.Context, w kernel.Work, owner kernel.FeatureExecutionContributor, command identity.Command,
	scope kernel.SCIMConnectionDeletionOriginalAuditScope,
) error {
	if c == nil || c.maximum == 0 || ctx == nil {
		return audit.ErrInvalidArgument
	}
	evidence, err := w.SCIMConnectionDeletionOriginalAudit(ctx, owner, command, scope)
	if err != nil {
		return err
	}
	return requireSCIMConnectionDeletionRetainedAudit(ctx, evidence, func(ctx context.Context, sql string, args ...any) (int16, error) {
		return identityAuditStatus(w.Query(ctx, sql, args...))
	})
}

func requireSCIMConnectionDeletionRetainedAudit(ctx context.Context, evidence kernel.SCIMConnectionDeletionOriginalAuditEvidence, execute identityAuditExecute) error {
	digest, err := scimConnectionDeletionOriginalAuditDigest(evidence)
	if err != nil || digest == ([32]byte{}) || subtle.ConstantTimeCompare(digest[:], evidence.Audit.BindingDigest[:]) != 1 {
		return identity.ForbiddenError{}
	}
	original, err := providerDeletionCommandBytes(evidence.Binding.CommandID)
	if err != nil {
		return err
	}
	status, err := execute(ctx, identityRecoverySQL, string(evidence.Binding.TenantID), original, int32(0), "1", digest[:])
	if err != nil {
		return err
	}
	if status != 1 {
		return identity.UnavailableError{}
	}
	return nil
}

func scimConnectionDeletionOriginalAuditDigest(evidence kernel.SCIMConnectionDeletionOriginalAuditEvidence) ([32]byte, error) {
	binding := evidence.Binding
	operation := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete",
		SchemaID: "identity.scim.connection-delete.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	// The original admission is the administrator's managed deletion, audited
	// as its protected action, or the organization deletion service actor's
	// admission, audited as its record operation.
	event, kind := "identity.scim.delete_connection", audit.ActorHuman
	actor := binding.ActorKind == authorization.SubjectUser && binding.UserID != "" && binding.ActorID == identity.ActorID(binding.UserID)
	if service := scimOrganizationDeletionAdmission(); evidence.Operation == service {
		operation, event, kind = service, service.OperationID, audit.ActorService
		actor = binding.ActorKind == authorization.SubjectServiceAccount && binding.UserID == "" && binding.ActorID != ""
	}
	plan := evidence.Audit
	if evidence.Operation != operation || binding.ValidateFor(operation) != nil || !actor || plan.EventType != event ||
		plan.EventIndex != 0 || plan.SchemaVersion != 1 || !plan.Required || plan.RequiredRecordCount != 1 || plan.RetentionClass != "protected" || plan.RetentionPolicyVersion != 1 {
		return [32]byte{}, identity.ForbiddenError{}
	}
	// As in the SSO retained-audit adapter, the seed reconstructs immutable
	// FeatureAuditBindingDigest inputs, not prunable payload or the original ID.
	// The native delete plan uses its audit action, not its operation alias.
	builder, err := audit.NewBuilder(audit.BuilderConfig{IDGenerator: func() (string, error) { return "scim-connection-deletion-scope", nil }})
	if err != nil {
		return [32]byte{}, identity.UnavailableError{}
	}
	record, err := builder.Build(audit.RecordInput{Action: plan.EventType, OccurredAt: time.Unix(1, 0).UTC(), Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: kind, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: "scim_connection", ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID},
		Policy:  audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{NoChange: true},
		Attributes: map[string]string{"command.id": string(binding.CommandID), "aggregate.type": "scim_connection", "aggregate.id": binding.RecordID,
			"aggregate.before_version": strconv.FormatUint(evidence.Lifecycle.BeforeVersion, 10), "aggregate.after_version": strconv.FormatUint(evidence.Lifecycle.AfterVersion, 10), "retention.class": "protected"},
	})
	if err != nil {
		return [32]byte{}, identity.ForbiddenError{}
	}
	return kernel.FeatureAuditBindingDigest(binding, operation, "scim_connection", record)
}

// scimOrganizationDeletionAdmission is the organization deletion service
// actor's SCIM connection deletion admission operation.
func scimOrganizationDeletionAdmission() identity.FeatureOperation {
	for _, op := range identity.SCIMConnectionOrganizationDeletionOperations() {
		if op.OperationID == "identity.scim.connection-delete.organization-deletion.admit" {
			return op
		}
	}
	return identity.FeatureOperation{}
}
