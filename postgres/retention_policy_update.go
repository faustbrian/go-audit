package postgres

import (
	"context"
	"encoding/base64"
	"strconv"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

const policyUpdateSubject = "audit_retention_policy"
const policyUpdateLifecycle = "identity.audit_retention.policy_changed.v1"
const policyUpdateAction = "identity.audit_retention.change_policy"

// RetentionPolicyUpdate is one complete proposed revision. Durations preserve
// integer nanoseconds under RetentionPolicyDefaults' bounds. ExpectedVersion
// names the latest accepted revision, including a not-yet-active future one.
// EffectiveBoundary is a required microsecond-exact UTC instant; a first past
// boundary is allowed. Later boundaries cannot precede an accepted revision.
// Equal boundaries are ordered by version. Reason must be explicitly configured.
type RetentionPolicyUpdate struct {
	// ExpectedVersion is the latest accepted revision, including scheduled ones.
	ExpectedVersion uint64
	// Standard is the proposed duration for standard records.
	Standard time.Duration
	// Protected is the proposed duration for protected records.
	Protected time.Duration
	// Reason is one of the composition's allowed safe reason codes.
	Reason string
	// EffectiveBoundary is the first primary instant eligible for this revision.
	EffectiveBoundary time.Time
}

// RetentionPolicyUpdateConfig selects the genuine audit persistence bounds and
// 1..32 distinct registered safe reason codes, each at most 512 ASCII bytes.
// Construction copies the reasons; callers must not mutate input concurrently.
// This configuration contains no principal, permission or authentication hook.
type RetentionPolicyUpdateConfig struct {
	// Audit configures the existing protected-audit persistence phase.
	Audit Config
	// Reasons is the allowlist of safe policy-update reasons.
	Reasons []string
}

// RetentionPolicyUpdateContributor is the selected genuine audit contributor
// with one additional closed native policy phase. Register this instance once,
// replacing the persistence-only audit instance for the selected graph. The
// promoted PersistAudits retains the original native append/binding behavior.
// No pool, independent transaction, journal, activation worker or Work is owned.
// Immutable instances support concurrent independent Work invocations.
//
// Credential authentication, fresh privacy-administrator authorization and
// current-factor admission belong to the composing native workflow. A command
// binding is not that proof. This phase checks exact invocation and human scope;
// its provisional receipt is durable only after the existing Coordinator commit.
type RetentionPolicyUpdateContributor struct {
	// IdentityContributor supplies the genuine native audit and recovery owner.
	*IdentityContributor
	reasons   map[string]struct{}
	authority RetentionPolicyUpdateAuthority
	// owner is the registered instance when another contributor embeds this
	// one; Work identity checks must name the instance the registry holds.
	owner kernel.FeatureExecutionContributor
}

func (c *RetentionPolicyUpdateContributor) registered() kernel.FeatureExecutionContributor {
	if c.owner != nil {
		return c.owner
	}
	return c
}

// NewRetentionPolicyUpdateContributor validates and snapshots a selected native
// contributor without I/O. Apply audit migration 9 and the published Identity
// same-instance registration prerequisite before use. Explicit runtime grants
// allow revision SELECT/INSERT only; startup and ordinary retention credentials
// do not acquire policy-mutation authority through this constructor.
func NewRetentionPolicyUpdateContributor(config RetentionPolicyUpdateConfig) (*RetentionPolicyUpdateContributor, error) {
	if len(config.Reasons) == 0 || len(config.Reasons) > 32 {
		return nil, invalidPolicyUpdate()
	}
	reasons := make(map[string]struct{}, len(config.Reasons))
	for _, reason := range config.Reasons {
		if !policyUpdateReason(reason) {
			return nil, invalidPolicyUpdate()
		}
		if _, duplicate := reasons[reason]; duplicate {
			return nil, invalidPolicyUpdate()
		}
		reasons[reason] = struct{}{}
	}
	audits, err := NewIdentityContributor(config.Audit)
	if err != nil {
		return nil, err
	}
	return &RetentionPolicyUpdateContributor{IdentityContributor: audits, reasons: reasons}, nil
}

// FeatureOperations returns the one exact published policy registration. This
// declaration grants neither policy execution nor credential authentication.
func (*RetentionPolicyUpdateContributor) FeatureOperations() []identity.FeatureOperation {
	return []identity.FeatureOperation{kernel.AuditRetentionPolicyUpdateRegistration().Operation}
}

// PrepareUpdate freezes complete native intent and required effect declarations
// before the composing workflow calls Coordinator.PrepareCommandPlan. Supply
// the actual registry's descriptors and the active durable policy selected at
// admission, not merely the latest future revision. No reservation or mutation
// occurs. Authentication/current authority and client-key correlation must be
// established by the composing workflow; no raw client key enters this method.
func (c *RetentionPolicyUpdateContributor) PrepareUpdate(ctx context.Context, binding identity.CommandBinding, input RetentionPolicyUpdate, activeVersion uint64, contributors []kernel.ContributorDescriptor) (identity.Command, kernel.CommandPlan, error) {
	if c == nil || c.IdentityContributor == nil || ctx == nil || activeVersion == 0 || !c.validInput(input) || !policyUpdateBindingValid(binding) {
		return identity.Command{}, kernel.CommandPlan{}, invalidPolicyUpdate()
	}
	if err := ctx.Err(); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	registration := kernel.AuditRetentionPolicyUpdateRegistration()
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: policyUpdateFields(input)})
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	seed, err := policyUpdateAuditSeed(ctx, binding, input.ExpectedVersion)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, registration.Operation, policyUpdateSubject, seed)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	plan := kernel.CommandPlan{
		Contributors: append([]kernel.ContributorDescriptor(nil), contributors...), Feature: &registration, SubjectType: policyUpdateSubject,
		Lifecycle: &kernel.LifecyclePlan{EventType: policyUpdateLifecycle, BeforeVersion: input.ExpectedVersion, AfterVersion: input.ExpectedVersion + 1},
		Audits: []kernel.AuditPlan{{EventType: policyUpdateAction, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: activeVersion,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}},
	}
	if err := c.ValidateFeatureCommand(command, plan); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	return command, plan, nil
}

// ValidateFeatureCommand checks the complete closed input and mandatory native
// effect declarations without I/O. It grants no actor, transaction or policy
// authority. Unknown fields, alternate targets and omitted effects fail closed.
func (c *RetentionPolicyUpdateContributor) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	spec, input, err := c.decode(command)
	if err != nil || plan.Feature == nil || *plan.Feature != kernel.AuditRetentionPolicyUpdateRegistration() || plan.SubjectType != policyUpdateSubject || len(plan.Contributors) != 3 || len(plan.Audits) != 1 || plan.Lifecycle == nil {
		return invalidPolicyUpdate()
	}
	lifecycle := plan.Lifecycle
	if lifecycle.EventType != policyUpdateLifecycle || lifecycle.EventIndex != 0 || lifecycle.BeforeVersion != input.ExpectedVersion || lifecycle.AfterVersion != input.ExpectedVersion+1 {
		return invalidPolicyUpdate()
	}
	a := plan.Audits[0]
	if a.EventType != policyUpdateAction || a.EventIndex != 0 || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 || a.RetentionPolicyVersion == 0 || a.RetentionClass != "protected" || a.BindingDigest == ([32]byte{}) || a.MaxRecordBytes != 16384 || a.MaxAggregateBytes != 16384 || spec.Binding.OperationID != plan.Feature.Operation.OperationID {
		return invalidPolicyUpdate()
	}
	return nil
}

// ApplyFeature appends one immutable CAS successor through the coordinator's
// exact original Work. A still-future revision never becomes active early;
// active-policy reads select by primary time, not this receipt. A stale expected
// version or decreasing boundary returns typed ConflictError without insertion.
// The deferred audit-binding foreign key additionally prevents a revision-only
// commit. No audit, outbox, journal or transaction is independently committed.
func (c *RetentionPolicyUpdateContributor) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if c == nil || ctx == nil {
		return identity.FeatureReceipt{}, invalidPolicyUpdate()
	}
	if err := w.RequireFeatureCommand(ctx, c.registered(), command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	binding, registration, input, err := c.policyUpdateInvocation(w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil || len(raw) != 16 {
		return identity.FeatureReceipt{}, invalidPolicyUpdate()
	}
	if c.authority != nil {
		if err := c.authority(ctx, w, c, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	count, err := w.Exec(ctx, insertPolicyRevisionSQL, strconv.FormatUint(input.ExpectedVersion, 10), int64(input.Standard), int64(input.Protected), input.EffectiveBoundary.UTC(), now, string(binding.TenantID), raw, int32(0), input.Reason)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	return identity.FeatureReceipt{Operation: registration.Operation, BeforeVersion: input.ExpectedVersion, AfterVersion: input.ExpectedVersion + 1}, nil
}

// RecoverParticipant combines retained native audit identity with this exact
// frozen policy transition. Unanimous absence can prove no participant effect;
// partial or mismatched evidence stays unknown. Positive evidence is not a full
// command result and never reconstructs success from current active policy.
func (c *RetentionPolicyUpdateContributor) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if c == nil || c.IdentityContributor == nil || ctx == nil {
		return kernel.RecoveryUnknown, invalidPolicyUpdate()
	}
	binding, err := w.Scope()
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	if binding.OperationID != kernel.AuditRetentionPolicyUpdateRegistration().Operation.OperationID {
		return c.IdentityContributor.RecoverParticipant(ctx, w)
	}
	_, registration, lifecycle, err := w.FeatureScope(c.registered())
	if err != nil || registration != kernel.AuditRetentionPolicyUpdateRegistration() {
		return kernel.RecoveryUnknown, invalidPolicyUpdate()
	}
	status, err := c.IdentityContributor.RecoverParticipant(ctx, w)
	if err != nil || status == kernel.RecoveryUnknown {
		return kernel.RecoveryUnknown, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil || len(raw) != 16 {
		return kernel.RecoveryUnknown, invalidPolicyUpdate()
	}
	rows, err := w.Query(ctx, `SELECT version::text FROM audit.retention_policy_revisions WHERE tenant_id=$1 AND command_id=$2`, string(binding.TenantID), raw)
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	defer rows.Close()
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return kernel.RecoveryUnknown, err
		}
		if status == kernel.RecoveryNotCommitted {
			return kernel.RecoveryNotCommitted, nil
		}
		return kernel.RecoveryUnknown, nil
	}
	var version string
	if err := rows.Scan(&version); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil || version != strconv.FormatUint(lifecycle.AfterVersion, 10) || status != kernel.RecoveryCommitted {
		return kernel.RecoveryUnknown, nil
	}
	return kernel.RecoveryCommitted, nil
}

func policyUpdateBindingValid(binding identity.CommandBinding) bool {
	return binding.ValidateFor(kernel.AuditRetentionPolicyUpdateRegistration().Operation) == nil && binding.ActorKind == authorization.SubjectUser && binding.UserID == identity.UserID(binding.ActorID) && binding.RecordID == retentionPolicySubject
}

func (c *RetentionPolicyUpdateContributor) validInput(input RetentionPolicyUpdate) bool {
	if c == nil || input.ExpectedVersion == 0 || input.ExpectedVersion == ^uint64(0) || !validRetentionPolicyDefaults(RetentionPolicyDefaults{Standard: input.Standard, Protected: input.Protected}) || !policyUpdateTime(input.EffectiveBoundary) {
		return false
	}
	_, registered := c.reasons[input.Reason]
	return registered
}

func policyUpdateTime(at time.Time) bool {
	return !at.IsZero() && at.UTC().Year() >= 1 && at.UTC().Year() <= 9999 && at.Nanosecond()%1000 == 0
}

func policyUpdateReason(reason string) bool {
	if len(reason) == 0 || len(reason) > 512 {
		return false
	}
	start := true
	for _, ch := range []byte(reason) {
		if ch == '.' {
			if start {
				return false
			}
			start = true
			continue
		}
		if ch < 'a' || ch > 'z' {
			if start || ch != '_' && (ch < '0' || ch > '9') {
				return false
			}
		}
		start = false
	}
	return !start
}

func policyUpdateFields(input RetentionPolicyUpdate) []identity.FeatureField {
	return []identity.FeatureField{
		{Name: "policy.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: input.ExpectedVersion}},
		{Name: "policy.standard-nanoseconds", Value: identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(input.Standard)}},
		{Name: "policy.protected-nanoseconds", Value: identity.FeatureValue{Kind: identity.FeatureInt64, Int64: int64(input.Protected)}},
		{Name: "policy.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: input.Reason}},
		{Name: "policy.effective-boundary", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: input.EffectiveBoundary.UTC()}},
	}
}

func (c *RetentionPolicyUpdateContributor) decode(command identity.Command) (identity.FeatureCommandSpec, RetentionPolicyUpdate, error) {
	spec, ok := command.Feature()
	if !ok || c == nil || c.IdentityContributor == nil || spec.Operation != kernel.AuditRetentionPolicyUpdateRegistration().Operation || !policyUpdateBindingValid(spec.Binding) || len(spec.Fields) != 5 {
		return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
	}
	var input RetentionPolicyUpdate
	seen := make(map[string]bool, 5)
	for _, field := range spec.Fields {
		if seen[field.Name] {
			return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
		}
		seen[field.Name] = true
		switch field.Name {
		case "policy.expected-version":
			if field.Value.Kind != identity.FeatureUint64 {
				return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
			}
			input.ExpectedVersion = field.Value.Uint64
		case "policy.standard-nanoseconds":
			if field.Value.Kind != identity.FeatureInt64 {
				return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
			}
			input.Standard = time.Duration(field.Value.Int64)
		case "policy.protected-nanoseconds":
			if field.Value.Kind != identity.FeatureInt64 {
				return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
			}
			input.Protected = time.Duration(field.Value.Int64)
		case "policy.reason":
			if field.Value.Kind != identity.FeatureText {
				return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
			}
			input.Reason = field.Value.Text
		case "policy.effective-boundary":
			if field.Value.Kind != identity.FeatureTime {
				return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
			}
			input.EffectiveBoundary = field.Value.Time.UTC()
		default:
			return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
		}
	}
	if !c.validInput(input) {
		return identity.FeatureCommandSpec{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
	}
	return spec, input, nil
}

func policyUpdateAuditSeed(ctx context.Context, binding identity.CommandBinding, before uint64) (audit.Record, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{Limits: retentionPolicyAuditLimits()})
	if err != nil {
		return audit.Record{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: time.Now().UTC(), Action: policyUpdateAction, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: policyUpdateSubject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(binding.CommandID), "retention.class": "protected", "aggregate.type": policyUpdateSubject, "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(before+1, 10)},
	})
	if err != nil {
		return audit.Record{}, err
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"identity.profile", "command.id", "retention.class", "aggregate.type", "aggregate.id", "aggregate.before_version", "aggregate.after_version"}})
	if err != nil {
		return audit.Record{}, err
	}
	return redactor.Redact(ctx, record)
}

func invalidPolicyUpdate() error { return identity.InvalidInputError{Field: "retention_policy_update"} }

var _ kernel.FeatureExecutionContributor = (*RetentionPolicyUpdateContributor)(nil)
var _ kernel.AuditContributor = (*RetentionPolicyUpdateContributor)(nil)
