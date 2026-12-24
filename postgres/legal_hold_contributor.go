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

type legalHoldOperation struct {
	registration kernel.FeatureRegistration
	lifecycle    string
	action       string
	release      bool
	create       bool
}

func legalHoldOperations() []legalHoldOperation {
	return []legalHoldOperation{
		{kernel.AuditRetentionLegalHoldCreateRegistration(), "identity.audit_retention.legal_hold_created.v1", "identity.audit_retention.create_legal_hold", false, true},
		{kernel.AuditRetentionLegalHoldUpdateRegistration(), "identity.audit_retention.legal_hold_updated.v1", "identity.audit_retention.update_legal_hold", false, false},
		{kernel.AuditRetentionLegalHoldReleaseRegistration(), "identity.audit_retention.legal_hold_released.v1", "identity.audit_retention.release_legal_hold", true, false},
	}
}

func legalHoldOperationFor(operationID string) (legalHoldOperation, bool) {
	for _, op := range legalHoldOperations() {
		if op.registration.Operation.OperationID == operationID {
			return op, true
		}
	}
	return legalHoldOperation{}, false
}

// LegalHoldConfig selects the selected policy-update owner and the safe codes
// a legal hold may carry: 1..32 distinct authorities and 1..32 distinct
// reasons, each at most 512 ASCII bytes in the policy reason syntax.
type LegalHoldConfig struct {
	// Policy is the selected native policy-update owner this instance extends.
	Policy *RetentionPolicyUpdateContributor
	// Authorities is the allowlist of legal authority codes.
	Authorities []string
	// Reasons is the allowlist of safe hold reasons.
	Reasons []string
}

// LegalHoldAuthority rechecks the composing workflow's authentication, fresh
// privacy-administrator authorization and current-factor admission for one
// legal-hold command. It runs before the hold insert and again immediately
// before commit under the same rules as RetentionPolicyUpdateAuthority.
type LegalHoldAuthority func(context.Context, kernel.Work, *LegalHoldContributor, identity.Command) error

// LegalHoldContributor extends the selected policy-update owner with the three
// closed legal-hold features. Register this instance once in place of the
// policy contributor: it keeps the policy update and native audit behavior and
// adds create, update and release. Each hold transition appends one immutable
// revision in the Work transaction under the exclusive legal-hold lock, so a
// concurrent prune either sees the committed hold or finishes before it.
type LegalHoldContributor struct {
	*RetentionPolicyUpdateContributor
	authorities map[string]struct{}
	reasons     map[string]struct{}
	authority   LegalHoldAuthority
}

// NewLegalHoldContributor validates and snapshots the configuration without
// I/O. Apply audit migration 13 and LegalHoldPrivilegeSQL before use.
func NewLegalHoldContributor(config LegalHoldConfig) (*LegalHoldContributor, error) {
	if config.Policy == nil || config.Policy.IdentityContributor == nil {
		return nil, invalidLegalHold()
	}
	authorities, ok := legalHoldCodes(config.Authorities)
	if !ok {
		return nil, invalidLegalHold()
	}
	reasons, ok := legalHoldCodes(config.Reasons)
	if !ok {
		return nil, invalidLegalHold()
	}
	// Embed a copy so Work identity checks on the policy update name this
	// registered instance without changing the caller's contributor.
	policy := *config.Policy
	c := &LegalHoldContributor{RetentionPolicyUpdateContributor: &policy, authorities: authorities, reasons: reasons}
	policy.owner = c
	return c, nil
}

// NewGuardedLegalHoldContributor is NewLegalHoldContributor with a required
// immutable authority for the three hold features. The policy update keeps the
// authority configured on its own contributor.
func NewGuardedLegalHoldContributor(config LegalHoldConfig, guard LegalHoldAuthority) (*LegalHoldContributor, error) {
	if guard == nil {
		return nil, invalidLegalHold()
	}
	c, err := NewLegalHoldContributor(config)
	if err != nil {
		return nil, err
	}
	c.authority = guard
	return c, nil
}

func legalHoldCodes(codes []string) (map[string]struct{}, bool) {
	if len(codes) == 0 || len(codes) > 32 {
		return nil, false
	}
	out := make(map[string]struct{}, len(codes))
	for _, code := range codes {
		if _, duplicate := out[code]; duplicate || !policyUpdateReason(code) {
			return nil, false
		}
		out[code] = struct{}{}
	}
	return out, true
}

// FeatureOperations returns the policy update and the three legal-hold
// registrations. The declaration grants no execution or authentication.
func (c *LegalHoldContributor) FeatureOperations() []identity.FeatureOperation {
	ops := c.RetentionPolicyUpdateContributor.FeatureOperations()
	for _, op := range legalHoldOperations() {
		ops = append(ops, op.registration.Operation)
	}
	return ops
}

// PrepareCreate freezes one hold creation. The binding's RecordID is the
// stable hold ID and its TenantID is the only tenant the hold can protect.
// activePolicyVersion is the active retention policy selected at admission.
func (c *LegalHoldContributor) PrepareCreate(ctx context.Context, binding identity.CommandBinding, input LegalHoldChange, activePolicyVersion uint64, contributors []kernel.ContributorDescriptor) (identity.Command, kernel.CommandPlan, error) {
	if input.ExpectedVersion != 0 {
		return identity.Command{}, kernel.CommandPlan{}, invalidLegalHold()
	}
	op, _ := legalHoldOperationFor(kernel.AuditRetentionLegalHoldCreateRegistration().Operation.OperationID)
	return c.prepare(ctx, op, binding, legalHoldInput{change: input}, activePolicyVersion, contributors)
}

// PrepareUpdate freezes one replacement of the active hold at ExpectedVersion.
func (c *LegalHoldContributor) PrepareUpdate(ctx context.Context, binding identity.CommandBinding, input LegalHoldChange, activePolicyVersion uint64, contributors []kernel.ContributorDescriptor) (identity.Command, kernel.CommandPlan, error) {
	if input.ExpectedVersion == 0 {
		return identity.Command{}, kernel.CommandPlan{}, invalidLegalHold()
	}
	op, _ := legalHoldOperationFor(kernel.AuditRetentionLegalHoldUpdateRegistration().Operation.OperationID)
	return c.prepare(ctx, op, binding, legalHoldInput{change: input}, activePolicyVersion, contributors)
}

// PrepareRelease freezes one terminal release of the active hold.
func (c *LegalHoldContributor) PrepareRelease(ctx context.Context, binding identity.CommandBinding, input LegalHoldRelease, activePolicyVersion uint64, contributors []kernel.ContributorDescriptor) (identity.Command, kernel.CommandPlan, error) {
	op, _ := legalHoldOperationFor(kernel.AuditRetentionLegalHoldReleaseRegistration().Operation.OperationID)
	in := legalHoldInput{release: true, change: LegalHoldChange{ExpectedVersion: input.ExpectedVersion, Authority: input.Authority, Reason: input.Reason}}
	return c.prepare(ctx, op, binding, in, activePolicyVersion, contributors)
}

func (c *LegalHoldContributor) prepare(ctx context.Context, op legalHoldOperation, binding identity.CommandBinding, in legalHoldInput, activePolicyVersion uint64, contributors []kernel.ContributorDescriptor) (identity.Command, kernel.CommandPlan, error) {
	if c == nil || c.RetentionPolicyUpdateContributor == nil || ctx == nil || activePolicyVersion == 0 || !legalHoldBindingValid(op, binding) {
		return identity.Command{}, kernel.CommandPlan{}, invalidLegalHold()
	}
	if !in.release {
		scope, ok := canonicalLegalHoldScope(in.change.Scope)
		if !ok {
			return identity.Command{}, kernel.CommandPlan{}, invalidLegalHold()
		}
		in.change.Scope = scope
		in.change.ExpiresAt = in.change.ExpiresAt.UTC()
	}
	if !c.validLegalHoldInput(op, in) {
		return identity.Command{}, kernel.CommandPlan{}, invalidLegalHold()
	}
	if err := ctx.Err(); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	registration := op.registration
	command, err := identity.NewFeatureCommand(identity.FeatureCommandSpec{Binding: binding, Operation: registration.Operation, Fields: legalHoldFields(in)})
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	before := in.expectedVersion()
	seed, err := legalHoldAuditSeed(ctx, op, binding, before)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	digest, err := kernel.FeatureAuditBindingDigest(binding, registration.Operation, legalHoldSubject, seed)
	if err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	plan := kernel.CommandPlan{
		Contributors: append([]kernel.ContributorDescriptor(nil), contributors...), Feature: &registration, SubjectType: legalHoldSubject,
		Lifecycle: &kernel.LifecyclePlan{EventType: op.lifecycle, BeforeVersion: before, AfterVersion: before + 1},
		Audits: []kernel.AuditPlan{{EventType: op.action, SchemaVersion: 1, BindingDigest: digest, RetentionPolicyVersion: activePolicyVersion,
			RequiredRecordCount: 1, MaxRecordBytes: 16384, MaxAggregateBytes: 16384, Required: true, RetentionClass: "protected"}},
	}
	if err := c.ValidateFeatureCommand(command, plan); err != nil {
		return identity.Command{}, kernel.CommandPlan{}, err
	}
	return command, plan, nil
}

// ValidateFeatureCommand checks a hold command and its mandatory effect
// declarations without I/O, delegating the policy update to its owner.
func (c *LegalHoldContributor) ValidateFeatureCommand(command identity.Command, plan kernel.CommandPlan) error {
	if c == nil || c.RetentionPolicyUpdateContributor == nil {
		return invalidLegalHold()
	}
	spec, ok := command.Feature()
	if !ok {
		return invalidLegalHold()
	}
	op, hold := legalHoldOperationFor(spec.Operation.OperationID)
	if !hold {
		return c.RetentionPolicyUpdateContributor.ValidateFeatureCommand(command, plan)
	}
	in, err := c.decodeLegalHold(op, command)
	if err != nil || plan.Feature == nil || *plan.Feature != op.registration || plan.SubjectType != legalHoldSubject || len(plan.Contributors) != 3 || len(plan.Audits) != 1 || plan.Lifecycle == nil {
		return invalidLegalHold()
	}
	l := plan.Lifecycle
	if l.EventType != op.lifecycle || l.EventIndex != 0 || l.BeforeVersion != in.expectedVersion() || l.AfterVersion != in.expectedVersion()+1 {
		return invalidLegalHold()
	}
	a := plan.Audits[0]
	if a.EventType != op.action || a.EventIndex != 0 || a.SchemaVersion != 1 || !a.Required || a.RequiredRecordCount != 1 || a.RetentionPolicyVersion == 0 || a.RetentionClass != "protected" || a.BindingDigest == ([32]byte{}) || a.MaxRecordBytes != 16384 || a.MaxAggregateBytes != 16384 {
		return invalidLegalHold()
	}
	return nil
}

const legalHoldLockSQL = `SELECT pg_advisory_xact_lock(hashtextextended('audit.legal_hold_revisions', 0))`

const insertLegalHoldCreateSQL = `INSERT INTO audit.legal_hold_revisions
 (tenant_id,hold_id,version,state,record_ids,recorded_from,recorded_before,actions,authority,reason,expires_at,accepted_at,command_id,audit_event_index)
 SELECT $1::text,$2::text,1,'active',
 CASE WHEN $3::text IS NULL THEN NULL ELSE ARRAY(SELECT jsonb_array_elements_text($3::jsonb)) END,
 $4::timestamptz,$5::timestamptz,
 CASE WHEN $6::text IS NULL THEN NULL ELSE ARRAY(SELECT jsonb_array_elements_text($6::jsonb)) END,
 $7::text,$8::text,$9::timestamptz,$10::timestamptz,$11::bytea,0
 WHERE NOT EXISTS (SELECT 1 FROM audit.legal_hold_revisions WHERE tenant_id=$1::text AND hold_id=$2::text)
 ON CONFLICT DO NOTHING`

const insertLegalHoldUpdateSQL = `WITH latest AS (
 SELECT version,state FROM audit.legal_hold_revisions WHERE tenant_id=$1::text AND hold_id=$2::text ORDER BY version DESC LIMIT 1
)
 INSERT INTO audit.legal_hold_revisions
 (tenant_id,hold_id,version,state,record_ids,recorded_from,recorded_before,actions,authority,reason,expires_at,accepted_at,command_id,audit_event_index)
 SELECT $1::text,$2::text,latest.version+1,'active',
 CASE WHEN $3::text IS NULL THEN NULL ELSE ARRAY(SELECT jsonb_array_elements_text($3::jsonb)) END,
 $4::timestamptz,$5::timestamptz,
 CASE WHEN $6::text IS NULL THEN NULL ELSE ARRAY(SELECT jsonb_array_elements_text($6::jsonb)) END,
 $7::text,$8::text,$9::timestamptz,$10::timestamptz,$11::bytea,0
 FROM latest WHERE latest.version=$12::numeric AND latest.state='active'
 ON CONFLICT DO NOTHING`

const insertLegalHoldReleaseSQL = `WITH latest AS (
 SELECT * FROM audit.legal_hold_revisions WHERE tenant_id=$1::text AND hold_id=$2::text ORDER BY version DESC LIMIT 1
)
 INSERT INTO audit.legal_hold_revisions
 (tenant_id,hold_id,version,state,record_ids,recorded_from,recorded_before,actions,authority,reason,expires_at,accepted_at,command_id,audit_event_index)
 SELECT $1::text,$2::text,latest.version+1,'released',latest.record_ids,latest.recorded_from,latest.recorded_before,latest.actions,
 $3::text,$4::text,latest.expires_at,$5::timestamptz,$6::bytea,0
 FROM latest WHERE latest.version=$7::numeric AND latest.state='active'
 ON CONFLICT DO NOTHING`

// ApplyFeature appends one immutable hold revision through the coordinator's
// exact Work, or delegates the policy update. A stale or released expected
// version, or creating an existing hold ID, returns ConflictError without an
// insert. An expiry not after database time also returns ConflictError: the
// coordinator surfaces only typed refusal classes, and a composing workflow
// should reject a past expiry against its own clock before preparing.
func (c *LegalHoldContributor) ApplyFeature(ctx context.Context, w kernel.Work, command identity.Command) (identity.FeatureReceipt, error) {
	if c == nil || c.RetentionPolicyUpdateContributor == nil || ctx == nil {
		return identity.FeatureReceipt{}, invalidLegalHold()
	}
	spec, ok := command.Feature()
	if !ok {
		return identity.FeatureReceipt{}, invalidLegalHold()
	}
	if _, hold := legalHoldOperationFor(spec.Operation.OperationID); !hold {
		return c.RetentionPolicyUpdateContributor.ApplyFeature(ctx, w, command)
	}
	if err := w.RequireFeatureCommand(ctx, c, command); err != nil {
		return identity.FeatureReceipt{}, err
	}
	binding, op, in, err := c.legalHoldInvocation(w, command)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil || len(raw) != 16 {
		return identity.FeatureReceipt{}, invalidLegalHold()
	}
	if c.authority != nil {
		if err := c.authority(ctx, w, c, command); err != nil {
			return identity.FeatureReceipt{}, err
		}
	}
	if _, err := w.Exec(ctx, legalHoldLockSQL); err != nil {
		return identity.FeatureReceipt{}, err
	}
	now, err := w.DatabaseTime(ctx)
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	var count int64
	if op.release {
		count, err = w.Exec(ctx, insertLegalHoldReleaseSQL, string(binding.TenantID), binding.RecordID, in.change.Authority, in.change.Reason, now, raw, strconv.FormatUint(in.change.ExpectedVersion, 10))
	} else {
		if !in.change.ExpiresAt.IsZero() && !in.change.ExpiresAt.After(now) {
			return identity.FeatureReceipt{}, identity.ConflictError{}
		}
		ids, from, before, actions, expires := legalHoldScopeArgs(in.change)
		args := []any{string(binding.TenantID), binding.RecordID, ids, from, before, actions, in.change.Authority, in.change.Reason, expires, now, raw}
		if op.create {
			count, err = w.Exec(ctx, insertLegalHoldCreateSQL, args...)
		} else {
			count, err = w.Exec(ctx, insertLegalHoldUpdateSQL, append(args, strconv.FormatUint(in.change.ExpectedVersion, 10))...)
		}
	}
	if err != nil {
		return identity.FeatureReceipt{}, err
	}
	if count != 1 {
		return identity.FeatureReceipt{}, identity.ConflictError{}
	}
	before := in.expectedVersion()
	return identity.FeatureReceipt{Operation: op.registration.Operation, BeforeVersion: before, AfterVersion: before + 1}, nil
}

func legalHoldScopeArgs(c LegalHoldChange) (ids, from, before, actions, expires any) {
	if len(c.Scope.RecordIDs) > 0 {
		ids = legalHoldListText(c.Scope.RecordIDs)
	} else {
		from, before = c.Scope.RecordedFrom, c.Scope.RecordedBefore
		if len(c.Scope.Actions) > 0 {
			actions = legalHoldListText(c.Scope.Actions)
		}
	}
	if !c.ExpiresAt.IsZero() {
		expires = c.ExpiresAt
	}
	return ids, from, before, actions, expires
}

// CheckFeatureCommit repeats exact hold invocation validation and the
// configured authority immediately before commit, or delegates the policy
// update to its owner.
func (c *LegalHoldContributor) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if c == nil || c.RetentionPolicyUpdateContributor == nil || ctx == nil {
		return invalidLegalHold()
	}
	spec, ok := command.Feature()
	if !ok {
		return invalidLegalHold()
	}
	if _, hold := legalHoldOperationFor(spec.Operation.OperationID); !hold {
		return c.RetentionPolicyUpdateContributor.CheckFeatureCommit(ctx, w, command)
	}
	if err := w.RequireFeatureExecutionCommand(ctx, c, command); err != nil {
		return err
	}
	if _, _, _, err := c.legalHoldInvocation(w, command); err != nil {
		return err
	}
	if c.authority != nil {
		return c.authority(ctx, w, c, command)
	}
	return nil
}

// RecoverParticipant combines retained native audit identity with the exact
// hold revision this command appended. Partial or mismatched evidence stays
// unknown; other operations use the policy-update owner.
func (c *LegalHoldContributor) RecoverParticipant(ctx context.Context, w kernel.RecoveryWork) (kernel.RecoveryStatus, error) {
	if c == nil || c.RetentionPolicyUpdateContributor == nil || ctx == nil {
		return kernel.RecoveryUnknown, invalidLegalHold()
	}
	binding, err := w.Scope()
	if err != nil {
		return kernel.RecoveryUnknown, err
	}
	op, hold := legalHoldOperationFor(binding.OperationID)
	if !hold {
		return c.RetentionPolicyUpdateContributor.RecoverParticipant(ctx, w)
	}
	_, registration, lifecycle, err := w.FeatureScope(c)
	if err != nil || registration != op.registration {
		return kernel.RecoveryUnknown, invalidLegalHold()
	}
	status, err := c.IdentityContributor.RecoverParticipant(ctx, w)
	if err != nil || status == kernel.RecoveryUnknown {
		return kernel.RecoveryUnknown, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(string(binding.CommandID))
	if err != nil || len(raw) != 16 {
		return kernel.RecoveryUnknown, invalidLegalHold()
	}
	rows, err := w.Query(ctx, `SELECT hold_id, version::text FROM audit.legal_hold_revisions WHERE tenant_id=$1 AND command_id=$2`, string(binding.TenantID), raw)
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
	var holdID, version string
	if err := rows.Scan(&holdID, &version); err != nil {
		return kernel.RecoveryUnknown, err
	}
	if rows.Next() || rows.Err() != nil || holdID != binding.RecordID || version != strconv.FormatUint(lifecycle.AfterVersion, 10) || status != kernel.RecoveryCommitted {
		return kernel.RecoveryUnknown, nil
	}
	return kernel.RecoveryCommitted, nil
}

func (c *LegalHoldContributor) legalHoldInvocation(w kernel.Work, command identity.Command) (identity.CommandBinding, legalHoldOperation, legalHoldInput, error) {
	binding, registration, lifecycle, err := w.FeatureScope(c)
	if err != nil {
		return identity.CommandBinding{}, legalHoldOperation{}, legalHoldInput{}, err
	}
	op, hold := legalHoldOperationFor(binding.OperationID)
	if !hold {
		return identity.CommandBinding{}, legalHoldOperation{}, legalHoldInput{}, invalidLegalHold()
	}
	spec, _ := command.Feature()
	in, err := c.decodeLegalHold(op, command)
	if err != nil || spec.Binding != binding || registration != op.registration || lifecycle.EventType != op.lifecycle || lifecycle.EventIndex != 0 || lifecycle.BeforeVersion != in.expectedVersion() || lifecycle.AfterVersion != in.expectedVersion()+1 {
		return identity.CommandBinding{}, legalHoldOperation{}, legalHoldInput{}, invalidLegalHold()
	}
	return binding, op, in, nil
}

func (c *LegalHoldContributor) decodeLegalHold(op legalHoldOperation, command identity.Command) (legalHoldInput, error) {
	spec, ok := command.Feature()
	if !ok || spec.Operation != op.registration.Operation || !legalHoldBindingValid(op, spec.Binding) {
		return legalHoldInput{}, invalidLegalHold()
	}
	in, ok := decodeLegalHoldFields(spec.Fields, op.release)
	if !ok || !c.validLegalHoldInput(op, in) {
		return legalHoldInput{}, invalidLegalHold()
	}
	return in, nil
}

func (c *LegalHoldContributor) validLegalHoldInput(op legalHoldOperation, in legalHoldInput) bool {
	if in.release != op.release || op.create != (in.change.ExpectedVersion == 0) || in.change.ExpectedVersion == ^uint64(0) {
		return false
	}
	if _, ok := c.authorities[in.change.Authority]; !ok {
		return false
	}
	if _, ok := c.reasons[in.change.Reason]; !ok {
		return false
	}
	if in.release {
		return true
	}
	if !in.change.ExpiresAt.IsZero() && !policyUpdateTime(in.change.ExpiresAt) {
		return false
	}
	_, ok := canonicalLegalHoldScope(in.change.Scope)
	return ok
}

func legalHoldBindingValid(op legalHoldOperation, binding identity.CommandBinding) bool {
	return binding.ValidateFor(op.registration.Operation) == nil && binding.ActorKind == authorization.SubjectUser &&
		binding.UserID == identity.UserID(binding.ActorID) && validLegalHoldID(binding.RecordID) && len(binding.TenantID) <= 64
}

func legalHoldAuditSeed(ctx context.Context, op legalHoldOperation, binding identity.CommandBinding, before uint64) (audit.Record, error) {
	builder, err := audit.NewBuilder(audit.BuilderConfig{Limits: retentionPolicyAuditLimits()})
	if err != nil {
		return audit.Record{}, err
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: time.Now().UTC(), Action: op.action, Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(binding.ActorID)}, Subject: audit.SubjectInput{Type: legalHoldSubject, ID: binding.RecordID},
		Context: audit.ContextInput{TenantID: string(binding.TenantID), CorrelationID: binding.CorrelationID}, Policy: audit.PolicyMetadata{PolicyID: binding.PolicyID, Version: strconv.FormatUint(binding.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"identity.profile": "identity.security.v1", "command.id": string(binding.CommandID), "retention.class": "protected", "aggregate.type": legalHoldSubject, "aggregate.id": binding.RecordID, "aggregate.before_version": strconv.FormatUint(before, 10), "aggregate.after_version": strconv.FormatUint(before+1, 10)},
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

func invalidLegalHold() error { return identity.InvalidInputError{Field: "legal_hold"} }

var _ kernel.FeatureExecutionContributor = (*LegalHoldContributor)(nil)
var _ kernel.FeatureCommitContributor = (*LegalHoldContributor)(nil)
var _ kernel.AuditContributor = (*LegalHoldContributor)(nil)
