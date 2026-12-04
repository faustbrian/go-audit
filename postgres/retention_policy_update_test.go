package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func policyUpdateInput() RetentionPolicyUpdate {
	return RetentionPolicyUpdate{ExpectedVersion: 1, Standard: 90*24*time.Hour + time.Nanosecond, Protected: 365*24*time.Hour + 3*time.Nanosecond, Reason: "retention_alignment", EffectiveBoundary: time.UnixMicro(1700000000000000).UTC()}
}

func policyUpdateBinding(t *testing.T) identity.CommandBinding {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	r := kernel.AuditRetentionPolicyUpdateRegistration()
	return identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "privacy-admin", ActorID: "privacy-admin", ActorKind: authorization.SubjectUser, OperationID: r.Operation.OperationID, PolicyID: "privacy-policy", PolicyVersion: 9, SchemaID: r.Operation.SchemaID, SchemaVersion: r.Operation.SchemaVersion, CorrelationID: string(id), RecordID: "deployment"}
}

func policyUpdateCaller(binding identity.CommandBinding) authorization.DecisionContext {
	return authorization.DecisionContext{PolicyRevision: 9, Request: authorization.Request{
		Subject: authorization.Subject{Kind: binding.ActorKind, ID: authorization.SubjectID(binding.ActorID)},
		Tenant:  authorization.TenantID(binding.TenantID), Action: authorization.Action(binding.OperationID),
		Resource: authorization.Resource{Type: "identity.user", ID: authorization.ResourceID(binding.UserID)},
	}}
}

func TestRetentionPolicyUpdateNativePreparation(t *testing.T) {
	phase, err := NewRetentionPolicyUpdateContributor(RetentionPolicyUpdateConfig{Audit: Config{}, Reasons: []string{"retention_alignment"}})
	if err != nil {
		t.Fatal(err)
	}
	registration := kernel.AuditRetentionPolicyUpdateRegistration()
	if phase.Descriptor() != registration.Contributor {
		t.Fatal("policy mutation did not retain the genuine audit descriptor")
	}
	contributors := []kernel.ContributorDescriptor{{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}, phase.Descriptor(), {Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}}
	binding := policyUpdateBinding(t)
	command, plan, err := phase.PrepareUpdate(t.Context(), binding, policyUpdateInput(), 1, contributors)
	if err != nil {
		t.Fatal(err)
	}
	spec, ok := command.Feature()
	if !ok || spec.Operation != registration.Operation || plan.Feature == nil || *plan.Feature != registration || len(spec.Fields) != 5 || len(plan.Audits) != 1 || plan.Audits[0].EventType != "identity.audit_retention.change_policy" || plan.Audits[0].RetentionClass != "protected" || plan.Lifecycle == nil || plan.Lifecycle.BeforeVersion != 1 || plan.Lifecycle.AfterVersion != 2 {
		t.Fatal("native preparation lost its exact policy/required effect contract")
	}
	if err := phase.ValidateFeatureCommand(command, plan); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*RetentionPolicyUpdate){
		func(i *RetentionPolicyUpdate) { i.ExpectedVersion = 0 },
		func(i *RetentionPolicyUpdate) { i.ExpectedVersion = ^uint64(0) },
		func(i *RetentionPolicyUpdate) { i.Standard = 0 },
		func(i *RetentionPolicyUpdate) { i.Protected = 365*24*time.Hour - time.Nanosecond },
		func(i *RetentionPolicyUpdate) { i.Standard = 7*365*24*time.Hour + time.Nanosecond },
		func(i *RetentionPolicyUpdate) { i.Reason = "not_registered" },
		func(i *RetentionPolicyUpdate) { i.EffectiveBoundary = time.Time{} },
		func(i *RetentionPolicyUpdate) { i.EffectiveBoundary = i.EffectiveBoundary.Add(time.Nanosecond) },
	} {
		input := policyUpdateInput()
		mutate(&input)
		if _, _, err := phase.PrepareUpdate(t.Context(), binding, input, 1, contributors); err == nil {
			t.Fatal("invalid policy update was prepared")
		}
	}
	for _, mutate := range []func(*identity.CommandBinding){
		func(b *identity.CommandBinding) { b.ActorKind = authorization.SubjectServiceAccount },
		func(b *identity.CommandBinding) { b.UserID = "other-human" },
		func(b *identity.CommandBinding) { b.RecordID = "other-policy" },
	} {
		foreign := binding
		mutate(&foreign)
		if _, _, err := phase.PrepareUpdate(t.Context(), foreign, policyUpdateInput(), 1, contributors); err == nil {
			t.Fatal("foreign policy actor/target was prepared")
		}
	}
	if _, err := phase.ApplyFeature(t.Context(), kernel.Work{}, command); err == nil {
		t.Fatal("zero Work mutated policy")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, _, err := phase.PrepareUpdate(ctx, binding, policyUpdateInput(), 1, contributors); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled preparation = %v", err)
	}
}
