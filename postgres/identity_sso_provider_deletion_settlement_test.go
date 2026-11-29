package postgres

import (
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func auditProviderSettlementScope() (SSOProviderDeletionAcknowledgementScope, identity.CommandBinding, kernel.FeatureRegistration, kernel.LifecyclePlan) {
	scope, proof := providerDeletionAuditProof()
	operation := identity.FeatureOperation{Owner: "sso", OperationID: "identity.sso.provider-deletion.settle",
		SchemaID: "sso-provider-deletion-settlement-v1", SchemaVersion: 1,
		RecordRequirement: identity.FeatureRecordRequired, SubjectRequirement: identity.FeatureSubjectUser,
		VersionPolicy: identity.FeatureVersionSequential}
	binding := proof.OriginalBinding
	binding.OperationID = operation.OperationID
	binding.SchemaID = operation.SchemaID
	binding.SchemaVersion = operation.SchemaVersion
	registration := kernel.FeatureRegistration{Operation: operation,
		Contributor: kernel.ContributorDescriptor{Owner: "sso/postgres", ContractID: "sso.provider-deletion-settlement", Version: 1}}
	return scope, binding, registration, kernel.LifecyclePlan{EventType: "enterprise_provider.deleted.v1", BeforeVersion: 2, AfterVersion: 3}
}

func TestSSOProviderDeletionAuditObservationAcceptsExactSettlement(t *testing.T) {
	scope, binding, registration, transition := auditProviderSettlementScope()
	if !scope.matchesObservationWork(binding, registration, transition, scope.Fields()) {
		t.Fatal("exact provider-targeted settlement cannot read retained audit acknowledgement")
	}
	transition.BeforeVersion = ^uint64(0) - 1
	transition.AfterVersion = ^uint64(0)
	if !scope.matchesObservationWork(binding, registration, transition, scope.Fields()) {
		t.Fatal("valid full-width sequential settlement cannot read retained audit acknowledgement")
	}
}

func TestSSOProviderDeletionAuditObservationPreservesCascadeTargetedReads(t *testing.T) {
	scope, binding, registration, transition := auditProviderSettlementScope()
	binding.RecordID = string(scope.CascadeID)
	registration.Operation = SSOProviderDeletionAcknowledgementOperation()
	registration.Contributor = SSOProviderDeletionAcknowledgementDescriptor()
	transition = SSOProviderDeletionAcknowledgementTransition()
	if !scope.matchesObservationWork(binding, registration, transition, scope.Fields()) {
		t.Fatal("legacy cascade-targeted acknowledgement read rejected")
	}
	// Existing protected cascade reads are not limited to the acknowledgement writer.
	registration.Operation.OperationID = "identity.sso.provider-deletion.observe"
	registration.Contributor.ContractID = "sso.provider-deletion-observe"
	transition = kernel.LifecyclePlan{}
	scope.Generation = 2
	if !scope.matchesObservationWork(binding, registration, transition, scope.Fields()) {
		t.Fatal("legacy provider-owner cascade observation was narrowed")
	}
}

func TestSSOProviderDeletionAuditObservationRejectsSettlementSubstitutions(t *testing.T) {
	type observation struct {
		scope        SSOProviderDeletionAcknowledgementScope
		binding      identity.CommandBinding
		registration kernel.FeatureRegistration
		transition   kernel.LifecyclePlan
		fields       []identity.FeatureField
	}
	cases := []struct {
		name   string
		mutate func(*observation)
	}{
		{"operation owner", func(o *observation) { o.registration.Operation.Owner = "other" }},
		{"operation ID", func(o *observation) { o.registration.Operation.OperationID = "identity.sso.provider.delete" }},
		{"schema ID", func(o *observation) { o.registration.Operation.SchemaID = "other" }},
		{"schema version", func(o *observation) { o.registration.Operation.SchemaVersion++ }},
		{"record policy", func(o *observation) { o.registration.Operation.RecordRequirement = identity.FeatureRecordOmitted }},
		{"subject policy", func(o *observation) {
			o.registration.Operation.SubjectRequirement = identity.FeatureSubjectAnonymousFlow
		}},
		{"version policy", func(o *observation) {
			o.registration.Operation.VersionPolicy = identity.FeatureVersionSequentialOrUnchanged
		}},
		{"contributor owner", func(o *observation) { o.registration.Contributor.Owner = "other/postgres" }},
		{"contributor contract", func(o *observation) { o.registration.Contributor.ContractID = "other" }},
		{"contributor version", func(o *observation) { o.registration.Contributor.Version++ }},
		{"event", func(o *observation) { o.transition.EventType = "enterprise_provider.deletion_requested.v1" }},
		{"zero predecessor", func(o *observation) { o.transition.BeforeVersion = 0; o.transition.AfterVersion = 1 }},
		{"unchanged version", func(o *observation) { o.transition.AfterVersion = o.transition.BeforeVersion }},
		{"skipped version", func(o *observation) { o.transition.AfterVersion++ }},
		{"reversed version", func(o *observation) { o.transition.AfterVersion = o.transition.BeforeVersion - 1 }},
		{"overflow", func(o *observation) { o.transition.BeforeVersion = ^uint64(0); o.transition.AfterVersion = 0 }},
		{"other provider record", func(o *observation) { o.binding.RecordID = "provider-b" }},
		{"empty record", func(o *observation) { o.binding.RecordID = "" }},
		{"zero generation", func(o *observation) { o.scope.Generation = 0; o.fields = o.scope.Fields() }},
		{"later generation", func(o *observation) { o.scope.Generation = 2; o.fields = o.scope.Fields() }},
		{"missing organization", func(o *observation) { o.fields = o.fields[1:] }},
		{"other organization", func(o *observation) { o.fields[0].Value.Text = "organization-b" }},
		{"other provider field", func(o *observation) { o.fields[1].Value.Text = "provider-b" }},
		{"other cascade", func(o *observation) { o.fields[2].Value.Text = "AgICAgICAgICAgICAgICAg" }},
		{"other generation field", func(o *observation) { o.fields[3].Value.Uint64++ }},
		{"wrong field kind", func(o *observation) { o.fields[3].Value.Kind = identity.FeatureText }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			scope, binding, registration, transition := auditProviderSettlementScope()
			o := observation{scope: scope, binding: binding, registration: registration, transition: transition, fields: scope.Fields()}
			tc.mutate(&o)
			if o.scope.matchesObservationWork(o.binding, o.registration, o.transition, o.fields) {
				t.Fatal("substituted settlement read accepted")
			}
		})
	}
}
