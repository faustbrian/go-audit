package postgres

import (
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func organizationDeletionTestScope(t *testing.T) OrganizationDeletionAcknowledgementScope {
	t.Helper()
	cascade, err := identity.NewCascadeID()
	if err != nil {
		t.Fatal(err)
	}
	command, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	op := organizationDeleteOperation
	admission := identity.CommandBinding{CommandID: command, TenantID: "tenant", ActorID: "owner", ActorKind: authorization.SubjectUser, UserID: "owner", RecordID: "org",
		OperationID: op.OperationID, SchemaID: op.SchemaID, SchemaVersion: op.SchemaVersion, PolicyID: "organization", PolicyVersion: 1, CorrelationID: "delete"}
	return OrganizationDeletionAcknowledgementScope{OrganizationID: "org", CascadeID: cascade, Generation: 1, EventID: strings.Repeat("ab", 32), ContractVersion: 1, Admission: admission}
}

// The recomputed digest equals the one the organization owner planned for
// its admission audit, whose seed carries the real versions, time and a
// redacted change set: none of those are digest inputs.
func TestOrganizationDeletionAdmissionDigestMatchesTheOwnersPlan(t *testing.T) {
	scope := organizationDeletionTestScope(t)
	got, err := scope.admissionDigest("tenant")
	if err != nil {
		t.Fatal(err)
	}
	b := scope.Admission
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	seed, err := builder.Build(audit.RecordInput{OccurredAt: time.Now(), Action: "organization.deletion_admitted", Outcome: audit.OutcomeSucceeded, Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: string(b.ActorID)},
		Subject: audit.SubjectInput{Type: "organization", ID: b.RecordID}, Context: audit.ContextInput{TenantID: string(b.TenantID), CorrelationID: b.CorrelationID},
		Policy: audit.PolicyMetadata{PolicyID: b.PolicyID, Version: strconv.FormatUint(b.PolicyVersion, 10)}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"command.id": string(b.CommandID), "aggregate.type": "organization", "aggregate.id": b.RecordID, "aggregate.before_version": "9", "aggregate.after_version": "10", "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	want, err := kernel.FeatureAuditBindingDigest(b, organizationDeleteOperation, "organization", seed)
	if err != nil || got != want {
		t.Fatal("the recomputed admission digest differs from the owner's plan", err)
	}
	for name, mutate := range map[string]func(*OrganizationDeletionAcknowledgementScope){
		"other tenant":       func(s *OrganizationDeletionAcknowledgementScope) { s.Admission.TenantID = "other" },
		"other organization": func(s *OrganizationDeletionAcknowledgementScope) { s.Admission.RecordID = "other" },
		"service admission": func(s *OrganizationDeletionAcknowledgementScope) {
			s.Admission.ActorKind = authorization.SubjectServiceAccount
		},
		"other operation": func(s *OrganizationDeletionAcknowledgementScope) {
			s.Admission.OperationID = "identity.organization.archive"
		},
	} {
		changed := organizationDeletionTestScope(t)
		mutate(&changed)
		if _, err := changed.admissionDigest("tenant"); err == nil {
			t.Fatal("a binding that is not this organization's admission was accepted", name)
		}
	}
}

// Only the organization owner's closure, by a service account, for this
// organization, may apply the acknowledgement.
func TestOrganizationDeletionAcknowledgementOnlyRunsInTheClosure(t *testing.T) {
	scope := organizationDeletionTestScope(t)
	closure := identity.CommandBinding{TenantID: "tenant", ActorID: "reconciler", ActorKind: authorization.SubjectServiceAccount, RecordID: "org"}
	transition := kernel.LifecyclePlan{EventType: organizationDeletionClosedEvent, BeforeVersion: 4, AfterVersion: 5}
	if !scope.matchesWork(closure, organizationDeletionCloseRegistration, transition) {
		t.Fatal("the closure was refused")
	}
	other := organizationDeletionCloseRegistration
	other.Operation.OperationID = "organization.deletion.waive"
	user := closure
	user.ActorKind, user.UserID = authorization.SubjectUser, "reconciler"
	foreign := closure
	foreign.RecordID = "other"
	for name, refused := range map[string]bool{
		"another operation": scope.matchesWork(closure, other, transition),
		"a user":            scope.matchesWork(user, organizationDeletionCloseRegistration, transition),
		"another org":       scope.matchesWork(foreign, organizationDeletionCloseRegistration, transition),
		"another event":     scope.matchesWork(closure, organizationDeletionCloseRegistration, kernel.LifecyclePlan{EventType: "organization.archived.v1", BeforeVersion: 4, AfterVersion: 5}),
	} {
		if refused {
			t.Fatal("the acknowledgement accepted", name)
		}
	}
}
