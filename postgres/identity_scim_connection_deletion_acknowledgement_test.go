package postgres

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"strings"
	"testing"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func scimConnectionDeletionAuditEvidence(t *testing.T) kernel.SCIMConnectionDeletionOriginalAuditEvidence {
	t.Helper()
	operation := identity.FeatureOperation{Owner: "scim", OperationID: "identity.scim.connection-delete",
		SchemaID: "identity.scim.connection-delete.managed-v1", SchemaVersion: 1, RecordRequirement: identity.FeatureRecordRequired}
	proof := kernel.SCIMConnectionDeletionOriginalAuditEvidence{
		Binding: identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant-a", UserID: "original-admin", ActorID: "original-admin", ActorKind: authorization.SubjectUser,
			OperationID: operation.OperationID, PolicyID: "original-policy", PolicyVersion: 3, SchemaID: operation.SchemaID, SchemaVersion: 1, CorrelationID: "AgICAgICAgICAgICAgICAg", RecordID: "connection-a"},
		Operation: operation,
		Audit:     kernel.AuditPlan{EventType: "identity.scim.delete_connection", SchemaVersion: 1, Required: true, RetentionClass: "protected", RetentionPolicyVersion: 1, RequiredRecordCount: 1},
		Lifecycle: kernel.LifecyclePlan{EventType: "scim_connection.deletion_requested.v1", BeforeVersion: 1, AfterVersion: 2}, TriggerEventID: strings.Repeat("ab", 32),
	}
	digest, err := scimConnectionDeletionOriginalAuditDigest(proof)
	if err != nil {
		t.Fatal(err)
	}
	proof.Audit.BindingDigest = digest
	return proof
}

func TestSCIMConnectionDeletionAuditRequiresExactRetainedPositive(t *testing.T) {
	proof := scimConnectionDeletionAuditEvidence(t)
	original, err := base64.RawURLEncoding.Strict().DecodeString(string(proof.Binding.CommandID))
	if err != nil {
		t.Fatal(err)
	}
	for _, status := range []int16{-1, 0, 1, 2, 3} {
		calls := 0
		err := requireSCIMConnectionDeletionRetainedAudit(t.Context(), proof, func(_ context.Context, sql string, args ...any) (int16, error) {
			calls++
			if sql != identityRecoverySQL || len(args) != 5 || args[0] != "tenant-a" || args[2] != int32(0) || args[3] != "1" {
				t.Fatal("retained original single-slot scope lost")
			}
			if !bytes.Equal(args[1].([]byte), original) || !bytes.Equal(args[4].([]byte), proof.Audit.BindingDigest[:]) {
				t.Fatal("original command or recomputed binding changed")
			}
			return status, nil
		})
		if (err == nil) != (status == 1) || calls != 1 {
			t.Fatalf("retained status %d accepted=%v calls=%d", status, err == nil, calls)
		}
	}
	failed := errors.New("retained status unavailable")
	if err := requireSCIMConnectionDeletionRetainedAudit(t.Context(), proof, func(context.Context, string, ...any) (int16, error) {
		return 1, failed
	}); !errors.Is(err, failed) {
		t.Fatal("failed retained lookup accepted", err)
	}
}

func TestSCIMConnectionDeletionAuditRejectsSubstitutedOriginalLineage(t *testing.T) {
	proof := scimConnectionDeletionAuditEvidence(t)
	for name, mutate := range map[string]func(*kernel.SCIMConnectionDeletionOriginalAuditEvidence){
		"tenant":     func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Binding.TenantID = "tenant-b" },
		"connection": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Binding.RecordID = "connection-b" },
		"actor": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) {
			p.Binding.ActorID, p.Binding.UserID = "other-admin", "other-admin"
		},
		"policy":      func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Binding.PolicyVersion++ },
		"correlation": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Binding.CorrelationID = "other-command" },
		"command": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) {
			p.Binding.CommandID = "AwMDAwMDAwMDAwMDAwMDAw"
		},
		"operation": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) {
			p.Operation.OperationID = "identity.scim.connection-update"
		},
		"action": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) {
			p.Audit.EventType = "identity.scim.update_connection"
		},
		"slot":      func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Audit.EventIndex = 1 },
		"retention": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Audit.RetentionPolicyVersion++ },
		"digest":    func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Audit.BindingDigest[0] ^= 1 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := proof
			mutate(&changed)
			err := requireSCIMConnectionDeletionRetainedAudit(t.Context(), changed, func(context.Context, string, ...any) (int16, error) {
				t.Fatal("substituted original evidence reached retained storage")
				return 1, nil
			})
			if err == nil {
				t.Fatal("substituted original evidence accepted")
			}
		})
	}
}

func TestSCIMConnectionDeletionAuditRejectsUnborrowedWork(t *testing.T) {
	c, err := NewIdentityContributor(Config{})
	if err != nil {
		t.Fatal(err)
	}
	scope := kernel.SCIMConnectionDeletionOriginalAuditScope{}
	ack, err := c.SealSCIMConnectionDeletionAcknowledgement(t.Context(), kernel.Work{}, nil, identity.Command{}, scope, identity.LifecycleAcknowledgementEvidenceKey{})
	if err == nil || ack != (identity.LifecycleAcknowledgementV1{}) {
		t.Fatal("unborrowed Work returned acknowledgement", err)
	}
	if err := c.RequireSCIMConnectionDeletionRetainedAudit(t.Context(), kernel.Work{}, nil, identity.Command{}, scope); err == nil {
		t.Fatal("unborrowed Work returned retained proof")
	}
}

// The organization deletion service actor's admission is retained original
// audit like the administrator's: its record operation, a service actor with
// no user, its operation as audit event and a service audit actor. Mixing the
// two lineages is refused.
func TestSCIMConnectionDeletionAuditAcceptsTheServiceActorAdmission(t *testing.T) {
	service := scimOrganizationDeletionAdmission()
	if service == (identity.FeatureOperation{}) {
		t.Fatal("no organization deletion admission operation")
	}
	proof := scimConnectionDeletionAuditEvidence(t)
	proof.Operation = service
	proof.Binding.OperationID, proof.Binding.SchemaID, proof.Binding.SchemaVersion = service.OperationID, service.SchemaID, service.SchemaVersion
	proof.Binding.UserID, proof.Binding.ActorID, proof.Binding.ActorKind = "", "organization-deletion-reconciler", authorization.SubjectServiceAccount
	proof.Audit.EventType = service.OperationID
	digest, err := scimConnectionDeletionOriginalAuditDigest(proof)
	if err != nil || digest == ([32]byte{}) {
		t.Fatal("the service actor's admission was refused as original audit", err)
	}
	proof.Audit.BindingDigest = digest
	if err := requireSCIMConnectionDeletionRetainedAudit(t.Context(), proof, func(context.Context, string, ...any) (int16, error) { return 1, nil }); err != nil {
		t.Fatal("the retained service admission was refused", err)
	}
	human := scimConnectionDeletionAuditEvidence(t)
	if humanDigest, err := scimConnectionDeletionOriginalAuditDigest(human); err != nil || humanDigest == digest {
		t.Fatal("the administrator's admission changed or matched the service digest", err)
	}
	for name, mutate := range map[string]func(*kernel.SCIMConnectionDeletionOriginalAuditEvidence){
		"user actor": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) {
			p.Binding.UserID, p.Binding.ActorID, p.Binding.ActorKind = "admin", "admin", authorization.SubjectUser
		},
		"user beside": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Binding.UserID = "admin" },
		"human audit": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) {
			p.Audit.EventType = "identity.scim.delete_connection"
		},
		"service on human": func(p *kernel.SCIMConnectionDeletionOriginalAuditEvidence) { p.Audit.EventType = service.OperationID },
	} {
		changed := proof
		if name == "service on human" {
			changed = scimConnectionDeletionAuditEvidence(t)
			changed.Binding.UserID, changed.Binding.ActorID, changed.Binding.ActorKind = "", "organization-deletion-reconciler", authorization.SubjectServiceAccount
		}
		mutate(&changed)
		if _, err := scimConnectionDeletionOriginalAuditDigest(changed); err == nil {
			t.Fatal("a mixed original admission lineage was accepted", name)
		}
	}
}
