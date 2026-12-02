package postgres

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

func providerDeletionAuditProof() (SSOProviderDeletionAcknowledgementScope, SSOProviderDeletionAcknowledgementEvidence) {
	return SSOProviderDeletionAcknowledgementScope{OrganizationID: "organization-a", ProviderID: "provider-a", CascadeID: "AQEBAQEBAQEBAQEBAQEBAQ", Generation: 1},
		SSOProviderDeletionAcknowledgementEvidence{EventID: strings.Repeat("ab", 32), EventSchemaMajor: 1, ContractVersion: 1,
			OriginalBinding: identity.CommandBinding{CommandID: "AgICAgICAgICAgICAgICAg", TenantID: "tenant-a", UserID: "admin-a", ActorID: "admin-a", ActorKind: authorization.SubjectUser,
				OperationID: "identity.sso.provider.delete", PolicyID: "provider-policy", PolicyVersion: 3, SchemaID: "sso-provider-delete-v1", SchemaVersion: 1, CorrelationID: "original-correlation", RecordID: "provider-a"}}
}

func TestSSOProviderDeletionAuditDigestPreservesOriginalLineage(t *testing.T) {
	scope, proof := providerDeletionAuditProof()
	digest, err := proof.bindingDigest(scope, "tenant-a")
	if err != nil || digest == ([32]byte{}) {
		t.Fatal("original scope rejected", err)
	}
	for _, mutate := range []func(*SSOProviderDeletionAcknowledgementEvidence){
		func(p *SSOProviderDeletionAcknowledgementEvidence) { p.OriginalBinding.TenantID = "tenant-b" },
		func(p *SSOProviderDeletionAcknowledgementEvidence) { p.OriginalBinding.RecordID = "provider-b" },
		func(p *SSOProviderDeletionAcknowledgementEvidence) {
			p.OriginalBinding.OperationID = "identity.sso.provider.disable"
		},
		func(p *SSOProviderDeletionAcknowledgementEvidence) { p.OriginalBinding.SchemaID = "other" },
	} {
		changed := proof
		mutate(&changed)
		if _, err := changed.bindingDigest(scope, "tenant-a"); err == nil {
			t.Fatal("substituted original binding accepted")
		}
	}
	for _, mutate := range []func(*SSOProviderDeletionAcknowledgementEvidence){
		func(p *SSOProviderDeletionAcknowledgementEvidence) {
			p.OriginalBinding.ActorID = "other"
			p.OriginalBinding.UserID = "other"
		},
		func(p *SSOProviderDeletionAcknowledgementEvidence) { p.OriginalBinding.CorrelationID = "other" },
		func(p *SSOProviderDeletionAcknowledgementEvidence) { p.OriginalBinding.PolicyVersion++ },
	} {
		changed := proof
		mutate(&changed)
		got, err := changed.bindingDigest(scope, "tenant-a")
		if err != nil || got == digest {
			t.Fatal("original actor/correlation/policy was not bound", err)
		}
	}
}

func TestSSOProviderDeletionAuditReceiptRequiresRetainedExactSigner(t *testing.T) {
	scope, proof := providerDeletionAuditProof()
	key, _ := identity.NewLifecycleAcknowledgementEvidenceKey(2, [32]byte{2})
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: scope.CascadeID, Generation: 1, ConsumerID: "audit", ContractVersion: 1,
		EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: proof.EventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: 12}, key)
	if err != nil {
		t.Fatal(err)
	}
	wire, wireErr := ack.MarshalBinary()
	if wireErr != nil {
		t.Fatal(wireErr)
	}
	stored := storedSSOProviderDeletionAcknowledgement{command: make([]byte, 16), original: []byte(strings.Repeat("x", 16)), digest: make([]byte, 32), wire: wire, version: 2, occurred: time.UnixMicro(12)}
	stored.command[0] = 1
	stored.digest[0] = 1
	if _, err := stored.verify(scope, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{2: key}); err != nil {
		t.Fatal("retained signer rejected", err)
	}
	duplicate := stored
	duplicate.original = duplicate.command
	if _, err := duplicate.verify(scope, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{2: key}); err == nil {
		t.Fatal("checkpoint command cannot also be its original deletion command")
	}
	newKey, _ := identity.NewLifecycleAcknowledgementEvidenceKey(3, [32]byte{3})
	if _, err := stored.verify(scope, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{3: newKey}); err == nil {
		t.Fatal("unretained signer accepted")
	}
	changed := scope
	changed.Generation++
	if _, err := stored.verify(changed, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{2: key}); err == nil {
		t.Fatal("other generation accepted")
	}
	stored.wire = append([]byte(nil), wire...)
	stored.wire[len(wire)-1] ^= 1
	if _, err := stored.verify(scope, map[uint32]identity.LifecycleAcknowledgementEvidenceKey{2: key}); err == nil {
		t.Fatal("forged receipt accepted")
	}
}

func TestSSOProviderDeletionAuditReceiptRejectsUnborrowedWork(t *testing.T) {
	c, err := NewIdentityContributor(Config{})
	if err != nil {
		t.Fatal(err)
	}
	scope, proof := providerDeletionAuditProof()
	if _, err := c.ApplySSOProviderDeletionAcknowledgement(context.Background(), kernel.Work{}, nil, identity.Command{}, scope, proof, 1, identity.LifecycleAcknowledgementEvidenceKey{}); err == nil {
		t.Fatal("unborrowed Work accepted")
	}
}

func TestSSOProviderDeletionAuditRequiresExactRetainedPositive(t *testing.T) {
	scope, proof := providerDeletionAuditProof()
	proof.BindingDigest, _ = proof.bindingDigest(scope, "tenant-a")
	for _, status := range []int16{0, 1, 2, 3, -1} {
		calls := 0
		err := proof.requireRetainedAudit(context.Background(), scope, "tenant-a", func(_ context.Context, sql string, args ...any) (int16, error) {
			calls++
			if sql != identityRecoverySQL || args[0] != "tenant-a" || args[2] != int32(0) || args[3] != "1" {
				t.Fatal("original single-slot scope lost")
			}
			return status, nil
		})
		if (err == nil) != (status == 1) || calls != 1 {
			t.Fatalf("status %d accepted=%v calls=%d", status, err == nil, calls)
		}
	}
	proof.BindingDigest[0] ^= 1
	err := proof.requireRetainedAudit(context.Background(), scope, "tenant-a", func(context.Context, string, ...any) (int16, error) {
		t.Fatal("substituted digest queried storage")
		return 1, nil
	})
	if err == nil {
		t.Fatal("substituted digest accepted")
	}
}

func TestSSOProviderDeletionAuditRetainedObservation(t *testing.T) {
	scope, proof := providerDeletionAuditProof()
	key, _ := identity.NewLifecycleAcknowledgementEvidenceKey(2, [32]byte{2})
	ack, err := identity.SealLifecycleAcknowledgementV1(identity.LifecycleAcknowledgementSpecV1{CascadeID: scope.CascadeID, Generation: scope.Generation, ConsumerID: "audit", ContractVersion: 1, EventProfile: identity.LifecycleEventKernelLifecycleSHA256V1, EventID: proof.EventID, EventSchemaMajor: 1, CheckpointVersion: 1, MutationVersion: 1, Status: identity.LifecycleAcknowledgementApplied, OccurredAtMicroseconds: 12}, key)
	if err != nil {
		t.Fatal(err)
	}
	wire, wireErr := ack.MarshalBinary()
	if wireErr != nil {
		t.Fatal(wireErr)
	}
	db := &fakeDatabase{row: fakeRow{scan: func(out ...any) error {
		*(out[0].(*[]byte)) = []byte(strings.Repeat("a", 16))
		*(out[1].(*[]byte)) = []byte(strings.Repeat("b", 16))
		*(out[2].(*[]byte)) = []byte(strings.Repeat("c", 32))
		*(out[3].(*[]byte)) = wire
		*(out[4].(*time.Time)) = time.UnixMicro(12)
		*(out[5].(*int64)) = 2
		return nil
	}}}
	s := &Store{pool: db}
	keys := map[uint32]identity.LifecycleAcknowledgementEvidenceKey{2: key}
	if got, err := s.ObserveSSOProviderDeletionAcknowledgement(context.Background(), "tenant-a", scope, keys); err != nil || !got.Acknowledgement.Valid() {
		t.Fatal("retained read-back", err)
	}
	if _, err := s.ObserveSSOProviderDeletionAcknowledgement(context.Background(), "tenant-a", scope, nil); err == nil {
		t.Fatal("missing key accepted")
	}
	db.row = fakeRow{scan: func(...any) error { return pgx.ErrNoRows }}
	if _, err := s.ObserveSSOProviderDeletionAcknowledgement(context.Background(), "tenant-a", scope, keys); !errors.Is(err, ErrSSOProviderDeletionAcknowledgementAbsent) {
		t.Fatal("missing receipt was not absent", err)
	}
	db.row = fakeRow{scan: func(...any) error { return errors.New("private database payload") }}
	if _, err := s.ObserveSSOProviderDeletionAcknowledgement(context.Background(), "tenant-a", scope, keys); err == nil || strings.Contains(err.Error(), "private database payload") {
		t.Fatal("database diagnostic leaked", err)
	}
}
