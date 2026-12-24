package postgres

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func legalHoldBinding(t *testing.T, registration kernel.FeatureRegistration, hold string) identity.CommandBinding {
	t.Helper()
	id, err := identity.NewCommandID()
	if err != nil {
		t.Fatal(err)
	}
	return identity.CommandBinding{CommandID: id, TenantID: "tenant-a", UserID: "privacy-admin", ActorID: "privacy-admin", ActorKind: authorization.SubjectUser, OperationID: registration.Operation.OperationID, PolicyID: "privacy-policy", PolicyVersion: 9, SchemaID: registration.Operation.SchemaID, SchemaVersion: registration.Operation.SchemaVersion, CorrelationID: string(id), RecordID: hold}
}

// allowLegalHold is the test guard; production guards recheck authority.
func allowLegalHold(context.Context, kernel.Work, *LegalHoldContributor, identity.Command) error {
	return nil
}

func legalHoldTestContributor(t *testing.T) *LegalHoldContributor {
	t.Helper()
	policy, err := NewRetentionPolicyUpdateContributor(RetentionPolicyUpdateConfig{Audit: Config{}, Reasons: []string{"retention_alignment"}})
	if err != nil {
		t.Fatal(err)
	}
	holds, err := NewLegalHoldContributor(LegalHoldConfig{Policy: policy, Authorities: []string{"court_order", "regulator.request"}, Reasons: []string{"litigation"}}, allowLegalHold)
	if err != nil {
		t.Fatal(err)
	}
	return holds
}

func legalHoldTestContributors(c *LegalHoldContributor) []kernel.ContributorDescriptor {
	return []kernel.ContributorDescriptor{{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}, c.Descriptor(), {Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}}
}

func legalHoldWindowChange() LegalHoldChange {
	from := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	return LegalHoldChange{Scope: LegalHoldScope{RecordedFrom: from, RecordedBefore: from.Add(30 * 24 * time.Hour), Actions: []string{"identity.user.update", "identity.user.create"}}, Authority: "court_order", Reason: "litigation"}
}

func TestLegalHoldPreparationRoundTripsCanonicalCommands(t *testing.T) {
	c := legalHoldTestContributor(t)
	records := LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{"record-b", "record-a"}}, Authority: "regulator.request", Reason: "litigation", ExpiresAt: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)}
	for _, test := range []struct {
		name    string
		prepare func() (identity.Command, kernel.CommandPlan, error)
		before  uint64
		action  string
	}{
		{"create records", func() (identity.Command, kernel.CommandPlan, error) {
			return c.PrepareCreate(t.Context(), legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-1"), records, 1, legalHoldTestContributors(c))
		}, 0, "identity.audit_retention.create_legal_hold"},
		{"update window", func() (identity.Command, kernel.CommandPlan, error) {
			change := legalHoldWindowChange()
			change.ExpectedVersion = 3
			return c.PrepareUpdate(t.Context(), legalHoldBinding(t, kernel.AuditRetentionLegalHoldUpdateRegistration(), "hold-1"), change, 1, legalHoldTestContributors(c))
		}, 3, "identity.audit_retention.update_legal_hold"},
		{"release", func() (identity.Command, kernel.CommandPlan, error) {
			return c.PrepareRelease(t.Context(), legalHoldBinding(t, kernel.AuditRetentionLegalHoldReleaseRegistration(), "hold-1"), LegalHoldRelease{ExpectedVersion: 4, Authority: "court_order", Reason: "litigation"}, 1, legalHoldTestContributors(c))
		}, 4, "identity.audit_retention.release_legal_hold"},
	} {
		t.Run(test.name, func(t *testing.T) {
			command, plan, err := test.prepare()
			if err != nil {
				t.Fatal(err)
			}
			if plan.Lifecycle.BeforeVersion != test.before || plan.Lifecycle.AfterVersion != test.before+1 || plan.Audits[0].EventType != test.action || plan.Audits[0].RetentionClass != "protected" {
				t.Fatalf("plan = %#v", plan)
			}
			if err := c.ValidateFeatureCommand(command, plan); err != nil {
				t.Fatal(err)
			}
			spec, _ := command.Feature()
			op, _ := legalHoldOperationFor(spec.Operation.OperationID)
			in, err := c.decodeLegalHold(op, command)
			if err != nil {
				t.Fatal(err)
			}
			if test.name == "create records" && !slices.Equal(in.change.Scope.RecordIDs, []string{"record-a", "record-b"}) {
				t.Fatalf("record IDs were not canonicalized: %v", in.change.Scope.RecordIDs)
			}
			if test.name == "update window" && !slices.Equal(in.change.Scope.Actions, []string{"identity.user.create", "identity.user.update"}) {
				t.Fatalf("actions were not canonicalized: %v", in.change.Scope.Actions)
			}
		})
	}
}

func TestLegalHoldPreparationRejectsInvalidInput(t *testing.T) {
	c := legalHoldTestContributor(t)
	create := kernel.AuditRetentionLegalHoldCreateRegistration()
	valid := LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{"record-a"}}, Authority: "court_order", Reason: "litigation"}
	for _, test := range []struct {
		name   string
		mutate func(*LegalHoldChange, *identity.CommandBinding)
	}{
		{"expected version on create", func(c *LegalHoldChange, _ *identity.CommandBinding) { c.ExpectedVersion = 1 }},
		{"no scope", func(c *LegalHoldChange, _ *identity.CommandBinding) { c.Scope = LegalHoldScope{} }},
		{"both scopes", func(c *LegalHoldChange, _ *identity.CommandBinding) {
			c.Scope.RecordedFrom = time.Now().UTC().Truncate(time.Second)
		}},
		{"actions without window", func(c *LegalHoldChange, _ *identity.CommandBinding) { c.Scope.Actions = []string{"x"} }},
		{"duplicate record", func(c *LegalHoldChange, _ *identity.CommandBinding) { c.Scope.RecordIDs = []string{"a", "a"} }},
		{"control character", func(c *LegalHoldChange, _ *identity.CommandBinding) { c.Scope.RecordIDs = []string{"a\nb"} }},
		{"too many records", func(c *LegalHoldChange, _ *identity.CommandBinding) {
			c.Scope.RecordIDs = nil
			for i := range 101 {
				c.Scope.RecordIDs = append(c.Scope.RecordIDs, "record-"+string(rune('a'+i%26))+string(rune('a'+i/26)))
			}
		}},
		{"empty window", func(c *LegalHoldChange, _ *identity.CommandBinding) {
			at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
			c.Scope = LegalHoldScope{RecordedFrom: at, RecordedBefore: at}
		}},
		{"nanosecond expiry", func(c *LegalHoldChange, _ *identity.CommandBinding) {
			c.ExpiresAt = time.Date(2030, 1, 1, 0, 0, 0, 1, time.UTC)
		}},
		{"unregistered authority", func(c *LegalHoldChange, _ *identity.CommandBinding) { c.Authority = "other" }},
		{"unregistered reason", func(c *LegalHoldChange, _ *identity.CommandBinding) { c.Reason = "other" }},
		{"invalid hold ID", func(_ *LegalHoldChange, b *identity.CommandBinding) { b.RecordID = "-hold" }},
		{"service actor", func(_ *LegalHoldChange, b *identity.CommandBinding) {
			b.ActorKind = authorization.SubjectServiceAccount
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			change, binding := valid, legalHoldBinding(t, create, "hold-1")
			change.Scope.RecordIDs = slices.Clone(valid.Scope.RecordIDs)
			test.mutate(&change, &binding)
			_, _, err := c.PrepareCreate(t.Context(), binding, change, 1, legalHoldTestContributors(c))
			if !errors.As(err, new(identity.InvalidInputError)) {
				t.Fatalf("invalid hold creation error = %v", err)
			}
		})
	}
	if _, _, err := c.PrepareUpdate(t.Context(), legalHoldBinding(t, kernel.AuditRetentionLegalHoldUpdateRegistration(), "hold-1"), valid, 1, legalHoldTestContributors(c)); err == nil {
		t.Fatal("update without an expected version was prepared")
	}
	if _, _, err := c.PrepareRelease(t.Context(), legalHoldBinding(t, kernel.AuditRetentionLegalHoldReleaseRegistration(), "hold-1"), LegalHoldRelease{Authority: "court_order", Reason: "litigation"}, 1, legalHoldTestContributors(c)); err == nil {
		t.Fatal("release without an expected version was prepared")
	}
	if _, _, err := c.PrepareCreate(t.Context(), legalHoldBinding(t, kernel.AuditRetentionLegalHoldUpdateRegistration(), "hold-1"), valid, 1, legalHoldTestContributors(c)); err == nil {
		t.Fatal("create accepted an update binding")
	}
}

func TestLegalHoldDecodeRejectsAlteredFields(t *testing.T) {
	change := legalHoldWindowChange()
	scope, _ := canonicalLegalHoldScope(change.Scope)
	change.Scope = scope
	fields := legalHoldFields(legalHoldInput{change: change})
	if _, ok := decodeLegalHoldFields(fields, false); !ok {
		t.Fatal("canonical fields did not decode")
	}
	if _, ok := decodeLegalHoldFields(fields, true); ok {
		t.Fatal("release decoded scope fields")
	}
	for _, test := range []struct {
		name   string
		mutate func([]identity.FeatureField) []identity.FeatureField
	}{
		{"unsorted actions", func(f []identity.FeatureField) []identity.FeatureField {
			for i := range f {
				if f[i].Name == "hold.actions" {
					f[i].Value.Text = `["identity.user.update","identity.user.create"]`
				}
			}
			return f
		}},
		{"spaced list", func(f []identity.FeatureField) []identity.FeatureField {
			for i := range f {
				if f[i].Name == "hold.actions" {
					f[i].Value.Text = `[ "identity.user.create","identity.user.update"]`
				}
			}
			return f
		}},
		{"unknown field", func(f []identity.FeatureField) []identity.FeatureField {
			return append(f, identity.FeatureField{Name: "hold.extra", Value: identity.FeatureValue{Kind: identity.FeatureBool}})
		}},
		{"missing authority", func(f []identity.FeatureField) []identity.FeatureField {
			return slices.DeleteFunc(f, func(x identity.FeatureField) bool { return x.Name == "hold.authority" })
		}},
		{"mistyped version", func(f []identity.FeatureField) []identity.FeatureField {
			f[0].Value = identity.FeatureValue{Kind: identity.FeatureInt64, Int64: 1}
			return f
		}},
	} {
		t.Run(test.name, func(t *testing.T) {
			if _, ok := decodeLegalHoldFields(test.mutate(slices.Clone(fields)), false); ok {
				t.Fatal("altered hold fields decoded")
			}
		})
	}
}

func TestLegalHoldConfigurationRejectsInvalidCodes(t *testing.T) {
	policy, err := NewRetentionPolicyUpdateContributor(RetentionPolicyUpdateConfig{Audit: Config{}, Reasons: []string{"retention_alignment"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, config := range []LegalHoldConfig{
		{Authorities: []string{"court_order"}, Reasons: []string{"litigation"}},
		{Policy: policy, Reasons: []string{"litigation"}},
		{Policy: policy, Authorities: []string{"court_order"}},
		{Policy: policy, Authorities: []string{"Court"}, Reasons: []string{"litigation"}},
		{Policy: policy, Authorities: []string{"court_order", "court_order"}, Reasons: []string{"litigation"}},
	} {
		if _, err := NewLegalHoldContributor(config, allowLegalHold); err == nil {
			t.Fatalf("invalid configuration %#v was accepted", config)
		}
	}
	if _, err := NewLegalHoldContributor(LegalHoldConfig{Policy: policy, Authorities: []string{"court_order"}, Reasons: []string{"litigation"}}, nil); err == nil {
		t.Fatal("nil guard was accepted")
	}
	c, err := NewLegalHoldContributor(LegalHoldConfig{Policy: policy, Authorities: []string{"court_order"}, Reasons: []string{"litigation"}}, allowLegalHold)
	if err != nil {
		t.Fatal(err)
	}
	if policy.owner != nil || c.RetentionPolicyUpdateContributor == policy || c.RetentionPolicyUpdateContributor.registered() != c {
		t.Fatal("the hold owner changed the caller's policy contributor or lost its registered identity")
	}
	if len(c.FeatureOperations()) != 4 {
		t.Fatal("hold owner does not declare the policy update and three hold operations")
	}
}

func TestLegalHoldPrivilegeSQLRequiresDistinctDeploymentRoles(t *testing.T) {
	roles := RoleNames{Writer: "app_writer", Reader: "app_reader", Retention: "app_retention"}
	sql, err := LegalHoldPrivilegeSQL(roles, "app_holds")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{`TO "app_retention"`, `ON audit.legal_hold_revisions TO "app_holds"`} {
		if !strings.Contains(sql, want) {
			t.Fatalf("privilege SQL lacks %s:\n%s", want, sql)
		}
	}
	for _, updater := range []string{"", "app_writer", "audit_retention"} {
		if _, err := LegalHoldPrivilegeSQL(roles, updater); err == nil {
			t.Fatalf("updater %q was accepted", updater)
		}
	}
}
