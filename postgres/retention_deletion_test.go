package postgres

import (
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

func TestRetentionDeletionDigestBindsEveryField(t *testing.T) {
	tenant, err := audit.Tenant("tenant-a")
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	request, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenant, Before: at, Limit: 10})
	if err != nil {
		t.Fatal(err)
	}
	base := RetentionDeletionPlan{Planner: "operator-a", Request: request, PolicyVersion: 3, HoldCheckpoint: 7, PlannedAt: at}
	want := base.digest()
	other, err := audit.NewRetentionRequest(audit.RetentionRequestInput{Tenant: tenant, Before: at, Limit: 11})
	if err != nil {
		t.Fatal(err)
	}
	for name, change := range map[string]func(*RetentionDeletionPlan){
		"planner":    func(p *RetentionDeletionPlan) { p.Planner = "operator-b" },
		"request":    func(p *RetentionDeletionPlan) { p.Request = other },
		"policy":     func(p *RetentionDeletionPlan) { p.PolicyVersion++ },
		"checkpoint": func(p *RetentionDeletionPlan) { p.HoldCheckpoint++ },
		"planned at": func(p *RetentionDeletionPlan) { p.PlannedAt = p.PlannedAt.Add(time.Microsecond) },
	} {
		p := base
		change(&p)
		if p.digest() == want {
			t.Errorf("changing the %s kept the digest", name)
		}
	}
	base.Digest = want
	if base.valid() {
		t.Fatal("a plan with no candidates is valid")
	}
}

func TestRetentionDeletionPrincipals(t *testing.T) {
	for id, want := range map[string]bool{"operator-a": true, "": false, "with space": false, string(make([]byte, 129)): false, "ü": false} {
		if retentionDeletionPrincipal(id) != want {
			t.Errorf("principal %q = %v", id, !want)
		}
	}
}
