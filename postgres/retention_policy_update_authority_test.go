package postgres

import (
	"context"
	"testing"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

func TestGuardedRetentionPolicyUpdateConstruction(t *testing.T) {
	config := RetentionPolicyUpdateConfig{Audit: Config{}, Reasons: []string{"retention_alignment"}}
	if phase, err := NewGuardedRetentionPolicyUpdateContributor(config, nil); err == nil || phase != nil {
		t.Fatal("nil authority produced a guarded contributor")
	}
	called := 0
	guard := func(context.Context, kernel.Work, *RetentionPolicyUpdateContributor, identity.Command) error {
		called++
		return nil
	}
	phase, err := NewGuardedRetentionPolicyUpdateContributor(config, guard)
	if err != nil {
		t.Fatal(err)
	}
	config.Reasons[0] = "changed_after_construction"
	contributors := []kernel.ContributorDescriptor{{Owner: "identity/postgres", ContractID: "identity.domain", Version: 1}, phase.Descriptor(), {Owner: "outbox/postgres", ContractID: "identity.lifecycle", Version: 1}}
	command, plan, err := phase.PrepareUpdate(t.Context(), policyUpdateBinding(t), policyUpdateInput(), 1, contributors)
	if err != nil {
		t.Fatal("guarded construction did not snapshot reasons", err)
	}
	if err := phase.ValidateFeatureCommand(command, plan); err != nil {
		t.Fatal(err)
	}
	for _, ctx := range []context.Context{nil, t.Context()} {
		if _, err := phase.ApplyFeature(ctx, kernel.Work{}, command); err == nil {
			t.Fatal("invalid Work reached guarded mutation")
		}
		if err := phase.CheckFeatureCommit(ctx, kernel.Work{}, command); err == nil {
			t.Fatal("invalid Work reached guarded final check")
		}
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := phase.ApplyFeature(cancelled, kernel.Work{}, command); err == nil {
		t.Fatal("cancelled invocation reached guarded mutation")
	}
	if err := phase.CheckFeatureCommit(cancelled, kernel.Work{}, command); err == nil {
		t.Fatal("cancelled invocation reached guarded final check")
	}
	if called != 0 {
		t.Fatalf("authority ran outside an exact live invocation: %d calls", called)
	}
}
