package postgres

import (
	"context"

	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
)

// RetentionPolicyUpdateAuthority rechecks the composing native workflow's
// original authentication, policy and current-factor admission for this exact
// policy update. The coordinator invokes it synchronously before the policy
// insert and again after all required effects, immediately before commit.
// It receives the exact registered contributor and unchanged opaque command.
//
// The borrowed Work is valid only during the callback. The authority may make
// bounded primary reads through existing native owners, never mutate, renew
// admission, retain Work, perform network I/O or open another transaction.
// Errors deny the command and roll back all provisional effects. Calls on
// independent Work may overlap; the function and captured configuration must
// support concurrent calls without changing the configured authority.
type RetentionPolicyUpdateAuthority func(context.Context, kernel.Work, *RetentionPolicyUpdateContributor, identity.Command) error

// NewGuardedRetentionPolicyUpdateContributor snapshots the same native policy
// contributor as NewRetentionPolicyUpdateContributor, requiring an immutable
// nonnil authority. Construction and command preparation never call it. Only
// this exact policy feature invokes the authority; ordinary audit persistence,
// query and recovery retain their existing behavior without calling it.
//
// Register the returned instance as both the audit and feature owner. An outer
// wrapper cannot replace its exact Work identity. A guard supplies current
// authentication and authorization, not a second transaction or command owner.
func NewGuardedRetentionPolicyUpdateContributor(config RetentionPolicyUpdateConfig, guard RetentionPolicyUpdateAuthority) (*RetentionPolicyUpdateContributor, error) {
	if guard == nil {
		return nil, invalidPolicyUpdate()
	}
	contributor, err := NewRetentionPolicyUpdateContributor(config)
	if err != nil {
		return nil, err
	}
	contributor.authority = guard
	return contributor, nil
}

// CheckFeatureCommit repeats exact policy invocation validation and, when
// configured, the original authority check after audits and lifecycle effects.
// It cannot renew admission or introduce effects; any error prevents commit.
func (c *RetentionPolicyUpdateContributor) CheckFeatureCommit(ctx context.Context, w kernel.Work, command identity.Command) error {
	if c == nil || ctx == nil {
		return invalidPolicyUpdate()
	}
	if err := w.RequireFeatureExecutionCommand(ctx, c.registered(), command); err != nil {
		return err
	}
	if _, _, _, err := c.policyUpdateInvocation(w, command); err != nil {
		return err
	}
	if c.authority != nil {
		return c.authority(ctx, w, c, command)
	}
	return nil
}

func (c *RetentionPolicyUpdateContributor) policyUpdateInvocation(w kernel.Work, command identity.Command) (identity.CommandBinding, kernel.FeatureRegistration, RetentionPolicyUpdate, error) {
	binding, registration, lifecycle, err := w.FeatureScope(c.registered())
	if err != nil {
		return identity.CommandBinding{}, kernel.FeatureRegistration{}, RetentionPolicyUpdate{}, err
	}
	spec, input, err := c.decode(command)
	if err != nil || spec.Binding != binding || registration != kernel.AuditRetentionPolicyUpdateRegistration() || lifecycle.EventType != policyUpdateLifecycle || lifecycle.EventIndex != 0 || lifecycle.BeforeVersion != input.ExpectedVersion || lifecycle.AfterVersion != input.ExpectedVersion+1 {
		return identity.CommandBinding{}, kernel.FeatureRegistration{}, RetentionPolicyUpdate{}, invalidPolicyUpdate()
	}
	return binding, registration, input, nil
}

var _ kernel.FeatureCommitContributor = (*RetentionPolicyUpdateContributor)(nil)
