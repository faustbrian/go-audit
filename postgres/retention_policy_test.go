package postgres

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
)

func TestRetentionPolicyValidation(t *testing.T) {
	t.Parallel()
	if store, err := NewRetentionPolicyStore(nil); store != nil || !errors.Is(err, ErrPoolRequired) {
		t.Fatalf("nil pool = %#v, %v", store, err)
	}
	var absent *RetentionPolicyStore
	if _, err := absent.Load(context.Background()); !errors.Is(err, audit.ErrInvalidArgument) {
		t.Fatalf("nil policy load = %v", err)
	}
	minimum := RetentionPolicyDefaults{Standard: 90 * 24 * time.Hour, Protected: 365 * 24 * time.Hour}
	maximum := RetentionPolicyDefaults{Standard: 7 * 365 * 24 * time.Hour, Protected: 7 * 365 * 24 * time.Hour}
	for name, defaults := range map[string]RetentionPolicyDefaults{
		"unset":                   {},
		"negative standard":       {Standard: -time.Nanosecond, Protected: minimum.Protected},
		"standard below minimum":  {Standard: minimum.Standard - time.Nanosecond, Protected: minimum.Protected},
		"protected below minimum": {Standard: minimum.Standard, Protected: minimum.Protected - time.Nanosecond},
		"standard above maximum":  {Standard: maximum.Standard + time.Nanosecond, Protected: minimum.Protected},
		"protected above maximum": {Standard: minimum.Standard, Protected: maximum.Protected + time.Nanosecond},
	} {
		t.Run(name, func(t *testing.T) {
			store := &RetentionPolicyStore{pool: &fakeDatabase{}}
			if policy, err := store.Initialize(context.Background(), defaults); !errors.Is(err, audit.ErrInvalidArgument) || audit.AppendOutcomeOf(err) != audit.AppendRejected || policy != (RetentionPolicy{}) {
				t.Fatalf("invalid defaults = %#v, %v", policy, err)
			}
		})
	}
	for name, defaults := range map[string]RetentionPolicyDefaults{"minimum": minimum, "maximum": maximum, "nanosecond precision": {Standard: minimum.Standard + time.Nanosecond, Protected: minimum.Protected + time.Nanosecond}} {
		t.Run(name, func(t *testing.T) {
			failure := errors.New("fixture cannot begin")
			store := &RetentionPolicyStore{pool: &fakeDatabase{beginErr: failure}}
			if _, err := store.Initialize(context.Background(), defaults); !errors.Is(err, failure) || audit.AppendOutcomeOf(err) != audit.AppendRejected {
				t.Fatalf("valid duration rejected before database boundary = %v", err)
			}
		})
	}
}
