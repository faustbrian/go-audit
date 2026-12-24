package postgres

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	identity "github.com/faustbrian/go-identity"
)

var (
	// ErrLegalHoldsUnavailable classifies a retention plan or apply that could
	// not evaluate legal holds because migration 13 or LegalHoldPrivilegeSQL
	// has not been applied for the calling role. It never means "not held".
	ErrLegalHoldsUnavailable = errors.New("audit/postgres: legal holds are not installed or not granted")
	// ErrRetentionIsolation classifies pruning refused outside READ COMMITTED,
	// where a snapshot could predate a committed legal hold.
	ErrRetentionIsolation = errors.New("audit/postgres: retention pruning requires READ COMMITTED")
)

const (
	legalHoldSubject          = "audit_retention_legal_hold"
	legalHoldMaximumRecordIDs = 100
	legalHoldMaximumActions   = 32
	legalHoldMaximumItemBytes = 1024
)

// LegalHoldScope names the audit records one legal hold protects inside the
// command tenant. Set exactly one form: RecordIDs lists 1..100 distinct record
// identifiers, or RecordedFrom and RecordedBefore bound a half-open
// recording-time window with an optional filter of 1..32 distinct actions.
// Window instants are microsecond-exact UTC. Lists are canonicalized by sorting.
type LegalHoldScope struct {
	// RecordIDs lists the exact protected records.
	RecordIDs []string
	// RecordedFrom is the inclusive start of the protected recording window.
	RecordedFrom time.Time
	// RecordedBefore is the exclusive end of the protected recording window.
	RecordedBefore time.Time
	// Actions optionally narrows a window to these audit actions.
	Actions []string
}

// LegalHoldChange creates a hold when ExpectedVersion is zero, or replaces the
// scope, authority, reason and expiry of the active hold at ExpectedVersion.
// Authority and Reason must each be one of the composition's registered safe
// codes. A zero ExpiresAt never expires; otherwise it is a microsecond-exact
// instant that must still be in the future when the change is applied. An
// expired hold stops protecting records only when a plan or prune evaluates it.
type LegalHoldChange struct {
	// ExpectedVersion is zero to create, or the active version to replace.
	ExpectedVersion uint64
	// Scope names the protected records.
	Scope LegalHoldScope
	// Authority is the registered legal authority code.
	Authority string
	// Reason is the registered safe reason code.
	Reason string
	// ExpiresAt optionally ends protection.
	ExpiresAt time.Time
}

// LegalHoldRelease terminally releases the active hold at ExpectedVersion.
// The released revision keeps the last scope for evidence and protects
// nothing. A release of an already released or newer version conflicts; a
// composing workflow that needs repeat semantics derives one command identity
// per hold, version, administrator and session, so that session's repeat
// replays the original receipt and a refused attempt binds no other session.
type LegalHoldRelease struct {
	// ExpectedVersion is the active version to release.
	ExpectedVersion uint64
	// Authority is the registered release authority code.
	Authority string
	// Reason is the registered safe reason code.
	Reason string
}

// legalHoldInput is the closed decoded command for all three operations.
type legalHoldInput struct {
	release bool
	change  LegalHoldChange
}

func (in legalHoldInput) expectedVersion() uint64 { return in.change.ExpectedVersion }

func validLegalHoldID(id string) bool {
	if len(id) == 0 || len(id) > 128 {
		return false
	}
	for i, ch := range []byte(id) {
		alnum := ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z' || ch >= '0' && ch <= '9'
		if !alnum && (i == 0 || ch != '.' && ch != '_' && ch != ':' && ch != '-') {
			return false
		}
	}
	return true
}

func validLegalHoldItem(item string) bool {
	if len(item) == 0 || len(item) > legalHoldMaximumItemBytes || !utf8.ValidString(item) {
		return false
	}
	for _, r := range item {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// canonicalLegalHoldList returns a sorted copy, or false for empty, oversized,
// duplicate or invalid items.
func canonicalLegalHoldList(items []string, maximum int) ([]string, bool) {
	if len(items) == 0 || len(items) > maximum {
		return nil, false
	}
	out := slices.Clone(items)
	slices.Sort(out)
	for i, item := range out {
		if !validLegalHoldItem(item) || i > 0 && out[i-1] == item {
			return nil, false
		}
	}
	return out, true
}

// canonicalLegalHoldScope validates and canonicalizes one scope.
func canonicalLegalHoldScope(scope LegalHoldScope) (LegalHoldScope, bool) {
	window := !scope.RecordedFrom.IsZero() || !scope.RecordedBefore.IsZero()
	if len(scope.RecordIDs) > 0 {
		if window || len(scope.Actions) > 0 {
			return LegalHoldScope{}, false
		}
		ids, ok := canonicalLegalHoldList(scope.RecordIDs, legalHoldMaximumRecordIDs)
		return LegalHoldScope{RecordIDs: ids}, ok
	}
	from, before := scope.RecordedFrom.UTC(), scope.RecordedBefore.UTC()
	if !policyUpdateTime(from) || !policyUpdateTime(before) || !from.Before(before) {
		return LegalHoldScope{}, false
	}
	out := LegalHoldScope{RecordedFrom: from, RecordedBefore: before}
	if len(scope.Actions) > 0 {
		actions, ok := canonicalLegalHoldList(scope.Actions, legalHoldMaximumActions)
		if !ok {
			return LegalHoldScope{}, false
		}
		out.Actions = actions
	}
	return out, true
}

func legalHoldListText(items []string) string {
	// Validated items are bounded UTF-8 strings; marshaling cannot fail.
	encoded, _ := json.Marshal(items)
	return string(encoded)
}

func parseLegalHoldListText(text string, maximum int) ([]string, bool) {
	var items []string
	decoder := json.NewDecoder(strings.NewReader(text))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&items); err != nil || decoder.More() {
		return nil, false
	}
	canonical, ok := canonicalLegalHoldList(items, maximum)
	if !ok || legalHoldListText(canonical) != text {
		return nil, false
	}
	return canonical, true
}

func legalHoldFields(in legalHoldInput) []identity.FeatureField {
	c := in.change
	fields := []identity.FeatureField{
		{Name: "hold.expected-version", Value: identity.FeatureValue{Kind: identity.FeatureUint64, Uint64: c.ExpectedVersion}},
		{Name: "hold.authority", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: c.Authority}},
		{Name: "hold.reason", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: c.Reason}},
	}
	if in.release {
		return fields
	}
	if !c.ExpiresAt.IsZero() {
		fields = append(fields, identity.FeatureField{Name: "hold.expires-at", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: c.ExpiresAt.UTC()}})
	}
	if len(c.Scope.RecordIDs) > 0 {
		return append(fields, identity.FeatureField{Name: "hold.record-ids", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: legalHoldListText(c.Scope.RecordIDs)}})
	}
	fields = append(fields,
		identity.FeatureField{Name: "hold.recorded-from", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: c.Scope.RecordedFrom}},
		identity.FeatureField{Name: "hold.recorded-before", Value: identity.FeatureValue{Kind: identity.FeatureTime, Time: c.Scope.RecordedBefore}},
	)
	if len(c.Scope.Actions) > 0 {
		fields = append(fields, identity.FeatureField{Name: "hold.actions", Value: identity.FeatureValue{Kind: identity.FeatureText, Text: legalHoldListText(c.Scope.Actions)}})
	}
	return fields
}

// decodeLegalHoldFields rebuilds the closed input or reports false for any
// unknown, duplicate, mistyped, missing or non-canonical field.
func decodeLegalHoldFields(fields []identity.FeatureField, release bool) (legalHoldInput, bool) {
	in := legalHoldInput{release: release}
	seen := make(map[string]bool, len(fields))
	for _, field := range fields {
		if seen[field.Name] {
			return legalHoldInput{}, false
		}
		seen[field.Name] = true
		v := field.Value
		ok := true
		switch field.Name {
		case "hold.expected-version":
			ok, in.change.ExpectedVersion = v.Kind == identity.FeatureUint64, v.Uint64
		case "hold.authority":
			ok, in.change.Authority = v.Kind == identity.FeatureText, v.Text
		case "hold.reason":
			ok, in.change.Reason = v.Kind == identity.FeatureText, v.Text
		case "hold.expires-at":
			ok, in.change.ExpiresAt = !release && v.Kind == identity.FeatureTime, v.Time.UTC()
		case "hold.record-ids":
			ok = !release && v.Kind == identity.FeatureText
			if ok {
				in.change.Scope.RecordIDs, ok = parseLegalHoldListText(v.Text, legalHoldMaximumRecordIDs)
			}
		case "hold.recorded-from":
			ok, in.change.Scope.RecordedFrom = !release && v.Kind == identity.FeatureTime, v.Time.UTC()
		case "hold.recorded-before":
			ok, in.change.Scope.RecordedBefore = !release && v.Kind == identity.FeatureTime, v.Time.UTC()
		case "hold.actions":
			ok = !release && v.Kind == identity.FeatureText
			if ok {
				in.change.Scope.Actions, ok = parseLegalHoldListText(v.Text, legalHoldMaximumActions)
			}
		default:
			ok = false
		}
		if !ok {
			return legalHoldInput{}, false
		}
	}
	if !seen["hold.expected-version"] || !seen["hold.authority"] || !seen["hold.reason"] {
		return legalHoldInput{}, false
	}
	if !release {
		scope, ok := canonicalLegalHoldScope(in.change.Scope)
		if !ok || !slices.Equal(scope.RecordIDs, in.change.Scope.RecordIDs) || !slices.Equal(scope.Actions, in.change.Scope.Actions) {
			return legalHoldInput{}, false
		}
	}
	return in, true
}
