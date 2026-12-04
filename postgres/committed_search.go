package postgres

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"slices"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/faustbrian/go-audit"
)

const (
	indexedPredicateLimit = 64
	indexedSearchMaxRange = 31 * 24 * time.Hour
)

// IndexedQueryPredicates selects exact values in the durable audit record.
// Each family allows up to 64 distinct values. Values within one family are
// alternatives; nonempty families are intersected. At least one is required.
// Values are nonempty non-control UTF-8, at most 128 bytes for actions and
// 512 bytes for identifiers. Matching does not change case or normalization.
// SubjectIDs matches canonical user subjects only. ResourceIDs matches the
// canonical resource target (Record.Subject().ID()) of any subject type; it
// does not infer a related user from an actor, an attribute, or mutable data.
type IndexedQueryPredicates struct {
	// Actions matches application-defined audit actions.
	Actions []string
	// ActorIDs matches the exact stored actor identifiers.
	ActorIDs []string
	// SubjectIDs matches stored identifiers for canonical user subjects.
	SubjectIDs []string
	// ResourceIDs matches stored audited target identifiers of any subject type.
	ResourceIDs []string
}

// QueryCommittedIndexed returns a bounded, exact-tenant page in recording
// order with the same snapshot custody as QueryCommitted. It requires both
// recording-time bounds, at most 31 days apart. The query's scalar filters
// are additional exact constraints. Predicate order does not affect a
// continuation, but every value and the query must remain unchanged.
//
// The caller owns authorization, including whether the investigator may
// search by each predicate. Neither the page position nor the handle confers
// authority. A caller must not mutate supplied slices during a call.
func (store *Store) QueryCommittedIndexed(ctx context.Context, query audit.Query, input IndexedQueryPredicates, handle QuerySnapshotHandle) (audit.Page, QuerySnapshotHandle, error) {
	from, through := query.From(), query.Through()
	if from.IsZero() || through.IsZero() || through.Sub(from) > indexedSearchMaxRange {
		return audit.Page{}, QuerySnapshotHandle{}, fmt.Errorf("%w: indexed recording-time range", audit.ErrInvalidArgument)
	}
	predicates, err := normalizeIndexedPredicates(input)
	if err != nil {
		return audit.Page{}, QuerySnapshotHandle{}, err
	}
	return store.queryCommitted(ctx, query, handle, &predicates)
}

func normalizeIndexedPredicates(input IndexedQueryPredicates) (IndexedQueryPredicates, error) {
	var out IndexedQueryPredicates
	invalid := fmt.Errorf("%w: indexed predicates", audit.ErrInvalidArgument)
	if len(input.Actions) == 0 && len(input.ActorIDs) == 0 && len(input.SubjectIDs) == 0 && len(input.ResourceIDs) == 0 {
		return out, invalid
	}
	for _, family := range []struct {
		values   []string
		target   *[]string
		maxBytes int
	}{
		{input.Actions, &out.Actions, 128},
		{input.ActorIDs, &out.ActorIDs, 512},
		{input.SubjectIDs, &out.SubjectIDs, 512},
		{input.ResourceIDs, &out.ResourceIDs, 512},
	} {
		if len(family.values) > indexedPredicateLimit {
			return IndexedQueryPredicates{}, invalid
		}
		if len(family.values) == 0 {
			continue
		}
		values := slices.Clone(family.values)
		for _, value := range values {
			if !validIndexedText(value, family.maxBytes) {
				return IndexedQueryPredicates{}, invalid
			}
		}
		slices.Sort(values)
		for i := 1; i < len(values); i++ {
			if values[i-1] == values[i] {
				return IndexedQueryPredicates{}, invalid
			}
		}
		*family.target = values
	}
	return out, nil
}

func validIndexedText(value string, maxBytes int) bool {
	if len(value) == 0 || len(value) > maxBytes || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

func committedIndexedQueryBinding(base [32]byte, indexed IndexedQueryPredicates) ([32]byte, error) {
	encoded, err := json.Marshal(indexed)
	if err != nil {
		return [32]byte{}, fmt.Errorf("%w: indexed query scope", audit.ErrInvalidArgument)
	}
	defer clear(encoded)
	digest := sha256.New()
	_, _ = digest.Write([]byte("audit/postgres/query-committed-indexed/v1\x00"))
	_, _ = digest.Write(base[:])
	_, _ = digest.Write(encoded)
	return [32]byte(digest.Sum(nil)), nil
}
