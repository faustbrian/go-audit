package audit

import (
	"context"
	"errors"
)

const (
	// MaxAppendBatchRecords is the absolute core ceiling for one append call.
	MaxAppendBatchRecords = 1_000
)

var (
	// ErrDuplicateConflict reports reuse of a record ID with different bytes.
	ErrDuplicateConflict = errors.New("audit: record ID already has different content")
	// ErrBackpressure reports an explicit bounded-capacity rejection.
	ErrBackpressure = errors.New("audit: sink capacity exceeded")
	// ErrBatchTooLarge reports a batch above the configured or absolute limit.
	ErrBatchTooLarge = errors.New("audit: append batch exceeds limit")
	// ErrSinkProtocol reports an acknowledgement that cannot prove which
	// submitted records were accepted or deduplicated.
	ErrSinkProtocol = errors.New("audit: sink returned an invalid acknowledgement")
	// ErrRedactionRequired reports persistence attempted without an explicit
	// caller-owned privacy policy having processed the record.
	ErrRedactionRequired = errors.New("audit: redaction is required before persistence")
)

// AppendOutcome classifies whether a failed append reached durable storage.
// Unknown is the conservative zero value and requires reconciliation by ID
// before retrying anything other than the same idempotent record.
type AppendOutcome uint8

const (
	// AppendUnknown means durability cannot be determined without reconciliation.
	AppendUnknown AppendOutcome = iota
	// AppendRejected means no member was committed.
	AppendRejected
	// AppendCommitted means durability is confirmed despite a later error.
	AppendCommitted
)

// AppendError permits errors.Is classification of a retained cause while its own
// safe text discloses only the persistence outcome. It intentionally has no Unwrap
// method, so callers cannot retrieve dependency diagnostics with errors.Unwrap/As.
type AppendError struct {
	outcome AppendOutcome
	cause   error
}

// NewAppendError creates a classified append error. Invalid inputs are
// conservatively represented as an unknown outcome.
func NewAppendError(outcome AppendOutcome, cause error) error {
	if cause == nil {
		cause = ErrInvalidArgument
	}
	if outcome > AppendCommitted {
		outcome = AppendUnknown
	}
	return &AppendError{outcome: outcome, cause: cause}
}

// Error returns bounded text containing only the durability classification.
func (failure *AppendError) Error() string {
	switch failure.outcome {
	case AppendRejected:
		return "audit append was rejected before commit"
	case AppendCommitted:
		return "audit append committed before a later failure"
	case AppendUnknown:
		fallthrough
	default:
		return "audit append outcome is unknown"
	}
}

// Is preserves programmatic classification without exposing the underlying
// diagnostic through formatting or unwrapping.
func (failure *AppendError) Is(target error) (matches bool) {
	defer func() {
		if recover() != nil {
			matches = false
		}
	}()
	return errors.Is(failure.cause, target)
}

// AppendOutcome returns the classified durability state.
func (failure *AppendError) AppendOutcome() AppendOutcome { return failure.outcome }

type appendOutcomeError interface{ AppendOutcome() AppendOutcome }

// AppendOutcomeOf extracts a failure's durability classification.
// Unclassified failures and panicking classifiers are conservatively unknown.
// A nil error also returns AppendUnknown; it is not a success classification.
func AppendOutcomeOf(err error) (outcome AppendOutcome) {
	defer func() {
		if recover() != nil {
			outcome = AppendUnknown
		}
	}()
	var classified appendOutcomeError
	if errors.As(err, &classified) {
		return classified.AppendOutcome()
	}
	return AppendUnknown
}

// AppendStatus describes a successful idempotent submission.
type AppendStatus uint8

const (
	// AppendAccepted reports a newly persisted record.
	AppendAccepted AppendStatus = iota + 1
	// AppendDuplicate reports an identical previously persisted record ID.
	AppendDuplicate
)

// AppendResult is the result for one submitted record.
type AppendResult struct {
	// RecordID must identify the submitted record, including an identical duplicate.
	RecordID string
	// Status distinguishes newly accepted from byte-identical duplicate content.
	Status AppendStatus
}

// BatchResult preserves deterministic input-order results. Implementations
// must document whether a returned error can accompany committed members.
type BatchResult struct {
	// Results contains one acknowledgement per input member in input order.
	// Its slice is caller-visible; a result accompanying an error requires outcome
	// reconciliation.
	Results []AppendResult
}

// Sink accepts immutable records. Implementations must honor context
// cancellation, bound batches, make record IDs idempotent, and classify every
// error as rejected, committed, or unknown.
type Sink interface {
	// Append submits one explicitly redacted record with an idempotent stable ID.
	// An error must classify the persistence outcome; success returns a matching
	// ID/status.
	Append(context.Context, Record) (AppendResult, error)
	// AppendBatch submits a bounded nonempty batch in input order. Implementations
	// document atomicity and partial commits; the slice must not be mutated during the
	// call.
	AppendBatch(context.Context, []Record) (BatchResult, error)
}
