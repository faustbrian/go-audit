//go:build integration

package postgres

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// freeTextRecord builds a tenant-a record whose admin.reason holds the
// free-text reference, as the identity kernel writes it.
func freeTextRecord(t *testing.T, ctx context.Context, reference string) audit.Record {
	t.Helper()
	builder, err := audit.NewBuilder(audit.BuilderConfig{})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{Action: "identity.admin.password-set", OccurredAt: time.Now().UTC(), Outcome: audit.OutcomeSucceeded, ReasonCode: "completed",
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: "admin-1"}, Subject: audit.SubjectInput{Type: "credential", ID: "credential-1"},
		Context: audit.ContextInput{TenantID: "tenant-a"}, Changes: audit.ChangeSetInput{Redacted: true},
		Attributes: map[string]string{"admin.reason": reference, "retention.class": "protected"}})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{AllowedAttributes: []string{"admin.reason", "retention.class"}})
	if err != nil {
		t.Fatal(err)
	}
	if record, err = redactor.Redact(ctx, record); err != nil {
		t.Fatal(err)
	}
	return record
}

// writeFreeText stages the record and its text in one transaction.
func writeFreeText(t *testing.T, ctx context.Context, pool *pgxpool.Pool, record audit.Record, subject, text string) {
	t.Helper()
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	writer, err := NewTx(tx, Config{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writer.Stage(ctx, []audit.Record{record}); err != nil {
		t.Fatal(err)
	}
	var written int16
	if err := tx.QueryRow(ctx, identityFreeTextSQL, record.ID(), "admin.reason", subject, text).Scan(&written); err != nil || written != 1 {
		t.Fatal("append the record's free text", written, err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
}

func freeText(t *testing.T, ctx context.Context, pool *pgxpool.Pool, record audit.Record) (string, bool) {
	t.Helper()
	var text *string
	err := pool.QueryRow(ctx, `SELECT free_text FROM audit.record_free_text WHERE record_id=$1`, record.ID()).Scan(&text)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", false
	}
	if err != nil {
		t.Fatal(err)
	}
	if text == nil {
		return "", true
	}
	return *text, true
}

func sqlState(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		return pgErr.Code
	}
	return ""
}

func TestRecordFreeTextIsStoredBesideItsRecordAndErasedOutsideHolds(t *testing.T) {
	ctx, pool := retentionPolicyTestDatabase(t)
	g := newLegalHoldTestGraph(t, ctx, pool)
	first := freeTextRecord(t, ctx, "free-text:v1")
	held := freeTextRecord(t, ctx, "free-text:v1")
	other := freeTextRecord(t, ctx, "free-text:v1")
	writeFreeText(t, ctx, pool, first, "user-1", "called from jane@example.com")
	writeFreeText(t, ctx, pool, held, "user-1", "Jane Doe, +358 40 1234567")
	writeFreeText(t, ctx, pool, other, "user-2", "unrelated subject")
	eventHeld := freeTextRecord(t, ctx, "free-text:v1")
	writeFreeText(t, ctx, pool, eventHeld, "user-1", "held by a retention event")

	// The record never contains the text, so its digest does not either.
	var canonical string
	if err := pool.QueryRow(ctx, `SELECT convert_from(canonical_record,'UTF8') FROM audit.records WHERE record_id=$1`, first.ID()).Scan(&canonical); err != nil {
		t.Fatal(err)
	}
	if text, ok := freeText(t, ctx, pool, first); !ok || text != "called from jane@example.com" || containsText(canonical, "jane@example.com") {
		t.Fatal("free text was not kept beside the record only", text, ok)
	}

	// A record carrying the reference cannot commit without its text row.
	orphan := freeTextRecord(t, ctx, "free-text:v1")
	alone, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	aloneWriter, _ := NewTx(alone, Config{})
	if _, err := aloneWriter.Stage(ctx, []audit.Record{orphan}); err != nil {
		t.Fatal(err)
	}
	if err := alone.Commit(ctx); sqlState(err) != "23514" {
		t.Fatal("a referencing record committed without its free text", err)
	}
	var orphans int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM audit.records WHERE record_id=$1`, orphan.ID()).Scan(&orphans); err != nil || orphans != 0 {
		t.Fatal("the referencing record survived its failed commit", orphans, err)
	}
	// A second text for the same record, or text for a record without the
	// reference, is refused; so are direct changes.
	if _, err := pool.Exec(ctx, identityFreeTextSQL, first.ID(), "admin.reason", "user-1", "late"); sqlState(err) != "23505" {
		t.Fatal("a second free text was accepted for one record", err)
	}
	plain := freeTextRecord(t, ctx, "a plain reason")
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	writer, _ := NewTx(tx, Config{})
	if _, err := writer.Stage(ctx, []audit.Record{plain}); err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, identityFreeTextSQL, plain.ID(), "admin.reason", "user-1", "text"); sqlState(err) != "42501" {
		t.Fatal("free text accepted for a record without the reference", err)
	}
	_ = tx.Rollback(ctx)
	if _, err := pool.Exec(ctx, `UPDATE audit.record_free_text SET free_text='changed' WHERE record_id=$1`, first.ID()); sqlState(err) != "23514" {
		t.Fatal("free text was changed in place", err)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM audit.record_free_text WHERE record_id=$1`, first.ID()); sqlState(err) != "23514" {
		t.Fatal("free text was deleted without its record", err)
	}

	// Erasure skips the held record and leaves other subjects alone.
	if _, err := g.create(ctx, legalHoldBinding(t, kernel.AuditRetentionLegalHoldCreateRegistration(), "hold-free-text"), LegalHoldChange{Scope: LegalHoldScope{RecordIDs: []string{held.ID()}}, Authority: "court_order", Reason: "litigation"}); err != nil {
		t.Fatal(err)
	}
	erase := func(limit int) FreeTextErasure {
		t.Helper()
		tx, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = tx.Rollback(ctx) }()
		out, err := EraseSubjectFreeText(ctx, tx, "tenant-a", "user-1", limit)
		if err != nil {
			t.Fatal(err)
		}
		if err := tx.Commit(ctx); err != nil {
			t.Fatal(err)
		}
		return out
	}
	// A retention-event hold keeps the text like a legal hold does.
	event, err := audit.NewRetentionEvent(audit.RetentionEventInput{ID: "free-text-event-hold", RecordID: eventHeld.ID(), ReasonCode: "legal_case",
		Kind: audit.RetentionHold, OccurredAt: time.Now().UTC()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := g.admin.AppendRetentionEvent(ctx, event); err != nil {
		t.Fatal(err)
	}
	if out := erase(10); out != (FreeTextErasure{Erased: 1, Held: 2}) {
		t.Fatalf("erasure = %#v", out)
	}
	if text, ok := freeText(t, ctx, pool, first); !ok || text != "" {
		t.Fatal("the unheld text was not erased", text, ok)
	}
	if text, _ := freeText(t, ctx, pool, held); text == "" {
		t.Fatal("the held text was erased")
	}
	if text, _ := freeText(t, ctx, pool, eventHeld); text != "held by a retention event" {
		t.Fatal("a text held by a retention event was erased")
	}
	if text, _ := freeText(t, ctx, pool, other); text != "unrelated subject" {
		t.Fatal("another subject's text was erased")
	}
	if out := erase(10); out != (FreeTextErasure{Held: 2}) {
		t.Fatalf("repeat erasure = %#v", out)
	}
	// Many held texts and a batch of one: nothing is erased, every held text
	// is counted, and no per-record lock is taken for a held record.
	for i := range 5 {
		heldMany := freeTextRecord(t, ctx, "free-text:v1")
		writeFreeText(t, ctx, pool, heldMany, "user-3", fmt.Sprintf("held text %d", i))
		event, err := audit.NewRetentionEvent(audit.RetentionEventInput{ID: fmt.Sprintf("free-text-many-%d", i), RecordID: heldMany.ID(), ReasonCode: "legal_case",
			Kind: audit.RetentionHold, OccurredAt: time.Now().UTC()})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := g.admin.AppendRetentionEvent(ctx, event); err != nil {
			t.Fatal(err)
		}
	}
	bounded, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	many, err := EraseSubjectFreeText(ctx, bounded, "tenant-a", "user-3", 1)
	var locks int
	if lockErr := bounded.QueryRow(ctx, `SELECT count(*) FROM pg_locks WHERE locktype='advisory' AND pid=pg_backend_pid()`).Scan(&locks); lockErr != nil {
		t.Fatal(lockErr)
	}
	_ = bounded.Rollback(ctx)
	if err != nil || many != (FreeTextErasure{Held: 5}) || locks > 1 {
		t.Fatalf("held erasure = %#v with %d advisory locks, %v", many, locks, err)
	}
	// Erasure outside READ COMMITTED is refused.
	serial, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := EraseSubjectFreeText(ctx, serial, "tenant-a", "user-1", 10); err == nil {
		t.Fatal("erasure ran outside READ COMMITTED")
	}
	_ = serial.Rollback(ctx)

	// Pruning a record removes its free text with it.
	prune, err := pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		t.Fatal(err)
	}
	var digest []byte
	if err := prune.QueryRow(ctx, `SELECT canonical_sha256 FROM audit.records WHERE record_id=$1`, other.ID()).Scan(&digest); err != nil {
		t.Fatal(err)
	}
	var deleted bool
	if err := prune.QueryRow(ctx, `SELECT audit.prune_record($1,$2)`, other.ID(), digest).Scan(&deleted); err != nil || !deleted {
		t.Fatal("prune the unheld record", deleted, err)
	}
	if err := prune.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if _, ok := freeText(t, ctx, pool, other); ok {
		t.Fatal("pruning left the record's free text behind")
	}
}

func containsText(haystack, needle string) bool { return strings.Contains(haystack, needle) }
