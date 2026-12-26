package postgres

import (
	"context"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
)

// FreeTextErasure reports one bounded erasure of a subject's free text.
// Held counts texts kept because their record is under an active legal hold;
// Remaining reports unheld texts beyond this batch.
type FreeTextErasure struct {
	Erased, Held int
	Remaining    bool
}

// EraseSubjectFreeText erases at most limit (1..1000) free texts about subject
// in tenant through migration 000016's erase function, in the caller's
// READ COMMITTED transaction, which it neither begins nor ends. Records under
// an active legal hold keep their text. The record itself is never changed.
func EraseSubjectFreeText(ctx context.Context, tx pgx.Tx, tenant, subject string, limit int) (FreeTextErasure, error) {
	var out FreeTextErasure
	if ctx == nil || tx == nil || subject == "" || len(subject) > 128 || len(tenant) > 1024 || limit < 1 || limit > 1000 {
		return out, audit.ErrInvalidArgument
	}
	var tenantArg any
	if tenant != "" {
		tenantArg = tenant
	}
	if err := tx.QueryRow(ctx, `SELECT erased,held,remaining FROM audit.erase_record_free_text($1,$2,$3)`, tenantArg, subject, limit).Scan(&out.Erased, &out.Held, &out.Remaining); err != nil {
		if ctx.Err() != nil {
			return FreeTextErasure{}, ctx.Err()
		}
		return FreeTextErasure{}, &databaseError{operation: "erase free text", cause: err}
	}
	if out.Erased < 0 || out.Erased > limit || out.Held < 0 {
		return FreeTextErasure{}, audit.ErrIntegrityInvalid
	}
	return out, nil
}
