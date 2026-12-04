//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/faustbrian/go-audit"
	auditpostgres "github.com/faustbrian/go-audit/postgres"
)

func TestPostgreSQLQueryCommittedIndexedKeepsExactTargetAndSnapshot(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	from := time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)
	at := func(seconds int) time.Time { return from.Add(time.Duration(seconds) * time.Second) }
	legacy := indexedAuditRecord(t, "search-legacy-user", "search-tenant", "user.read", "actor-1", "user", "same-bytes", at(0))
	owner, roles := committedQueryFixture(t, ctx, legacy)
	privileges, err := auditpostgres.CommittedQueryPrivilegeSQL(roles)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := owner.Exec(ctx, privileges); err != nil {
		t.Fatal(err)
	}
	reader, err := auditpostgres.New(committedQueryRolePool(t, ctx, owner.Config(), roles.Reader), auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	writer, err := auditpostgres.New(committedQueryRolePool(t, ctx, owner.Config(), roles.Writer), auditpostgres.Config{})
	if err != nil {
		t.Fatal(err)
	}
	appendRecord := func(record audit.Record) {
		t.Helper()
		if receipt, err := writer.Append(ctx, record); err != nil || receipt.Status != audit.AppendAccepted {
			t.Fatal("append indexed audit fixture", err)
		}
	}
	account := indexedAuditRecord(t, "search-account", "search-tenant", "account.read", "actor-2", "account", "same-bytes", at(2))
	nativeAction := indexedAuditRecord(t, "search-native-action", "search-tenant", "Review.Éducation", "actor-2", "account", "other-target", at(7))
	for _, record := range []audit.Record{
		account,
		nativeAction,
		indexedAuditRecord(t, "search-hidden-action", "search-tenant", "account.delete", "actor-2", "account", "same-bytes", at(3)),
		indexedAuditRecord(t, "search-hidden-actor", "search-tenant", "account.read", "actor-3", "account", "same-bytes", at(4)),
		indexedAuditRecord(t, "search-foreign", "foreign-tenant", "account.read", "actor-2", "account", "same-bytes", at(5)),
		indexedAuditRecord(t, "search-target-prefix", "search-tenant", "account.read", "actor-2", "account", "same-bytes-extra", at(6)),
	} {
		appendRecord(record)
	}
	tenant, err := audit.Tenant("search-tenant")
	if err != nil {
		t.Fatal(err)
	}
	query := func(limit uint32, after audit.Cursor) audit.Query {
		t.Helper()
		q, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, From: at(0), Through: at(8), Limit: limit, After: after})
		if err != nil {
			t.Fatal(err)
		}
		return q
	}
	filter := auditpostgres.IndexedQueryPredicates{
		Actions: []string{"user.read", "account.read"}, ActorIDs: []string{"actor-2", "actor-1"}, ResourceIDs: []string{"same-bytes"},
	}
	page, handle, err := reader.QueryCommittedIndexed(ctx, query(1, audit.Cursor{}), filter, auditpostgres.QuerySnapshotHandle{})
	if err != nil || handle == (auditpostgres.QuerySnapshotHandle{}) || page.Next.IsZero() {
		t.Fatal("start bounded committed indexed query", err)
	}
	assertCommittedQueryIDs(t, page.Records, []string{legacy.ID()})

	later := indexedAuditRecord(t, "search-backdated", "search-tenant", "account.read", "actor-2", "account", "same-bytes", at(1))
	appendRecord(later)
	for _, changed := range []auditpostgres.IndexedQueryPredicates{
		{Actions: []string{"account.read"}, ActorIDs: filter.ActorIDs, ResourceIDs: filter.ResourceIDs},
		{Actions: filter.Actions, ActorIDs: []string{"actor-1"}, ResourceIDs: filter.ResourceIDs},
		{Actions: filter.Actions, ActorIDs: filter.ActorIDs, SubjectIDs: []string{"same-bytes"}, ResourceIDs: filter.ResourceIDs},
		{Actions: filter.Actions, ActorIDs: filter.ActorIDs, ResourceIDs: []string{"same-bytes-extra"}},
	} {
		denied, _, err := reader.QueryCommittedIndexed(ctx, query(1, page.Next), changed, handle)
		if !errors.Is(err, auditpostgres.ErrQuerySnapshotInvalid) || len(denied.Records) != 0 {
			t.Fatal("a changed indexed predicate reused the original snapshot", err)
		}
	}
	reordered := auditpostgres.IndexedQueryPredicates{
		Actions: []string{"account.read", "user.read"}, ActorIDs: []string{"actor-1", "actor-2"}, ResourceIDs: filter.ResourceIDs,
	}
	next, terminal, err := reader.QueryCommittedIndexed(ctx, query(1, page.Next), reordered, handle)
	if err != nil || terminal != (auditpostgres.QuerySnapshotHandle{}) || !next.Next.IsZero() {
		t.Fatal("finish normalized indexed traversal without the backdated insert", err)
	}
	assertCommittedQueryIDs(t, next.Records, []string{account.ID()})
	fresh, _, err := reader.QueryCommittedIndexed(ctx, query(8, audit.Cursor{}), filter, auditpostgres.QuerySnapshotHandle{})
	if err != nil {
		t.Fatal(err)
	}
	assertCommittedQueryIDs(t, fresh.Records, []string{legacy.ID(), later.ID(), account.ID()})
	users, _, err := reader.QueryCommittedIndexed(ctx, query(8, audit.Cursor{}),
		auditpostgres.IndexedQueryPredicates{SubjectIDs: []string{"same-bytes"}}, auditpostgres.QuerySnapshotHandle{})
	if err != nil {
		t.Fatal(err)
	}
	assertCommittedQueryIDs(t, users.Records, []string{legacy.ID()})
	wrongOutcome, err := audit.NewQuery(audit.QueryInput{Tenant: tenant, From: at(0), Through: at(8), Limit: 8, Outcome: audit.OutcomeDenied})
	if err != nil {
		t.Fatal(err)
	}
	deniedOutcome, _, err := reader.QueryCommittedIndexed(ctx, wrongOutcome, filter, auditpostgres.QuerySnapshotHandle{})
	if err != nil || len(deniedOutcome.Records) != 0 {
		t.Fatal("indexed search ignored or misbound the scalar outcome predicate", err)
	}
	exactAction, _, err := reader.QueryCommittedIndexed(ctx, query(8, audit.Cursor{}),
		auditpostgres.IndexedQueryPredicates{Actions: []string{"Review.Éducation"}}, auditpostgres.QuerySnapshotHandle{})
	if err != nil {
		t.Fatal("the storage adapter rejected a bounded native audit action", err)
	}
	assertCommittedQueryIDs(t, exactAction.Records, []string{nativeAction.ID()})
	differentCase, _, err := reader.QueryCommittedIndexed(ctx, query(8, audit.Cursor{}),
		auditpostgres.IndexedQueryPredicates{Actions: []string{"review.éducation"}}, auditpostgres.QuerySnapshotHandle{})
	if err != nil || len(differentCase.Records) != 0 {
		t.Fatal("search normalized a native audit action or rejected its supported text", err)
	}
}

func indexedAuditRecord(t *testing.T, id, tenant, action, actor, kind, target string, at time.Time) audit.Record {
	t.Helper()
	builder, err := audit.NewBuilder(audit.BuilderConfig{
		IDGenerator: func() (string, error) { return id, nil }, Clock: func() time.Time { return at },
	})
	if err != nil {
		t.Fatal(err)
	}
	record, err := builder.Build(audit.RecordInput{
		OccurredAt: at, Action: action, Outcome: audit.OutcomeSucceeded,
		Actor: audit.ActorInput{Kind: audit.ActorHuman, ID: actor}, Subject: audit.SubjectInput{Type: kind, ID: target},
		Context: audit.ContextInput{TenantID: tenant},
		Changes: audit.ChangeSetInput{NoChange: true},
	})
	if err != nil {
		t.Fatal(err)
	}
	redactor, err := audit.NewRedactor(audit.RedactionRules{})
	if err != nil {
		t.Fatal(err)
	}
	redacted, err := redactor.Redact(t.Context(), record)
	if err != nil {
		t.Fatal(err)
	}
	return redacted
}
