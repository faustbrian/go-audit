package postgres

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/faustbrian/go-audit"
	"github.com/jackc/pgx/v5"
)

// RoleNames identifies deployment-owned PostgreSQL roles. Names must be
// unique to the deployment or database; the adapter never creates cluster-wide
// roles or chooses memberships. The historical fresh-install preflight and
// embedded migration 1 separately reserve fixed roles that must remain inert.
type RoleNames struct {
	// Writer names the role granted append-function execution but no table reads.
	Writer string
	// Reader names the role granted audit-record and retention-history reads.
	Reader string
	// Retention names the separately privileged planning, hold-event and prune role.
	Retention string
}

// PrivilegeSQL returns least-privilege grants for deployment-owned roles.
// Apply it with the migration owner after creating and auditing the roles.
// Names must be distinct valid UTF-8 without NUL, at most 63 bytes, and not the
// reserved fixed names. Identifiers are quoted, but SQL is only returned, never
// executed; existing grants, ownership and role memberships are not audited or revoked.
// It does not let the Retention role read the retention policy, which online
// planning and application need: apply RetentionPolicyRevisionPrivilegeSQL,
// which grants that SELECT, after the revision migration.
func PrivilegeSQL(roles RoleNames) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention); err != nil {
		return "", err
	}
	writer := pgx.Identifier{roles.Writer}.Sanitize()
	reader := pgx.Identifier{roles.Reader}.Sanitize()
	retention := pgx.Identifier{roles.Retention}.Sanitize()
	return fmt.Sprintf(`GRANT USAGE ON SCHEMA audit TO %s, %s, %s;
GRANT EXECUTE ON FUNCTION audit.append_record(
    text, timestamptz, timestamptz, text, smallint, text, text, text, text,
    smallint, text, bytea, bytea
) TO %s;
GRANT EXECUTE ON FUNCTION audit.append_identity_record(text, bytea, integer, numeric, bytea, bytea) TO %s;
GRANT EXECUTE ON FUNCTION audit.identity_record_status(text, bytea, integer, numeric, bytea) TO %s;
GRANT SELECT ON audit.records, audit.retention_events TO %s;
GRANT SELECT ON audit.records TO %s;
GRANT INSERT, SELECT ON audit.retention_events TO %s;
GRANT EXECUTE ON FUNCTION audit.prune_record(text, bytea) TO %s;
`, writer, reader, retention, writer, writer, writer, reader, retention, retention, retention), nil
}

// CommittedQueryPrivilegeSQL lets the selected audit reader open and read
// bounded snapshot leases, without direct access to their table. Apply after
// PrivilegeSQL and the committed-query migration; existing readers need not
// receive these grants unless they use QueryCommitted.
func CommittedQueryPrivilegeSQL(roles RoleNames) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention); err != nil {
		return "", err
	}
	reader := pgx.Identifier{roles.Reader}.Sanitize()
	return fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit.save_committed_query_snapshot(uuid, bytea, pg_snapshot, bigint, timestamptz) TO %s;
GRANT EXECUTE ON FUNCTION audit.read_committed_query_snapshot(uuid, bytea) TO %s;
`, reader, reader), nil
}

// RetentionPolicyBootstrapPrivilegeSQL grants a separate startup role access
// to load or initialize the policy after the policy migration. It neither
// grants role membership nor authorizes policy changes. To let initialization
// append its required audit in the same transaction, explicitly provision
// the startup credential with Writer membership. Do not reuse the credential
// for normal runtime requests.
func RetentionPolicyBootstrapPrivilegeSQL(roles RoleNames, bootstrap string) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention, bootstrap); err != nil {
		return "", err
	}
	safeBootstrap := pgx.Identifier{bootstrap}.Sanitize()
	return fmt.Sprintf(`GRANT USAGE ON SCHEMA audit TO %s;
GRANT SELECT ON audit.retention_policy TO %s;
GRANT INSERT (singleton, version, standard_nanoseconds, protected_nanoseconds, initialized_at, initialization_audit_id) ON audit.retention_policy TO %s;
`, safeBootstrap, safeBootstrap, safeBootstrap), nil
}

// RetentionPolicyRevisionPrivilegeSQL extends the startup credential's read
// access after the revision migration. An empty updater selects read-only
// adoption. Otherwise, a separate online updater receives only the policy
// reads and append columns it needs. Either way the Retention role gets the
// policy reads that retention planning and application need.
// Apply after PrivilegeSQL and RetentionPolicyBootstrapPrivilegeSQL. This
// does not grant role membership, replace authorization, or grant policy
// changes to ordinary audit credentials. Provision Writer membership for
// the online updater separately so it can also persist the required audit.
func RetentionPolicyRevisionPrivilegeSQL(roles RoleNames, bootstrap, updater string) (string, error) {
	if updater == "" {
		if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention, bootstrap); err != nil {
			return "", err
		}
		return fmt.Sprintf("GRANT SELECT ON audit.retention_policy_revisions TO %s;\nGRANT SELECT ON audit.retention_policy, audit.retention_policy_revisions TO %s;\n",
			pgx.Identifier{bootstrap}.Sanitize(), pgx.Identifier{roles.Retention}.Sanitize()), nil
	}
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention, bootstrap, updater); err != nil {
		return "", err
	}
	startup := pgx.Identifier{bootstrap}.Sanitize()
	online := pgx.Identifier{updater}.Sanitize()
	return fmt.Sprintf(`GRANT SELECT ON audit.retention_policy_revisions TO %s;
GRANT USAGE ON SCHEMA audit TO %s;
GRANT SELECT ON audit.retention_policy, audit.retention_policy_revisions TO %s;
GRANT INSERT (version, standard_nanoseconds, protected_nanoseconds, effective_at, accepted_at, tenant_id, command_id, audit_event_index, reason) ON audit.retention_policy_revisions TO %s;
GRANT SELECT ON audit.retention_policy, audit.retention_policy_revisions TO %s;
`, startup, online, online, online, pgx.Identifier{roles.Retention}.Sanitize()), nil
}

func validateDeploymentRoles(names ...string) error {
	seen := make(map[string]bool, len(names))
	for _, name := range names {
		if name == "" || len(name) > 63 || !utf8.ValidString(name) || strings.IndexByte(name, 0) >= 0 {
			return fmt.Errorf("%w: PostgreSQL role names must be bounded", audit.ErrInvalidArgument)
		}
		switch name {
		case "audit_writer", "audit_reader", "audit_retention":
			return fmt.Errorf("%w: PostgreSQL roles must be deployment-specific", audit.ErrInvalidArgument)
		}
		if seen[name] {
			return fmt.Errorf("%w: PostgreSQL roles must be distinct", audit.ErrInvalidArgument)
		}
		seen[name] = true
	}
	return nil
}

// LegalHoldPrivilegeSQL grants the access migration 13 adds. The retention
// role may evaluate legal holds while planning; a separate online updater
// receives only legal-hold revision SELECT and the inserted columns. It grants
// no role membership and replaces no authorization. Apply after PrivilegeSQL.
func LegalHoldPrivilegeSQL(roles RoleNames, updater string) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention, updater); err != nil {
		return "", err
	}
	retention := pgx.Identifier{roles.Retention}.Sanitize()
	quoted := pgx.Identifier{updater}.Sanitize()
	return fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit.record_legally_held(text, text, timestamptz, text, timestamptz) TO %s;
GRANT USAGE ON SCHEMA audit TO %s;
GRANT SELECT ON audit.legal_hold_revisions TO %s;
GRANT INSERT (tenant_id, hold_id, version, state, record_ids, recorded_from, recorded_before, actions, authority, reason, expires_at, accepted_at, command_id, audit_event_index) ON audit.legal_hold_revisions TO %s;
`, retention, quoted, quoted, quoted), nil
}

// RetentionDeletionPrivilegeSQL grants the retention role what migration 14's
// offline plan, confirm and delete steps need: reading the active policy and
// the legal-hold checkpoint, appending its own two deletion audit actions
// through audit.append_retention_deletion_record (never append_record), and
// inserting plans, candidates, confirmations and batch receipts. It grants no
// update or delete of that evidence and no role membership. Apply after
// PrivilegeSQL and LegalHoldPrivilegeSQL.
func RetentionDeletionPrivilegeSQL(roles RoleNames) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention); err != nil {
		return "", err
	}
	retention := pgx.Identifier{roles.Retention}.Sanitize()
	return fmt.Sprintf(`GRANT SELECT ON audit.retention_policy, audit.retention_policy_revisions TO %[1]s;
GRANT SELECT (tenant_id, accepted_order) ON audit.legal_hold_revisions TO %[1]s;
GRANT EXECUTE ON FUNCTION audit.append_retention_deletion_record(
    text, timestamptz, timestamptz, text, smallint, text, text, text, text,
    smallint, text, bytea, bytea
) TO %[1]s;
GRANT SELECT, INSERT ON audit.retention_deletion_plans, audit.retention_deletion_candidates,
    audit.retention_deletion_confirmations, audit.retention_deletion_receipts TO %[1]s;
`, retention), nil
}

// FreeTextPrivilegeSQL grants migration 000016's free-text side store after
// PrivilegeSQL: the Writer appends the text of the records it writes, and a
// separate eraser role, used only by the user anonymization consumer, erases
// a subject's texts. Neither may read, change or delete rows directly.
func FreeTextPrivilegeSQL(roles RoleNames, eraser string) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention, eraser); err != nil {
		return "", err
	}
	writer := pgx.Identifier{roles.Writer}.Sanitize()
	erasing := pgx.Identifier{eraser}.Sanitize()
	return fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit.append_record_free_text(text, text, text, text) TO %[1]s;
GRANT USAGE ON SCHEMA audit TO %[2]s;
GRANT EXECUTE ON FUNCTION audit.erase_record_free_text(text, text, integer) TO %[2]s;
`, writer, erasing), nil
}

// UserAnonymizeAuditPrivilegeSQL grants migration 000017's progress table and
// its retained-reason count function to the eraser role given to
// FreeTextPrivilegeSQL. The role never reads audit.records directly. The
// kernel's own grants cover its anonymization tables.
func UserAnonymizeAuditPrivilegeSQL(roles RoleNames, eraser string) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention, eraser); err != nil {
		return "", err
	}
	erasing := pgx.Identifier{eraser}.Sanitize()
	return fmt.Sprintf(`GRANT SELECT, INSERT, UPDATE ON audit.user_anonymize_audit TO %[1]s;
GRANT EXECUTE ON FUNCTION audit.count_retained_admin_reasons(text, text[]) TO %[1]s;
`, erasing), nil
}
