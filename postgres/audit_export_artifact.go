package postgres

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/faustbrian/go-audit"
	"github.com/faustbrian/go-authorization/v3"
	identity "github.com/faustbrian/go-identity"
	kernel "github.com/faustbrian/go-identity/postgres"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrAuditExportArtifactNotFound uniformly reports absent, incomplete,
	// unlinked, expired and differently scoped ciphertext without disclosure.
	ErrAuditExportArtifactNotFound = errors.New("audit/postgres: export artifact not found")
	// ErrAuditExportArtifactConflict rejects changed immutable custody or an
	// incomplete/unlinked artifact at the enclosing feature's final commit check.
	ErrAuditExportArtifactConflict = errors.New("audit/postgres: export artifact conflict")
)

// AuditExportArtifactScope identifies one exact encrypted export. All string
// identifiers except CommandID use InvestigationIntent's visible-ASCII bounds.
// QueryDigest and RequestDigest must be nonzero purpose-keyed digests, never raw
// inputs or an unkeyed content hash. AuditRecordID is a new export event, not the
// original search/list event. Scope possession grants no read authority.
type AuditExportArtifactScope struct {
	// TenantID is the exact tenant of the command and original investigation.
	TenantID string
	// CommandID is the existing kernel-owned immutable export command identity.
	CommandID identity.CommandID
	// ActorID is the original authenticated human investigator.
	ActorID string
	// InvestigationID is the original search/list audit ID and command target.
	InvestigationID string
	// QueryDigest binds the exact keyed immutable search/list query descriptor.
	QueryDigest [32]byte
	// RequestDigest binds the keyed canonical immutable export request facts.
	RequestDigest [32]byte
	// AuditRecordID identifies the distinct protected successful export event.
	AuditRecordID string
}

// AuditExportArtifact contains one caller-owned opaque sealed manifest and its
// exact ordered chunk count. The caller owns authenticated encryption and must
// not mutate supplied slices during a call. Ciphertext alone is stored: the
// manifest is 1..128 KiB and ChunkCount is 0..128. These bounds permit the
// reference AuditExport's 64 MiB ceiling without exceeding Work's 1 MiB scalar
// budget in any statement. Content digests and raw query facts stay encrypted.
type AuditExportArtifact struct {
	// Scope is the exact immutable custody and audit association.
	Scope AuditExportArtifactScope
	// SealedManifest contains caller-encrypted metadata, never plaintext facts.
	SealedManifest []byte
	// ChunkCount is the exact contiguous zero-based ciphertext chunk count.
	ChunkCount uint32
}

const stageAuditExportArtifactSQL = `SELECT audit.stage_audit_export_artifact(
 $1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text,$8::integer,$9::bytea)`

const stageAuditExportArtifactChunkSQL = `SELECT audit.stage_audit_export_artifact_chunk(
 $1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text,$8::integer,$9::bytea)`

const checkAuditExportArtifactSQL = `SELECT audit.audit_export_artifact_ready(
 $1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text)`

const readAuditExportArtifactSQL = `SELECT sealed_manifest,chunk_count FROM audit.read_audit_export_artifact(
 $1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text)`

const readAuditExportArtifactChunkSQL = `SELECT sealed FROM audit.read_audit_export_artifact_chunk(
 $1::text,$2::bytea,$3::text,$4::text,$5::bytea,$6::bytea,$7::text,$8::integer)`

// StageAuditExportArtifact stages immutable custody through the existing
// identity command's Work without opening or closing a transaction. The exact
// tenant, command, human actor and identity.audit.export operation must match.
// The original migration-11 investigation must be live and expiry is inherited
// unchanged from it. An identical stage preserves bytes and deadline; changed
// scope or ciphertext conflicts. No original query/record data is accepted.
//
// The owning feature MUST call CheckAuditExportArtifact in its existing
// FeatureCommitContributor after required audit persistence. Any error requires
// abort of the owning transaction. A successful stage is not a commit receipt.
func StageAuditExportArtifact(ctx context.Context, w kernel.Work, artifact AuditExportArtifact) error {
	if len(artifact.SealedManifest) == 0 || len(artifact.SealedManifest) > 128<<10 || artifact.ChunkCount > 128 {
		return audit.ErrInvalidArgument
	}
	args, err := auditExportWorkScope(ctx, w, artifact.Scope)
	if err != nil {
		return err
	}
	args = append(args, int32(artifact.ChunkCount), artifact.SealedManifest)
	return auditExportWorkMatch(w.Query(ctx, stageAuditExportArtifactSQL, args...))
}

// StageAuditExportArtifactChunk stages one immutable ciphertext chunk at its
// exact zero-based index. Ciphertext is 1..512 KiB+1024 bytes; index must be
// below the manifest's count. One call executes one bounded statement, never
// buffers other chunks, and retains no Work or caller data. The same final
// commit-check requirement as StageAuditExportArtifact applies.
func StageAuditExportArtifactChunk(ctx context.Context, w kernel.Work, scope AuditExportArtifactScope, index uint32, sealed []byte) error {
	if index >= 128 || len(sealed) == 0 || len(sealed) > (512<<10)+1024 {
		return audit.ErrInvalidArgument
	}
	args, err := auditExportWorkScope(ctx, w, scope)
	if err != nil {
		return err
	}
	args = append(args, int32(index), sealed)
	return auditExportWorkMatch(w.Query(ctx, stageAuditExportArtifactChunkSQL, args...))
}

// CheckAuditExportArtifact is the bounded read-only final check for the owning
// feature's FeatureCommitContributor. It requires the complete contiguous
// chunk set, still-live original investigation and distinct immutable successful
// protected export audit linked to this tenant/command. The export audit's
// query_projection_digest binds both keyed digests using the documented
// identity.audit.export/evidence/v1 domain. It never renews authorization,
// creates a receipt or commits; current session/grants remain the feature's job.
func CheckAuditExportArtifact(ctx context.Context, w kernel.Work, scope AuditExportArtifactScope) error {
	args, err := auditExportWorkScope(ctx, w, scope)
	if err != nil {
		return err
	}
	return auditExportWorkMatch(w.Query(ctx, checkAuditExportArtifactSQL, args...))
}

// ReadAuditExportArtifact independently reads a caller-owned sealed manifest
// after reconnect. The optional reader grant releases nothing unless the exact
// full scope is complete, linked to its protected export event, and its original
// investigation is still live. The caller must enforce current authorization
// before decryption/disclosure. Malformed or unavailable scope is uniformly
// ErrAuditExportArtifactNotFound; database failures remain redacted.
func (store *Store) ReadAuditExportArtifact(ctx context.Context, scope AuditExportArtifactScope) (AuditExportArtifact, error) {
	if store == nil || store.pool == nil || ctx == nil {
		return AuditExportArtifact{}, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return AuditExportArtifact{}, err
	}
	args, ok := auditExportScopeArgs(scope)
	if !ok {
		return AuditExportArtifact{}, ErrAuditExportArtifactNotFound
	}
	result := AuditExportArtifact{Scope: scope}
	err := store.pool.QueryRow(ctx, readAuditExportArtifactSQL, args...).Scan(&result.SealedManifest, &result.ChunkCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return AuditExportArtifact{}, ErrAuditExportArtifactNotFound
	}
	if err != nil {
		return AuditExportArtifact{}, &databaseError{operation: "read export artifact", cause: err}
	}
	return result, nil
}

// ReadAuditExportArtifactChunk returns exactly one caller-owned ciphertext
// chunk under the same complete live linkage checks as ReadAuditExportArtifact.
// No transaction, connection or stream is retained between calls; expiry or
// pruning may deny a later call. Indices outside 0..127 are uniform not-found.
func (store *Store) ReadAuditExportArtifactChunk(ctx context.Context, scope AuditExportArtifactScope, index uint32) ([]byte, error) {
	if store == nil || store.pool == nil || ctx == nil {
		return nil, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	args, ok := auditExportScopeArgs(scope)
	if !ok || index >= 128 {
		return nil, ErrAuditExportArtifactNotFound
	}
	args = append(args, int32(index))
	var sealed []byte
	err := store.pool.QueryRow(ctx, readAuditExportArtifactChunkSQL, args...).Scan(&sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrAuditExportArtifactNotFound
	}
	if err != nil {
		return nil, &databaseError{operation: "read export artifact chunk", cause: err}
	}
	return sealed, nil
}

// PruneExpiredAuditExportArtifacts removes at most limit manifests, each with
// at most 128 chunks, through indexed bounded probes without a cascade. Limit
// must be 1..128. It uses separately provisioned retention authority, removes
// no audit/history, and starts no scheduler or background work.
func (store *Store) PruneExpiredAuditExportArtifacts(ctx context.Context, limit uint32) (uint32, error) {
	if store == nil || store.pool == nil || ctx == nil || limit == 0 || limit > 128 {
		return 0, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	var removed uint32
	err := store.pool.QueryRow(ctx, `SELECT audit.prune_expired_audit_export_artifacts($1::integer)`, int32(limit)).Scan(&removed)
	if err != nil {
		return 0, &databaseError{operation: "prune export artifacts", cause: err}
	}
	return removed, nil
}

// AuditExportArtifactPrivilegeSQL returns optional least-privilege routine
// grants after migration 12 and PrivilegeSQL. Writer may stage and check;
// Reader may read only complete live linked ciphertext; Retention may prune.
// No raw table access, fixed-role resurrection, membership or default rights
// are granted. Apply only to audited deployment-owned roles.
func AuditExportArtifactPrivilegeSQL(roles RoleNames) (string, error) {
	if err := validateDeploymentRoles(roles.Writer, roles.Reader, roles.Retention); err != nil {
		return "", err
	}
	writer := pgx.Identifier{roles.Writer}.Sanitize()
	reader := pgx.Identifier{roles.Reader}.Sanitize()
	retention := pgx.Identifier{roles.Retention}.Sanitize()
	return fmt.Sprintf(`GRANT EXECUTE ON FUNCTION audit.stage_audit_export_artifact(text,bytea,text,text,bytea,bytea,text,integer,bytea) TO %s;
GRANT EXECUTE ON FUNCTION audit.stage_audit_export_artifact_chunk(text,bytea,text,text,bytea,bytea,text,integer,bytea) TO %s;
GRANT EXECUTE ON FUNCTION audit.audit_export_artifact_ready(text,bytea,text,text,bytea,bytea,text) TO %s;
GRANT EXECUTE ON FUNCTION audit.read_audit_export_artifact(text,bytea,text,text,bytea,bytea,text) TO %s;
GRANT EXECUTE ON FUNCTION audit.read_audit_export_artifact_chunk(text,bytea,text,text,bytea,bytea,text,integer) TO %s;
GRANT EXECUTE ON FUNCTION audit.prune_expired_audit_export_artifacts(integer) TO %s;
`, writer, writer, writer, reader, reader, retention), nil
}

func auditExportScopeArgs(scope AuditExportArtifactScope) ([]any, bool) {
	if !validInvestigationScope(scope.TenantID) || !validInvestigationScope(scope.ActorID) ||
		!validInvestigationScope(scope.InvestigationID) || !validInvestigationScope(scope.AuditRecordID) ||
		scope.AuditRecordID == scope.InvestigationID || scope.QueryDigest == [32]byte{} || scope.RequestDigest == [32]byte{} {
		return nil, false
	}
	if _, err := identity.ParseCommandID(string(scope.CommandID)); err != nil {
		return nil, false
	}
	command, err := base64.RawURLEncoding.DecodeString(string(scope.CommandID))
	if err != nil {
		return nil, false
	}
	return []any{scope.TenantID, command, scope.ActorID, scope.InvestigationID, scope.QueryDigest[:], scope.RequestDigest[:], scope.AuditRecordID}, true
}

func auditExportWorkScope(ctx context.Context, w kernel.Work, scope AuditExportArtifactScope) ([]any, error) {
	if ctx == nil {
		return nil, audit.ErrInvalidArgument
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	args, ok := auditExportScopeArgs(scope)
	if !ok {
		return nil, audit.ErrInvalidArgument
	}
	binding, err := w.Scope()
	if err != nil {
		return nil, err
	}
	if binding.OperationID != "identity.audit.export" || binding.ActorKind != authorization.SubjectUser ||
		string(binding.TenantID) != scope.TenantID || binding.CommandID != scope.CommandID ||
		string(binding.ActorID) != scope.ActorID || string(binding.UserID) != scope.ActorID || binding.RecordID != scope.InvestigationID {
		return nil, audit.ErrInvalidArgument
	}
	return args, nil
}

func auditExportWorkMatch(rows *kernel.WorkRows, err error) error {
	if err != nil {
		return err
	}
	defer rows.Close()
	var matched bool
	if !rows.Next() {
		if err := rows.Err(); err != nil {
			return err
		}
		return ErrAuditExportArtifactConflict
	}
	if err := rows.Scan(&matched); err != nil {
		return err
	}
	if rows.Next() {
		return ErrAuditExportArtifactConflict
	}
	if err := rows.Err(); err != nil {
		return err
	}
	if !matched {
		return ErrAuditExportArtifactConflict
	}
	return nil
}
