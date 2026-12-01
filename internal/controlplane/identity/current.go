// Package identity resolves verified credentials against the current organization, membership, and revocation state.
package identity

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/delegatedidentity"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/individualidentity"
	"github.com/jackc/pgx/v5"
)

var ErrAuthentication = errors.New("authentication required")

// Two failures of a verified credential say more than ErrAuthentication,
// which they wrap (SDK-07, SDK-10):
var (
	// ErrCredentialExpired: the credential's exp passed, by PostgreSQL's
	// clock. An event stream that ends on it tells its client to sign in
	// again rather than that its rights changed.
	ErrCredentialExpired = fmt.Errorf("%w: credential expired", ErrAuthentication)
	// ErrActivationRequired: an application token, current in every other
	// respect, whose subject never had an activation of that application.
	// The person must accept an invitation first. A departed member, a
	// revoked application or a withdrawn client stay ErrAuthentication.
	ErrActivationRequired = fmt.Errorf("%w: activation required", ErrAuthentication)
)

// applicationLeeway is how far ahead of PostgreSQL's clock an application
// token's iat and nbf may be, as in the verifier (SDK-18). exp has none.
const applicationLeeway = "interval '30 seconds'"

type Organization struct {
	ID            string    `json:"id"`
	Name          string    `json:"name"`
	Status        string    `json:"status"`
	PolicyVersion int64     `json:"policy_version"`
	CreatedAt     time.Time `json:"created_at"`
}

func ScanOrganization(row pgx.Row) (Organization, error) {
	var o Organization
	err := row.Scan(&o.ID, &o.Name, &o.Status, &o.PolicyVersion, &o.CreatedAt)
	return o, err
}

type CurrentOrganization struct {
	Organization Organization `json:"organization"`
	PrincipalID  string       `json:"principal_id"`
	DisplayName  string       `json:"display_name"`
	Role         string       `json:"role"`
}

// Application identifies the verified application token and its activation.
type Application struct {
	Tenant, App, Subject, Token string
	Generation                  int64
	Issued, NotBefore, Expires  time.Time
	Scopes                      []string
}

// SnapshotTx reads authority without row locks. Content projections use a read-only
// REPEATABLE READ snapshot. The early audit rights check uses it before the
// horizon wait and rechecks rights with locks before returning any events.
type SnapshotTx struct{ pgx.Tx }

// activeOrganization serializes admissions with revocations at the organization row.
func activeOrganization(ctx context.Context, tx pgx.Tx, tenant string) (Organization, error) {
	query := "SELECT id,name,status,policy_version,created_at FROM organizations WHERE id=$1"
	if _, snapshot := tx.(SnapshotTx); !snapshot {
		query += " FOR KEY SHARE"
	}
	o, err := ScanOrganization(tx.QueryRow(ctx, query, tenant))
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && o.Status != "active") {
		return Organization{}, ErrAuthentication
	}
	return o, err
}

// ResolveDelegation holds the organization's row FOR KEY SHARE until the
// transaction ends, then reads the principal, its membership, the issuer, the
// trust and the key without a lock (v0.1.0 audit, P-07; ADR 001, "Changes
// after the v0.1.0 audit"). Every transaction that revokes or changes one of
// these rows, a JTI tombstone included, takes the organization's row FOR
// UPDATE first, the one row lock FOR KEY SHARE conflicts with: a revocation
// waits for an admission authorized before it, and an admission that waited
// for a revocation reads it. FOR KEY SHARE lets the other updates of the row,
// and other admissions, through. No row is created by this function.
func ResolveDelegation(ctx context.Context, tx pgx.Tx, v delegatedidentity.VerifiedIdentity) (CurrentOrganization, error) {
	var current CurrentOrganization
	if strings.HasPrefix(v.Issuer, individualidentity.Prefix) {
		key, ok := individualidentity.Key(v.Issuer)
		if !ok || individualidentity.Subject(key) != v.Subject || v.Audience != v.TenantID {
			return current, ErrAuthentication
		}
	}
	o, err := activeOrganization(ctx, tx, v.TenantID)
	if err != nil {
		return current, err
	}
	current.Organization = o
	var status string
	err = tx.QueryRow(ctx, `SELECT id,display_name,status FROM principals
        WHERE tenant_id=$1 AND kind='user' AND issuer=$2 AND subject=$3`, v.TenantID, v.Issuer, v.Subject).Scan(&current.PrincipalID, &current.DisplayName, &status)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != "active") {
		return CurrentOrganization{}, ErrAuthentication
	}
	if err != nil {
		return CurrentOrganization{}, err
	}
	err = tx.QueryRow(ctx, `SELECT role,status FROM memberships WHERE tenant_id=$1 AND principal_id=$2`, v.TenantID, current.PrincipalID).Scan(&current.Role, &status)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && status != "active") {
		return CurrentOrganization{}, ErrAuthentication
	}
	if err != nil {
		return CurrentOrganization{}, err
	}
	var issuer string
	err = tx.QueryRow(ctx, `SELECT issuer FROM delegation_issuers WHERE tenant_id=$1 AND issuer=$2`, v.TenantID, v.Issuer).Scan(&issuer)
	if errors.Is(err, pgx.ErrNoRows) {
		return CurrentOrganization{}, ErrAuthentication
	}
	if err != nil {
		return CurrentOrganization{}, err
	}
	var fingerprint []byte
	var minimum time.Time
	var generation int64
	var held bool
	err = tx.QueryRow(ctx, `SELECT fingerprint,status,minimum_iat,generation,max_ttl_nanoseconds IS NOT NULL FROM delegation_trusts
		WHERE tenant_id=$1 AND issuer=$2 AND audience=$3`, v.TenantID, v.Issuer, v.Audience).Scan(&fingerprint, &status, &minimum, &generation, &held)
	if errors.Is(err, pgx.ErrNoRows) {
		return CurrentOrganization{}, ErrAuthentication
	}
	if err != nil {
		return CurrentOrganization{}, err
	}
	verified := bytes.Equal(fingerprint, v.TrustFingerprint[:])
	if held {
		// The signing key must still be valid: not retired, and its overlap
		// not ended. The identity was verified with the whole registered trust
		// or with this key alone; either fingerprint must be the current one.
		// A trust installed before its keys were held here (migration 0034)
		// has only its fingerprint, checked as before.
		var keyFingerprint []byte
		var keyValid bool
		err = tx.QueryRow(ctx, `SELECT fingerprint,retired_at IS NULL AND (expires_at IS NULL OR expires_at>clock_timestamp()) FROM delegation_keys
			WHERE tenant_id=$1 AND issuer=$2 AND audience=$3 AND key_id=$4`, v.TenantID, v.Issuer, v.Audience, v.KeyID).Scan(&keyFingerprint, &keyValid)
		if errors.Is(err, pgx.ErrNoRows) {
			return CurrentOrganization{}, ErrAuthentication
		}
		if err != nil {
			return CurrentOrganization{}, err
		}
		verified = keyValid && (verified || bytes.Equal(keyFingerprint, v.TrustFingerprint[:]))
	}
	if status != "active" || generation != v.TrustGeneration || generation <= 0 || !verified || v.IssuedAt.Before(minimum) {
		return CurrentOrganization{}, ErrAuthentication
	}
	var revoked, expired, validTime bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM delegation_revocations WHERE tenant_id=$1 AND issuer=$2 AND token_id=$3),
		$4::timestamptz<=clock_timestamp(),
		$4::timestamptz>clock_timestamp() AND $5::timestamptz<=clock_timestamp() AND $6::timestamptz<=clock_timestamp()`, v.TenantID, v.Issuer, v.TokenID, v.ExpiresAt, v.IssuedAt, v.NotBefore).Scan(&revoked, &expired, &validTime)
	if err != nil {
		return CurrentOrganization{}, err
	}
	if !revoked && expired {
		return CurrentOrganization{}, ErrCredentialExpired
	}
	if revoked || !validTime {
		return CurrentOrganization{}, ErrAuthentication
	}
	return current, nil
}

// ResolveServiceToken rechecks that the organization, the technical account, its
// membership and the token are all current. Every mutation of these rows
// holds the organization row FOR UPDATE, so FOR KEY SHARE on it, held until
// this transaction ends, excludes a concurrent revocation; the other rows are
// read without a lock (P-07, as resolveTenant).
func ResolveServiceToken(ctx context.Context, tx pgx.Tx, tenant, token string) (CurrentOrganization, error) {
	var current CurrentOrganization
	o, err := activeOrganization(ctx, tx, tenant)
	if err != nil {
		return current, err
	}
	current.Organization = o
	var status, membership string
	err = tx.QueryRow(ctx, `SELECT p.id,p.display_name,p.status,m.role,m.status
        FROM service_tokens t
        JOIN principals p ON (p.tenant_id,p.id)=(t.tenant_id,t.principal_id)
        JOIN memberships m ON (m.tenant_id,m.principal_id)=(p.tenant_id,p.id)
        WHERE t.id=$1 AND t.tenant_id=$2 AND p.kind='service'
          AND t.revoked_at IS NULL AND t.expires_at>clock_timestamp()`, token, tenant).Scan(&current.PrincipalID, &current.DisplayName, &status, &current.Role, &membership)
	if errors.Is(err, pgx.ErrNoRows) {
		// Said only of an unrevoked token whose lifetime ended.
		var expired bool
		err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM service_tokens WHERE id=$1 AND tenant_id=$2 AND revoked_at IS NULL AND expires_at<=clock_timestamp())`, token, tenant).Scan(&expired)
		if err == nil && expired {
			err = ErrCredentialExpired
		} else if err == nil {
			err = ErrAuthentication
		}
		return CurrentOrganization{}, err
	}
	if err != nil {
		return CurrentOrganization{}, err
	}
	if status != "active" || membership != "active" {
		return CurrentOrganization{}, ErrAuthentication
	}
	return current, nil
}

// ResolveApplication holds the organization's row FOR KEY SHARE until the
// transaction ends and reads the application, its activation, its principals
// and the membership without a lock, as resolveTenant does (P-07): every
// transaction that revokes or changes them takes that row FOR UPDATE first.
func ResolveApplication(ctx context.Context, tx pgx.Tx, b Application) (CurrentOrganization, error) {
	var current CurrentOrganization
	o, err := activeOrganization(ctx, tx, b.Tenant)
	if err != nil {
		return current, err
	}
	current.Organization = o
	err = tx.QueryRow(ctx, `SELECT p.id,p.display_name,m.role FROM applications a
        JOIN principals signer ON signer.id=a.signing_principal AND signer.status='active'
        JOIN principals integration ON integration.id=a.id AND integration.status='active'
        JOIN app_activations v ON v.app_id=a.id AND NOT v.disabled
        JOIN principals p ON (p.tenant_id,p.id)=(v.tenant_id,v.principal_id)
        JOIN memberships m ON (m.tenant_id,m.principal_id)=(p.tenant_id,p.id)
        WHERE a.tenant_id=$1 AND a.id=$2 AND a.generation=$3 AND a.minimum_iat<=$6 AND p.issuer=a.issuer AND p.subject=$4
        AND p.status='active' AND m.status='active' AND $5>clock_timestamp()
        AND $6<=clock_timestamp()+`+applicationLeeway+` AND $7<=clock_timestamp()+`+applicationLeeway, b.Tenant, b.App, b.Generation, b.Subject, b.Expires, b.Issued, b.NotBefore).Scan(&current.PrincipalID, &current.DisplayName, &current.Role)
	if errors.Is(err, pgx.ErrNoRows) {
		err = unresolvedApplication(ctx, tx, b)
	}
	return current, err
}

// unresolvedApplication says why a verified application token resolves to
// no member: ErrCredentialExpired once its exp passed; ErrActivationRequired
// while the application is current, the token's times are valid and its
// subject never had an activation, disabled ones included, of an
// application of the same issuer and client ID; otherwise ErrAuthentication.
// The other applications are those of a client that moved to another
// organization (ADR 001, S-10): the members it had there keep their 401. It
// looks up the token's own subject only.
func unresolvedApplication(ctx context.Context, tx pgx.Tx, b Application) error {
	var expired, current, activated bool
	err := tx.QueryRow(ctx, `SELECT $1::timestamptz<=clock_timestamp(),
        EXISTS(SELECT 1 FROM applications a
          JOIN principals signer ON signer.id=a.signing_principal AND signer.status='active'
          JOIN principals integration ON integration.id=a.id AND integration.status='active'
          WHERE a.tenant_id=$2 AND a.id=$3 AND a.generation=$4 AND a.minimum_iat<=$5)
        AND $5::timestamptz<=clock_timestamp()+`+applicationLeeway+` AND $6::timestamptz<=clock_timestamp()+`+applicationLeeway+`,
        EXISTS(SELECT 1 FROM applications current JOIN applications a ON (a.issuer,a.client_id)=(current.issuer,current.client_id)
          JOIN app_activations v ON (v.tenant_id,v.app_id)=(a.tenant_id,a.id)
          JOIN principals p ON (p.tenant_id,p.id)=(v.tenant_id,v.principal_id)
          WHERE current.tenant_id=$2 AND current.id=$3 AND p.issuer=a.issuer AND p.subject=$7)`,
		b.Expires, b.Tenant, b.App, b.Generation, b.Issued, b.NotBefore, b.Subject).Scan(&expired, &current, &activated)
	switch {
	case err != nil:
		return err
	case expired:
		return ErrCredentialExpired
	case current && !activated:
		return ErrActivationRequired
	}
	return ErrAuthentication
}
