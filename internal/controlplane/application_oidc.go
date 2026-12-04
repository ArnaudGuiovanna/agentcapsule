package controlplane

import (
	"context"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane/identity"
	"github.com/golang-jwt/jwt/v5"
	"github.com/jackc/pgx/v5"
)

// OIDCKey is a pinned public RSA signing key from the issuer's JWKS. The
// verifier never follows a token-supplied URL, and never accepts an ID token.
type OIDCKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

func (k OIDCKey) key() (*rsa.PublicKey, error) {
	n, err := base64.RawURLEncoding.Strict().DecodeString(k.N)
	if err != nil {
		return nil, ErrInput
	}
	e, err := base64.RawURLEncoding.Strict().DecodeString(k.E)
	if err != nil || len(e) == 0 || len(e) > 4 {
		return nil, ErrInput
	}
	exponent := new(big.Int).SetBytes(e).Int64()
	number := new(big.Int).SetBytes(n)
	if k.Kty != "RSA" || !validOrganizationText(k.Kid, 200) || number.BitLen() < 2048 || number.BitLen() > 8192 || number.Bit(0) != 1 || exponent < 3 || exponent > 2147483647 || exponent%2 == 0 {
		return nil, ErrInput
	}
	return &rsa.PublicKey{N: number, E: int(exponent)}, nil
}

func validOIDCKeys(keys []OIDCKey) bool {
	if len(keys) == 0 || len(keys) > 8 {
		return false
	}
	seen := map[string]bool{}
	for _, k := range keys {
		if _, err := k.key(); err != nil || seen[k.Kid] {
			return false
		}
		seen[k.Kid] = true
	}
	return true
}

type appClaims struct {
	jwt.RegisteredClaims
	AuthorizedParty string `json:"azp"`
	ClientID        string `json:"client_id"`
	Type            string `json:"typ"`
	// Scope is the RFC 9068 claim, a space-separated string; SCP is read
	// only without it (SDK-18): Microsoft Entra ID's string, Okta's array.
	Scope         *string  `json:"scope"`
	SCP           scpClaim `json:"scp"`
	Email         string   `json:"email"`
	VerifiedEmail bool     `json:"email_verified"`
	// Name, GivenName and FamilyName give the member's real name (ADR 028
	// §3.2, memberName).
	Name       claimText `json:"name"`
	GivenName  claimText `json:"given_name"`
	FamilyName claimText `json:"family_name"`
}

// scpClaim is a scp claim: a space-separated string or an array of strings.
// Any other JSON refuses the token.
type scpClaim []string

func (s *scpClaim) UnmarshalJSON(raw []byte) error {
	var text string
	if err := json.Unmarshal(raw, &text); err == nil {
		*s = strings.Fields(text)
		return nil
	}
	var list []string
	if err := json.Unmarshal(raw, &list); err != nil {
		return ErrAuthentication
	}
	*s = list
	return nil
}

// scopes are the scopes the token claims: scope when present, else scp.
func (c appClaims) scopes() []string {
	if c.Scope != nil {
		return strings.Fields(*c.Scope)
	}
	return c.SCP
}

// applicationScopes are the scopes an application token may carry, eleven
// at most; the verifier drops any other. The six of the SDK's plan, then
// the three of the manager area (ADR 027), which only the manager routes
// accept, then an agent owner's settings (ADR 028), which only the owner's
// path of the name and inbound routes accepts, and the agents a manager
// creates and configures (ADR 028 §8), which only their routes accept.
var applicationScopes = []string{"org:read", "agent:read", "agent:invoke", "agent:content:read", "member:accept", "member:invite",
	scopeManagedTeamRead, scopeManagedMemberRead, scopeManagedMemberManage, scopeOwnedAgentConfigure, scopeManagedAgentManage}

// appTokenLeeway is how far ahead of the API's clock, and of PostgreSQL's,
// an application token's iat and nbf may be: an identity provider whose
// clock runs a little ahead does not refuse the tokens it just issued. exp
// has none (SDK-18).
const appTokenLeeway = 30 * time.Second

// Only the verifier constructs the binding. The same claims are authenticated
// by the AEAD if serialized in a short-lived private download link.
type appBinding = identity.Application

func (c appClaims) client() string {
	if c.ClientID != "" {
		return c.ClientID
	}
	return c.AuthorizedParty
}

func selectApplication(raw string) (appClaims, bool) {
	var c appClaims
	if len(raw) > 8192 {
		return c, false
	}
	t, _, err := jwt.NewParser().ParseUnverified(raw, &c)
	return c, err == nil && t.Method.Alg() == "RS256" && c.Issuer != "" && c.client() != ""
}

func verifyAppToken(v Application, raw string, now time.Time) (appClaims, appBinding, error) {
	var c appClaims
	var b appBinding
	if v.Status != "active" || len(raw) > 8192 {
		return c, b, ErrAuthentication
	}
	t, err := jwt.ParseWithClaims(raw, &c, func(t *jwt.Token) (any, error) {
		kid, ok := t.Header["kid"].(string)
		if !ok {
			return nil, ErrAuthentication
		}
		for _, k := range v.VerificationKeys {
			if k.Kid == kid {
				return k.key()
			}
		}
		return nil, ErrAuthentication
	}, jwt.WithValidMethods([]string{"RS256"}), jwt.WithIssuer(v.Issuer), jwt.WithAudience(v.Audience), jwt.WithExpirationRequired(), jwt.WithIssuedAt(),
		jwt.WithLeeway(appTokenLeeway), jwt.WithTimeFunc(func() time.Time { return now }))
	// The leeway is for iat and nbf: exp is checked again without it.
	if err != nil || !t.Valid || !now.Before(c.ExpiresAt.Time) || !validOrganizationText(c.Subject, 255) || !validOrganizationText(c.ID, 200) || c.IssuedAt == nil || c.IssuedAt.Before(v.minimumIAT) || c.ExpiresAt.Sub(c.IssuedAt.Time) > time.Hour || !c.ExpiresAt.After(c.IssuedAt.Time) || c.client() != v.ClientID || c.AuthorizedParty != "" && c.AuthorizedParty != v.ClientID {
		return c, b, ErrAuthentication
	}
	// An access token says it is one, so that an ID token or another JWT of
	// the same issuer cannot stand in for it: RFC 9068's header, or
	// Keycloak's claim. A Microsoft Entra ID v2 access token (header typ
	// JWT, no typ claim) is refused.
	typ, _ := t.Header["typ"].(string)
	if typ != "at+jwt" && c.Type != "Bearer" {
		return c, b, ErrAuthentication
	}
	b = appBinding{Tenant: v.TenantID, App: v.ID, Subject: c.Subject, Token: c.ID, Generation: v.Generation, Issued: c.IssuedAt.Time, Expires: c.ExpiresAt.Time}
	if c.NotBefore != nil {
		b.NotBefore = c.NotBefore.Time
	}
	for _, scope := range c.scopes() {
		if slices.Contains(applicationScopes, scope) {
			b.Scopes = append(b.Scopes, scope)
		}
	}
	return c, b, nil
}

func (s *Store) authenticateApp(ctx context.Context, raw string, c appClaims) (Principal, error) {
	tx, err := s.begin(ctx)
	if err != nil {
		return Principal{}, err
	}
	defer rollback(tx)
	// The client's approval names the one organization its tokens reach
	// (application_clients.go): an issuer and client ID are registered once
	// per organization, and approved for one organization at most.
	v, err := scanApp(tx.QueryRow(ctx, appSelect+`JOIN application_clients c ON (c.tenant_id,c.issuer,c.client_id)=(a.tenant_id,a.issuer,a.client_id)
        WHERE c.issuer=$1 AND c.client_id=$2`, c.Issuer, c.client()))
	if errors.Is(err, ErrNotFound) {
		return Principal{}, ErrAuthentication
	}
	if err != nil {
		return Principal{}, err
	}
	verified, b, err := verifyAppToken(v, raw, time.Now())
	if err != nil {
		return Principal{}, err
	}
	current, err := identity.ResolveApplication(ctx, tx, b)
	if errors.Is(err, ErrActivationRequired) {
		return Principal{}, &activationRequired{tenant: b.Tenant, principal: applicationStableID("prn", b.App, b.Subject)}
	}
	if err != nil {
		return Principal{}, err
	}
	// The member's real name follows the identity provider's (ADR 028
	// §3.2), for the principals this application registered only: a
	// member registered with the CLI keeps the name an administrator gave.
	if name, ok := verified.memberName(); ok && name != current.DisplayName && current.PrincipalID == applicationStableID("prn", b.App, b.Subject) {
		if err = refreshMemberName(ctx, tx, b.Tenant, current.PrincipalID, current.Role, name, b.Issued); err != nil {
			return Principal{}, err
		}
	}
	return Principal{Kind: "tenant", ID: current.PrincipalID, TokenID: b.Token, TenantID: b.Tenant, Scopes: slices.Clone(b.Scopes), app: &b}, commit(ctx, tx)
}

// refreshMemberName records the name an application token issued at
// issued gives its member, in the authentication's transaction, if no
// token issued at or after it set the stored name: a token issued earlier
// and still valid never sets an older name back. Concurrent requests with
// the same token change it once. The change is audited (member.renamed,
// the member as actor and target); the event carries no name.
func refreshMemberName(ctx context.Context, tx pgx.Tx, tenant, principal, role, name string, issued time.Time) error {
	tag, err := tx.Exec(ctx, `UPDATE principals SET display_name=$3,display_name_iat=$4
        WHERE tenant_id=$1 AND id=$2 AND kind='user' AND display_name<>$3 AND (display_name_iat IS NULL OR display_name_iat<$4)`,
		tenant, principal, name, issued)
	if err != nil || tag.RowsAffected() != 1 {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO tenant_member_audit(id,tenant_id,actor_principal_id,target_principal_id,action,previous_role,next_role,changed)
        VALUES($1,$2,$3,$3,'member.renamed',$4,$4,true)`, newID("audit"), tenant, principal, role)
	return err
}

// activationRequired is the ErrActivationRequired of a token's first
// authentication, with what the request limits charge it to: its
// organization, and the principal its subject becomes on accepting an
// invitation (AcceptInvitation).
type activationRequired struct{ tenant, principal string }

func (e *activationRequired) Error() string { return ErrActivationRequired.Error() }
func (e *activationRequired) Unwrap() error { return ErrActivationRequired }

// UnactivatedSubject is the principal that the request limits charge an
// ErrActivationRequired of Authenticate to (SDK-10). It authorizes nothing:
// it holds no credential.
func UnactivatedSubject(err error) (Principal, bool) {
	var a *activationRequired
	if !errors.As(err, &a) {
		return Principal{}, false
	}
	return Principal{Kind: "tenant", TenantID: a.tenant, ID: a.principal}, true
}
