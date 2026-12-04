package controlplane

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"errors"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

// verifyAppToken checks an application member's OIDC access token before any
// database work (docs/api/applications.md, "Connect the member"). These
// cases fix what it accepts from enterprise identity providers (SDK-18).

var oidcTestKey = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func oidcTestApplication() Application {
	k := oidcTestKey()
	return Application{
		ApplicationConfig: ApplicationConfig{Name: "monapp", Issuer: "https://login.example.test/realm", Audience: "agentcapsule-api", ClientID: "monapp",
			VerificationKeys: []OIDCKey{{Kty: "RSA", Kid: "test", N: base64.RawURLEncoding.EncodeToString(k.N.Bytes()), E: "AQAB"}}},
		ID: "app_test", TenantID: "org_test", Status: "active", Generation: 1,
	}
}

// oidcTestToken signs a token for oidcTestApplication at now: a Keycloak
// token by default, changed by edit (a nil value removes a claim) and with
// the header typ given ("" for none).
func oidcTestToken(t *testing.T, now time.Time, typ string, edit map[string]any) string {
	t.Helper()
	c := jwt.MapClaims{"iss": "https://login.example.test/realm", "aud": "agentcapsule-api", "sub": "alice", "jti": "jti-alice", "azp": "monapp",
		"typ": "Bearer", "iat": now.Add(-time.Second).Unix(), "exp": now.Add(5 * time.Minute).Unix(), "scope": "openid org:read agent:read"}
	for k, v := range edit {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	token := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
	token.Header["kid"] = "test"
	if typ == "" {
		delete(token.Header, "typ")
	} else {
		token.Header["typ"] = typ
	}
	raw, err := token.SignedString(oidcTestKey())
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestApplicationTokenScopes(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		edit map[string]any
		want []string
	}{
		"scope string": {nil, []string{"org:read", "agent:read"}},
		// Microsoft Entra ID puts its scopes in scp, one string.
		"scp string": {map[string]any{"scope": nil, "scp": "agent:invoke agent:content:read"}, []string{"agent:invoke", "agent:content:read"}},
		// Okta puts them in scp, an array.
		"scp array": {map[string]any{"scope": nil, "scp": []string{"org:read", "member:accept"}}, []string{"org:read", "member:accept"}},
		// scope, when present, is the one read, even empty.
		"scope wins":       {map[string]any{"scope": "org:read", "scp": []string{"agent:invoke"}}, []string{"org:read"}},
		"empty scope wins": {map[string]any{"scope": "", "scp": "agent:invoke"}, nil},
		// The same ceiling, whatever the claim.
		"scope ceiling": {map[string]any{"scope": "openid member:manage org:read agent:manage member:invite"}, []string{"org:read", "member:invite"}},
		"scp ceiling":   {map[string]any{"scope": nil, "scp": []string{"application:sync", "agent:read", "audit:read", "agent:read"}}, []string{"agent:read", "agent:read"}},
		"no scope":      {map[string]any{"scope": nil}, nil},
		// The manager scopes (ADR 027) join the ceiling; the organization-wide
		// scopes of the same nouns stay out of it.
		"manager scopes": {map[string]any{"scope": "openid managed-team:read team:read managed-member:read member:read managed-member:manage member:manage team:manage"},
			[]string{"managed-team:read", "managed-member:read", "managed-member:manage"}},
		"manager scp": {map[string]any{"scope": nil, "scp": []string{"org:read", "managed-member:manage"}}, []string{"org:read", "managed-member:manage"}},
		// An agent owner's settings (ADR 028) join it too; the
		// administrators' agent:manage stays out.
		"owner scope": {map[string]any{"scope": "openid agent:manage owned-agent:configure agent:read"}, []string{"owned-agent:configure", "agent:read"}},
		// So does a manager's agents (ADR 028 §8); agent:create stays out.
		"managed agents": {map[string]any{"scope": "openid agent:create managed-agent:manage managed-team:read"}, []string{"managed-agent:manage", "managed-team:read"}},
	} {
		t.Run(name, func(t *testing.T) {
			_, b, err := verifyAppToken(oidcTestApplication(), oidcTestToken(t, now, "", c.edit), now)
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(b.Scopes, c.want) {
				t.Fatalf("scopes %q, want %q", b.Scopes, c.want)
			}
		})
	}
	// A scp that is neither a string nor an array of strings refuses the
	// token.
	for _, scp := range []any{42, []any{"org:read", 7}, map[string]any{"org:read": true}} {
		if _, _, err := verifyAppToken(oidcTestApplication(), oidcTestToken(t, now, "", map[string]any{"scope": nil, "scp": scp}), now); !errors.Is(err, ErrAuthentication) {
			t.Fatalf("scp %v: %v", scp, err)
		}
	}
}

// An access token says that it is one: RFC 9068's header typ at+jwt, or
// Keycloak's claim typ Bearer. A Microsoft Entra ID v2 access token has
// neither (header typ JWT, no typ claim): it cannot be told from an ID token
// or another JWT of the same issuer, and is refused.
func TestApplicationTokenType(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		typ  string
		edit map[string]any
		ok   bool
	}{
		"keycloak claim":      {"JWT", nil, true},
		"rfc 9068 header":     {"at+jwt", map[string]any{"typ": nil}, true},
		"entra v2":            {"JWT", map[string]any{"typ": nil, "scope": nil, "scp": "org:read"}, false},
		"no header, no claim": {"", map[string]any{"typ": nil}, false},
		"id token claim":      {"JWT", map[string]any{"typ": "ID"}, false},
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := verifyAppToken(oidcTestApplication(), oidcTestToken(t, now, c.typ, c.edit), now)
			if c.ok != (err == nil) || err != nil && !errors.Is(err, ErrAuthentication) {
				t.Fatal(err)
			}
		})
	}
}

// iat and nbf may be up to 30 seconds ahead of the API's clock: an identity
// provider whose clock runs a little ahead does not refuse every token just
// issued. exp has no leeway.
func TestApplicationTokenClockLeeway(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		edit map[string]any
		ok   bool
	}{
		"iat 10 s ahead": {map[string]any{"iat": now.Add(10 * time.Second).Unix()}, true},
		"iat 29 s ahead": {map[string]any{"iat": now.Add(29 * time.Second).Unix()}, true},
		"iat 40 s ahead": {map[string]any{"iat": now.Add(40 * time.Second).Unix()}, false},
		"nbf 10 s ahead": {map[string]any{"nbf": now.Add(10 * time.Second).Unix()}, true},
		"nbf 40 s ahead": {map[string]any{"nbf": now.Add(40 * time.Second).Unix()}, false},
		"exp 1 s ago":    {map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(-time.Second).Unix()}, false},
		"exp now":        {map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Unix()}, false},
		"exp 1 s ahead":  {map[string]any{"iat": now.Add(-time.Minute).Unix(), "exp": now.Add(2 * time.Second).Unix()}, true},
		"no iat":         {map[string]any{"iat": nil}, false},
		"no exp":         {map[string]any{"exp": nil}, false},
		"over an hour":   {map[string]any{"exp": now.Add(time.Hour).Unix()}, false},
	} {
		t.Run(name, func(t *testing.T) {
			claims, b, err := verifyAppToken(oidcTestApplication(), oidcTestToken(t, now, "", c.edit), now)
			if c.ok != (err == nil) || err != nil && !errors.Is(err, ErrAuthentication) {
				t.Fatal(err)
			}
			if err == nil && (!b.Issued.Equal(claims.IssuedAt.Time) || !b.Expires.Equal(claims.ExpiresAt.Time)) {
				t.Fatal("binding times", b.Issued, b.Expires)
			}
		})
	}
}
