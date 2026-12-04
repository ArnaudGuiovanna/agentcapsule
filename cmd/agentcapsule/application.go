package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

type appKey struct {
	Kty, Kid, N, E string
}

// appPolicy is what a manager needs to invite: the policy and its teams.
type appPolicy struct {
	ID           string   `json:"id"`
	AllowedTeams []string `json:"allowed_teams"`
	ManagerIDs   []string `json:"manager_ids"`
}

type registration struct {
	ID               string      `json:"id"`
	Tenant           string      `json:"tenant_id"`
	Issuer           string      `json:"issuer"`
	ClientID         string      `json:"client_id"`
	Audience         string      `json:"audience"`
	RedirectURIs     []string    `json:"redirect_uris"`
	Policies         []string    `json:"policy_ids"`
	PolicyDetails    []appPolicy `json:"policies"`
	Status           string      `json:"status"`
	VerificationKeys []appKey    `json:"verification_keys"`
}

// appScopes are the scopes a signed-in member's client may request: the
// identity, then the eleven an application token can carry: a member's,
// with owned-agent:configure for the agents they own (ADR 028), then a
// manager's, the last four for a manager's area only (ADR 027, ADR 028).
// The SDK's PERSON_SCOPES and MANAGER_AREA_SCOPES and
// docs/api/app-connection.schema.json list the same.
var appScopes = []string{"openid", "email", "org:read", "agent:read", "agent:invoke", "agent:content:read", "member:accept", "owned-agent:configure", "member:invite",
	"managed-team:read", "managed-member:read", "managed-member:manage", "managed-agent:manage"}

func (a registration) discoveryURL() string {
	return strings.TrimRight(a.Issuer, "/") + "/.well-known/openid-configuration"
}

func (cli console) applicationCommand(ctx context.Context, a action, c connection, r reply, issuerCA string) error {
	var app registration
	u, _ := url.ParseRequestURI(a.path) // buildAction validated the API route.
	if json.Unmarshal(r.Data, &app) != nil || app.ID == "" || app.ID != strings.TrimPrefix(u.Path, "/v1/applications/") ||
		app.Tenant != c.Organization || app.Issuer == "" {
		return errors.New("invalid application connection response")
	}
	if a.name == "app verify" {
		return cli.verifyApplication(ctx, app, issuerCA, r.RequestID)
	}
	// Select public fields for the developer handoff, including for disabled
	// registrations (docs/api/app-connection.schema.json).
	handoff := map[string]any{"api_url": c.URL, "application_id": app.ID, "organization_id": app.Tenant, "issuer": app.Issuer,
		"discovery_url": app.discoveryURL(), "client_id": app.ClientID, "audience": app.Audience,
		"redirect_uris": app.RedirectURIs, "policy_ids": app.Policies, "status": app.Status,
		"response_type": "code", "code_challenge_method": "S256", "scopes": appScopes}
	if app.PolicyDetails != nil {
		for _, pol := range app.PolicyDetails {
			if pol.ID == "" || pol.AllowedTeams == nil || pol.ManagerIDs == nil {
				return errors.New("invalid application connection response")
			}
		}
		handoff["policies"] = app.PolicyDetails
	}
	return cli.print(handoff, r.RequestID)
}

func httpsEndpoint(raw string) bool {
	u, err := url.Parse(raw)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.User == nil && !strings.Contains(raw, "#")
}

// Discovery and JWKS use public requests on a separate client with the issuer's trust roots.
func getIssuerDocument(ctx context.Context, h *http.Client, raw string, dst any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, raw, nil)
	if err != nil {
		return errors.New("invalid issuer endpoint")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := h.Do(req)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		var transport *url.Error
		if errors.As(err, &transport) {
			err = transport.Err
		}
		return fmt.Errorf("issuer transport: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("issuer returned HTTP %d", resp.StatusCode)
	}
	data, err := readBounded(resp.Body, maxDocument)
	if err != nil {
		return err
	}
	if json.Unmarshal(data, dst) != nil {
		return errors.New("invalid issuer document")
	}
	return nil
}

func (cli console) verifyApplication(ctx context.Context, app registration, ca, requestID string) error {
	if app.Status != "active" {
		return errors.New("application is not active")
	}
	if !httpsEndpoint(app.Issuer) || strings.Contains(app.Issuer, "?") {
		return errors.New("expected a registered HTTPS issuer without a query")
	}
	h, err := httpsClient(ca)
	if err != nil {
		return err
	}
	defer h.CloseIdleConnections()
	pkce, keys, err := discoverIssuer(ctx, h, app.Issuer)
	if err != nil {
		return err
	}
	published := make(map[appKey]bool)
	for _, key := range keys {
		if key.Kty == "RSA" && key.Kid != "" && key.N != "" && key.E != "" && (key.Alg == "" || key.Alg == "RS256") && (key.Use == "" || key.Use == "sig") &&
			(key.Ops == nil || slices.Contains(key.Ops, "verify")) {
			published[key.appKey] = true
		}
	}
	if len(app.VerificationKeys) == 0 {
		return errors.New("registration has no pinned verification keys")
	}
	for _, key := range app.VerificationKeys {
		if !published[key] {
			return errors.New("a pinned RS256 signing key is missing or differs from the issuer JWKS")
		}
	}
	return cli.print(map[string]any{"application_id": app.ID, "organization_id": app.Tenant, "issuer": app.Issuer,
		"status": app.Status, "response_type": "code", "advertised_pkce": pkce,
		"matched_pinned_keys": len(app.VerificationKeys), "published_rs256_keys": len(published)}, requestID)
}
