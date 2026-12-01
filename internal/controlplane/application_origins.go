package controlplane

import (
	"context"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Browser access (SDK-01; ADR 001, "Changes for the SDK APP"). The API
// answers cross-origin requests from the origins of the redirect URIs of the
// active registered applications only: an application's pages call the API
// from the site its members sign in to.

// hostLabel is one label of an ASCII host name, in lower case. A host in
// Unicode is registered in its ASCII form (xn--...), which browsers send.
var hostLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// applicationOrigin is the origin a browser sends from the site of a redirect
// URI: https://, the lowercase host, and the port unless 443. A URI whose
// origin this cannot be sure of gives none.
func applicationOrigin(uri string) (string, bool) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" || u.User != nil || u.Opaque != "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if a, err := netip.ParseAddr(host); err == nil {
		if a.Zone() != "" {
			return "", false
		}
		if host = a.String(); a.Is6() {
			host = "[" + host + "]"
		}
	} else {
		if len(host) > 253 {
			return "", false
		}
		for _, label := range strings.Split(host, ".") {
			if !hostLabel.MatchString(label) {
				return "", false
			}
		}
	}
	origin := "https://" + host
	switch port := u.Port(); {
	case port == "" || port == "443":
	case port[0] == '0':
		return "", false
	default:
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return "", false
		}
		origin += ":" + port
	}
	return origin, true
}

// ApplicationOrigins lists the origins of the redirect URIs of the
// applications that are active, whose signing keys are current, whose client
// the platform operator approved, in an active organization: those whose
// members can sign in. It reads no tenant input and runs without a
// principal; the API keeps the list in memory.
func (s *Store) ApplicationOrigins(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT uri FROM applications a
        JOIN principals integration ON (integration.tenant_id,integration.id)=(a.tenant_id,a.id) AND integration.status='active'
        JOIN principals signer ON signer.id=a.signing_principal AND signer.status='active'
        JOIN application_clients c ON (c.tenant_id,c.issuer,c.client_id)=(a.tenant_id,a.issuer,a.client_id)
        JOIN organizations o ON o.id=a.tenant_id AND o.status='active'
        CROSS JOIN LATERAL unnest(a.redirect_uris) AS uri`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var origins []string
	for rows.Next() {
		var uri string
		if err = rows.Scan(&uri); err != nil {
			return nil, err
		}
		if origin, ok := applicationOrigin(uri); ok {
			origins = append(origins, origin)
		}
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	slices.Sort(origins)
	return slices.Compact(origins), nil
}
