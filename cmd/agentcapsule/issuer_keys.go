package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
)

type issuerMetadata struct {
	Issuer        string   `json:"issuer"`
	Authorization string   `json:"authorization_endpoint"`
	Token         string   `json:"token_endpoint"`
	JWKS          string   `json:"jwks_uri"`
	ResponseTypes []string `json:"response_types_supported"`
	Grants        []string `json:"grant_types_supported"`
	Challenges    []string `json:"code_challenge_methods_supported"`
}

type publishedKey struct {
	appKey
	Alg, Use string
	Ops      []string `json:"key_ops"`
}

// discoverIssuer reads the issuer's HTTPS discovery document and JWKS. It
// returns the advertised PKCE method: S256, or unadvertised.
func discoverIssuer(ctx context.Context, h *http.Client, issuer string) (string, []publishedKey, error) {
	var meta issuerMetadata
	discovery := strings.TrimRight(issuer, "/") + "/.well-known/openid-configuration"
	if err := getIssuerDocument(ctx, h, discovery, &meta); err != nil {
		return "", nil, fmt.Errorf("OIDC discovery: %w", err)
	}
	if meta.Issuer != issuer {
		return "", nil, errors.New("OIDC discovery issuer differs from the registration")
	}
	if !httpsEndpoint(meta.Authorization) || !httpsEndpoint(meta.Token) || !httpsEndpoint(meta.JWKS) {
		return "", nil, errors.New("OIDC discovery requires HTTPS authorization, token and JWKS endpoints")
	}
	if !slices.Contains(meta.ResponseTypes, "code") || (meta.Grants != nil && !slices.Contains(meta.Grants, "authorization_code")) {
		return "", nil, errors.New("OIDC discovery does not support the authorization code flow")
	}
	pkce := "unadvertised"
	if meta.Challenges != nil {
		if !slices.Contains(meta.Challenges, "S256") {
			return "", nil, errors.New("OIDC discovery excludes S256 PKCE")
		}
		pkce = "S256"
	}
	var jwks struct {
		Keys []publishedKey `json:"keys"`
	}
	if err := getIssuerDocument(ctx, h, meta.JWKS, &jwks); err != nil {
		return "", nil, fmt.Errorf("OIDC JWKS: %w", err)
	}
	return pkce, jwks.Keys, nil
}

// keyFingerprint is the key's RFC 7638 SHA-256 thumbprint.
func keyFingerprint(k appKey) string {
	canonical, _ := json.Marshal(struct {
		E   string `json:"e"`
		Kty string `json:"kty"`
		N   string `json:"n"`
	}{k.E, k.Kty, k.N})
	sum := sha256.Sum256(canonical)
	return "SHA256:" + base64.RawURLEncoding.EncodeToString(sum[:])
}

var keyFingerprintPattern = regexp.MustCompile(`^SHA256:[A-Za-z0-9_-]{43}$`)

// rsaBits returns the modulus size of a key the API accepts (2,048 to 8,192
// bits, odd modulus and exponent), or 0.
func rsaBits(k appKey) int {
	n, err := base64.RawURLEncoding.Strict().DecodeString(k.N)
	if err != nil {
		return 0
	}
	e, err := base64.RawURLEncoding.Strict().DecodeString(k.E)
	if err != nil || len(e) == 0 || len(e) > 4 {
		return 0
	}
	modulus, exponent := new(big.Int).SetBytes(n), new(big.Int).SetBytes(e).Int64()
	if modulus.BitLen() < 2048 || modulus.BitLen() > 8192 || modulus.Bit(0) != 1 || exponent < 3 || exponent > 2147483647 || exponent%2 == 0 {
		return 0
	}
	return modulus.BitLen()
}

type signingKey struct {
	appKey
	bits        int
	fingerprint string
}

// signingKeys keeps the RS256 signing keys the API can pin.
func signingKeys(keys []publishedKey) ([]signingKey, error) {
	var kept []signingKey
	kids := map[string]bool{}
	for _, k := range keys {
		if k.Kty != "RSA" || k.Use != "sig" || (k.Alg != "" && k.Alg != "RS256") || (k.Ops != nil && !slices.Contains(k.Ops, "verify")) {
			continue
		}
		bits := rsaBits(k.appKey)
		if bits == 0 || k.Kid == "" || len(k.Kid) > 200 || strings.ContainsFunc(k.Kid, func(r rune) bool { return r < 32 || r == 127 }) {
			continue
		}
		if kids[k.Kid] {
			return nil, errors.New("the issuer publishes a duplicate signing key ID")
		}
		kids[k.Kid] = true
		kept = append(kept, signingKey{appKey{"RSA", k.Kid, k.N, k.E}, bits, keyFingerprint(k.appKey)})
	}
	if len(kept) == 0 {
		return nil, errors.New("the issuer publishes no RS256 signing key of 2,048 to 8,192 bits")
	}
	if len(kept) > 8 {
		return nil, errors.New("the issuer publishes more than 8 RS256 signing keys")
	}
	return kept, nil
}

// takeKeyFingerprints removes the repeatable --key-fingerprint option.
func takeKeyFingerprints(args []string) ([]string, []string, error) {
	rest := make([]string, 0, len(args))
	var found []string
	for i := 0; i < len(args); i++ {
		name, value, inline := strings.Cut(args[i], "=")
		if name != "--key-fingerprint" {
			rest = append(rest, args[i])
			continue
		}
		if !inline && i+1 < len(args) {
			i++
			value = args[i]
		}
		if !keyFingerprintPattern.MatchString(value) {
			return nil, nil, errors.New("--key-fingerprint expects SHA256: and a 43-character base64url thumbprint")
		}
		found = append(found, value)
	}
	return rest, found, nil
}

func interactiveTerminal(in io.Reader, errout io.Writer) bool {
	for _, s := range []any{in, errout} {
		f, ok := s.(*os.File)
		if !ok {
			return false
		}
		st, err := f.Stat()
		if err != nil || st.Mode()&os.ModeCharDevice == 0 {
			return false
		}
	}
	return true
}

// pinIssuerKeys reads a registration's issuer keys over HTTPS and adds them
// once the operator has confirmed their fingerprints: with confirmed, or
// by answering yes on prompt.
func (cli console) pinIssuerKeys(ctx context.Context, body map[string]any, ca string, confirmed []string, prompt io.Reader) error {
	issuer, _ := body["issuer"].(string)
	if !httpsEndpoint(issuer) || strings.Contains(issuer, "?") {
		return errors.New("expected an HTTPS issuer without a query in the registration")
	}
	h, err := httpsClient(ca)
	if err != nil {
		return err
	}
	defer h.CloseIdleConnections()
	_, published, err := discoverIssuer(ctx, h, issuer)
	if err != nil {
		return err
	}
	keys, err := signingKeys(published)
	if err != nil {
		return err
	}
	fmt.Fprintf(cli.errout, "Issuer %s publishes %d RS256 signing key(s):\n", issuer, len(keys))
	for _, k := range keys {
		fmt.Fprintf(cli.errout, "  kid=%s bits=%d fingerprint=%s\n", k.Kid, k.bits, k.fingerprint)
	}
	if len(confirmed) > 0 {
		want := map[string]bool{}
		for _, f := range confirmed {
			want[f] = true
		}
		var unconfirmed []string
		for _, k := range keys {
			if !want[k.fingerprint] {
				unconfirmed = append(unconfirmed, k.Kid)
			}
			delete(want, k.fingerprint)
		}
		if len(unconfirmed) > 0 || len(want) > 0 {
			var missing []string
			for f := range want {
				missing = append(missing, f)
			}
			slices.Sort(missing)
			return fmt.Errorf("the issuer's signing keys differ from --key-fingerprint: unconfirmed key IDs [%s], not published [%s]",
				strings.Join(unconfirmed, " "), strings.Join(missing, " "))
		}
	} else {
		if prompt == nil {
			return errors.New("confirm the issuer's signing keys: repeat --key-fingerprint with each fingerprint above, checked with the identity provider's operator, or run in a terminal")
		}
		fmt.Fprintf(cli.errout, "Pin these keys for the registration? Type yes to confirm: ")
		line, _ := bufio.NewReader(prompt).ReadString('\n')
		if strings.TrimSpace(line) != "yes" {
			return errors.New("the issuer's signing keys were not confirmed")
		}
	}
	pinned := make([]map[string]string, 0, len(keys))
	for _, k := range keys {
		pinned = append(pinned, map[string]string{"kty": k.Kty, "kid": k.Kid, "n": k.N, "e": k.E})
	}
	body["verification_keys"] = pinned
	return nil
}

// resolveRegistrationKeys completes app register when the registration has
// no verification_keys. A registration with keys is sent as written.
func (cli console) resolveRegistrationKeys(ctx context.Context, a *action, ca string, confirmed []string, prompt io.Reader) error {
	var body map[string]any
	if err := json.Unmarshal(a.body, &body); err != nil {
		return err
	}
	if _, given := body["verification_keys"]; given {
		if len(confirmed) > 0 {
			return usageError{errors.New("--key-fingerprint applies only to a registration without verification_keys")}
		}
		return nil
	}
	if err := cli.pinIssuerKeys(ctx, body, ca, confirmed, prompt); err != nil {
		return err
	}
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}
	a.body = data
	return nil
}
