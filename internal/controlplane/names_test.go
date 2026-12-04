package controlplane

import (
	"strings"
	"testing"
	"time"
)

// ADR 028 §3.1: the name rule refuses what lets one name pass for another
// (bidi, zero-width, line separators, controls) and what does not show
// (blank, padding), and bounds its length in characters and bytes.
func TestTheNameRule(t *testing.T) {
	for name, ok := range map[string]bool{
		"Pi de Melvin":                 true,
		"Élodie Ångström-Ølsen":        true,
		"助手":                           true,
		"Pi 🦊":                         true,
		strings.Repeat("a", 60):        true,
		strings.Repeat("é", 60):        true, // 120 bytes
		strings.Repeat("a", 61):        false,
		strings.Repeat("🦊", 60):        true,  // 240 bytes
		strings.Repeat("🦊", 59) + "ab": false, // 61 characters
		"":                             false,
		"   ":                          false,
		" Pi":                          false,
		"Pi ":                          false,
		"Pi\u00a0":                     false, // no-break space, trailing
		"Pi\tde":                       false,
		"Pi\nde":                       false,
		"Pi\u0085de":                   false, // C1 next line
		"Pi de \u202eahtraM":           false, // right-to-left override
		"Pi\u2066de\u2069":             false, // isolates
		"Pi\u200bde":                   false, // zero-width space
		"Pi\u200dde":                   false, // zero-width joiner
		"\ufeffPi":                     false, // byte-order mark
		"Pi\u2028de":                   false, // line separator
		"Pi\u2029de":                   false, // paragraph separator
		"Pi\u200ede":                   false, // left-to-right mark
		"Pi\xffde":                     false, // invalid UTF-8
	} {
		if validName(name) != ok {
			t.Errorf("%q: %v, want %v", name, !ok, ok)
		}
	}
	// 240 bytes at most, whatever the count of characters: 61 four-byte
	// characters are refused by both bounds, 60 three-byte ones pass.
	if !validName(strings.Repeat("€", 60)) || validName(strings.Repeat("€", 61)) {
		t.Fatal("the byte bound")
	}
}

// ADR 028 §3.2: a member's name comes from the access token's standard
// claims, the first candidate that follows the name rule winning; never
// preferred_username, nickname or email. A claim of another type gives no
// name and does not refuse the token.
func TestMemberNameFromAccessTokenClaims(t *testing.T) {
	now := time.Now()
	for name, c := range map[string]struct {
		edit map[string]any
		want string
	}{
		"name":                    {map[string]any{"name": "Melvin Durand", "given_name": "Mel", "family_name": "D"}, "Melvin Durand"},
		"trimmed name":            {map[string]any{"name": "  Melvin Durand \n"}, "Melvin Durand"},
		"given and family":        {map[string]any{"given_name": "Melvin", "family_name": "Durand"}, "Melvin Durand"},
		"given only":              {map[string]any{"given_name": " Melvin "}, "Melvin"},
		"family only":             {map[string]any{"family_name": "Durand"}, "Durand"},
		"deceptive name skipped":  {map[string]any{"name": "Melvin \u202eDurand", "given_name": "Melvin", "family_name": "Durand"}, "Melvin Durand"},
		"too long joined":         {map[string]any{"given_name": "Melvin", "family_name": strings.Repeat("x", 60)}, "Melvin"},
		"blank everywhere":        {map[string]any{"name": "  ", "given_name": "", "family_name": " "}, ""},
		"no name claim":           {nil, ""},
		"never the username":      {map[string]any{"preferred_username": "melvin", "nickname": "mel"}, ""},
		"name of another type":    {map[string]any{"name": 42, "given_name": "Melvin"}, "Melvin"},
		"names of another type":   {map[string]any{"name": []string{"Melvin"}, "given_name": map[string]any{"x": 1}}, ""},
		"deceptive given, family": {map[string]any{"given_name": "Mel\u200bvin", "family_name": "Durand"}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			claims, _, err := verifyAppToken(oidcTestApplication(), oidcTestToken(t, now, "", c.edit), now)
			if err != nil {
				t.Fatal(err)
			}
			got, ok := claims.memberName()
			if got != c.want || ok != (c.want != "") {
				t.Fatalf("%q %v, want %q", got, ok, c.want)
			}
		})
	}
}
