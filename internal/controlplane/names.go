package controlplane

import (
	"encoding/json"
	"strings"
	"unicode/utf8"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// The name rule (ADR 028 §3.1): the rule of a name people read and set
// from v0.1.26 on, an agent's or a member's. Names stored before keep their
// older rule and stay readable.
const (
	maxNameRunes = 60
	maxNameBytes = 240
)

// validName reports whether s follows the name rule: 1 to 60 characters
// (Unicode code points) and at most 240 bytes of valid UTF-8, not blank,
// without leading or trailing white space, and without any character
// wire.DeceptiveRune refuses (C0 and C1 controls, format characters such as
// bidi embeddings, overrides, isolates and marks, zero-width characters and
// the byte-order mark, and the line and paragraph separators). A name such
// as "Pi de " U+202E "ahtraM" would show as another person's.
func validName(s string) bool {
	return s != "" && len(s) <= maxNameBytes && utf8.ValidString(s) && utf8.RuneCountInString(s) <= maxNameRunes &&
		strings.TrimSpace(s) == s && strings.IndexFunc(s, wire.DeceptiveRune) < 0
}

// claimText is an access token's text claim. A claim of another JSON type
// counts as absent: a name claim the identity provider shaped otherwise
// does not refuse the token, it only gives no name.
type claimText string

func (c *claimText) UnmarshalJSON(raw []byte) error {
	var text string
	if json.Unmarshal(raw, &text) != nil {
		text = ""
	}
	*c = claimText(text)
	return nil
}

// memberName is the real name an application token gives its member (ADR
// 028 §3.2), from OpenID Connect's standard claims (Core §5.1): the first
// candidate that, trimmed of white space, follows the name rule, among
// name; then given_name and family_name joined by one space, or the one
// present; then given_name alone. preferred_username, nickname and email
// are never used: they are often the e-mail address, which no member view
// shows. Without a usable candidate there is no name.
func (c appClaims) memberName() (string, bool) {
	given, family := strings.TrimSpace(string(c.GivenName)), strings.TrimSpace(string(c.FamilyName))
	for _, candidate := range []string{strings.TrimSpace(string(c.Name)), strings.TrimSpace(given + " " + family), given} {
		if validName(candidate) {
			return candidate, true
		}
	}
	return "", false
}
