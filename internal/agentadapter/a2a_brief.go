package agentadapter

import (
	"context"
	"errors"
	"strings"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
)

// messageBrief is the brief an A2A message carries for a person (ADR 026),
// in its metadata: {"agentcapsule":{"brief":"..."}}. A brief is optional and
// only shown, so it never fails its request: it is cleaned (cleanBrief), and
// one that is still not 1 to 500 characters of text is dropped.
func messageBrief(metadata map[string]any) string {
	ours, ok := metadata["agentcapsule"].(map[string]any)
	if !ok {
		return ""
	}
	brief, _ := ours["brief"].(string)
	if brief = cleanBrief(brief); !capsuleprotocol.ValidBrief(brief) {
		return ""
	}
	return brief
}

// cleanBrief makes a model's text a brief: a carriage return, CRLF, NEL and
// the Unicode line and paragraph separators become line feeds, a tab a
// space, and other characters that could deceive (capsuleprotocol.
// DeceptiveRune) are removed.
func cleanBrief(s string) string {
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		switch r {
		case '\n', '\r', '\u0085', '\u2028', '\u2029':
			return '\n'
		case '\t':
			return ' '
		}
		if capsuleprotocol.DeceptiveRune(r) {
			return -1
		}
		return r
	}, s)
}

// submitWithBrief submits a request. A guest older than the brief refuses
// the submission as invalid: it is sent again without it, since a brief is
// optional and, unshared, never shown anyway.
func submitWithBrief(ctx context.Context, platform PeerPlatform, key string, in capsuleprotocol.Submission) (capsuleprotocol.PlatformReceipt, error) {
	receipt, err := platform.Submit(ctx, key, in)
	var remote *capsuleprotocol.PlatformError
	if in.Brief != "" && errors.As(err, &remote) && remote.Code == "invalid" {
		in.Brief = ""
		return platform.Submit(ctx, key, in)
	}
	return receipt, err
}
