package agentadapter

import (
	"context"
	"errors"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
)

// messageBrief is the brief an A2A message carries for a person (ADR 026),
// in its metadata: {"agentcapsule":{"brief":"..."}}. A message without one
// has none; a brief that is not 1 to 500 characters of text is refused.
func messageBrief(metadata map[string]any) (string, error) {
	ours, ok := metadata["agentcapsule"].(map[string]any)
	if !ok {
		return "", nil
	}
	raw, present := ours["brief"]
	if !present {
		return "", nil
	}
	brief, ok := raw.(string)
	if !ok || !capsuleprotocol.ValidBrief(brief) {
		return "", invalid("metadata agentcapsule.brief is 1 to 500 characters of text, without control characters other than line feeds")
	}
	return brief, nil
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
