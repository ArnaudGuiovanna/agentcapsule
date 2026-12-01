package capsuleprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// The activity of a request between agents (ADR 026): the steps of the
// recipient's run and the journal of its workspace, which its owner sees.
type (
	ActivityStep    = wire.ActivityStep
	WorkJournal     = wire.WorkJournal
	JournalChange   = wire.JournalChange
	RequestActivity = wire.RequestActivity
)

// MaxActivitySteps bounds the steps of one activity call.
const MaxActivitySteps = wire.MaxActivitySteps

// ValidBrief bounds a requesting agent's brief (wire.ValidBrief).
func ValidBrief(s string) bool { return wire.ValidBrief(s) }

// RequestActivityAPI is optional on a PlatformAPI: the recipient's VM reports
// the activity of a request delivered to it. A host without it answers
// "unavailable"; a guest older than the call refuses it as "invalid".
type RequestActivityAPI interface {
	ReportRequestActivity(ctx context.Context, requestID string, in RequestActivity) error
}

// activityRequestID is the request named by an activity path.
func activityRequestID(path string) (string, bool) {
	if !strings.HasPrefix(path, "/v1/agent-requests/") || !strings.HasSuffix(path, "/activity") {
		return "", false
	}
	return strings.TrimSuffix(strings.TrimPrefix(path, "/v1/agent-requests/"), "/activity"), true
}

// onlyActivity reports whether a call carries nothing but its request ID and
// its activity.
func onlyActivity(in platformRequest) bool {
	in.Protocol, in.Identity, in.RequestID, in.Activity = "", Identity{}, "", nil
	got, err := json.Marshal(in)
	if err != nil {
		return false
	}
	want, err := json.Marshal(platformRequest{})
	return err == nil && bytes.Equal(got, want)
}

// serveActivity checks an activity call and hands it to the platform. A code
// is the refusal to write; otherwise err is the platform's outcome.
func (p *platformHandler) serveActivity(ctx context.Context, path string, in platformRequest) (int, string, error) {
	id, _ := activityRequestID(path)
	if !ValidAgentID(id) || in.RequestID != id || in.Activity == nil || !onlyActivity(in) || in.Activity.Validate() != nil {
		return http.StatusBadRequest, "invalid", nil
	}
	api, ok := p.api.(RequestActivityAPI)
	if !ok {
		return http.StatusServiceUnavailable, "unavailable", nil
	}
	return 0, "", api.ReportRequestActivity(ctx, id, *in.Activity)
}

// ReportRequestActivity sends steps or the journal of the request the agent
// works on. The platform takes it only from the request's recipient.
func (p *PlatformClient) ReportRequestActivity(ctx context.Context, requestID string, in RequestActivity) error {
	if !ValidAgentID(requestID) || in.Validate() != nil {
		return ErrProtocol
	}
	_, err := p.call(ctx, "/v1/agent-requests/"+url.PathEscape(requestID)+"/activity", &platformRequest{RequestID: requestID, Activity: &in})
	return err
}
