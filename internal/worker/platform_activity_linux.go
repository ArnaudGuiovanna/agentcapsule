//go:build linux

package worker

import (
	"context"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
)

// ReportRequestActivity stores the steps or the journal of the request the
// agent works on (ADR 026), under the shared admission like any other guest
// effect. Neither a path nor a tool name is traced: the span carries the
// call and its outcome only.
func (a platformAPI) ReportRequestActivity(ctx context.Context, requestID string, in capsuleprotocol.RequestActivity) error {
	ctx, end := a.trace(ctx, "request_activity", "request", requestID)
	err := a.withApplication(ctx, func(ctx context.Context) error {
		return a.store.ReportRequestActivityFromVM(ctx, a.caller, requestID, in)
	})
	end(err)
	return platformError(err)
}

var _ capsuleprotocol.RequestActivityAPI = platformAPI{}
