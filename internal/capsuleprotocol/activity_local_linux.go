//go:build linux

package capsuleprotocol

import "context"

func (r remotePlatform) ReportRequestActivity(ctx context.Context, requestID string, in RequestActivity) error {
	return r.client.ReportRequestActivity(ctx, requestID, in)
}

// The adapter reports a request's activity through the guest's bridge.
var _ RequestActivityAPI = remotePlatform{}
