package capsuleprotocol

import (
	"context"
	"net/http"
	"reflect"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

// Files an agent returns with an invocation's answer (ADR 025), on two typed
// routes of the platform channel.
const (
	ProducedFilePath    = "/v1/invocations/files"
	ProducedSegmentPath = "/v1/invocations/files/segment"

	ProducedSegmentBytes = wire.ProducedSegmentBytes
	MaxProducedFileBytes = wire.MaxProducedFileBytes
	MaxProducedFiles     = wire.MaxProducedFiles
	MaxProducedBytes     = wire.MaxProducedBytes
	ProducedUploading    = wire.ProducedUploading
	ProducedStored       = wire.ProducedStored
)

type ProducedFile = wire.ProducedFile
type ProducedSegment = wire.ProducedSegment
type ProducedReceipt = wire.ProducedReceipt

func ValidProducedFileID(id string) bool { return wire.ValidProducedFileID(id) }

func ProducedSegments(size int64) int { return wire.ProducedSegments(size) }

// ProducedFileAPI is optional on a PlatformAPI, like the other bridges. The
// host checks that the caller is the invocation's agent, from its current
// boot, while the invocation works.
type ProducedFileAPI interface {
	DeclareProducedFile(context.Context, ProducedFile) (ProducedReceipt, error)
	WriteProducedSegment(context.Context, ProducedSegment) (ProducedReceipt, error)
}

// DeclareProducedFile declares a file, or finds the one already declared at
// its position with the same name, size and digest. The receipt says how many
// segments the host holds.
func (p *PlatformClient) DeclareProducedFile(ctx context.Context, in ProducedFile) (ProducedReceipt, error) {
	if err := in.Validate(); err != nil {
		return ProducedReceipt{}, err
	}
	r, err := p.call(ctx, ProducedFilePath, &platformRequest{ProducedFile: &in})
	if err != nil {
		return ProducedReceipt{}, err
	}
	if r.Produced == nil || r.Produced.Validate() != nil || r.Produced.Segments != ProducedSegments(in.Size) {
		return ProducedReceipt{}, ErrProtocol
	}
	return *r.Produced, nil
}

// WriteProducedSegment sends one segment. A segment the host already holds is
// acknowledged again, unchanged.
func (p *PlatformClient) WriteProducedSegment(ctx context.Context, in ProducedSegment) (ProducedReceipt, error) {
	if err := in.Validate(); err != nil {
		return ProducedReceipt{}, err
	}
	r, err := p.call(ctx, ProducedSegmentPath, &platformRequest{ProducedSegment: &in})
	if err != nil {
		return ProducedReceipt{}, err
	}
	if r.Produced == nil || r.Produced.Validate() != nil || r.Produced.FileID != in.FileID || r.Produced.Received <= in.Index {
		return ProducedReceipt{}, ErrProtocol
	}
	return *r.Produced, nil
}

// onlyProduced reports whether in carries nothing but the field its produced
// file route takes.
func onlyProduced(in platformRequest) bool {
	in.Protocol, in.Identity, in.ProducedFile, in.ProducedSegment = "", Identity{}, nil, nil
	return reflect.ValueOf(in).IsZero()
}

// serveProduced answers the two routes; the host's handler and capsule-init's
// bridge check the same.
func (p *platformHandler) serveProduced(ctx context.Context, path string, in platformRequest, out *platformResponse) (int, string, error) {
	switch {
	case path == ProducedFilePath && (in.ProducedFile == nil || in.ProducedSegment != nil || in.ProducedFile.Validate() != nil),
		path == ProducedSegmentPath && (in.ProducedSegment == nil || in.ProducedFile != nil || in.ProducedSegment.Validate() != nil),
		!onlyProduced(in):
		return http.StatusBadRequest, "invalid", nil
	}
	api, ok := p.api.(ProducedFileAPI)
	if !ok {
		return http.StatusServiceUnavailable, "unavailable", nil
	}
	var receipt ProducedReceipt
	var err error
	if path == ProducedFilePath {
		receipt, err = api.DeclareProducedFile(ctx, *in.ProducedFile)
	} else {
		receipt, err = api.WriteProducedSegment(ctx, *in.ProducedSegment)
	}
	if err == nil {
		out.Produced = &receipt
	}
	return 0, "", err
}
