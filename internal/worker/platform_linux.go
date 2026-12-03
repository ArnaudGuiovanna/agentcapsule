//go:build linux

package worker

import (
	"context"
	"errors"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/directory"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/llmgateway"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/llmservice"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/restoreauthority"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/runtime"
)

// applicationHost is what the platform channel needs of the host driver
// (runtime.FirecrackerHost): the shared admission of the calling agent, and
// the control session of the agent's current boot, whose identity the caller
// must have.
type applicationHost interface {
	WithApplication(context.Context, string, func(context.Context) error) error
	Control(context.Context, string) (*capsuleprotocol.Client, error)
}

type platformAPI struct {
	store       *controlplane.Store
	host        applicationHost
	caller      controlplane.VMCaller
	transit     func() *controlplane.Transit
	llm         func() *llmservice.Service
	directory   func() *directory.Client
	authority   restoreauthority.Authority
	incarnation uint64
	// traces records each call's span (OPR-3); nil or returning nil
	// without traces.
	traces func() *workerTracing
	// output serves the output streams (ADR 022); nil or returning nil
	// without them. streamTelemetry counts them.
	output          func() *outputStreams
	streamTelemetry func() *streamTelemetry
}

// withApplication checks the current boot's negotiated contract under the
// agent's shared admission before entering the authority/SQL gates for the
// effect: another agent's delivery or barrier never delays it. Control's
// physical census may first read authority/SQL; no such lock remains held when
// the probe starts, and no effect transaction has begun.
// The callback only touches PostgreSQL and never reacquires a host/root lock.
// These remote effects are not entries in the guest's recoverable data history.
func (a platformAPI) withApplication(ctx context.Context, fn func(context.Context) error) error {
	return a.host.WithApplication(ctx, a.caller.AgentID, func(ctx context.Context) error {
		client, err := a.host.Control(ctx, a.caller.AgentID)
		if err != nil {
			return err
		}
		identity := client.Identity()
		if identity.AgentID != a.caller.AgentID || identity.Generation != a.caller.Generation ||
			identity.VMID != a.caller.VMID || identity.Incarnation != a.incarnation || identity.FenceOnly {
			return controlplane.ErrPlacement
		}
		return a.withIdentity(ctx, fn)
	})
}

func (a platformAPI) withIdentity(ctx context.Context, fn func(context.Context) error) error {
	if a.authority == nil {
		return fn(ctx) // explicit legacy/probe fixture
	}
	e, err := a.store.VolumeEnrollment(ctx, a.caller.AgentID, a.caller.HostID)
	if err != nil {
		return err
	}
	if e.Incarnation != a.incarnation {
		return restoreauthority.ErrStale
	}
	return a.authority.HoldBinding(ctx, enrollmentBinding(e), fn)
}

func platformError(err error) error {
	if err == nil {
		return nil
	}
	code := "unavailable"
	switch {
	case errors.Is(err, controlplane.ErrInput):
		code = "invalid"
	case errors.Is(err, controlplane.ErrPlacement), errors.Is(err, restoreauthority.ErrStale), errors.Is(err, restoreauthority.ErrSealed),
		errors.Is(err, runtime.ErrNoVM), errors.Is(err, runtime.ErrGeneration), errors.Is(err, capsuleprotocol.ErrIdentity):
		code = "unauthorized"
	case errors.Is(err, controlplane.ErrNotFound):
		code = "not_found"
	case errors.Is(err, controlplane.ErrMandate):
		code = "mandate"
	case errors.Is(err, controlplane.ErrConflict):
		code = "conflict"
	case errors.Is(err, controlplane.ErrExpired):
		code = "expired"
	case errors.Is(err, controlplane.ErrTransition):
		code = "transition"
	case errors.Is(err, controlplane.ErrCommitUnknown):
		code = "commit_unknown"
	case errors.Is(err, controlplane.ErrForbidden), errors.Is(err, controlplane.ErrLLMAliasDenied):
		// An alias the organization did not grant to this agent (ADR 011):
		// the guest's existing code, so that no guest change is needed.
		code = "unauthorized"
	case errors.Is(err, controlplane.ErrBudgetExceeded), errors.Is(err, controlplane.ErrStorageQuota):
		// A model budget, or the organization's storage of produced files
		// (ADR 025).
		code = "quota_exceeded"
	case errors.Is(err, llmgateway.ErrRateLimited), errors.Is(err, controlplane.ErrRateLimited):
		// A model's rate, or a request's activity calls (ADR 026 §7).
		code = "rate_limited"
	case errors.Is(err, llmgateway.ErrRejected):
		code = "rejected"
	case errors.Is(err, llmgateway.ErrOutcomeUnknown):
		code = "outcome_unknown"
	case errors.Is(err, controlplane.ErrLLMAlreadyProcessed):
		code = "conflict"
	case errors.Is(err, llmgateway.ErrInvalid):
		code = "invalid"
	case errors.Is(err, llmgateway.ErrDialect):
		code = "dialect"
	case errors.Is(err, llmgateway.ErrUnsupported):
		// The alias does not declare the route's operation (ADR 023 §12).
		code = "unsupported"
	case errors.Is(err, llmgateway.ErrFeatureDenied):
		// The alias's request policy refuses a field or a tool type.
		code = "feature_denied"
	case errors.Is(err, llmservice.ErrConcurrency):
		code = "concurrency_limited"
	}
	return &capsuleprotocol.PlatformError{Code: code}
}
func receipt(r controlplane.Receipt) capsuleprotocol.PlatformReceipt {
	return capsuleprotocol.PlatformReceipt{RequestID: r.RequestID, State: string(r.State), Replayed: r.Replayed}
}
func (a platformAPI) Validate(ctx context.Context) error {
	ctx, end := a.trace(ctx, "validate", "", "")
	err := a.withApplication(ctx, func(ctx context.Context) error { return a.store.ValidateVMCaller(ctx, a.caller) })
	end(err)
	return platformError(err)
}
func (a platformAPI) Submit(ctx context.Context, key string, input capsuleprotocol.Submission) (capsuleprotocol.PlatformReceipt, error) {
	ctx, end := a.trace(ctx, "submit", "mandate", input.MandateID)
	var r controlplane.Receipt
	err := a.withApplication(ctx, func(ctx context.Context) error {
		var err error
		if a.transit != nil {
			if t := a.transit(); t != nil {
				r, err = t.SubmitFromVM(ctx, a.caller, key, input)
				return err
			}
		}
		if input.Payload != nil {
			return controlplane.ErrTransitKey
		}
		if input.Subject != "" || input.CorrelationID != "" {
			return controlplane.ErrInput
		}
		r, err = a.store.SubmitFromVM(ctx, a.caller, key, controlplane.Submission{RecipientAgentID: input.RecipientAgentID, MandateID: input.MandateID, PayloadRef: input.PayloadRef, PayloadHash: input.PayloadHash, ExpiresAt: input.ExpiresAt})
		return err
	})
	end(err)
	return receipt(r), platformError(err)
}
func (a platformAPI) Reply(ctx context.Context, requestID, key string, input capsuleprotocol.Reply) (capsuleprotocol.PlatformReceipt, error) {
	ctx, end := a.trace(ctx, "reply", "request", requestID)
	var r controlplane.Receipt
	err := a.withApplication(ctx, func(ctx context.Context) error {
		var err error
		if a.transit != nil {
			if t := a.transit(); t != nil {
				r, err = t.ReplyFromVM(ctx, a.caller, requestID, key, input)
				return err
			}
		}
		if input.Payload != nil {
			return controlplane.ErrTransitKey
		}
		r, err = a.store.ReplyFromVM(ctx, a.caller, requestID, key, controlplane.Reply{Outcome: input.Outcome, PayloadRef: input.PayloadRef, PayloadHash: input.PayloadHash})
		return err
	})
	end(err)
	return receipt(r), platformError(err)
}
func (a platformAPI) Search(ctx context.Context, candidates []string) ([]string, error) {
	ctx, end := a.trace(ctx, "search", "", "")
	var r []string
	err := a.withApplication(ctx, func(ctx context.Context) error {
		var err error
		r, err = a.store.SearchDirectoryFromVM(ctx, a.caller, candidates)
		return err
	})
	end(err)
	return r, platformError(err)
}

func (a platformAPI) PostOwner(ctx context.Context, key string, input capsuleprotocol.OwnerPost) (capsuleprotocol.OwnerPostReceipt, error) {
	ctx, end := a.trace(ctx, "post_owner", "", "")
	var result capsuleprotocol.OwnerPostReceipt
	err := a.withApplication(ctx, func(ctx context.Context) error {
		if a.transit == nil {
			return controlplane.ErrTransitKey
		}
		transit := a.transit()
		if transit == nil {
			return controlplane.ErrTransitKey
		}
		var err error
		result, err = transit.PostOwnerFromVM(ctx, a.caller, key, input)
		return err
	})
	end(err)
	return result, platformError(err)
}

// ReadAttachment serves one decrypted segment of a file sent with the invocation
// the capsule is running. Like the other effects it is decided under host
// admission and only touches PostgreSQL.
func (a platformAPI) ReadAttachment(ctx context.Context, id string, index int) (capsuleprotocol.AttachmentSegment, error) {
	ctx, end := a.trace(ctx, "read_attachment", "", "")
	var seg capsuleprotocol.AttachmentSegment
	err := a.withApplication(ctx, func(ctx context.Context) error {
		if a.transit == nil {
			return controlplane.ErrTransitKey
		}
		transit := a.transit()
		if transit == nil {
			return controlplane.ErrTransitKey
		}
		var err error
		seg, err = transit.ReadAttachmentFromVM(ctx, a.caller, id, index)
		return err
	})
	end(err)
	return seg, platformError(err)
}

// CompleteInvocation records the later outcome of an invocation the capsule
// acknowledged "working". It runs under the shared admission like any other
// guest effect, after the exclusive delivery turn has ended.
func (a platformAPI) CompleteInvocation(ctx context.Context, key string, in capsuleprotocol.InvocationCompletion) (capsuleprotocol.CompletionReceipt, error) {
	ctx, end := a.trace(ctx, "complete_invocation", "invocation", in.OperationID)
	var out capsuleprotocol.CompletionReceipt
	err := a.withApplication(ctx, func(ctx context.Context) error {
		if a.transit == nil {
			return controlplane.ErrTransitKey
		}
		transit := a.transit()
		if transit == nil {
			return controlplane.ErrTransitKey
		}
		var err error
		out, err = transit.CompleteInvocationFromVM(ctx, a.caller, key, in)
		return err
	})
	end(err)
	return out, platformError(err)
}

// DeclareProducedFile and WriteProducedSegment receive the files an
// invocation's agent returns with its answer (ADR 025), under the shared
// admission like any other guest effect. Neither name nor byte is traced.
func (a platformAPI) DeclareProducedFile(ctx context.Context, in capsuleprotocol.ProducedFile) (capsuleprotocol.ProducedReceipt, error) {
	ctx, end := a.trace(ctx, "declare_produced_file", "invocation", in.OperationID)
	var out capsuleprotocol.ProducedReceipt
	err := a.withApplication(ctx, func(ctx context.Context) error {
		if a.transit == nil {
			return controlplane.ErrTransitKey
		}
		transit := a.transit()
		if transit == nil {
			return controlplane.ErrTransitKey
		}
		var err error
		out, err = transit.DeclareProducedFileFromVM(ctx, a.caller, in)
		return err
	})
	end(err)
	return out, platformError(err)
}

func (a platformAPI) WriteProducedSegment(ctx context.Context, in capsuleprotocol.ProducedSegment) (capsuleprotocol.ProducedReceipt, error) {
	ctx, end := a.trace(ctx, "write_produced_segment", "", "")
	var out capsuleprotocol.ProducedReceipt
	err := a.withApplication(ctx, func(ctx context.Context) error {
		if a.transit == nil {
			return controlplane.ErrTransitKey
		}
		transit := a.transit()
		if transit == nil {
			return controlplane.ErrTransitKey
		}
		var err error
		out, err = transit.WriteProducedSegmentFromVM(ctx, a.caller, in)
		return err
	})
	end(err)
	return out, platformError(err)
}

func gatewayRequest(in capsuleprotocol.LLMRequest) llmgateway.Request {
	q := llmgateway.Request{MaxTokens: in.MaxTokens, Temperature: in.Temperature}
	for _, m := range in.Messages {
		q.Messages = append(q.Messages, llmgateway.Message{Role: m.Role, Content: m.Content})
	}
	return q
}

// CompleteLLM serves a model call from the running capsule. Placement and
// reservation happen under host admission; the provider call itself does not, so
// a slow model never delays a wake, sleep or delete.
func (a platformAPI) CompleteLLM(ctx context.Context, key string, in capsuleprotocol.LLMRequest) (_ capsuleprotocol.LLMResult, err error) {
	ctx, end := a.trace(ctx, "llm_complete", "", "")
	defer func() { end(err) }()
	if a.llm == nil {
		return capsuleprotocol.LLMResult{}, platformError(controlplane.ErrUnavailable)
	}
	svc := a.llm()
	if svc == nil {
		return capsuleprotocol.LLMResult{}, platformError(controlplane.ErrUnavailable)
	}
	res, err := svc.CallFromVM(ctx, a.caller, key, in.Alias, gatewayRequest(in), a.withApplication)
	if err != nil {
		return capsuleprotocol.LLMResult{}, platformError(err)
	}
	return capsuleprotocol.LLMResult{Text: res.Text, FinishReason: res.FinishReason,
		InputTokens: res.Usage.InputTokens, OutputTokens: res.Usage.OutputTokens, SoftExceeded: res.SoftBudgetExceeded}, nil
}

// ForwardLLM serves an agent's native model request from the model endpoint
// inside its VM, with the same admission rules as CompleteLLM.
func (a platformAPI) ForwardLLM(ctx context.Context, key string, in capsuleprotocol.LLMForward) (_ capsuleprotocol.LLMForwardResult, err error) {
	ctx, end := a.trace(ctx, "llm_forward", "", "")
	defer func() { end(err) }()
	if a.llm == nil {
		return capsuleprotocol.LLMForwardResult{}, platformError(controlplane.ErrUnavailable)
	}
	svc := a.llm()
	if svc == nil {
		return capsuleprotocol.LLMForwardResult{}, platformError(controlplane.ErrUnavailable)
	}
	res, err := svc.ForwardFromVM(ctx, a.caller, key, in.Alias, in.Dialect, in.Body, a.withApplication)
	if err != nil {
		return capsuleprotocol.LLMForwardResult{}, platformError(err)
	}
	return capsuleprotocol.LLMForwardResult{Body: res.Body, InputTokens: res.Usage.InputTokens, OutputTokens: res.Usage.OutputTokens,
		SoftExceeded: res.SoftBudgetExceeded}, nil
}

// Close releases this worker's platform listeners, leaving VMMs available for a
// replacement worker. Store ownership remains with the caller.
func (w *Placements) Close() { w.host.Close() }

// DescribeAgent and RequestStatus are the reads behind the guest's A2A
// endpoint (INT-03); PostgreSQL answers both, after the placement check.
func (a platformAPI) DescribeAgent(ctx context.Context, agentID string) (capsuleprotocol.DirectoryAgent, error) {
	ctx, end := a.trace(ctx, "describe_agent", "", "")
	var d controlplane.DirectoryAgent
	err := a.withApplication(ctx, func(ctx context.Context) error {
		var err error
		d, err = a.store.DescribeAgentFromVM(ctx, a.caller, agentID)
		return err
	})
	end(err)
	if err != nil {
		return capsuleprotocol.DirectoryAgent{}, platformError(err)
	}
	return capsuleprotocol.DirectoryAgent{AgentID: d.AgentID, Description: d.Description, Skills: d.Skills, Domains: d.Domains}, nil
}

// RequestStatus carries a replied request's reply when the worker holds the
// transit: the sender's agent catches up on a reply whose event never came,
// even after its delivery died (ADR 007).
func (a platformAPI) RequestStatus(ctx context.Context, requestID string) (capsuleprotocol.RequestStatus, error) {
	ctx, end := a.trace(ctx, "request_status", "request", requestID)
	var r controlplane.RequestState
	err := a.withApplication(ctx, func(ctx context.Context) error {
		var err error
		if t := a.transit(); t != nil {
			r, err = t.RequestStateFromVM(ctx, a.caller, requestID)
		} else {
			r, err = a.store.RequestStateFromVM(ctx, a.caller, requestID)
		}
		return err
	})
	end(err)
	if err != nil {
		return capsuleprotocol.RequestStatus{}, platformError(err)
	}
	return capsuleprotocol.RequestStatus{RequestID: r.RequestID, RecipientAgentID: r.RecipientAgentID, State: r.State, ExpiresAt: r.ExpiresAt,
		Reply: r.Reply, Reason: r.Reason}, nil
}

var _ capsuleprotocol.PeerAPI = platformAPI{}

// RequireCapability refuses a call whose capability the agent's harness did
// not request or a policy denies (ADR 016). It is read from PostgreSQL at
// each call, before the call's own placement and authority checks.
func (a platformAPI) RequireCapability(ctx context.Context, name string) error {
	err := a.store.RequireCapabilityFromVM(ctx, a.caller, name)
	if errors.Is(err, controlplane.ErrCapability) {
		return &capsuleprotocol.PlatformError{Code: "capability_denied"}
	}
	return platformError(err)
}

var _ capsuleprotocol.CapabilityAPI = platformAPI{}
