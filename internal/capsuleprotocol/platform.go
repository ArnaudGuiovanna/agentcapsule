package capsuleprotocol

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/capability"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/capsuleprotocol/wire"
)

type Submission = wire.Submission
type Reply = wire.Reply

type PlatformReceipt struct {
	RequestID string `json:"request_id"`
	State     string `json:"state"`
	Replayed  bool   `json:"replayed"`
}

type PlatformAPI interface {
	Validate(context.Context) error
	Submit(context.Context, string, Submission) (PlatformReceipt, error)
	Reply(context.Context, string, string, Reply) (PlatformReceipt, error)
	Search(context.Context, []string) ([]string, error)
}

// CapabilityAPI is optional on a PlatformAPI: the host checks that the calling
// agent holds the capability a route needs (capability.ForRoute) and answers
// &PlatformError{Code: "capability_denied"} when it does not.
type CapabilityAPI interface {
	RequireCapability(context.Context, string) error
}

// PlatformError exposes only an enumerated code, never a database/transport error
// string. The trusted adapter translates its domain errors into these codes.
type PlatformError struct{ Code string }

func (e *PlatformError) Error() string { return "capsule platform: " + e.Code }
func safePlatformCode(err error) string {
	var remote *PlatformError
	if errors.As(err, &remote) {
		switch remote.Code {
		case "unauthorized", "not_found", "unavailable", "mandate", "conflict", "expired", "transition", "commit_unknown", "invalid",
			"quota_exceeded", "rate_limited", "rejected", "outcome_unknown", "dialect", "capability_denied", "unsupported",
			"feature_denied", "concurrency_limited":
			return remote.Code
		}
	}
	return "unavailable"
}

type platformRequest struct {
	Protocol     string                `json:"protocol"`
	Identity     Identity              `json:"identity"`
	Key          string                `json:"idempotency_key,omitempty"`
	RequestID    string                `json:"request_id,omitempty"`
	Submission   *Submission           `json:"submission,omitempty"`
	Reply        *Reply                `json:"reply,omitempty"`
	Candidates   []string              `json:"candidates,omitempty"`
	OwnerMessage *OwnerPost            `json:"owner_message,omitempty"`
	LLM          *LLMRequest           `json:"llm,omitempty"`
	Attachment   *AttachmentRead       `json:"attachment,omitempty"`
	Completion   *InvocationCompletion `json:"completion,omitempty"`
	Query        *DirectoryQuery       `json:"query,omitempty"`
	Forward      *LLMForward           `json:"forward,omitempty"`
	AgentID      string                `json:"agent_id,omitempty"`
	Embed        *LLMEmbed             `json:"embed,omitempty"`
	Transcribe   *LLMTranscribe        `json:"transcribe,omitempty"`
	OCR          *LLMOCR               `json:"ocr,omitempty"`

	ProducedFile    *ProducedFile    `json:"produced_file,omitempty"`
	ProducedSegment *ProducedSegment `json:"produced_segment,omitempty"`

	Activity *RequestActivity `json:"activity,omitempty"`
}
type platformResponse struct {
	Protocol      string             `json:"protocol"`
	Identity      Identity           `json:"identity"`
	Receipt       *PlatformReceipt   `json:"receipt,omitempty"`
	Agents        []string           `json:"agents,omitempty"`
	Code          string             `json:"code,omitempty"`
	OwnerReceipt  *OwnerPostReceipt  `json:"owner_receipt,omitempty"`
	LLMResult     *LLMResult         `json:"llm_result,omitempty"`
	Segment       *AttachmentSegment `json:"segment,omitempty"`
	Completion    *CompletionReceipt `json:"completion,omitempty"`
	Found         []DirectoryAgent   `json:"found,omitempty"`
	Forwarded     *LLMForwardResult  `json:"forwarded,omitempty"`
	Described     *DirectoryAgent    `json:"described,omitempty"`
	RequestStatus *RequestStatus     `json:"request_status,omitempty"`

	EmbedResult      *LLMEmbedResult      `json:"embed_result,omitempty"`
	TranscribeResult *LLMTranscribeResult `json:"transcribe_result,omitempty"`
	OCRResult        *LLMOCRResult        `json:"ocr_result,omitempty"`

	Produced *ProducedReceipt `json:"produced,omitempty"`
}
type platformHandler struct {
	id        Identity
	api       PlatformAPI
	slots     chan struct{}
	localAuth func(*http.Request) bool
}

func NewPlatformHandler(id Identity, api PlatformAPI) (http.Handler, error) {
	if err := id.Validate(); err != nil {
		return nil, err
	}
	if api == nil || id.FenceOnly {
		return nil, ErrIdentity
	}
	return &platformHandler{id: id, api: api, slots: make(chan struct{}, 16)}, nil
}

func (p *platformHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	out := platformResponse{Protocol: Version, Identity: p.id}
	write := func(status int, code string) {
		out.Code = code
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}
	authenticated := r.TLS != nil && len(r.TLS.VerifiedChains) > 0
	if p.localAuth != nil {
		authenticated = p.localAuth(r)
	}
	if !authenticated {
		write(http.StatusUnauthorized, "unauthorized")
		return
	}
	select {
	case p.slots <- struct{}{}:
		defer func() { <-p.slots }()
	default:
		write(http.StatusServiceUnavailable, "unavailable")
		return
	}
	if r.URL.Path == OutputStreamPath {
		p.serveOutputStream(w, r)
		return
	}
	timeout := 15 * time.Second
	if r.URL.Path == "/v1/llm/complete" || r.URL.Path == "/v1/llm/forward" || llmMediaRoute(r.URL.Path) || isModelStream(r.URL.Path) {
		// Only this route may outlive the server's short write deadline; the
		// listener's other bounds still apply.
		timeout = LLMCallTimeout
		_ = http.NewResponseController(w).SetWriteDeadline(time.Now().Add(timeout + 5*time.Second))
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()
	if r.Method == http.MethodGet && r.URL.Path == "/v1/health" {
		if err := p.api.Validate(ctx); err != nil {
			write(http.StatusForbidden, safePlatformCode(err))
			return
		}
		write(http.StatusOK, "")
		return
	}
	if r.Method != http.MethodPost {
		write(http.StatusNotFound, "not_found")
		return
	}
	var in platformRequest
	if err := decode(http.MaxBytesReader(w, r.Body, MaxMessageBytes), &in); err != nil {
		write(http.StatusBadRequest, "invalid")
		return
	}
	if in.Protocol != Version || in.Identity != p.id {
		write(http.StatusForbidden, "unauthorized")
		return
	}
	var err error
	var receipt PlatformReceipt
	replyID := ""
	if strings.HasPrefix(r.URL.Path, "/v1/agent-requests/") && strings.HasSuffix(r.URL.Path, "/reply") {
		replyID = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/agent-requests/"), "/reply")
		if replyID == "" || strings.Contains(replyID, "/") || len(replyID) > 256 {
			write(http.StatusBadRequest, "invalid")
			return
		}
	}
	statusID := ""
	if strings.HasPrefix(r.URL.Path, "/v1/agent-requests/") && strings.HasSuffix(r.URL.Path, "/status") {
		statusID = strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/agent-requests/"), "/status")
		if statusID == "" || strings.Contains(statusID, "/") || len(statusID) > 100 {
			write(http.StatusBadRequest, "invalid")
			return
		}
	}
	if in.Query != nil && r.URL.Path != "/v1/directory/find" || in.Forward != nil && r.URL.Path != "/v1/llm/forward" && r.URL.Path != ForwardLLMStreamPath ||
		in.AgentID != "" && r.URL.Path != "/v1/directory/agent" || in.Embed != nil && r.URL.Path != "/v1/llm/embed" ||
		in.Transcribe != nil && r.URL.Path != "/v1/llm/transcribe" || in.OCR != nil && r.URL.Path != "/v1/llm/ocr" ||
		in.ProducedFile != nil && r.URL.Path != ProducedFilePath || in.ProducedSegment != nil && r.URL.Path != ProducedSegmentPath {
		write(http.StatusBadRequest, "invalid")
		return
	}
	if _, activity := activityRequestID(r.URL.Path); in.Activity != nil && !activity {
		write(http.StatusBadRequest, "invalid")
		return
	}
	// The host refuses a call whose capability the agent does not hold, before
	// it reaches the effect (ADR 016). The guest's own bridge has no gate.
	if name := capability.ForRoute(r.URL.Path); name != "" {
		if gate, ok := p.api.(CapabilityAPI); ok {
			if err := gate.RequireCapability(ctx, name); err != nil {
				status, code := http.StatusServiceUnavailable, safePlatformCode(err)
				if code == "capability_denied" {
					status = http.StatusForbidden
				}
				write(status, code)
				return
			}
		}
	}
	// Validate is performed INSIDE each mutating API transaction, not as an
	// earlier authorization check that could race with generation replacement.
	switch {
	case r.URL.Path == "/v1/directory/find":
		if in.Query == nil || in.OwnerMessage != nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.Reply != nil || in.Submission != nil || in.RequestID != "" || in.Key != "" || in.Candidates != nil || in.Query.Validate() != nil {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(DirectoryAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		out.Found, err = api.FindAgents(ctx, *in.Query)
	case r.URL.Path == "/v1/directory/agent":
		if !ValidAgentID(in.AgentID) || in.Query != nil || in.OwnerMessage != nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.Reply != nil || in.Submission != nil || in.RequestID != "" || in.Key != "" || in.Candidates != nil {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(PeerAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		var described DirectoryAgent
		described, err = api.DescribeAgent(ctx, in.AgentID)
		if err == nil {
			out.Described = &described
		}
	case statusID != "":
		if in.RequestID != statusID || in.Query != nil || in.OwnerMessage != nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.Reply != nil || in.Submission != nil || in.Key != "" || in.Candidates != nil {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(PeerAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		var status RequestStatus
		status, err = api.RequestStatus(ctx, in.RequestID)
		if err == nil {
			out.RequestStatus = &status
		}
	case r.URL.Path == "/v1/owner/messages":
		if in.OwnerMessage == nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.Submission != nil || in.Reply != nil || in.RequestID != "" || in.Candidates != nil || in.Key == "" || len(in.Key) > 256 || in.OwnerMessage.Validate() != nil {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(OwnerMessageAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		var result OwnerPostReceipt
		result, err = api.PostOwner(ctx, in.Key, *in.OwnerMessage)
		if err == nil {
			out.OwnerReceipt = &result
		}
	case isModelStream(r.URL.Path):
		err = p.serveModelStream(ctx, w, r.URL.Path, in)
		if err == nil {
			return
		}
	case r.URL.Path == "/v1/llm/complete":
		if in.LLM == nil || in.Attachment != nil || in.Completion != nil || in.OwnerMessage != nil || in.Submission != nil || in.Reply != nil || in.RequestID != "" || in.Candidates != nil || in.Key == "" || len(in.Key) > 200 || in.LLM.Validate() != nil {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(LLMAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		var result LLMResult
		result, err = api.CompleteLLM(ctx, in.Key, *in.LLM)
		if err == nil {
			out.LLMResult = &result
		}
	case r.URL.Path == "/v1/llm/forward":
		if in.Forward == nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.OwnerMessage != nil || in.Submission != nil || in.Reply != nil || in.RequestID != "" || in.Candidates != nil || in.Key == "" || len(in.Key) > 200 || in.Forward.Validate() != nil {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(LLMForwardAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		var result LLMForwardResult
		result, err = api.ForwardLLM(ctx, in.Key, *in.Forward)
		if err == nil {
			out.Forwarded = &result
		}
	case llmMediaRoute(r.URL.Path):
		err = p.serveLLMMedia(ctx, r.URL.Path, &in, &out)
	case r.URL.Path == "/v1/attachments/read":
		if in.Attachment == nil || in.LLM != nil || in.Completion != nil || in.OwnerMessage != nil || in.Submission != nil || in.Reply != nil || in.RequestID != "" || in.Candidates != nil || in.Key != "" ||
			!ValidAttachmentID(in.Attachment.ID) || in.Attachment.Index < 0 || in.Attachment.Index >= MaxAttachmentBytes/AttachmentSegmentBytes {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(AttachmentAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		var segment AttachmentSegment
		segment, err = api.ReadAttachment(ctx, in.Attachment.ID, in.Attachment.Index)
		if err == nil {
			out.Segment = &segment
		}
	case r.URL.Path == ProducedFilePath || r.URL.Path == ProducedSegmentPath:
		var status int
		var code string
		if status, code, err = p.serveProduced(ctx, r.URL.Path, in, &out); code != "" {
			write(status, code)
			return
		}
	case r.URL.Path == "/v1/invocations/complete":
		if in.Completion == nil || in.LLM != nil || in.Attachment != nil || in.OwnerMessage != nil || in.Submission != nil || in.Reply != nil || in.RequestID != "" || in.Candidates != nil ||
			in.Key == "" || len(in.Key) > 256 || in.Completion.Validate() != nil {
			write(http.StatusBadRequest, "invalid")
			return
		}
		api, ok := p.api.(InvocationAPI)
		if !ok {
			write(http.StatusServiceUnavailable, "unavailable")
			return
		}
		var result CompletionReceipt
		result, err = api.CompleteInvocation(ctx, in.Key, *in.Completion)
		if err == nil {
			out.Completion = &result
		}
	case strings.HasSuffix(r.URL.Path, "/activity") && strings.HasPrefix(r.URL.Path, "/v1/agent-requests/"):
		var status int
		var code string
		if status, code, err = p.serveActivity(ctx, r.URL.Path, in); code != "" {
			write(status, code)
			return
		}
	case r.URL.Path == "/v1/agent-requests":
		if in.OwnerMessage != nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.Submission == nil || in.Reply != nil || in.RequestID != "" || in.Candidates != nil || in.Key == "" || len(in.Key) > 256 {
			write(http.StatusBadRequest, "invalid")
			return
		}
		receipt, err = p.api.Submit(ctx, in.Key, *in.Submission)
		if err == nil {
			out.Receipt = &receipt
		}
	case replyID != "":
		if in.OwnerMessage != nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.Reply == nil || in.Submission != nil || in.RequestID != replyID || in.Candidates != nil || in.Key == "" || len(in.Key) > 256 {
			write(http.StatusBadRequest, "invalid")
			return
		}
		receipt, err = p.api.Reply(ctx, in.RequestID, in.Key, *in.Reply)
		if err == nil {
			out.Receipt = &receipt
		}
	case r.URL.Path == "/v1/directory/search":
		if in.OwnerMessage != nil || in.LLM != nil || in.Attachment != nil || in.Completion != nil || in.Reply != nil || in.Submission != nil || in.RequestID != "" || in.Key != "" || len(in.Candidates) > 100 {
			write(http.StatusBadRequest, "invalid")
			return
		}
		out.Agents, err = p.api.Search(ctx, in.Candidates)
	default:
		write(http.StatusNotFound, "not_found")
		return
	}
	if err != nil {
		code := safePlatformCode(err)
		status := http.StatusConflict
		switch code {
		case "unauthorized", "mandate":
			status = http.StatusForbidden
		case "not_found":
			status = http.StatusNotFound
		case "unavailable", "commit_unknown":
			status = http.StatusServiceUnavailable
		case "quota_exceeded", "rate_limited", "concurrency_limited":
			status = http.StatusTooManyRequests
		case "invalid", "dialect", "unsupported", "feature_denied":
			status = http.StatusBadRequest
		}
		write(status, code)
		return
	}
	write(http.StatusOK, "")
}

type PlatformClient struct{ client *Client }

func NewPlatformClient(credentials Credentials, dial func(context.Context) (net.Conn, error)) (*PlatformClient, error) {
	if credentials.Channel != "platform" || credentials.Identity.FenceOnly {
		return nil, ErrIdentity
	}
	c, err := newClient(credentials, dial, false)
	if err != nil {
		return nil, err
	}
	return &PlatformClient{client: c}, nil
}

func (p *PlatformClient) call(ctx context.Context, path string, in *platformRequest) (platformResponse, error) {
	return p.callWithTimeout(ctx, path, in, 0)
}

// callWithTimeout lets the one long-running operation (a model call) outlive the
// short default without loosening every other bridge method.
func (p *PlatformClient) callWithTimeout(ctx context.Context, path string, in *platformRequest, timeout time.Duration) (platformResponse, error) {
	var body io.Reader
	method := http.MethodGet
	if in != nil {
		in.Protocol = Version
		in.Identity = p.client.identity
		b, err := json.Marshal(in)
		if err != nil || len(b) > MaxMessageBytes {
			return platformResponse{}, ErrProtocol
		}
		body = bytes.NewReader(b)
		method = http.MethodPost
	}
	req, err := http.NewRequestWithContext(ctx, method, p.client.endpoint(path), body)
	if err != nil {
		return platformResponse{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	httpClient := p.client.http
	if timeout > 0 {
		clone := *httpClient
		clone.Timeout = timeout
		httpClient = &clone
	}
	r, err := httpClient.Do(req)
	if err != nil {
		return platformResponse{}, errors.Join(ErrTransport, err)
	}
	defer r.Body.Close()
	b, err := io.ReadAll(io.LimitReader(r.Body, MaxMessageBytes+1))
	if err != nil || len(b) > MaxMessageBytes {
		return platformResponse{}, ErrProtocol
	}
	var out platformResponse
	if err = decode(bytes.NewReader(b), &out); err != nil {
		return out, err
	}
	if out.Protocol != Version || out.Identity != p.client.identity {
		return out, ErrIdentity
	}
	if r.StatusCode != http.StatusOK || out.Code != "" {
		return out, &PlatformError{Code: safePlatformCode(&PlatformError{Code: out.Code})}
	}
	return out, nil
}
func (p *PlatformClient) Health(ctx context.Context) error {
	_, err := p.call(ctx, "/v1/health", nil)
	return err
}
func (p *PlatformClient) Submit(ctx context.Context, key string, input Submission) (PlatformReceipt, error) {
	r, err := p.call(ctx, "/v1/agent-requests", &platformRequest{Key: key, Submission: &input})
	if err != nil {
		return PlatformReceipt{}, err
	}
	if r.Receipt == nil {
		return PlatformReceipt{}, ErrProtocol
	}
	return *r.Receipt, nil
}
func (p *PlatformClient) Reply(ctx context.Context, requestID, key string, input Reply) (PlatformReceipt, error) {
	r, err := p.call(ctx, "/v1/agent-requests/"+url.PathEscape(requestID)+"/reply", &platformRequest{Key: key, RequestID: requestID, Reply: &input})
	if err != nil {
		return PlatformReceipt{}, err
	}
	if r.Receipt == nil {
		return PlatformReceipt{}, ErrProtocol
	}
	return *r.Receipt, nil
}
func (p *PlatformClient) Search(ctx context.Context, candidates []string) ([]string, error) {
	r, err := p.call(ctx, "/v1/directory/search", &platformRequest{Candidates: candidates})
	return r.Agents, err
}
