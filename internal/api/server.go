// Package api exposes the unprivileged owner/service HTTP boundary. VM access
// belongs to the separate worker; HTTP handlers commit durable commands only.
package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"path"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/delegatedidentity"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/telemetry"
)

type Server struct {
	store       *controlplane.Store
	accounts    *controlplane.Accounts
	catalog     *controlplane.AgentCatalog
	mux         *http.ServeMux
	events      eventStreams
	delegations atomic.Pointer[delegatedidentity.Verifier]
	// routes are the registered patterns, the vocabulary of telemetry.
	routes    []string
	telemetry *apiTelemetry
	// tracing records spans (OPR-3); nil without traces.
	tracing *apiTracing
	// authority reports the authority service to the readiness probe; nil
	// without the service (development mode only).
	authority AuthorityStatus
	// guards holds the request, upload and refusal limits (limits.go).
	guards guards
	// origins are the browser origins the API answers (cors.go).
	origins corsOrigins
}

// AuthorityStatus gives the authority service's mode: standalone,
// synchronous, degraded or waiting. It fails when the service does not
// answer with the identities the API pins (ADR 006, wave 4).
type AuthorityStatus func(context.Context) (string, error)

// authorityProbe bounds the readiness probe's question to the authority
// service, well within the request's own deadline.
const authorityProbe = 2 * time.Second

// ReportAuthority makes the readiness probe report the authority service.
// Call it before serving.
func (s *Server) ReportAuthority(status AuthorityStatus) { s.authority = status }

func (s *Server) handle(pattern string, h func(http.ResponseWriter, *http.Request)) {
	s.routes = append(s.routes, pattern)
	s.mux.HandleFunc(pattern, h)
}

// NewForHost binds all new agent reservations to the operator-selected host.
// Request bodies cannot select runtime paths, UID ranges or another host.
func NewForHost(store *controlplane.Store, accounts *controlplane.Accounts, host string) (*Server, error) {
	s, err := New(store, accounts)
	if err != nil {
		return nil, err
	}
	s.catalog, err = controlplane.NewAgentCatalog(accounts, host)
	if err != nil {
		return nil, err
	}
	s.handle("/v1/system-images", s.systemImages)
	s.handle("/v1/templates", s.publishTemplate)
	s.handle("/v1/deployment-plans", s.planDeployment)
	s.handle("/v1/deployment-plans/{id}/apply", s.applyDeployment)
	s.handle("/v1/deployments/{id}", s.showDeployment)
	s.handle("/v1/agents/{id}/resize", s.resizeAgent)
	s.handle("/v1/deployments/{id}/rollouts", s.startRollout)
	s.handle("/v1/agents/{id}/volume-growth", s.requestGrowth)
	s.handle("/v1/volume-growth/{id}", s.showGrowth)
	s.handle("/v1/rollouts/{id}", s.showRollout)
	s.handle("/v1/rollouts/{id}/members", s.rolloutMembers)
	s.handle("/v1/rollouts/{id}/resume", s.resumeRollout)
	s.handle("/v1/pools", s.createPool)
	s.handle("/v1/pools/{id}/expand", s.expandPool)
	s.handle("/v1/pools/{id}", s.showPool)
	s.handle("/v1/agents", s.agents)
	s.handle("/v1/agents/{id}", s.agent)
	s.handle("/v1/operations/{id}", s.operation)
	s.handle("/v1/agents/{id}/wake", s.wake)
	s.handle("/v1/agents/{id}/sleep", s.sleep)
	s.handle("/v1/agents/{id}/messages", s.instruct)
	s.handle("/v1/operations/{id}/result", s.instructionResult)
	s.handle("/v1/agents/{id}/invocations", s.invocations)
	s.handle("/v1/agents/{id}/conversations", s.conversations)
	s.handle("/v1/invocations/{id}", s.invocation)
	s.handle("/v1/queue", s.queue)
	s.handle("/v1/queue/limits", s.queueLimits)
	s.handle("/v1/invocations/{id}/result", s.instructionResult)
	s.handle(invocationEventsPath, s.invocationEvents)
	s.handle(buildEventsPath, s.invocationEvents)
	s.handle(operationEventsPath, s.invocationEvents)
	s.handle("/v1/invocations/{id}/cancel", s.cancelInvocation)
	s.handle("/v1/invocations/{id}/replay", s.replayInvocation)
	s.handle("/v1/agents/{id}/idle-policy", s.idlePolicy)
	s.handle("/v1/agents/{id}/release", s.agentRelease)
	s.handle("/v1/agents/{id}/directory", s.agentDirectory)
	s.handle("/v1/agents/{id}/inbound", s.agentInbound)
	s.handle("/v1/agents/{id}/visibility", s.agentVisibility)
	s.handle("/v1/agents/{id}/name", s.agentName)
	s.handle("/v1/directory/agents", s.directoryAgents)
	s.handle("/v1/agents/{id}/requests/{request_id}/diagnostics", s.explainCommunication)
	s.handle("/v1/agents/{id}/held-requests", s.heldRequests)
	s.handle("/v1/agents/{id}/held-requests/{request_id}/accept", s.acceptHeldRequest)
	s.handle("/v1/agents/{id}/held-requests/{request_id}/decline", s.declineHeldRequest)
	s.handle("/v1/agents/{id}/received-requests", s.receivedRequests)
	s.handle("/v1/agents/{id}/received-requests/{request_id}/activity", s.receivedRequestActivity)
	s.handle("/v1/sent-requests", s.sentRequests)
	s.handle("/v1/sent-requests/{id}", s.sentRequest)
	s.handle("/v1/sent-requests/{id}/activity", s.sentRequestActivity)
	s.handle("/v1/sent-requests/{id}/share-brief", s.shareRequestBrief)
	s.handle("/v1/invocations/{id}/share-request-briefs", s.shareInvocationBriefs)
	s.handle("/v1/agents/{id}/attachments", s.attachments)
	s.handle("/v1/attachments/{id}", s.attachment)
	s.handle("/v1/agents/{id}/capabilities", s.agentCapabilities)
	s.handle("/v1/attachments/{id}/link", s.attachmentLink)
	s.handle("/v1/invocations/{id}/result/link", s.resultLink)
	s.handle("/v1/invocations/{id}/files", s.invocationFiles)
	s.handle("/v1/invocations/{id}/files/{file_id}/link", s.producedFileLink)
	s.handle("/v1/downloads/{token}", s.downloadLink)
	s.handle("/v1/me/messaging-settings", s.messagingSettings)
	s.handle("/v1/me/inbox", s.inbox)
	s.handle("/v1/me/inbox/messages/{id}", s.ownerMessage)
	s.handle("/v1/me/inbox/requests/{id}/accept", s.acceptRequest)
	s.handle("/v1/me/inbox/requests/{id}/decline", s.declineRequest)
	s.handle("/v1/agent-requests/{id}", s.agentRequest)
	s.handle("/v1/agent-requests/{id}/cancel", s.cancelRequest)
	return s, nil
}

func NewForHostWithTransit(store *controlplane.Store, accounts *controlplane.Accounts, host string, transit *controlplane.Transit) (*Server, error) {
	s, err := NewForHost(store, accounts, host)
	if err != nil {
		return nil, err
	}
	s.catalog, err = controlplane.NewAgentCatalogWithTransit(accounts, host, transit)
	return s, err
}

func New(store *controlplane.Store, accounts *controlplane.Accounts) (*Server, error) {
	if store == nil || accounts == nil {
		return nil, controlplane.ErrInput
	}
	s := &Server{store: store, accounts: accounts, mux: http.NewServeMux(), events: eventStreams{limit: DefaultMaxEventStreams, counts: make(map[subscriptionKey]int)}}
	s.handle("/v1/version", s.version)
	s.handle("/v1/platform/diagnostics", s.platformDiagnostics)
	s.handle("/v1/platform/session", s.platformSession)
	s.handle("/v1/platform/sessions", s.createPlatformSession)
	s.handle("/v1/platform/sessions/{id}/revoke", s.revokePlatformSession)
	s.handle("/v1/health/live", s.live)
	s.handle("/v1/health/ready", s.ready)
	s.handle("/v1/users", s.users)
	s.handle("/v1/users/{id}/tokens", s.tokens)
	s.handle("/v1/me", s.me)
	s.applicationRoutes()
	s.handle("/v1/members", s.members)
	s.handle("/v1/members/{id}/role", s.changeMemberRole)
	s.handle("/v1/members/{id}/revoke", s.revokeMember)
	s.handle("/v1/agents/{id}/assignments", s.assignments)
	s.handle("/v1/agents/{id}/assignments/{assignment_id}/revoke", s.revokeAssignment)
	s.handle("/v1/agents/{id}/assignments/{assignment_id}/replace", s.replaceAssignment)
	s.handle("/v1/agents/{id}/assignments/{assignment_id}/reassign", s.reassignAssignment)
	s.handle("/v1/audit", s.audit)
	s.handle("/v1/audit/export", s.auditExport)
	s.handle("/v1/access-revocations/{id}", s.accessRevocation)
	s.handle("/v1/llm/providers", s.llmProviders)
	s.handle("/v1/llm/providers/{id}/rotate", s.rotateLLMProvider)
	s.handle("/v1/llm/providers/{id}/disable", s.disableLLMProvider)
	s.handle("/v1/corpora", s.corpora)
	s.handle("/v1/corpora/{id}", s.corpus)
	s.handle("/v1/corpora/{id}/builds", s.requestCorpusBuild)
	s.handle("/v1/corpus-builds", s.corpusBuilds)
	s.handle("/v1/corpus-enrichers", s.corpusEnrichers)
	s.handle("/v1/corpus-builds/{id}/extensions", s.corpusBuildExtensions)
	s.handle("/v1/corpus-extensions/{id}", s.corpusExtension)
	s.handle("/v1/corpus-builds/{id}", s.corpusBuild)
	s.handle("/v1/corpus-builds/{id}/cancel", s.cancelCorpusBuild)
	s.handle("/v1/corpus-builds/{id}/review", s.corpusBuildReview)
	s.handle("/v1/corpus-builds/{id}/review-file", s.corpusBuildReviewFile)
	s.handle("/v1/corpus-builds/{id}/try", s.tryCorpusBuild)
	s.handle("/v1/corpus-builds/{id}/publish", s.publishCorpusBuild)
	s.handle("/v1/corpus-releases", s.corpusReleases)
	s.handle("/v1/corpus-releases/{id}", s.corpusRelease)
	s.handle("/v1/corpus-releases/{id}/deprecate", s.deprecateCorpusRelease)
	s.handle("/v1/agents/{id}/corpora", s.agentCorpora)
	s.handle("/v1/source-credentials", s.sourceCredentials)
	s.handle("/v1/source-credentials/{id}/rotate", s.rotateSourceCredential)
	s.handle("/v1/source-credentials/{id}/disable", s.disableSourceCredential)
	s.handle("/v1/llm/aliases", s.llmAliases)
	s.handle("/v1/llm/budgets", s.llmBudgets)
	s.handle("/v1/llm/budgets/{id}/disable", s.disableLLMBudget)
	s.handle("/v1/llm/usage", s.llmUsage)
	s.handle("/v1/llm/aliases/{alias}/disable", s.disableLLMAlias)
	s.handle("/v1/llm/aliases/{alias}/access", s.setLLMAliasAccess)
	s.handle("/v1/llm/aliases/{alias}/prices", s.setLLMAliasPrices)
	s.handle("/v1/llm/aliases/{alias}/operations", s.setLLMAliasOperations)
	s.handle("/v1/llm/aliases/{alias}/request-policy", s.setLLMAliasRequestPolicy)
	s.handle("/v1/llm/aliases/{alias}/grants", s.llmAliasGrants)
	s.handle("/v1/llm/aliases/{alias}/grants/{id}/revoke", s.revokeLLMAliasGrant)
	s.handle("/v1/llm/calls/unresolved", s.unresolvedLLMCalls)
	s.handle("/v1/llm/calls/{id}/settle", s.settleLLMCall)
	s.handle("/v1/llm/calls/{id}/release", s.releaseLLMCall)
	s.handle("/v1/service-accounts", s.serviceAccounts)
	s.handle("/v1/service-accounts/{id}/disable", s.disableServiceAccount)
	s.handle("/v1/service-accounts/{id}/tokens", s.serviceTokens)
	s.handle("/v1/service-accounts/{id}/tokens/{token_id}/revoke", s.revokeServiceToken)
	s.handle("/v1/teams", s.teams)
	s.handle("/v1/teams/{id}", s.team)
	s.handle("/v1/teams/{id}/disable", s.disableTeam)
	s.handle("/v1/teams/{id}/members", s.teamMembers)
	s.handle("/v1/teams/{id}/members/{principal_id}/revoke", s.revokeTeamMember)
	s.handle("/v1/organizations", s.organizations)
	s.handle("/v1/organizations/current", s.currentOrganization)
	s.handle("/v1/organizations/{id}", s.organization)
	s.handle("/v1/organizations/{id}/disable", s.disableOrganization)
	s.handle("/v1/organizations/{id}/quotas", s.organizationQuotas)
	s.applicationClientRoutes()
	s.handle("/v1/organizations/current/quotas", s.currentOrganizationQuotas)
	s.handle("/v1/organizations/current/capabilities", s.organizationCapabilities)
	s.handle("/v1/harness-imports", s.harnessImports)
	s.handle("/v1/harness-imports/{id}", s.harnessImport)
	s.handle("/v1/harness-releases", s.harnessReleases)
	s.handle("/v1/harness-releases/{id}/deprecate", s.deprecateHarnessRelease)
	s.handle("/", func(w http.ResponseWriter, r *http.Request) { problem(w, 404, "not_found") })
	return s, nil
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	requestID := hex.EncodeToString(id)
	w.Header().Set("X-Request-ID", requestID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.TLS != nil {
		// HTTPS only from now on, for a year (v0.1.0 audit, L-19).
		w.Header().Set("Strict-Transport-Security", "max-age=31536000")
	}
	recorder := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	w = recorder
	route := invalidRoute
	if path.Clean(r.URL.Path) == r.URL.Path {
		_, route = s.mux.Handler(r)
	}
	if s.telemetry != nil {
		start := time.Now()
		defer func() { s.telemetry.record(route, r.Method, recorder, requestID, time.Since(start)) }()
	}
	// The request's span is the root of its trace, whose ID is requestID.
	traced, span := s.tracing.start(r.Context(), requestID)
	var served *http.Request
	defer func() { s.tracing.finish(span, route, r.Method, served, recorder) }()
	// Browser access: a preflight is answered here, before authentication,
	// the limits and any SQL (cors.go).
	if s.cors(w, r) {
		return
	}
	if path.Clean(r.URL.Path) != r.URL.Path || strings.Contains(strings.ToLower(r.URL.EscapedPath()), "%2f") {
		problem(w, 400, "invalid_path")
		return
	}
	ctx, attempt := withAttempt(telemetry.WithRequestID(traced, requestID))
	timeout := 10 * time.Second
	if r.Method == "GET" && isEventRoute(route) {
		timeout = eventLifetime
	}
	if (r.Method == "GET" || r.Method == "HEAD") && route == downloadRoute {
		// A produced file streams for as long as a download may last; the
		// other links open within downloadOpenTimeout (downloads.go).
		timeout = producedDownloadLifetime
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	served = r.WithContext(ctx)
	s.mux.ServeHTTP(w, served)
	s.authenticationOutcome(served, route, recorder, requestID)
	// A refused administrative attempt joins its organization's trail
	// (TEN-009); the mux has set the route and its path values on served.
	s.recordRefusal(served, recorder, attempt)
}

func problem(w http.ResponseWriter, status int, code string) {
	quotaProblem(w, status, code, "")
}

// quotaProblem is a problem that also names, as quota, the organization's
// quota concerned (TEN-007); problem omits it.
func quotaProblem(w http.ResponseWriter, status int, code, quota string) {
	if recorder, ok := w.(*statusRecorder); ok {
		recorder.problem = code
	}
	w.Header().Set("Content-Type", "application/problem+json")
	if status == 401 {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Type   string `json:"type"`
		Title  string `json:"title"`
		Status int    `json:"status"`
		Code   string `json:"code"`
		Quota  string `json:"quota,omitempty"`
	}{"about:blank", http.StatusText(status), status, code, quota})
}
func failure(w http.ResponseWriter, err error) {
	var refusal *controlplane.ReplayRefusal
	var quota *controlplane.OrganizationQuotaError
	var shortfall *controlplane.DeploymentShortfall
	var below *controlplane.QuotaBelowAgentError
	switch {
	case errors.As(err, &shortfall):
		if recorder, ok := w.(*statusRecorder); ok {
			recorder.problem = "deployment_capacity_exceeded"
		}
		w.Header().Set("Content-Type", "application/problem+json")
		w.WriteHeader(409)
		_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": "Conflict", "status": 409, "code": "deployment_capacity_exceeded", "resource": shortfall.Resource, "required": shortfall.Required, "available": shortfall.Available})
	case errors.As(err, &quota):
		// Waiting does not help: an agent must go, or the operator raise
		// the quota.
		quotaProblem(w, 409, "organization_quota_exceeded", quota.Quota)
	case errors.As(err, &below):
		quotaProblem(w, 409, "quota_below_agent", below.Quota)
	case errors.Is(err, controlplane.ErrActivationRequired):
		// A verified application token: accept an invitation first. Not a
		// failed authentication (SDK-10).
		problem(w, 403, "activation_required")
	case errors.Is(err, controlplane.ErrAuthentication):
		problem(w, 401, "authentication_required")
	case errors.Is(err, controlplane.ErrClientNotApproved):
		problem(w, 403, "application_client_not_approved")
	case errors.Is(err, controlplane.ErrForbidden):
		problem(w, 403, "forbidden")
	case errors.Is(err, controlplane.ErrNotFound):
		problem(w, 404, "not_found")
	case errors.Is(err, controlplane.ErrProviderAddress):
		problem(w, 400, "provider_address_not_allowed")
	case errors.Is(err, controlplane.ErrInput):
		problem(w, 400, "invalid_request")
	case errors.Is(err, controlplane.ErrConflict):
		problem(w, 422, "idempotency_key_reused")
	case errors.Is(err, controlplane.ErrInProgress):
		problem(w, 409, "idempotency_key_in_progress")
	case errors.Is(err, controlplane.ErrReceiptUnreadable):
		// The request took effect, and its receipt's daily key is gone (ADR
		// 006 §7): it does not run again.
		problem(w, 409, "idempotency_receipt_unreadable")
	case errors.Is(err, controlplane.ErrUnavailable):
		problem(w, 409, "agent_unavailable")
	case errors.Is(err, controlplane.ErrTransition):
		problem(w, 409, "invalid_transition")
	case errors.Is(err, controlplane.ErrPoolExhausted):
		problem(w, 409, "pool_exhausted")
	case errors.Is(err, controlplane.ErrApprovalCap):
		problem(w, 409, "approval_cap_reached")
	case errors.Is(err, controlplane.ErrQueueFull):
		w.Header().Set("Retry-After", "5")
		problem(w, 429, "queue_full")
	case errors.Is(err, controlplane.ErrTooLarge):
		problem(w, 413, "attachment_too_large")
	case errors.Is(err, controlplane.ErrStorageQuota):
		problem(w, 429, "attachment_quota_exceeded")
	case errors.Is(err, controlplane.ErrAttachment):
		problem(w, 409, "attachment_unavailable")
	case errors.Is(err, controlplane.ErrExpired):
		problem(w, 409, "expired")
	case errors.As(err, &refusal):
		switch refusal.Reason {
		case controlplane.ReplayOutcomeUnknown:
			problem(w, 409, "outcome_unknown")
		case controlplane.SkipRequesterRevoked:
			problem(w, 409, "requester_revoked")
		case controlplane.SkipInputPurged:
			problem(w, 409, "input_purged")
		default:
			problem(w, 409, "attachments_purged")
		}
	case errors.Is(err, controlplane.ErrClosurePending):
		problem(w, 409, "closure_pending")
	case errors.Is(err, controlplane.ErrAgentExists):
		problem(w, 409, "agent_already_exists")
	case errors.Is(err, controlplane.ErrOrganizationNameTaken):
		problem(w, 409, "organization_name_taken")
	case errors.Is(err, controlplane.ErrCorpusNameTaken):
		problem(w, 409, "corpus_name_taken")
	case errors.Is(err, controlplane.ErrCorpusUnavailable):
		problem(w, 422, "corpus_unavailable")
	case errors.Is(err, controlplane.ErrSourceCredentialUnavailable):
		problem(w, 422, "source_credential_unavailable")
	case errors.Is(err, controlplane.ErrCorpusVersionConflict):
		problem(w, 409, "version_conflict")
	case errors.Is(err, controlplane.ErrCorpusIncompatible):
		problem(w, 422, "corpus_incompatible")
	case errors.Is(err, controlplane.ErrSourceCredentialNameTaken):
		problem(w, 409, "source_credential_name_taken")
	case errors.Is(err, controlplane.ErrRelease):
		problem(w, 422, "harness_unavailable")
	case errors.Is(err, controlplane.ErrStorageCapacity):
		problem(w, 503, "storage_capacity_unavailable")
	case errors.Is(err, controlplane.ErrAuthorityUnavailable):
		// The authority service did not record a revocation: nothing was
		// committed. Try again in a moment (ADR 006 §7, answer 2(a)).
		w.Header().Set("Retry-After", "5")
		problem(w, 503, "authority_unavailable")
	case errors.Is(err, controlplane.ErrStoragePressure):
		w.Header().Set("Retry-After", "300")
		problem(w, 503, "storage_pressure")
	case errors.Is(err, controlplane.ErrAuditExportTooLarge):
		problem(w, 413, "audit_export_too_large")
	case errors.Is(err, controlplane.ErrAuditBusy):
		// An audited transaction of the organization is still open: the
		// page would end before its event (audit_horizon.go).
		w.Header().Set("Retry-After", "1")
		problem(w, 503, "temporarily_unavailable")
	default:
		problem(w, 503, "temporarily_unavailable")
	}
}
func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func receipt(w http.ResponseWriter, r controlplane.APIReceipt, err error) {
	if err != nil {
		failure(w, err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Replayed {
		w.Header().Set("Idempotency-Replayed", "true")
	}
	w.WriteHeader(r.Status)
	_, _ = w.Write(r.Body)
}
func method(w http.ResponseWriter, r *http.Request, allowed ...string) bool {
	for _, v := range allowed {
		if r.Method == v {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	problem(w, 405, "method_not_allowed")
	return false
}
func decode(w http.ResponseWriter, r *http.Request, value any) bool {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		problem(w, 415, "json_required")
		return false
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	err = d.Decode(value)
	if err == nil {
		var trailing any
		if e := d.Decode(&trailing); e != io.EOF {
			if e == nil {
				e = controlplane.ErrInput
			}
			err = e
		}
	}
	if err != nil {
		var large *http.MaxBytesError
		if errors.As(err, &large) {
			problem(w, 413, "request_too_large")
		} else {
			problem(w, 400, "invalid_json")
		}
		return false
	}
	return true
}
func idempotency(w http.ResponseWriter, r *http.Request) (string, bool) {
	keys := r.Header.Values("Idempotency-Key")
	if len(keys) != 1 || keys[0] == "" {
		problem(w, 400, "idempotency_key_required")
		return "", false
	}
	return keys[0], true
}
func (s *Server) principal(w http.ResponseWriter, r *http.Request) (controlplane.Principal, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		failure(w, controlplane.ErrAuthentication)
		return controlplane.Principal{}, false
	}
	fields := strings.Fields(values[0])
	if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") {
		failure(w, controlplane.ErrAuthentication)
		return controlplane.Principal{}, false
	}
	// The limits apply before the database looks the credential up, as far
	// as what is known allows (limits.go).
	limits := s.guards.requests
	var known bool
	if limits != nil {
		var limit string
		var wait time.Duration
		if known, limit, wait = limits.before(fields[1], sourceOf(r)); limit != "" {
			s.refuseLimited(w, limit, wait)
			return controlplane.Principal{}, false
		}
	}
	var p controlplane.Principal
	var err error
	if strings.HasPrefix(fields[1], "acp_") || strings.HasPrefix(fields[1], "acpp_") || strings.HasPrefix(fields[1], "acps_") {
		p, err = s.store.Authenticate(r.Context(), fields[1])
	} else {
		p, err = s.store.AuthenticateDelegation(r.Context(), s.delegations.Load(), fields[1])
	}
	if err != nil {
		// A verified token whose subject must accept an invitation first is
		// no failed authentication of its source (SDK-10): it is charged to
		// the principal it will be, and its organization, so that it does
		// not cost unbounded SQL either.
		if unactivated, ok := controlplane.UnactivatedSubject(err); ok && limits != nil {
			if limit, wait := limits.authenticated(fields[1], unactivated, known); limit != "" {
				s.refuseLimited(w, limit, wait)
				return controlplane.Principal{}, false
			}
		}
		failure(w, err)
		return p, false
	}
	if limits != nil {
		if limit, wait := limits.authenticated(fields[1], p, known); limit != "" {
			s.refuseLimited(w, limit, wait)
			return controlplane.Principal{}, false
		}
	}
	noteAttempt(r, p)
	identify(r.Context(), p)
	return p, true
}
func (s *Server) live(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	jsonResponse(w, 200, map[string]string{"status": "live"})
}
func (s *Server) ready(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	if err := s.store.Ready(r.Context()); err != nil {
		failure(w, err)
		return
	}
	if err := s.accounts.CheckReceiptKey(r.Context()); err != nil {
		failure(w, err)
		return
	}
	body := map[string]string{"status": "ready"}
	if s.authority != nil {
		// Its mode is reported: degraded mode and the wait for the replica
		// do not stop the API. A service that does not answer with the
		// pinned identities does.
		probe, cancel := context.WithTimeout(r.Context(), authorityProbe)
		mode, err := s.authority(probe)
		cancel()
		if errors.Is(err, controlplane.ErrNotReconciled) {
			// After a failover, until agentcapsule-admin reconcile has run
			// for the service's epoch (ADR 006 §7, REPLAY_FIRST).
			problem(w, 503, "authority_not_reconciled")
			return
		}
		if err != nil {
			problem(w, 503, "authority_unavailable")
			return
		}
		body["authority"] = mode
	}
	jsonResponse(w, 200, body)
}
func (s *Server) users(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET", "POST") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	if r.Method == "GET" {
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			v, err := strconv.Atoi(raw)
			if err != nil {
				failure(w, controlplane.ErrInput)
				return
			}
			limit = v
		}
		users, err := s.accounts.ListUsers(r.Context(), p, r.URL.Query().Get("after"), limit)
		if err != nil {
			failure(w, err)
			return
		}
		jsonResponse(w, 200, map[string]any{"items": users})
		return
	}
	key, ok := idempotency(w, r)
	if !ok {
		return
	}
	var input controlplane.CreateUserInput
	if !decode(w, r, &input) {
		return
	}
	out, err := s.accounts.CreateUser(r.Context(), p, key, input)
	receipt(w, out, err)
}
func (s *Server) tokens(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "POST") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	key, ok := idempotency(w, r)
	if !ok {
		return
	}
	var input controlplane.IssueTokenInput
	if !decode(w, r, &input) {
		return
	}
	out, err := s.accounts.IssueUserToken(r.Context(), p, r.PathValue("id"), key, input)
	receipt(w, out, err)
}
func (s *Server) me(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	out, err := s.accounts.Me(r.Context(), p)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, 200, out)
}
