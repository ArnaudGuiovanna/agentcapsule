package api

import (
	"context"
	"net/http"
	"strconv"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// The visibility of requests between agents (ADR 026): the recipient's owner
// lists what its agent received and follows its work; the requester lists
// what their invocations sent, reads each one's brief, progress and reply,
// and shares a brief.

// queryInt reads an optional integer query parameter.
func queryInt(w http.ResponseWriter, r *http.Request, name string, fallback int) (int, bool) {
	raw := r.URL.Query().Get(name)
	if raw == "" {
		return fallback, true
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		failure(w, controlplane.ErrInput)
		return 0, false
	}
	return v, true
}

func (s *Server) receivedRequests(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	limit, ok := queryInt(w, r, "limit", 100)
	if !ok {
		return
	}
	items, err := s.catalog.ReceivedRequests(r.Context(), p, r.PathValue("id"), r.URL.Query().Get("after"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) receivedRequestActivity(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	after, ok := queryInt(w, r, "after", 0)
	if !ok {
		return
	}
	limit, ok := queryInt(w, r, "limit", controlplane.MaxRequestStepPage)
	if !ok {
		return
	}
	out, err := s.catalog.ReceivedRequestActivity(r.Context(), p, r.PathValue("id"), r.PathValue("request_id"), after, limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, out)
}

func (s *Server) sentRequests(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	limit, ok := queryInt(w, r, "limit", 100)
	if !ok {
		return
	}
	items, err := s.catalog.SentRequests(r.Context(), p, r.URL.Query().Get("agent_id"), r.URL.Query().Get("after"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{"items": items})
}

func (s *Server) sentRequest(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	out, err := s.catalog.SentRequest(r.Context(), p, r.PathValue("id"))
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, out)
}

func (s *Server) sentRequestActivity(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	after, ok := queryInt(w, r, "after", 0)
	if !ok {
		return
	}
	limit, ok := queryInt(w, r, "limit", controlplane.MaxRequestStepPage)
	if !ok {
		return
	}
	out, err := s.catalog.SentRequestActivity(r.Context(), p, r.PathValue("id"), after, limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, out)
}

func (s *Server) shareRequestBrief(w http.ResponseWriter, r *http.Request) {
	s.share(w, r, s.catalog.ShareRequestBrief)
}

func (s *Server) shareInvocationBriefs(w http.ResponseWriter, r *http.Request) {
	s.share(w, r, s.catalog.ShareInvocationBriefs)
}

// share runs one of the two sharing commands: an empty body and an
// idempotency key.
func (s *Server) share(w http.ResponseWriter, r *http.Request, run func(context.Context, controlplane.Principal, string, string) (controlplane.APIReceipt, error)) {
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
	var in struct{}
	if !decode(w, r, &in) {
		return
	}
	out, err := run(r.Context(), p, r.PathValue("id"), key)
	receipt(w, out, err)
}
