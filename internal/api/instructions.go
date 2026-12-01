package api

import (
	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"net/http"
	"strconv"
)

func (s *Server) instruct(w http.ResponseWriter, r *http.Request) {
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
	var in controlplane.OwnerInstruction
	if !decode(w, r, &in) {
		return
	}
	ctx, span := s.tracing.admission(r.Context(), r.PathValue("id"))
	out, err := s.catalog.Instruct(ctx, p, r.PathValue("id"), key, in)
	if err == nil {
		w.Header().Set("Retry-After", "1")
	}
	receipt(w, out, err)
	admitted(span, w, out, err)
}

func (s *Server) instructionResult(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	out, err := s.catalog.InstructionResult(r.Context(), p, r.PathValue("id"))
	if err != nil {
		failure(w, err)
		return
	}
	defer clear(out)
	jsonResponse(w, http.StatusOK, out)
}

// invocations is the structured resource for a request to a tenant agent.
// It shares admission with the messages route but answers with an invocation.
func (s *Server) invocations(w http.ResponseWriter, r *http.Request) {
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
			var err error
			if limit, err = strconv.Atoi(raw); err != nil {
				failure(w, controlplane.ErrInput)
				return
			}
		}
		query := r.URL.Query()
		conversation := query.Get("conversation_id")
		if query.Has("conversation_id") && conversation == "" {
			failure(w, controlplane.ErrInput)
			return
		}
		items, err := s.catalog.ListInvocationsMatching(r.Context(), p, r.PathValue("id"), controlplane.InvocationQuery{
			After: query.Get("after"), State: query.Get("state"), ConversationID: conversation, Limit: limit})
		if err != nil {
			failure(w, err)
			return
		}
		jsonResponse(w, http.StatusOK, map[string]any{"items": items})
		return
	}
	key, ok := idempotency(w, r)
	if !ok {
		return
	}
	// An empty label is refused, not read as none: the outer field takes
	// conversation_id from the embedded input.
	var in struct {
		controlplane.InvocationInput
		Conversation *string `json:"conversation_id"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Conversation != nil {
		if *in.Conversation == "" {
			failure(w, controlplane.ErrInput)
			return
		}
		in.ConversationID = *in.Conversation
	}
	ctx, span := s.tracing.admission(r.Context(), r.PathValue("id"))
	out, err := s.catalog.CreateInvocation(ctx, p, r.PathValue("id"), key, in.InvocationInput)
	if err == nil {
		w.Header().Set("Retry-After", "1")
	}
	receipt(w, out, err)
	admitted(span, w, out, err)
}

func (s *Server) invocation(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	out, err := s.catalog.GetInvocation(r.Context(), p, r.PathValue("id"))
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, out)
}

// cancelInvocation cancels a scheduled invocation that has not been released.
func (s *Server) cancelInvocation(w http.ResponseWriter, r *http.Request) {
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
	out, err := s.catalog.CancelInvocation(r.Context(), p, r.PathValue("id"), key)
	receipt(w, out, err)
}

// replayInvocation puts a dead letter back in its agent's queue, under the
// same identifier and event ID (ADR 017). Owners and administrators only.
func (s *Server) replayInvocation(w http.ResponseWriter, r *http.Request) {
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
	var in controlplane.ReplayInput
	if !decode(w, r, &in) {
		return
	}
	out, err := s.catalog.ReplayInvocation(r.Context(), p, r.PathValue("id"), key, in)
	receipt(w, out, err)
}

// idlePolicy sets or clears the idle-closure timeout of one agent.
func (s *Server) idlePolicy(w http.ResponseWriter, r *http.Request) {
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
	var in struct {
		Seconds *int `json:"idle_timeout_seconds"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Seconds == nil {
		failure(w, controlplane.ErrInput)
		return
	}
	out, err := s.catalog.SetIdlePolicy(r.Context(), p, r.PathValue("id"), key, *in.Seconds)
	receipt(w, out, err)
}
