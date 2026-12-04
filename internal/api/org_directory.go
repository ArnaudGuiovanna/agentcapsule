package api

import (
	"net/http"
	"strconv"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// The organization's directory, its agents' visibility and their names
// (ADR 028).

// directoryAgents lists the organization's directory to any of its members
// and technical accounts with agent:read.
func (s *Server) directoryAgents(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	query := r.URL.Query()
	limit := 100
	if raw := query.Get("limit"); raw != "" {
		var err error
		if limit, err = strconv.Atoi(raw); err != nil {
			failure(w, controlplane.ErrInput)
			return
		}
	}
	// A q given empty is a search of nothing, which the contract refuses.
	if _, given := query["q"]; given && query.Get("q") == "" {
		failure(w, controlplane.ErrInput)
		return
	}
	items, err := s.catalog.ListDirectoryAgents(r.Context(), p, query.Get("after"), query.Get("q"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{"items": items})
}

// agentVisibility shows or hides an organization agent.
func (s *Server) agentVisibility(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "PUT") {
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
		Visible *bool `json:"visible"`
	}
	if !decode(w, r, &in) {
		return
	}
	if in.Visible == nil {
		failure(w, controlplane.ErrInput)
		return
	}
	out, err := s.catalog.SetAgentVisibility(r.Context(), p, r.PathValue("id"), key, *in.Visible)
	receipt(w, out, err)
}

// agentName renames an organization agent.
func (s *Server) agentName(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "PUT") {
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
		Name string `json:"name"`
	}
	if !decode(w, r, &in) {
		return
	}
	out, err := s.catalog.RenameAgent(r.Context(), p, r.PathValue("id"), key, in.Name)
	receipt(w, out, err)
}
