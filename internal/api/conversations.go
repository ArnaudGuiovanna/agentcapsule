package api

import (
	"net/http"
	"strconv"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// conversations lists the caller's own conversations with an agent: the
// labels of its invocations, never their content (D-02).
func (s *Server) conversations(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	limit := 100
	if raw := r.URL.Query().Get("limit"); raw != "" {
		var err error
		if limit, err = strconv.Atoi(raw); err != nil {
			failure(w, controlplane.ErrInput)
			return
		}
	}
	items, err := s.catalog.ListConversations(r.Context(), p, r.PathValue("id"), r.URL.Query().Get("after"), limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, http.StatusOK, map[string]any{"items": items})
}
