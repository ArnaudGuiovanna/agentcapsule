package api

import (
	"net/http"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// managerRoutes serve the manager area of an application (ADR 027): views
// of the teams a person manages through it, and the two events a manager
// may send. Only the application's access tokens reach them.
func (s *Server) managerRoutes() {
	s.handle("/v1/applications/{id}/managed-teams", s.managedTeams)
	s.handle("/v1/applications/{id}/managed-teams/{team_id}/members", s.managedMembers)
	s.handle("/v1/applications/{id}/managed-teams/{team_id}/agents", s.managedAgents)
	s.handle("/v1/applications/{id}/activations/{activation_id}/transfer", s.transferMember)
	s.handle("/v1/applications/{id}/activations/{activation_id}/disable", s.disableMember)
	s.managedAgentRoutes()
}

func (s *Server) managedTeams(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	items, err := s.accounts.ListManagedTeams(r.Context(), p, r.PathValue("id"))
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{"items": items})
}

// managedPage serves a page of a managed team's members or agents.
func managedPage[T any](s *Server, w http.ResponseWriter, r *http.Request, list func(controlplane.Principal, string, string, string, int) ([]T, error)) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	after, limit, ok := teamPagination(w, r)
	if !ok {
		return
	}
	items, err := list(p, r.PathValue("id"), r.PathValue("team_id"), after, limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{"items": items})
}

func (s *Server) managedMembers(w http.ResponseWriter, r *http.Request) {
	managedPage(s, w, r, func(p controlplane.Principal, app, team, after string, limit int) ([]controlplane.ManagedMember, error) {
		return s.accounts.ListManagedMembers(r.Context(), p, app, team, after, limit)
	})
}

func (s *Server) managedAgents(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		s.createManagedAgent(w, r)
		return
	}
	if !method(w, r, "GET", "POST") {
		return
	}
	managedPage(s, w, r, func(p controlplane.Principal, app, team, after string, limit int) ([]controlplane.ManagedAgent, error) {
		return s.accounts.ListManagedAgents(r.Context(), p, app, team, after, limit)
	})
}

func (s *Server) transferMember(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "POST", func(p controlplane.Principal, key string, in controlplane.ManagedTransfer) (controlplane.APIReceipt, error) {
		return s.accounts.TransferMember(r.Context(), p, r.PathValue("id"), r.PathValue("activation_id"), key, in)
	})
}

func (s *Server) disableMember(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "POST", func(p controlplane.Principal, key string, in controlplane.ManagedDeparture) (controlplane.APIReceipt, error) {
		return s.accounts.DisableMember(r.Context(), p, r.PathValue("id"), r.PathValue("activation_id"), key, in)
	})
}
