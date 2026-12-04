package api

import (
	"net/http"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
)

// managedAgentRoutes serve the agents managed from an application (ADR 028
// §7, §8): the administrators' approvals of template revisions, from a
// person's delegated token, and the manager's agents, from the
// application's access token.
func (s *Server) managedAgentRoutes() {
	s.handle("/v1/applications/{id}/template-approvals", s.templateApprovals)
	s.handle("/v1/applications/{id}/template-approvals/{approval_id}/revoke", s.revokeTemplateApproval)
	s.handle("/v1/applications/{id}/manager-templates", s.managerTemplates)
	s.handle("/v1/applications/{id}/managed-agents/{agent_id}", s.managedAgent)
	s.handle("/v1/applications/{id}/managed-agents/{agent_id}/assign", s.assignManagedAgent)
	s.handle("/v1/applications/{id}/managed-agents/{agent_id}/withdraw", s.withdrawManagedAgent)
	s.handle("/v1/applications/{id}/managed-agents/{agent_id}/name", s.renameManagedAgent)
	s.handle("/v1/applications/{id}/managed-agents/{agent_id}/inbound", s.setManagedAgentConsent)
	s.handle("/v1/applications/{id}/managed-agents/{agent_id}/visibility", s.setManagedAgentVisibility)
}

func (s *Server) templateApprovals(w http.ResponseWriter, r *http.Request) {
	if r.Method == "POST" {
		appMutation(s, w, r, "POST", func(p controlplane.Principal, key string, in controlplane.TemplateApprovalInput) (controlplane.APIReceipt, error) {
			return s.accounts.ApproveApplicationTemplate(r.Context(), p, r.PathValue("id"), key, in)
		})
		return
	}
	if !method(w, r, "GET", "POST") {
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
	items, err := s.accounts.ListTemplateApprovals(r.Context(), p, r.PathValue("id"), after, limit)
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{"items": items})
}

func (s *Server) revokeTemplateApproval(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "POST", func(p controlplane.Principal, key string, _ struct{}) (controlplane.APIReceipt, error) {
		return s.accounts.RevokeTemplateApproval(r.Context(), p, r.PathValue("id"), r.PathValue("approval_id"), key)
	})
}

func (s *Server) managerTemplates(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	items, err := s.accounts.ListManagerTemplates(r.Context(), p, r.PathValue("id"))
	if err != nil {
		failure(w, err)
		return
	}
	jsonResponse(w, 200, map[string]any{"items": items})
}

// accepted answers a manager's creation or deletion: the agent to follow
// with getManagedAgent, after Retry-After.
func accepted(w http.ResponseWriter, out controlplane.APIReceipt, err error) {
	if err == nil {
		w.Header().Set("Retry-After", "1")
	}
	receipt(w, out, err)
}

func (s *Server) createManagedAgent(w http.ResponseWriter, r *http.Request) {
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	key, ok := idempotency(w, r)
	if !ok {
		return
	}
	var in controlplane.ManagedAgentInput
	if !decode(w, r, &in) {
		return
	}
	out, err := s.catalog.CreateManagedAgent(r.Context(), p, r.PathValue("id"), r.PathValue("team_id"), key, in)
	accepted(w, out, err)
}

func (s *Server) managedAgent(w http.ResponseWriter, r *http.Request) {
	if !method(w, r, "GET", "DELETE") {
		return
	}
	p, ok := s.principal(w, r)
	if !ok {
		return
	}
	app, id := r.PathValue("id"), r.PathValue("agent_id")
	if r.Method == "GET" {
		v, err := s.catalog.GetManagedAgent(r.Context(), p, app, id)
		if err != nil {
			failure(w, err)
			return
		}
		jsonResponse(w, 200, v)
		return
	}
	key, ok := idempotency(w, r)
	if !ok {
		return
	}
	if r.ContentLength != 0 {
		var input struct{}
		if !decode(w, r, &input) {
			return
		}
	}
	out, err := s.catalog.DeleteManagedAgent(r.Context(), p, app, id, key)
	accepted(w, out, err)
}

func (s *Server) assignManagedAgent(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "POST", func(p controlplane.Principal, key string, in controlplane.ManagedAssignee) (controlplane.APIReceipt, error) {
		return s.catalog.AssignManagedAgent(r.Context(), p, r.PathValue("id"), r.PathValue("agent_id"), key, in)
	})
}

func (s *Server) withdrawManagedAgent(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "POST", func(p controlplane.Principal, key string, _ struct{}) (controlplane.APIReceipt, error) {
		return s.catalog.WithdrawManagedAgent(r.Context(), p, r.PathValue("id"), r.PathValue("agent_id"), key)
	})
}

func (s *Server) renameManagedAgent(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "PUT", func(p controlplane.Principal, key string, in struct {
		Name string `json:"name"`
	}) (controlplane.APIReceipt, error) {
		return s.catalog.RenameManagedAgent(r.Context(), p, r.PathValue("id"), r.PathValue("agent_id"), key, in.Name)
	})
}

func (s *Server) setManagedAgentConsent(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "PUT", func(p controlplane.Principal, key string, in struct {
		Mode string `json:"mode"`
	}) (controlplane.APIReceipt, error) {
		return s.catalog.SetManagedAgentConsent(r.Context(), p, r.PathValue("id"), r.PathValue("agent_id"), key, in.Mode)
	})
}

func (s *Server) setManagedAgentVisibility(w http.ResponseWriter, r *http.Request) {
	appMutation(s, w, r, "PUT", func(p controlplane.Principal, key string, in struct {
		Visible *bool `json:"visible"`
	}) (controlplane.APIReceipt, error) {
		if in.Visible == nil {
			return controlplane.APIReceipt{}, controlplane.ErrInput
		}
		return s.catalog.SetManagedAgentVisibility(r.Context(), p, r.PathValue("id"), r.PathValue("agent_id"), key, *in.Visible)
	})
}
