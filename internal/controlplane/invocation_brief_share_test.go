package controlplane

import (
	"encoding/json"
	"errors"
	"testing"
)

// Review R3 #8: a task that shares its requests' briefs is one admission:
// the invocation and its share are created together, or neither, under one
// idempotency key; a caller who could not share them starts nothing.
func TestAnInvocationSharesItsRequestBriefsAtCreation(t *testing.T) {
	v := newVisibilityLab(t)
	ctx := t.Context()
	in := InvocationInput{OwnerInstruction: privateInstruction("ask b"), ShareRequestBriefs: true}
	r, err := v.c.CreateInvocation(ctx, v.alice, v.sender, "start", in)
	if err != nil || r.Status != 202 {
		t.Fatal("create", r.Status, err)
	}
	var inv Invocation
	if err = json.Unmarshal(r.Body, &inv); err != nil {
		t.Fatal(err)
	}
	if again, err := v.c.CreateInvocation(ctx, v.alice, v.sender, "start", in); err != nil || !again.Replayed {
		t.Fatal("replay", err)
	}
	plain := in
	plain.ShareRequestBriefs = false
	if _, err = v.c.CreateInvocation(ctx, v.alice, v.sender, "start", plain); !errors.Is(err, ErrConflict) {
		t.Fatal("the same key without the share", err)
	}
	if v.count(t, "SELECT count(*) FROM invocation_brief_shares WHERE operation_id=$1 AND shared_by=$2", inv.ID, v.alice.ID) != 1 ||
		v.count(t, "SELECT count(*) FROM tenant_agent_audit WHERE action='agent.request_briefs_shared' AND operation_id=$1", inv.ID) != 1 {
		t.Fatal("the share is not recorded once with its invocation")
	}
	v.ackWorking(t, inv.ID)
	var mandate string
	if err = v.s.pool.QueryRow(ctx, "SELECT mandate_id FROM owner_instructions WHERE operation_id=$1", inv.ID).Scan(&mandate); err != nil {
		t.Fatal(err)
	}
	if _, err = v.s.pool.Exec(ctx, "UPDATE mandates SET max_requests=10,remaining=10 WHERE id=$1", mandate); err != nil {
		t.Fatal(err)
	}
	req := v.send(t, mandate, "r1", "Question.", "A brief shared from the start.")
	if h := v.held(t, v.melvin)[req]; h.BriefStatus != BriefShared || h.Brief != "A brief shared from the start." {
		t.Fatal("the recipient's owner does not read the brief", h)
	}
	// Who cannot share the briefs cannot start a task that shares them.
	m, _ := v.person(t, "dora")
	assign(t, v.tenantLab, v.owner, v.sender, CreateAssignmentInput{PrincipalID: m.PrincipalID, Permissions: []string{"read_metadata", "invoke"}}, "assign-dora")
	dora := agentPrincipal(t, v.tenantLab, "dora", userScopes)
	narrow := agentPrincipal(t, v.tenantLab, "alice", "org:read agent:read agent:invoke")
	before := v.count(t, "SELECT count(*) FROM platform_operations WHERE kind='instruction'")
	for name, p := range map[string]Principal{"invoke only": dora, "no agent:content:read": narrow} {
		if _, err = v.c.CreateInvocation(ctx, p, v.sender, "start-"+name, in); !errors.Is(err, ErrForbidden) {
			t.Fatal(name, err)
		}
	}
	if v.count(t, "SELECT count(*) FROM platform_operations WHERE kind='instruction'") != before {
		t.Fatal("a refused share started a task")
	}
}
