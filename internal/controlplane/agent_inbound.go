package controlplane

import (
	"context"

	"github.com/jackc/pgx/v5"
)

// InboundPolicy says how requests from the other agents of the organization
// reach one of its agents: accepted by policy ("auto": delivered at once) or
// held for approval ("manual", the default). A held request waits until a
// person of the organization accepts or declines it (DecideHeldRequest), its
// deadline passes or its sender cancels it.
type InboundPolicy struct {
	AgentID string `json:"agent_id"`
	Mode    string `json:"mode"`
}

// SetInboundPolicy sets how a live organization agent accepts requests from
// the organization's other agents: an administrator's, or its owner's with
// owned-agent:configure (authorizeAgentSetting, ADR 028 §4). Who may
// deliver work to an agent is an authorization rule: a change bumps the
// organization's policy version. It applies to requests submitted
// afterwards; a request already held for approval stays held.
func (c *AgentCatalog) SetInboundPolicy(ctx context.Context, p Principal, id, key, mode string) (APIReceipt, error) {
	if p.Kind != "tenant" || !validOrganizationText(id, 100) || (mode != "auto" && mode != "manual") {
		return APIReceipt{}, ErrInput
	}
	tx, err := c.accounts.store.begin(ctx)
	if err != nil {
		return APIReceipt{}, err
	}
	defer rollback(tx)
	a, err := authorizeAgentSetting(ctx, tx, p, id)
	if err != nil {
		return APIReceipt{}, err
	}
	body := InboundPolicy{AgentID: id, Mode: mode}
	result, err := c.accounts.withTenantReceipt(ctx, tx, p, "agent.inbound/"+id, key, body, func() (int, any, error) {
		if a.Phase != "LIVE" {
			return 0, nil, ErrUnavailable
		}
		if _, err := setInboundMode(ctx, tx, p, id, mode); err != nil {
			return 0, nil, err
		}
		if err := agentSettingEvent(ctx, tx, p, id, "agent.inbound_changed"); err != nil {
			return 0, nil, err
		}
		return 200, body, nil
	})
	if err != nil {
		return APIReceipt{}, err
	}
	return result, commit(ctx, tx)
}

// setInboundMode sets the inbound mode of live agent id, locked by the
// caller after its organization's row. Who may deliver work to an agent is
// an authorization rule: a change bumps the organization's policy version.
// It reports whether the mode changed; the caller audits.
func setInboundMode(ctx context.Context, tx pgx.Tx, p Principal, id, mode string) (bool, error) {
	tag, err := tx.Exec(ctx, "UPDATE agents SET inbound_mode=$2 WHERE id=$1 AND inbound_mode<>$2", id, mode)
	if err != nil || tag.RowsAffected() != 1 {
		return false, err
	}
	_, err = tx.Exec(ctx, `UPDATE organizations SET policy_version=policy_version+1 WHERE id=$1`, p.TenantID)
	return err == nil, err
}

// GetInboundPolicy reports an agent's inbound policy to whoever may read the
// agent's metadata.
func (c *AgentCatalog) GetInboundPolicy(ctx context.Context, p Principal, id string) (InboundPolicy, error) {
	if p.Kind != "tenant" || !validOrganizationText(id, 100) {
		return InboundPolicy{}, ErrInput
	}
	if _, err := c.getTenant(ctx, p, id); err != nil {
		return InboundPolicy{}, err
	}
	out := InboundPolicy{AgentID: id}
	if err := c.accounts.store.pool.QueryRow(ctx, "SELECT inbound_mode FROM agents WHERE id=$1 AND tenant_id=$2", id, p.TenantID).Scan(&out.Mode); err != nil {
		return InboundPolicy{}, err
	}
	return out, nil
}
