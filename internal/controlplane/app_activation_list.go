package controlplane

import (
	"context"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/authorization"
	"github.com/jackc/pgx/v5"
)

// An activation's row, its member's and its application's states. Its
// invitation is empty only for an activation created by an API older than
// migration app-activation-invitation during a rolling upgrade.
const activationSelect = `SELECT v.id,v.app_id,v.policy_id,v.principal_id,coalesce(v.invitation_id,''),coalesce(v.team_id,''),v.version,
        v.disabled OR m.status<>'active' OR p.status<>'active' OR app.status<>'active'
      FROM app_activations v JOIN memberships m ON m.principal_id=v.principal_id JOIN principals p ON p.id=v.principal_id
      JOIN principals app ON app.id=v.app_id`

func scanActivation(row pgx.Row) (Activation, error) {
	var v Activation
	err := row.Scan(&v.ID, &v.ApplicationID, &v.PolicyID, &v.PrincipalID, &v.InvitationID, &v.TeamID, &v.Version, &v.Disabled)
	return v, err
}

// authorizeActivationList admits the application's own backend token
// (application:sync) and the administrators who manage members, as the
// activation routes do, without their lock: it only reads. Another
// application's backend gets ErrNotFound; a member of the application,
// which holds none of these scopes, ErrForbidden.
func authorizeActivationList(ctx context.Context, tx pgx.Tx, p Principal, appID string) error {
	if p.service != nil {
		if _, err := authorizeTenant(ctx, tx, p, "application:sync"); err != nil {
			return err
		}
		if p.ID != appID {
			return ErrNotFound
		}
		return nil
	}
	scope, _ := authorization.RequiredScope(authorization.ManageMembers)
	current, err := authorizeTenant(ctx, tx, p, scope)
	if err != nil {
		return err
	}
	if !authorization.CanAdminister(tenantAccess(p), authorization.Role(current.Role), authorization.ManageMembers) {
		return ErrForbidden
	}
	return nil
}

// ListActivations lists an application's activations in the order of their
// IDs, after the ID after, at most limit (1 to 100) of them (SDK-08). A
// non-empty invitation keeps the activation that invitation was accepted
// into, if any. Each item is what ShowActivation answers.
func (a *Accounts) ListActivations(ctx context.Context, p Principal, appID, after, invitation string, limit int) ([]Activation, error) {
	if limit < 1 || limit > 100 || len(after) > 100 || len(invitation) > 100 {
		return nil, ErrInput
	}
	tx, err := a.store.begin(ctx)
	if err != nil {
		return nil, err
	}
	defer rollback(tx)
	if err = authorizeActivationList(ctx, tx, p, appID); err != nil {
		return nil, err
	}
	if _, err = readApp(ctx, tx, p.TenantID, appID); err != nil {
		return nil, err
	}
	rows, err := tx.Query(ctx, activationSelect+` WHERE v.tenant_id=$1 AND v.app_id=$2 AND v.id>$3
        AND ($5='' OR v.id=(SELECT i.activation_id FROM app_invitations i WHERE i.tenant_id=$1 AND i.app_id=$2 AND i.id=$5))
      ORDER BY v.id LIMIT $4`, p.TenantID, appID, after, limit, invitation)
	if err != nil {
		return nil, err
	}
	items := []Activation{}
	for rows.Next() {
		v, err := scanActivation(rows)
		if err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, v)
	}
	rows.Close()
	if err = rows.Err(); err != nil {
		return nil, err
	}
	policies := map[string]AssignmentPolicy{}
	for i := range items {
		pol, ok := policies[items[i].PolicyID]
		if !ok {
			if pol, err = readPolicy(ctx, tx, p.TenantID, items[i].PolicyID); err != nil {
				return nil, err
			}
			policies[pol.ID] = pol
		}
		if err = activationState(ctx, tx, p.TenantID, &items[i], pol); err != nil {
			return nil, err
		}
	}
	return items, commit(ctx, tx)
}
