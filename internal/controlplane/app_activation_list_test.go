package controlplane

import (
	"maps"
	"testing"
)

// Migration app-activation-invitation links each existing activation to the
// invitation accepted into it, the smallest ID where there were several
// (SDK-08). An invitation never accepted links nothing.
func TestMigrationLinksEachActivationToItsInvitation(t *testing.T) {
	ctx := t.Context()
	s := migrationStore(t)
	if err := s.migrate(ctx, controlPlaneMigrations[:86]); err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO organizations(id,name) VALUES('org-a','A')`,
		`INSERT INTO principals(id,tenant_id,kind,display_name) VALUES('app-a','org-a','service','MonApp'),('sig-a','org-a','service','Keys'),
           ('prn-alice','org-a','service','Alice'),('prn-bob','org-a','service','Bob')`,
		`INSERT INTO applications(id,tenant_id,name,issuer,audience,client_id,redirect_uris,verification_keys,signing_principal)
           VALUES('app-a','org-a','monapp','https://login.example.test','api','monapp','{https://monapp.example.test/cb}','[]','sig-a')`,
		`INSERT INTO app_policies(id,tenant_id,app_id,spec) VALUES('pol-a','org-a','app-a','{}')`,
		`INSERT INTO app_activations(id,tenant_id,app_id,policy_id,principal_id) VALUES('act-alice','org-a','app-a','pol-a','prn-alice'),('act-bob','org-a','app-a','pol-a','prn-bob')`,
		`INSERT INTO app_invitations(id,tenant_id,app_id,policy_id,proof_hash,email,expires_at,activation_id) VALUES
           ('ivt-2','org-a','app-a','pol-a','\x02','alice@example.test',now(),'act-alice'),
           ('ivt-1','org-a','app-a','pol-a','\x01','alice@example.test',now(),'act-alice'),
           ('ivt-3','org-a','app-a','pol-a','\x03','bob@example.test',now(),'act-bob'),
           ('ivt-4','org-a','app-a','pol-a','\x04','carol@example.test',now(),NULL)`,
	} {
		if _, err := s.pool.Exec(ctx, q); err != nil {
			t.Fatal(q, err)
		}
	}
	if err := s.migrate(ctx, controlPlaneMigrations); err != nil {
		t.Fatal(err)
	}
	rows, err := s.pool.Query(ctx, "SELECT id,invitation_id FROM app_activations")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for rows.Next() {
		var id, invitation string
		if err := rows.Scan(&id, &invitation); err != nil {
			t.Fatal(err)
		}
		got[id] = invitation
	}
	rows.Close()
	if want := map[string]string{"act-alice": "ivt-1", "act-bob": "ivt-3"}; !maps.Equal(got, want) {
		t.Fatal(got, want)
	}
}
