-- The invitation whose acceptance created an activation (SDK-08): the
-- application's backend lists its activations and links each one to the
-- invitation it sent. Every activation was created by accepting an
-- invitation, which then pointed at it. Where several invitations point at
-- one activation, the earlier history cannot tell which came first: the
-- smallest ID is taken.
ALTER TABLE app_activations ADD COLUMN invitation_id text REFERENCES app_invitations(id);
UPDATE app_activations v SET invitation_id=(SELECT min(i.id) FROM app_invitations i WHERE i.activation_id=v.id);
