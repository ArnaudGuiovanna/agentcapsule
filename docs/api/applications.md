# MonApp and member provisioning

The sysadmin installs the identity provider. An Acme owner registers one OAuth client environment, applies an assignment policy, and delivers the application's public configuration to the developer. Keep the provisioning token in the backend's secret store. A member gets a separate API access token when signing in. The public SDK can implement these transactions in any language. [OpenAPI](../../openapi/openapi.yaml) · [Bundled Keycloak realm](../../deploy/oidc/README.md)

## Register the environment

Send requests to the installation's HTTPS URL. The API accepts JSON. All mutations require an `Idempotency-Key` header. Check the HTTP status before interpreting a response. Read `code` from `application/problem+json` on an error.

The platform operator first approves the application's OIDC client, its issuer and client ID, for Acme. A client is approved for one organization at most, and a member's token reaches only the application of the organization its client is approved for. In the bundled Keycloak realm, one issuer for the whole installation, the operator creates each client for one organization (`agentcapsule host oidc client create`) and approves it for that organization. [Decision](../adr/001-organization-identity.md#application-clients-approved-by-the-platform-operator-sec-1b-finding-s-10)

| Actor and command | HTTP request | Success |
|---|---|---|
| Platform operator, `organization approve-client ORG_ID --file client.json` | `POST /v1/organizations/{id}/application-clients` with `{"issuer":"…","client_id":"monapp"}`, platform credential | 201 approval ID; 200 for a client approved for Acme already |
| Platform operator, `organization clients ORG_ID` | `GET /v1/organizations/{id}/application-clients` | Acme's approved clients, `approved_by` the platform account or `migration` |
| Platform operator, `organization withdraw-client ORG_ID APPROVAL_ID` | `POST /v1/organizations/{id}/application-clients/{approval_id}/withdraw` with `{}` | Approval withdrawn; the application registered for the client disabled, with its `revocations` |
| Acme owner, `app register monapp --config monapp.yaml [--issuer-ca PEM_FILE] [--key-fingerprint SHA256:...] --output-file backend.json` | Without `verification_keys`: HTTPS discovery and JWKS at the issuer, then `POST /v1/applications`, identity:manage | 201, application ID, OIDC parameters and backend token |
| Acme owner, `app show <id>` | `GET /v1/applications/{id}` | Public client configuration, pinned public keys, applied policy IDs, and `policies` with each one's `allowed_teams` and `manager_ids` |
| Acme owner, `app connection <id> --output-file monapp-public.json` | `GET /v1/applications/{id}` | Developer handoff with HTTPS API and issuer discovery URLs, organization and application IDs, audience, client ID, callbacks, PKCE method, the scopes to request and the applied policies with their allowed teams and managers in `.data` ([schema](app-connection.schema.json)) |
| Acme owner, `app verify <id> [--issuer-ca PEM_FILE]` | `GET /v1/applications/{id}`, then HTTPS discovery and JWKS at the issuer | Active registration, matching issuer and pinned RSA signing keys, advertised code flow and PKCE method |
| Acme owner, `app rotate <id> --output-file backend-next.json` | `POST /v1/applications/{id}/rotate` with `{}` or new `verification_keys` | Updated token, previous backend tokens revoked |
| Acme owner, `app revoke <id>` | `POST /v1/applications/{id}/revoke` with `{}` | Integration disabled, including current member sessions |
| Acme owner, `assignment-policy plan --file arrival.yaml` | `POST /v1/assignment-policies/plan`, agent:assign | 201, immutable plan ID and available inventory per pool |
| Acme owner, `assignment-policy apply --plan <id>` | `POST /v1/assignment-policies/{id}/apply` with `{}` | Effective policy with shared team grants after validation |
| Acme owner, `access explain --member <id> --agent <id>` | `GET /v1/access/explain?member=<id>&agent=<id>` | Effective permissions, source team/policy/assignment IDs |

Example registration body. With `agentcapsule app register`, leave `verification_keys` out: the CLI reads the issuer's discovery document and JWKS over HTTPS, keeps the RS256 signing keys (`use` `sig`, 2,048–8,192 bits), prints each key's `kid` and RFC 7638 SHA-256 fingerprint and adds them once confirmed. Confirm in a terminal, or pass each fingerprint with `--key-fingerprint SHA256:...` (repeat it per key). A missing, extra or unpublished fingerprint refuses the registration. For the bundled realm, `host oidc client create` prints the same fingerprints on the host.

```json
{
  "name": "monapp",
  "issuer": "https://identity.acme.test/realms/agentcapsule",
  "client_id": "monapp",
  "audience": "agentcapsule-api",
  "redirect_uris": ["https://monapp.acme.test/signin/callback"],
  "verification_keys": [{"kty":"RSA","kid":"<key ID>","n":"<base64url modulus>","e":"AQAB"}]
}
```

Without the CLI, or with a registration file that already has `verification_keys`, extract `kid`, `n`, `e` and `kty` from the trusted issuer's HTTPS JWKS and replace the example key. The API accepts pinned RS256 signing keys of 2,048–8,192 bits and supports overlapping keys. Configure the exact same redirect URIs at the IdP. Each issuer/client pair identifies one environment and organization. Without the operator's approval for Acme, registration returns 403 `application_client_not_approved`, the same answer whether another organization holds the client or none does. A 409 `invalid_transition` concerns Acme's own applications: the name, or the client already registered. The owner can list registrations with `after` and `limit` (1–100). Export the public connection after applying the policy.

The redirect URIs also open the API to the browser pages of their sites. The API answers cross-origin (CORS) requests from the origin of each redirect URI of an active registration, its scheme, host and port, and from no other origin. Register the redirect URIs of the site whose pages call the API. For development, `https://localhost:<port>` works; plain `http` does not. Pages send the member's access token as a bearer: the API sets no cookie and allows no credentials. A revoked registration, or a withdrawn client, loses its origins within seconds. [Browser access](README.md)

Withdrawing an approval disables the application registered for its client at once, like `app revoke`; the operator can then approve the client for another organization, and Acme cannot register it again. Installations updated from v0.1.0 keep their registrations: the update approved each one's client for its organization (`approved_by` `migration`). Review them with `organization clients` and withdraw one an organization should not hold.

The registration and rotation commands write the 90-day backend credential to `.data.provisioning_token` in a new private output file. Load this value into the MonApp backend’s secret store. Its single scope, `application:sync`, permits reading and updating activations of that registration. A human administrator or an eligible signed-in manager approves invitations. The member’s OIDC access token authorizes agent and result requests.

For a routine credential rotation, run `agentcapsule app rotate APP_ID --output-file backend-next.json`. The old token is revoked when the API commits. Switch the backend to the new secret and use it to read a known activation at `GET /v1/applications/APP_ID/activations/ACTIVATION_ID` (200). The previous token receives 401 on the same route. The empty rotation body preserves the OIDC verification keys, so members can continue using their existing sessions. To replace those keys too, provide a `--file` containing `verification_keys`. Run `app verify APP_ID` against the issuer after the change.

## Configure personal and shared slots

```json
{
  "application_id": "app_<MonApp>",
  "allowed_teams": ["team_<Support>", "team_<Sales>"],
  "on_exhaustion": "wait",
  "slots": [
    {"name":"personal","pool_id":"pool_<assistants>","permissions":["read_metadata","invoke","read_content"]},
    {"name":"support","team_id":"team_<Support>","agent_id":"agt_<shared>","permissions":["read_metadata","invoke","read_content"]}
  ]
}
```

Each personal slot reserves one distinct agent from its configured pool. A second named slot may select another profile's pool. A shared slot grants the existing agent to the specified team when the policy is applied. App-managed team membership carries its source, so changing team removes only the previous membership owned by this integration. The effective assignment engine also sees direct grants and memberships from other sources.

`on_exhaustion` selects `wait`, `refuse` (409 `pool_exhausted`, no partial allocation), or `create` under the pinned pool template, host capacity and tenant quotas. An operator can replenish a pool with `POST /v1/pools/{id}/expand` and `{"count":2}`. The API polls durable waiters after restart and reports a retry delay. PostgreSQL enforces one reservation per organization/member/policy/slot and one personal reservation per agent. Offboarding retains these reservations and their volumes until the administrator performs the installation's retention or deletion procedure. A revoked assignment never returns a used personal volume to the pool.

## Connect the member

Discover the issuer's authorization and token endpoints under its `.well-known/openid-configuration`. Use a fresh random state, nonce and PKCE verifier per login. Send an authorization request with `response_type=code`, the registered callback, `code_challenge_method=S256`, and a base64url SHA-256 challenge. At the callback verify the exact redirect, issuer and state. Exchange the code, redirect and verifier at the trusted token endpoint. Use an OIDC client library to validate the ID token including nonce for the MonApp session. Send the **access token** as the API bearer credential. [OIDC Core](https://openid.net/specs/openid-connect-core-1_0.html) · [OAuth security guidance](https://www.rfc-editor.org/rfc/rfc9700.html)

Request `openid email member:accept org:read agent:read agent:invoke agent:content:read` for the example journey; a manager adds `member:invite`, and the scopes of the manager area below. The access token must have `iss`, an audience containing the API, the registered `client_id` or `azp`, `sub`, `jti`, `iat`, and `exp` (up to one hour after issuance). Use RFC 9068 header `typ=at+jwt` or Keycloak's verified claim `typ=Bearer`. A Microsoft Entra ID v2 access token is refused: its header says `typ: JWT` and it has no `typ` claim, so nothing tells it from an ID token or another JWT of the same issuer. The scopes come from `scope`, a space-separated string; without it, from `scp`, a string or an array of strings as Okta and Microsoft Entra ID send it, under the same ceiling: `org:read`, `agent:read`, `agent:invoke`, `agent:content:read`, `member:accept`, `member:invite`, the three of a [manager's area](#manage-a-team-from-the-application), and since v0.1.26 `owned-agent:configure`, with which a member renames the agents they own and sets their consent ([owner's settings](agents-assignments.md#names-and-the-owners-settings)), and `managed-agent:manage`, with which a manager creates and configures their teams' agents ([below](#create-and-manage-a-teams-agents)): eleven at most. The API ignores any other scope. Since v0.1.26 the member's name comes from the access token's `name`, else `given_name` and `family_name`, the first that follows the name rule; a member whose tokens carry none stays `Member`. `iat` and `nbf` may be up to 30 seconds ahead of the API's clock, for an issuer whose clock runs a little ahead; `exp` has no leeway. The API rechecks credential time, the key generation, application, tenant, principal, membership and current rights for each protected transaction. A matching e-mail alone cannot bind or take over a previously registered principal.

## Provision the member from MonApp

1. An Acme administrator with `member:manage` or an eligible MonApp manager approves the invitation. For the latter path, list the manager's activated principal ID in the policy's `manager_ids` and request `member:invite` in their OIDC session. An integration's technical credential never acts as this human approver.

   ```http
   POST /v1/applications/{app}/invitations
   Authorization: Bearer <manager access token>
   Idempotency-Key: invite-alice-support
   Content-Type: application/json

   {"policy_id":"pol_<arrival>","team_id":"team_<Support>","email":"alice@acme.test","expires_at":"<UTC time within seven days>"}
   ```

   Expect 201 with `id`, `expires_at` and a single-use `proof`. The backend privately delivers the proof to the specified recipient. Keep it out of URLs, access logs and analytics.

2. Until she accepts an invitation, every request with Alice's valid access token answers `403 activation_required`, not 401: show her the invitation step rather than a new sign-in. Alice signs in and supplies her recipient proof. The API requires the member:accept scope and a verified email claim matching the invitation. It binds the activated principal to the verified issuer and subject. Only the application that issued the invitation can accept it. A replay by the original subject returns the same activation ID and stable slots.

   ```http
   POST /v1/applications/{app}/accept
   Authorization: Bearer <Alice access token>
   Idempotency-Key: accept-alice-support
   Content-Type: application/json

   {"proof":"<invitation proof>"}
   ```

3. Expect 200 and follow `GET /v1/applications/{app}/activations/{id}`. The durable activation ID identifies this operation. The response contains the `agents` slot map, member principal ID, `invitation_id` (the invitation whose acceptance created the activation), event version and `state`. `preparing` and `waiting_capacity` carry a reason and retry interval. `failed` names an unavailable agent. `ready` means agents finished provisioning. Their current sleep/running state comes from `GET /v1/agents`.

4. List and invoke under Alice's own token. Post `{"content":[{"type":"text","text":"Hello"}]}` to `/v1/agents/{id}/invocations` with an idempotency key. Expect 202 with an invocation ID. Poll `GET /v1/invocations/{id}` until `completed`, then read `GET /v1/invocations/{id}/result`. Bob gets 404 for Alice's private result, including on a shared Support agent.

5. The MonApp backend owns the ordered membership events for its activations. Use the backend token or an authorized organization administrator for `PUT /v1/applications/{app}/activations/{id}`. Set `{"version":2,"team_id":"team_<Sales>"}` to transfer Alice. Omitting `team_id` takes her out of the team this application gave her, and so out of that team's shared agents; she keeps her personal agents and any team membership from another source. A subsequent `{"version":3,"disabled":true}` revokes her membership. The response’s `admitted_work` lists counts of pending and running invocations. Those operations continue under their admission contract, and her next authenticated request fails. Read the activation to reconcile state after a lost response. The API prevents stale events and reactivation of a departed member. Existing manual principals and members promoted to administrative roles are outside this backend's authority. Another registration's backend token gets 404 on these activations.

   A manager named in a policy's `manager_ids` sends the same transfer and departure events from the application's pages, for the teams they manage ([below](#manage-a-team-from-the-application)). The backend and the managers share each activation's version.

   The backend lists its registration's activations with `GET /v1/applications/{app}/activations?after=<id>&limit=<n>` (`limit` 1–100, default 100), in the order of their IDs: `{"items":[…]}`, each item as `GET /v1/applications/{app}/activations/{id}` answers it. A page with fewer than `limit` items is the last; the next page starts `after` the last ID of the previous one. `?invitation_id=ivt_…` keeps the activation that invitation was accepted into, or none before its acceptance. A person who accepts several invitations of the registration keeps one activation, which each of them finds; its `invitation_id` stays the first. The backend token lists its own registration only, and another registration's list answers it 404. An administrator with `member:manage` lists any of the organization's.

Reusing an idempotency key with a different authenticated request returns 422. An expired unused invitation returns 409. Unknown or wrongly addressed proofs and foreign resources return 404. Invalid or expired credentials and the OIDC tokens of a revoked integration, or of a client whose approval was withdrawn, return 401. A departed member's tokens return 401 too. A valid member token whose subject never accepted an invitation of the registration returns 403 `activation_required`; it says nothing of any other person, and it does not count against the source's failed authentications. A disallowed team/manager returns 403. A stale event returns 409. A revoking response can include `revocations`, showing the actual record status (pending or confirmed) when using the authority service. Poll `GET /v1/access-revocations/{id}` with an audit-authorized credential for changes.

## Manage a team from the application

Since v0.1.22 ([ADR 027](../adr/027-manager-area.md)). A manager sees the teams they manage and moves or removes their members from MonApp's pages, without the backend's token. This amends, for managers only, the SDK plan's decision of November 30, 2026 that administration stays in the CLI ([plan-sdk.md](../plan-sdk.md), "L'administration reste au CLI"). Roles, permissions, assignments, direct grants, teams, policies and every organization-wide read stay in the CLI.

A person manages a team through MonApp when an applied policy of MonApp lists their activated principal in `manager_ids` and the team in `allowed_teams`, and the team is active. The API reads this at each request, never from the token. The members of a managed team are MonApp's activations in that team, whatever policy of MonApp created them. A member the team got from the CLI or from another application is not shown.

The manager signs in with three more scopes: `managed-team:read managed-member:read managed-member:manage` (SDK: `startSignIn({ managerArea: true })`). They reach only these routes. A token without them is unchanged.

| Route | Scope | Answer |
|---|---|---|
| `GET /v1/applications/{app}/managed-teams` | `managed-team:read` | 200 `{"items":[ManagedTeam]}`: the managed teams in ID order; 403 to a person who manages none |
| `GET /v1/applications/{app}/managed-teams/{team}/members?after=&limit=` | `managed-member:read` | 200, a page of the team's members in activation ID order (`limit` 1–100, default 100) |
| `GET /v1/applications/{app}/managed-teams/{team}/agents?after=&limit=` | `managed-team:read` | 200, a page of the agents of the team and of its members, with their access |
| `POST /v1/applications/{app}/activations/{id}/transfer` | `managed-member:manage` | 200 activation: `{"version":n,"team_id":"team_…"}` moves the member to another managed team |
| `POST /v1/applications/{app}/activations/{id}/disable` | `managed-member:manage` | 200 activation: `{"version":n}` records the member's departure |

```http
GET /v1/applications/{app}/managed-teams/team_<Support>/members
Authorization: Bearer <manager access token>
```

```json
{"items":[{"activation_id":"act_<Bob>","principal_id":"prn_<Bob>","display_name":"Member","email":"bob@acme.test",
  "status":"active","manager":false,"policy_id":"pol_<arrival>","team_id":"team_<Support>","version":2,"state":"ready",
  "agents":{"personal":"agt_<Bob's>","support":"agt_<shared>"}}]}
```

`email` is the address of the invitation the member accepted, which the identity provider verified at acceptance. `status` is the member's membership of the organization. `manager` says that a policy of MonApp names the member in `manager_ids`. `GET /v1/applications/{app}/managed-teams` answers `{"items":[{"id":"team_<Support>","name":"Support","status":"active","created_at":"…","policy_ids":["pol_<managers>"]}]}`, and the agents route:

```json
{"items":[{"id":"agt_<shared>","name":"support","state":"READY","access":[{"assignment_id":"asg_…","team_id":"team_<Support>",
  "permissions":["read_metadata","invoke","read_content"],"policy_id":"pol_<arrival>"}]}]}
```

An agent's `access` lists its active assignments to the team or to a listed member; an assignment to anyone else is not shown. No route shows an invocation, a result or a file. Only a departure's answer counts a member's work (below).

```http
POST /v1/applications/{app}/activations/act_<Bob>/transfer
Authorization: Bearer <manager access token>
Idempotency-Key: move-bob-sales
Content-Type: application/json

{"version":3,"team_id":"team_<Sales>"}
```

Each action is the backend's event ([above](#provision-the-member-from-monapp), step 5) and answers the same activation, with its `revocations`. A departure's answer also has `admitted_work`, the member's pending and running invocations that still finish; a transfer's answer has none. Send the activation's next version; another event first answers 409, and the members route then gives the current version. A transfer to the member's current team also answers 409: it would change nothing. Once the member left the managed teams, by a departure or a move of the backend, an event with a new key answers 404, the same event included; a replay with the manager's own key still answers. A departure ends the member's organization membership and team memberships; their tokens get 401 and they cannot be activated again. A manager cannot act on themself or on another manager of MonApp (403), on a member whose membership is not active or whose role is not `agent_user` (403), or move a member to a team they do not manage or that the member's policy does not allow (403). A team or an activation outside the managed teams answers 404, like one that does not exist; so does another application's ID. Any other credential, the backend's included, gets 403. A transfer is audited as `application.member_transferred` and a departure as `application.member_disabled`, with the manager as actor; a refused attempt joins the trail with the same action.

To name a manager:

1. Activate them first: a policy can name only members already activated.
2. Plan and apply a policy with their principal ID in `manager_ids` and the teams they manage in `allowed_teams`. A policy does not change once applied: a manager stops managing at their departure, their revocation from the organization, or the application's revocation, from their next request.
3. With the bundled realm on an installation set up before v0.1.22, run `agentcapsule host oidc realm update`, then `agentcapsule host oidc client create NAME --redirect-uri URI --update` with the client's current redirect URIs. Another identity provider must offer the three scopes to MonApp's client.
4. Export the connection again (`app connection`): its `scopes` list the three.

## Create and manage a team's agents

Since v0.1.26 ([ADR 028](../adr/028-directory-names-managed-agents.md) §7, §8). Administrators approve template revisions for MonApp; its managers then create agents from them for the teams they manage, give them to a member or to the whole team, take them back, delete them, and set the name, consent and visibility of their teams' agents. A manager chooses no resource, corpus or model: approving a revision approves what it pins (harness, system image, resources, corpora, model alias, capabilities).

**The administrators' frame.** Owners and administrators, with `agent:assign` from their own credential (a technical account gets 403):

| Route | CLI | Answer |
|---|---|---|
| `POST /v1/applications/{app}/template-approvals` `{"template":"support@3","max_agents":20}` | `app-template approve APP --template support@3 [--max-agents 20]` | 201 `TemplateApproval`; `max_agents` (1 to 100,000) caps the agents the managers hold from it at once, absent or null for none beyond the organization's quotas. 404: the application or the revision is not the organization's; 409 `invalid_transition`: the application is revoked, or the revision is already approved for it |
| `GET /v1/applications/{app}/template-approvals?after=&limit=` | `app-template list APP` | 200, a page in ID order, active and revoked, each with `agents`, those created and not deleted yet |
| `POST /v1/applications/{app}/template-approvals/{approval}/revoke` `{}` | `app-template revoke APP APPROVAL` | 200 `status: revoked`: no new agent from it; those created stay, with their frame, and managers still manage them. Already revoked: 200 unchanged |

Each is audited in the application's audit (`application.template_approved`, `application.template_approval_revoked`). Whether the organization can still serve a revision (its release, corpora, model alias, the host) is checked at each creation, as for a deployment plan.

**The manager's routes.** The manager signs in with `managed-agent:manage` besides the manager area's scopes (SDK: `startSignIn({ managerArea: true })`, whose `MANAGER_AREA_SCOPES` hold it). The reads need `managed-team:read`. Every mutation takes an `Idempotency-Key`.

| Route | Answer |
|---|---|
| `GET /v1/applications/{app}/manager-templates` | 200 `{"items":[ManagerTemplate]}`: the active approvals, by template then revision, with the resources, corpora, model alias and capabilities each pins, `max_agents` and `agents` |
| `POST /v1/applications/{app}/managed-teams/{team}/agents` `{"template":"support@3","name":"Pi de Bob","assignee":{"principal_id":"prn_…"}}` or `"assignee":{"team":true}` | 202 `{"agent_id","assignment_id","status":"PENDING"}`, `Retry-After`: one agent of the revision, asleep, visible in the directory, with manual consent, named as asked, given to the member or the team with `read_metadata`, `invoke` and `read_content`. It boots at its first work |
| `GET /v1/applications/{app}/managed-agents/{agent}` | 200 `ManagedAgent`: name, state, access in the managed teams, `framed`, `template`, `visible`, `consent`. Follow a creation or a deletion here: 404 once deleted |
| `POST /v1/applications/{app}/managed-agents/{agent}/assign` `{"principal_id":"prn_…"}` or `{"team":true}` | 201 assignment, for an agent the manager area created, without an assignee in its team |
| `POST /v1/applications/{app}/managed-agents/{agent}/withdraw` `{}` | 200 `{"agent_id","revoked","revocations"}`: every assignment to its team or to a member of it is revoked. The agent stays in the team, unassigned, counted in the quotas |
| `DELETE /v1/applications/{app}/managed-agents/{agent}` | 202 `{"agent_id","status":"PENDING"}`: as `DELETE /v1/agents/{id}`, its workspace and volume are destroyed for good once the deletion completes, which frees its quota. MonApp asks the manager to type SUPPRIMER first |
| `PUT /v1/applications/{app}/managed-agents/{agent}/name` `{"name"}`, `…/inbound` `{"mode"}`, `…/visibility` `{"visible"}` | 200 `ManagedAgent`, with the effects of the administrators' routes |

`listManagedAgents` lists an agent the manager area created for the team even without an assignment, and every listed agent has `framed`, `visible` and `consent`.

| Case | Answer |
|---|---|
| A team the manager does not manage; an agent outside their view (neither created for a managed team nor held by one of them or a member of one) | 404 |
| A revision not approved for MonApp, or whose approval is revoked | 403 |
| An assignee who is the manager, another manager of MonApp, or not a member of the team (MonApp's activation in that team, with an active `agent_user` membership) | 403 |
| Assign, withdraw or delete an agent the manager area did not create | 403 |
| A setting or a deletion of an agent someone outside the managed teams holds; hiding an agent the manager owns | 403 |
| The organization's quotas | 409 `organization_quota_exceeded` with `quota`; nothing is reserved |
| The approval's `max_agents` | 409 `approval_cap_reached`; a deletion counts until it completes |
| The host cannot hold it | 409 `deployment_capacity_exceeded`, or 503 `storage_pressure` |
| The organization can no longer serve the revision | 422 `harness_unavailable`, `corpus_unavailable` or `corpus_incompatible`; 409 `invalid_transition` for a disabled model alias |
| An agent being created or deleted (settings, assignment); deleting one being created | 409 `agent_unavailable` |
| Assign an agent that has an assignee in its team; withdraw one that has none; delete one holding a member's personal volume | 409 `invalid_transition` |

The settings apply to any agent of the view, a member's personal agent included, as long as nobody outside the managed teams holds it. No route reads an invocation, a result, a file, a brief or a journal. Each action is audited in the application's audit with the manager as actor (`application.agent_created`, `_assigned`, `_withdrawn`, `_deleted`, `_renamed`, `_consent_changed`, `_visibility_changed`) and in the agent's trail as an administrator's would be (`agent.created`, `assignment.created`, `assignment.revoked`, `agent.delete_requested`, `agent.renamed`, `agent.inbound_changed`, `agent.visibility_changed`); a refused attempt joins the organization's trail with its action. With the bundled realm, run `agentcapsule host oidc realm update` once after updating to v0.1.26 so that the manager's client offers `managed-agent:manage` ([identity provider](../cli-host.md#identity-provider)).

## Run the conformance client

The signed Linux workstation CLI source archive `agentcapsule-source.tar.gz` contains this guide, the sysadmin manual (`docs/cli.md`), the OpenAPI contract (`openapi/openapi.yaml`) and the two scripts in `examples/monapp/`. After verifying the release checksums, extract the archive and run the examples from its `agentcapsule/` directory. [Release verification](../release.md#verify-a-release)

Use a fresh test organization and two fresh identities. The platform operator approves the scenario's issuer and client ID for that organization first. Prepare a pool containing at least two assignable agents and a shared Support agent that can answer an invocation. Supply a second organization's bearer credential to check isolation. For the bundled realm the test-only browser client follows the Keycloak password form, verifies state, and writes a short-lived API access token to a newly created private file.

```bash
python3 examples/monapp/oidc-login.py --issuer https://identity.acme.test/realms/agentcapsule \
  --client-id monapp --redirect-uri https://monapp.acme.test/signin/callback \
  --username alice --password-file /secure/test-alice-password --output /secure/alice.jwt
python3 examples/monapp/verify.py scenario.json > report.json
```

Repeat the login for Bob. For an enterprise IdP, acquire each member’s access token using its standard browser flow. The scenario document has the following shape. Place registration parameters directly in `application`, using the registration object shown above.

```json
{
  "api": "https://paas.acme.test",
  "api_ca": "/secure/installation-root.pem",
  "application": {"name":"monapp","issuer":"<issuer>","client_id":"monapp","audience":"agentcapsule-api","redirect_uris":["<callback>"],"verification_keys":[{"kty":"RSA","kid":"<kid>","n":"<n>","e":"AQAB"}]},
  "admin_token_file": "/secure/acme-admin.jwt",
  "other_org_token_file": "/secure/other-owner.jwt",
  "members": [
    {"email":"alice@acme.test","token_file":"/secure/alice.jwt"},
    {"email":"bob@acme.test","token_file":"/secure/bob.jwt"}
  ],
  "support_team_id":"team_<Support>",
  "support_agent_id":"agt_<shared>",
  "pool_id":"pool_<personal>"
}
```

The client issues a short-lived invitation, waits until its declared expiration and checks for `409 expired`. A changed body with the same invitation idempotency key returns `422 idempotency_key_reused`. Alice and Bob accept their own invitations concurrently. Each retries with both the original and a fresh idempotency key. Both retries must return the same activation, principal, policy and slot-to-agent mapping. The foreign owner receives `404 not_found` for Acme's application, invitation endpoint, activation, shared agent and revocation records. [Reference client](../../examples/monapp/verify.py)

The following additional inputs extend the same scenario. The report lists which optional checks ran and records the agents assigned to each personal slot.

| Scenario input | Fixture | Required result |
|---|---|---|
| `second_personal_pool_id` | Two more available agents. This can be the same pool if it has four available agents. | Alice and Bob each retain different `personal` and `research` agents, including across acceptance retries. |
| `refusal_pool_id` | A dedicated pool with one available or preparing agent. | Accepting a two-slot rule returns `409 pool_exhausted` and leaves the pool inventory intact. |
| `reassigned_email_token_file` | A private, current OIDC access token for another subject of the same issuer and client, with Alice's verified address and `member:accept`. A test IdP can reassign an address after issuing its former owner a token. | After Alice consumes the invitation, the other subject receives `403 forbidden` with the same proof. |
| `wrong_audience_token_file` | A private, current access token for the same issuer and client, issued for another API audience. | Accepting the valid proof returns `401 authentication_required`. |
| `sales_team_id` | An existing active destination team. If omitted, the administrator creates a Sales team through the API and needs team-management permission. | The version 2 event moves Alice from Support to Sales. Replaying the event and reading the activation return the Sales team and the original personal slots. |
| `sales_agent_id` | A distinct, ready shared agent that can answer a Sales invocation. | Alice gains Sales access after the transfer and can retrieve her new result. Bob completes a new Support invocation and cannot read the Sales agent or result. |
| `members[].keycloak_login` | Bundled test realm login, e.g. `{"username":"alice","password_file":"/secure/alice-password","ca_file":"/secure/identity-ca.pem"}`. The first registered callback is used unless `redirect_uri` is supplied. Configure Bob likewise. | A fresh browser and PKCE exchange after each event verifies the permissions of separate OIDC sessions. |

Alice’s original token loses access to the Support agent and her previous Support result as soon as the backend transfers her. Her personal agents remain accessible. With `keycloak_login` configured, Alice repeats these reads in a new session. After the version 3 departure, both of her existing sessions and a newly issued token receive `401 authentication_required`. The test submits a new invocation, replays a stale transfer and reads the final disabled activation. Bob can still open Support until the whole application is revoked. A subsequent Bob login then receives the same 401. A client for another OIDC provider can reproduce these assertions with a fresh authorization-code/PKCE flow at each event. The report records which session checks ran, the transfer, and the counts of admitted work at departure.

The client also checks that Alice’s consumed invitation cannot restore membership and the revoked backend token cannot read the activation. It reads each returned revocation record by ID and reports its actual `pending` or `confirmed` state. To repeat the read-only checks after restarting the API, retain the report and supply current administrator and member credentials. Keep short-lived member tokens valid during the check so that expiration cannot explain a denial.

```sh
python3 examples/monapp/verify.py scenario.json --check-revoked report.json
```

The same journey on the TypeScript SDK, with a script that prepares a disposable test organization, is in [examples/monapp-ts](../../examples/monapp-ts/README.md).

## Recovering a personal volume

Before granting the first access to a pool volume, the API records the immutable volume ID, agent ID and member ID in the restore authority. A replicated installation waits for the standby to acknowledge that record. If the authority is unavailable, the request returns HTTP 503 and can be retried with the same invitation and idempotency key.

Restoring a database snapshot that predates the assignment leaves the volume reserved outside PostgreSQL. On promotion, reconciliation imports the record. On a same-host restore, the API replays missing records before it opens its listener. A member whose assignment is absent from the snapshot may need another invitation and a fresh agent. The retained volume is excluded from pool and team assignments.
