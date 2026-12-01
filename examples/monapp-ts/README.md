# MonApp acceptance client on the TypeScript SDK

This is the port of the Python conformance client
([`examples/monapp/verify.py`](../monapp/verify.py)) to the
[TypeScript SDK](../../sdk/typescript/README.md). It runs the same
two-member journey against a real installation, with the same assertions,
and writes a report of the same shape. [Applications](../../docs/api/applications.md#run-the-conformance-client)

Who does what:

| Actor | Through |
|---|---|
| A signed-in person (Alice, Bob, the manager Carol) | `@agentcapsule/sdk`: `OidcClient.startSignIn`, `Session.finishSignIn`, then `AgentCapsule`: `invite`, `acceptInvitation`, `waitForActivation`, `listAgents`, `getAgent`, `invoke`, `follow`, `waitForInvocation`, `getResult`, `listHeldRequests`, `getAgentInbound` |
| The application's server | `@agentcapsule/sdk/server`: `AgentCapsuleBackend` (`getActivation`, `findActivationByInvitation`, `transfer`, `depart`, `syncActivation`) |
| The organization's owner, the other organization's owner | The `agentcapsule` CLI (`src/admin.ts`, test only): policies, invitations without a manager, `access explain`, audit, revocation records, `app revoke`. Administration stays outside the SDK by design. |
| The person's browser at the identity provider | `src/keycloak.ts`, test only: it fills the bundled realm's password form and returns the redirect to the callback without following it. An application sends the person to the issuer's page instead. |

## Build and test

Node.js 22.19 or later. Build the SDK first: the example depends on it by
relative path.

```sh
(cd ../../sdk/typescript && npm ci && npm run build)
npm ci
npm test   # type-checks everything, then runs the unit tests
```

## Run against an installation

Use a disposable test organization. `prepare.js` builds one, with small
quotas, and writes `scenario.json`. It needs a platform context and the
realm's client and members, which take root on the host:
`owner-root-steps.sh` runs those steps for the installation's owner. The
templates need an approved system image that carries the starter harness:
when `agentcapsule system-image list` is empty, the platform operator first
publishes the release's image ([Select inference and provision a pool](../../docs/cli.md#select-inference-and-provision-a-pool)).

```sh
ev=/secure/sdk-acceptance          # private (0700): cli-config/, secrets/, owner/
sh owner-root-steps.sh setup "$ev" ./agentcapsule-new ~/.local/bin/agentcapsule
node dist/src/prepare.js --evidence "$ev" --cli ~/.local/bin/agentcapsule --new-cli ./agentcapsule-new
node dist/src/verify.js "$ev/scenario.json" > report.json
node dist/src/verify.js "$ev/scenario.json" --check-revoked report.json
node dist/src/prepare.js --evidence "$ev" --cli ~/.local/bin/agentcapsule --cleanup
sh owner-root-steps.sh cleanup "$ev" ./agentcapsule-new
```

`secrets/` holds one password file (0600) per test member: `sdk-alice`,
`sdk-bob` and the manager `sdk-carol`. The installed CLI runs the operations
of the installation's release. The CLI built from this tree
(`./agentcapsule-new`) runs the host commands, `app register`, which
confirms the issuer's signing keys by fingerprint, and `app connection`.

`prepare.js` records each step in `state.json` and sends its mutations with
fixed idempotency keys: run it again after a failure. It creates:

- the test organization, its owner's key and context, its quotas, and a
  second organization for the isolation checks;
- the approval of the realm's client for the test organization;
- the teams Support and Sales;
- three deployments of the starter harness: two shared agents (Support,
  Sales), a pool of four personal agents, and a pool of one agent for the
  refusal check;
- the application, registered with the issuer's keys confirmed;
- a bootstrap policy, under which the manager Carol accepts an invitation,
  then the arrival policy: slots `personal` and `research` from the pool,
  `support` and `sales` shared, teams Support and Sales allowed, Carol in
  `manager_ids`;
- the developer handoff, `connection.json`, from `app connection`.

`--cleanup` revokes the application if needed, deletes the test
organization's agents, disables both organizations and closes the platform
session. `owner-root-steps.sh cleanup` disables the realm's test members.
The realm's client stays: the CLI has no command that deletes one.

## Scenario

It follows `verify.py`'s scenario, with these differences: the application
is registered and its policy applied beforehand (`connection_file`,
`backend_token_file`, `policy_id`); the administrators run the CLI in their
contexts (`admin`) instead of supplying bearer tokens; members sign in
through the SDK, so each one has `keycloak_login`, and no token file.
Relative paths are relative to the scenario's directory.

```json
{
  "schema_version": 1,
  "connection_file": "connection.json",
  "backend_token_file": "secrets/backend.json",
  "api_ca": "/etc/agentcapsule/api.crt",
  "issuer_ca": "owner/oidc-ca.pem",
  "admin": {"cli": "/usr/local/bin/agentcapsule", "config_dir": "cli-config", "context": "sdk-acme", "other_context": "sdk-other"},
  "policy_id": "pol_<arrival>",
  "support_team_id": "team_<Support>", "sales_team_id": "team_<Sales>",
  "support_agent_id": "agt_<shared Support>", "sales_agent_id": "agt_<shared Sales>",
  "pool_id": "pool_<personal>", "second_personal_pool_id": "pool_<personal>",
  "refusal_pool_id": "pool_<one agent>",
  "manager": {"email": "sdk-carol@acme.test", "keycloak_login": {"username": "sdk-carol", "password_file": "secrets/sdk-carol.password"}},
  "members": [
    {"email": "sdk-alice@acme.test", "keycloak_login": {"username": "sdk-alice", "password_file": "secrets/sdk-alice.password"}},
    {"email": "sdk-bob@acme.test", "keycloak_login": {"username": "sdk-bob", "password_file": "secrets/sdk-bob.password"}}
  ],
  "timeout_seconds": 300
}
```

Without `manager`, the owner's CLI issues the invitations, as `verify.py`
does. Without `second_personal_pool_id` or `refusal_pool_id`, those checks
do not run.

## What it checks

The assertions of `verify.py`, in its order: an invitation expired at its
declared time (409 `expired`); the same idempotency key with another body
(422 `idempotency_key_reused`); the other organization's owner gets 404 for
the application, its invitations, an activation, the shared agent and the
revocation records; Bob cannot accept Alice's proof (404); Alice and Bob
accept concurrently, each replaying with the same and a fresh key, and get
the same activation, principal, policy and slots; personal agents are
distinct; each member sees their agents; Bob cannot read Alice's personal
agents or her results (404); the backend token cannot act as a person
(403); the transfer from Support to Sales, replayed, keeps the personal
slots, and Alice loses Support in her existing and a new session; the
departure gives 401 to every session of Alice, a new one included, and to a
new invocation; a stale event after the departure is refused (409); Bob
keeps Support until the application is revoked; the audit records the
offboarding; the consumed invitation cannot restore Alice (403); the revoked
backend token gets 401, and so does Bob's new session. `--check-revoked`
repeats the read-only checks with new sign-ins, and reads each revocation
record.

It adds what the SDK makes visible: the answer to a person before activation
(401 `authentication_required` on v0.1.18, `ActivationRequiredError`
after); `findActivationByInvitation` (refused without a request before
v0.1.19, by the SDK's `since` gate); the live stream of an invocation
(`follow`); the backend's replayed event (`replayed`, the derived
idempotency key); the typed refusals (`ReactivationRefusedError`,
`BackendTokenRejectedError`); the held requests of a personal agent;
`access explain` before and after the transfer.

Not covered: `wrong_audience_token_file` and `reassigned_email_token_file`
of `verify.py`, which need another audience and an e-mail reassigned at the
identity provider; approving a held request, which needs a harness that
sends requests to other agents (the starter only echoes).

## Report

The report has `verify.py`'s fields (`application_id`, `activations`,
`personal_slots`, `transfer`, `invocation_id`, `departure`,
`admitted_work`, `revocations`, `application_revocations`,
`optional_checks`, `revoked_check`), plus `client`, `server_release` and
`sdk_checks`. It holds IDs and states, never a token, a proof or content.
