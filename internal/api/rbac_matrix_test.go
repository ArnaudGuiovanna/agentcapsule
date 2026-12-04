package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/http/httptest"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ArnaudGuiovanna/agentcapsule/internal/controlplane"
	"github.com/ArnaudGuiovanna/agentcapsule/internal/delegatedidentity"
	"github.com/jackc/pgx/v5/pgxpool"
)

// This file holds the expected authorization matrix of the HTTP API: every
// route against every kind of caller. docs/api/rbac.md is generated from
// rbacRoutes (TestRBACMatrixIsDocumented), so the documentation and the test
// cannot drift apart.

// rbacActors are the matrix columns. All human actors hold every scope their
// organization's trust allows, so the role and the assignments decide alone.
//
//   - owner, admin, operator, auditor: one member per administrative role,
//     none of them assigned to the agent;
//   - user: an agent_user assigned to the agent with read_metadata, invoke and
//     read_content;
//   - team: an agent_user who holds the same permissions through a team;
//   - former: an agent_user who held them, invoked and uploaded a file, then
//     lost the assignment;
//   - unassigned: an agent_user never assigned to anything;
//   - service: a technical account with role org_admin, a token restricted to
//     org:read member:read team:read agent:read agent:operate agent:invoke
//     agent:content:read audit:read, and a read_metadata+invoke assignment;
//   - foreign: the owner of another organization, using the first
//     organization's identifiers;
//   - revoked: a member who was assigned, then revoked;
//   - revoked-token: a revoked token of the technical account;
//   - platform: the platform operator;
//   - app-member: a member activated through an application, with an OIDC
//     access token of that application carrying its six scopes, whose
//     policy gives it the agent with read_metadata, invoke and read_content
//     through a team. It acts on its own invocations and files. On a route
//     whose disposable target is an application, it is that application's
//     member (docs/api/applications.md). On the manager area's rows, it is
//     a manager named by an application's policy, with that application's
//     token adding the manager scopes (ADR 027);
//   - app-backend: the application's backend, with its provisioning token
//     (application:sync); on a route whose disposable target is an
//     application, that application's.
var rbacActors = []string{"owner", "admin", "operator", "auditor", "user", "team", "former", "unassigned", "service", "foreign", "revoked", "revoked-token", "platform", "app-member", "app-backend"}

// Expected outcomes. Any other token is the exact HTTP status.
const (
	rbacOK       = "S" // the route's success status
	rbacFiltered = "F" // the success status, and the answer names none of the route's hidden resources
)

// rbacRoute is one row of the matrix. Path and body take placeholders: the
// fixture's resources ({agent}, {team}, ...), the caller's own invocation and
// file when it has one ({inv}, {file}: the user's and the former assignee's
// own, otherwise the user's), and the disposable targets that fresh creates
// for each call, so that one caller's success never changes another's case.
type rbacRoute struct {
	Method, Path string
	Success      int
	Want         string
	Note         string
	body         string
	fresh        func(t *testing.T, f *rbacFixture) map[string]string
	hides        []string
	upload       bool
	// revokes is the kind of the access revocation records a success
	// appends (ADR 006 wave 5), space-separated; empty when it revokes
	// nothing.
	revokes string
}

const (
	rbacPlatformOnly = "403 403 403 403 403 403 403 403 403 403 401 401 S 403 403"
	rbacLegacyOnly   = "403 403 403 403 403 403 403 403 403 403 401 401 403 403 403"
	rbacManage       = "S S 403 403 403 403 403 403 403 404 401 401 403 403 403"
	rbacReadAdmin    = "S S 403 S 403 403 403 403 S 404 401 401 403 403 403"
	rbacCreateAdmin  = "S S 403 403 403 403 403 403 403 S 401 401 403 403 403"
	rbacIdentity     = "S S 403 403 403 403 403 403 403 404 401 401 403 403 403"
	rbacOperate      = "S S S 403 403 403 403 403 S 404 401 401 403 403 403"
	rbacConfigure    = "S S S 403 403 403 403 403 403 404 401 401 403 403 403"
	rbacSeeAgent     = "S S S S S S 404 404 S 404 401 401 400 S 403"
	rbacInvoke       = "403 403 403 403 S S 404 404 S 404 401 401 403 S 403"
	rbacDecideHeld   = "S S S 403 S S 404 404 S 404 401 401 400 S 403"
	rbacRequester    = "S S S S S 404 404 404 S 404 401 401 404 S 403"
	rbacContent      = "404 404 404 404 S 404 404 404 404 404 401 401 403 S 403"
	rbacSender       = "404 404 404 404 S 404 404 404 404 404 401 401 404 S 403"
	rbacLink         = "404 404 404 404 S 404 404 404 404 404 401 401 404 S 404"
)

var rbacRoutes = append([]rbacRoute{
	{Method: "GET", Path: "/v1/version", Success: 200, Want: "S S S S S S S S S S S S S S S", Note: "no authentication"},
	{Method: "GET", Path: "/v1/platform/diagnostics", Success: 200, Want: rbacPlatformOnly},
	{Method: "GET", Path: "/v1/platform/session", Success: 200, Want: rbacPlatformOnly},
	{Method: "POST", Path: "/v1/platform/sessions", Success: 201, Want: rbacPlatformOnly, body: `{"token_sha256":"{digest}"}`, fresh: rbacName},
	{Method: "POST", Path: "/v1/platform/sessions/{fresh}/revoke", Success: 200, Want: rbacPlatformOnly, body: `{}`, fresh: rbacFreshSession, revokes: "platform_credential"},
	{Method: "GET", Path: "/v1/health/live", Success: 200, Want: "S S S S S S S S S S S S S S S", Note: "no authentication"},
	{Method: "GET", Path: "/v1/health/ready", Success: 200, Want: "S S S S S S S S S S S S S S S", Note: "no authentication"},

	{Method: "GET", Path: "/v1/organizations", Success: 200, Want: rbacPlatformOnly},
	{Method: "POST", Path: "/v1/organizations", Success: 201, Want: rbacPlatformOnly, body: `{"name":"{name}","initial_owner":{"issuer":"https://client.example","subject":"{name}","display_name":"X"}}`, fresh: rbacName},
	{Method: "GET", Path: "/v1/organizations/{org}", Success: 200, Want: rbacPlatformOnly},
	{Method: "POST", Path: "/v1/organizations/{fresh}/disable", revokes: "organization", Success: 200, Want: rbacPlatformOnly, body: `{}`, fresh: rbacFreshOrganization, Note: "a disposable organization"},
	{Method: "GET", Path: "/v1/organizations/{org}/quotas", Success: 200, Want: rbacPlatformOnly},
	{Method: "PUT", Path: "/v1/organizations/{org}/quotas", Success: 200, Want: rbacPlatformOnly, body: `{"max_agents":1000}`},
	{Method: "POST", Path: "/v1/harness-imports", Success: 202, Want: rbacPlatformOnly, body: `{"reference":"ghcr.io/acme/matrix@sha256:{digest}"}`, fresh: rbacName},
	{Method: "GET", Path: "/v1/harness-imports/{import}", Success: 200, Want: rbacPlatformOnly},
	{Method: "GET", Path: "/v1/harness-releases", Success: 200, Want: "S S S S 403 403 403 403 S S 401 401 S 403 403", Note: "the platform's catalog"},
	{Method: "POST", Path: "/v1/harness-releases/{fresh}/deprecate", Success: 200, Want: rbacPlatformOnly, body: `{}`, fresh: rbacFreshRelease, Note: "a disposable release"},
	{Method: "GET", Path: "/v1/system-images", Success: 200, Want: "S S S S 403 403 403 403 S S 401 401 S 403 403"},
	{Method: "POST", Path: "/v1/system-images", Success: 201, Want: rbacPlatformOnly, body: `{"reference":"{name}@1","kernel_digest":"sha256:{digest}","initrd_digest":"sha256:{digest}"}`, fresh: rbacName},
	{Method: "POST", Path: "/v1/templates", Success: 201, Want: "S S S 403 403 403 403 403 403 S 401 401 403 403 403", body: rbacTemplateBody, fresh: rbacName},
	{Method: "POST", Path: "/v1/deployment-plans", Success: 201, Want: "S S S 403 403 403 403 403 403 404 401 401 403 403 403", body: `{"template":"matrix-base@1","count":1}`},
	{Method: "POST", Path: "/v1/deployment-plans/{fresh}/apply", Success: 202, Want: "S S S 403 403 403 403 403 403 404 401 401 403 403 403", body: `{}`, fresh: rbacFreshDeployment},
	{Method: "GET", Path: "/v1/deployments/{deployment}", Success: 200, Want: "S S S 403 403 403 403 403 403 404 401 401 403 403 403"},
	{Method: "POST", Path: "/v1/agents/{fresh}/resize", Success: 202, Want: rbacConfigure, body: `{"vcpus":2,"memory_mib":512}`, fresh: rbacFreshAgent},
	{Method: "POST", Path: "/v1/agents/{fresh}/volume-growth", Success: 202, Want: rbacConfigure, body: `{"size_mib":192}`, fresh: rbacFreshAgent},
	{Method: "GET", Path: "/v1/volume-growth/{fresh}", Success: 200, Want: rbacConfigure, fresh: rbacFreshGrowth},
	{Method: "POST", Path: "/v1/deployments/{fresh}/rollouts", Success: 202, Want: rbacConfigure, body: `{"template":"matrix-base@1","max_unavailable":1}`, fresh: rbacPoolDeployment},
	{Method: "GET", Path: "/v1/rollouts/{fresh}/members", Success: 200, Want: rbacConfigure, fresh: rbacFreshRollout},
	{Method: "GET", Path: "/v1/rollouts/{fresh}", Success: 200, Want: rbacConfigure, fresh: rbacFreshRollout},
	{Method: "POST", Path: "/v1/rollouts/{fresh}/resume", Success: 202, Want: rbacConfigure, body: `{}`, fresh: rbacFreshRollout},
	{Method: "POST", Path: "/v1/pools", Success: 201, Want: "S S S 403 403 403 403 403 403 404 401 401 403 403 403", body: `{"name":"{name}","deployment_id":"{fresh}"}`, fresh: rbacPoolDeployment},
	{Method: "GET", Path: "/v1/pools/{pool}", Success: 200, Want: "S S S 403 403 403 403 403 403 404 401 401 403 403 403"},
	{Method: "GET", Path: "/v1/organizations/current", Success: 200, Want: "S S S S S S S S S F 401 401 403 S 403", hides: []string{"{org}"}, Note: "the caller's own organization"},

	{Method: "GET", Path: "/v1/members", Success: 200, Want: "S S 403 S 403 403 403 403 S F 401 401 403 403 403", hides: []string{"{user_principal}"}},
	{Method: "POST", Path: "/v1/members", Success: 201, Want: rbacCreateAdmin, body: `{"issuer":"https://client.example","subject":"{name}","display_name":"X","role":"agent_user"}`, fresh: rbacName},
	{Method: "POST", Path: "/v1/members/{member}/role", Success: 200, Want: rbacManage, body: `{"role":"auditor"}`, fresh: rbacFreshMember, Note: "a disposable agent_user"},
	{Method: "POST", Path: "/v1/members/{member}/revoke", revokes: "member", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshMember, Note: "a disposable agent_user"},

	{Method: "GET", Path: "/v1/teams", Success: 200, Want: "S S 403 S 403 403 403 403 S F 401 401 403 403 403", hides: []string{"{team}"}},
	{Method: "POST", Path: "/v1/teams", Success: 201, Want: rbacCreateAdmin, body: `{"name":"{name}"}`, fresh: rbacName},
	{Method: "GET", Path: "/v1/teams/{team}", Success: 200, Want: rbacReadAdmin},
	{Method: "POST", Path: "/v1/teams/{fresh}/disable", revokes: "team", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshTeam, Note: "a disposable team"},
	{Method: "GET", Path: "/v1/teams/{team}/members", Success: 200, Want: rbacReadAdmin},
	{Method: "POST", Path: "/v1/teams/{fresh}/members", Success: 201, Want: rbacManage, body: `{"principal_id":"{member}"}`, fresh: rbacFreshTeamAndMember, Note: "a disposable team and member"},
	{Method: "POST", Path: "/v1/teams/{fresh}/members/{member}/revoke", revokes: "team_membership", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshTeamMembership, Note: "a disposable team membership"},

	{Method: "GET", Path: "/v1/service-accounts", Success: 200, Want: "S S 403 403 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{spare}"}},
	{Method: "POST", Path: "/v1/service-accounts", Success: 201, Want: rbacCreateAdmin, body: `{"name":"{name}","role":"agent_user"}`, fresh: rbacName},
	{Method: "POST", Path: "/v1/service-accounts/{fresh}/disable", revokes: "principal", Success: 200, Want: rbacIdentity, body: `{}`, fresh: rbacFreshServiceAccount, Note: "a disposable agent_user account"},
	{Method: "GET", Path: "/v1/service-accounts/{spare}/tokens", Success: 200, Want: rbacIdentity, Note: "an agent_user account"},
	{Method: "POST", Path: "/v1/service-accounts/{spare}/tokens", Success: 201, Want: "S S 403 403 403 403 403 403 403 404 401 401 400 403 400", body: `{"scopes":["agent:read"],"expires_at":"{expires}"}`, fresh: rbacName, Note: "an agent_user account"},
	{Method: "POST", Path: "/v1/service-accounts/{spare}/tokens/{token}/revoke", revokes: "service_token", Success: 200, Want: rbacIdentity, body: `{}`, fresh: rbacFreshServiceToken, Note: "a disposable token"},

	{Method: "GET", Path: "/v1/audit", Success: 200, Want: "S S 403 S 403 403 403 403 S F 401 401 403 403 403", hides: []string{"{agent}"}},
	{Method: "GET", Path: "/v1/audit/export?from={from}&to={to}", Success: 200, Want: "S S 403 S 403 403 403 403 S F 401 401 403 403 403", fresh: rbacAuditRange, hides: []string{"{agent}"}},
	{Method: "GET", Path: "/v1/access-revocations/{revocation}", Success: 200, Want: "S S 403 S 403 403 403 403 S 404 401 401 404 403 403", Note: "a revocation of the organization"},

	{Method: "GET", Path: "/v1/llm/providers", Success: 200, Want: "S S 403 403 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{provider}"}},
	{Method: "POST", Path: "/v1/llm/providers", Success: 201, Want: rbacCreateAdmin, body: `{"name":"{name}","kind":"openai_compatible","base_url":"https://llm.example.org/v1","secret":"matrix-credential-0123456789"}`, fresh: rbacName},
	{Method: "POST", Path: "/v1/llm/providers/{fresh}/rotate", revokes: "llm_provider", Success: 200, Want: rbacManage, body: `{"secret":"matrix-credential-rotated-0123"}`, fresh: rbacFreshProvider, Note: "a disposable provider"},
	{Method: "POST", Path: "/v1/llm/providers/{fresh}/disable", revokes: "llm_provider", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshProvider, Note: "a disposable provider"},
	{Method: "GET", Path: "/v1/llm/aliases", Success: 200, Want: "S S 403 403 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{alias}"}},
	{Method: "GET", Path: "/v1/corpora", Success: 200, Want: "S S S S 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{corpus}"}},
	{Method: "POST", Path: "/v1/corpora", Success: 201, Want: rbacCreateAdmin, body: `{"name":"{name}","source":{"kind":"github","url":"https://github.com/matrix/school","ref":"main"}}`, fresh: rbacName},
	{Method: "GET", Path: "/v1/corpora/{corpus}", Success: 200, Want: "S S S S 403 403 403 403 403 404 401 401 403 403 403"},
	{Method: "POST", Path: "/v1/corpora/{corpus}/builds", Success: 202, Want: rbacManage, body: `{}`},
	{Method: "GET", Path: "/v1/corpus-builds", Success: 200, Want: "S S S S 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{review}"}},
	{Method: "GET", Path: "/v1/corpus-builds/{review}", Success: 200, Want: "S S S S 403 403 403 403 403 404 401 401 403 403 403"},
	{Method: "POST", Path: "/v1/corpus-builds/{fresh}/cancel", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshCorpusBuild},
	{Method: "GET", Path: "/v1/corpus-enrichers", Success: 200, Want: "S S 403 403 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{enricher}"}},
	{Method: "POST", Path: "/v1/corpus-enrichers", Success: 201, Want: rbacCreateAdmin, body: `{"name":"{name}","harness":{"name":"matrix-enricher","version":"1"}}`, fresh: rbacName},
	{Method: "GET", Path: "/v1/corpus-builds/{review}/extensions", Success: 200, Want: rbacManage},
	{Method: "POST", Path: "/v1/corpus-builds/{review}/extensions", Success: 202, Want: rbacManage, body: `{"enricher_id":"{enricher}"}`},
	{Method: "GET", Path: "/v1/corpus-extensions/{extension}", Success: 200, Want: rbacManage},
	{Method: "GET", Path: "/v1/corpus-builds/{review}/review", Success: 200, Want: rbacManage},
	{Method: "GET", Path: "/v1/corpus-builds/{review}/events", Success: 200, Want: rbacManage},
	{Method: "GET", Path: "/v1/corpus-builds/{review}/review-file?path=report.json", Success: 200, Want: rbacManage},
	{Method: "POST", Path: "/v1/corpus-builds/{review}/try", Success: 200, Want: rbacManage, body: `{"agent_id":"{corpus_agent}","mount":"matrix"}`},
	{Method: "POST", Path: "/v1/corpus-builds/{fresh}/publish", Success: 201, Want: rbacManage, body: `{"version":1}`, fresh: rbacFreshCorpusReview},
	{Method: "GET", Path: "/v1/corpus-releases", Success: 200, Want: "S S S S 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{corpus_release}"}},
	{Method: "GET", Path: "/v1/corpus-releases/{corpus_release}", Success: 200, Want: "S S S S 403 403 403 403 403 404 401 401 403 403 403"},
	{Method: "POST", Path: "/v1/corpus-releases/{fresh}/deprecate", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshCorpusRelease},
	{Method: "GET", Path: "/v1/agents/{agent}/corpora", Success: 200, Want: "S S S S 403 403 403 403 403 404 401 401 403 403 403"},
	{Method: "POST", Path: "/v1/agents/{agent}/corpora", Success: 200, Want: rbacConfigure, body: `{"corpora":[]}`},
	{Method: "GET", Path: "/v1/source-credentials", Success: 200, Want: "S S 403 403 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{source_credential}"}},
	{Method: "POST", Path: "/v1/source-credentials", Success: 201, Want: rbacCreateAdmin, body: `{"name":"{name}","kind":"gitlab","host":"gitlab.example.org","secret":"matrix-forge-token-0123456789"}`, fresh: rbacName},
	{Method: "POST", Path: "/v1/source-credentials/{fresh}/rotate", Success: 200, Want: rbacManage, body: `{"secret":"matrix-forge-token-rotated-0123"}`, fresh: rbacFreshSourceCredential, Note: "a disposable credential"},
	{Method: "POST", Path: "/v1/source-credentials/{fresh}/disable", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshSourceCredential, Note: "a disposable credential"},
	{Method: "POST", Path: "/v1/llm/aliases", Success: 201, Want: rbacManage, body: `{"alias":"{name}","provider_id":"{provider}","upstream_model":"model-x"}`, fresh: rbacName},
	{Method: "POST", Path: "/v1/llm/aliases/{fresh}/disable", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshAlias, Note: "a disposable alias"},
	{Method: "POST", Path: "/v1/llm/aliases/{fresh}/access", Success: 200, Want: rbacManage, body: `{"access":"listed"}`, fresh: rbacFreshAlias, Note: "a disposable alias"},
	{Method: "POST", Path: "/v1/llm/aliases/{fresh}/prices", Success: 200, Want: rbacManage, body: `{"input_micro_per_mtok":1,"output_micro_per_mtok":2}`, fresh: rbacFreshAlias, Note: "a disposable alias"},
	{Method: "POST", Path: "/v1/llm/aliases/{fresh}/operations", Success: 200, Want: rbacManage, body: `{"operations":["chat","embed"]}`, fresh: rbacFreshAlias, Note: "a disposable alias"},
	{Method: "POST", Path: "/v1/llm/aliases/{fresh}/request-policy", Success: 200, Want: rbacManage, body: `{"allowed_tool_types":["web_search_preview"],"max_output_tokens":2048}`, fresh: rbacFreshAlias, Note: "a disposable alias"},
	{Method: "GET", Path: "/v1/llm/aliases/{alias}/grants", Success: 200, Want: rbacManage},
	{Method: "POST", Path: "/v1/llm/aliases/{fresh}/grants", Success: 201, Want: rbacManage, body: `{"agent_id":"{agent}"}`, fresh: rbacFreshAlias, Note: "a disposable alias, to the agent"},
	{Method: "POST", Path: "/v1/llm/aliases/{fresh}/grants/{grant}/revoke", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshGrant, Note: "a disposable grant"},
	{Method: "GET", Path: "/v1/llm/calls/unresolved", Success: 200, Want: "S S 403 S 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{call}"}},
	{Method: "POST", Path: "/v1/llm/calls/{fresh}/settle", Success: 200, Want: rbacManage, body: `{"input_tokens":10,"output_tokens":5}`, fresh: rbacFreshCall, Note: "a disposable call of unknown outcome"},
	{Method: "POST", Path: "/v1/llm/calls/{fresh}/release", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshCall, Note: "a disposable call of unknown outcome"},
	{Method: "GET", Path: "/v1/llm/budgets", Success: 200, Want: "S S 403 403 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{budget}"}},
	{Method: "POST", Path: "/v1/llm/budgets", Success: 201, Want: rbacManage, body: `{"alias":"{fresh}","period":"day","limit_tokens":1000,"mode":"soft"}`, fresh: rbacFreshAlias, Note: "for a disposable alias"},
	{Method: "POST", Path: "/v1/llm/budgets/{fresh}/disable", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshBudget, Note: "a disposable budget"},
	{Method: "GET", Path: "/v1/llm/usage", Success: 200, Want: "S S 403 S 403 403 403 403 403 S 401 401 403 403 403"},
	{Method: "GET", Path: "/v1/queue", Success: 200, Want: "S S 403 S 403 403 403 403 403 S 401 401 403 403 403"},
	{Method: "GET", Path: "/v1/organizations/current/quotas", Success: 200, Want: "S S 403 S 403 403 403 403 403 F 401 401 403 403 403", hides: []string{"{org}"}, Note: "the caller's own organization"},
	{Method: "POST", Path: "/v1/queue/limits", Success: 200, Want: rbacCreateAdmin, body: `{"max_pending_per_agent":100,"max_pending_tenant":1000}`},

	{Method: "GET", Path: "/v1/agents", Success: 200, Want: "S S S S S S F F S F 401 401 403 S 403", hides: []string{"{agent}"}},
	{Method: "POST", Path: "/v1/agents", Success: 202, Want: "S S S 403 403 403 403 403 403 S 401 401 400 403 403", body: `{"name":"{name}","harness":{"name":"reference","version":"1.0.0"},"resources":{"vcpus":1,"memory_mib":256,"data_volume_mib":64}}`, fresh: rbacName},
	{Method: "GET", Path: "/v1/agents/{agent}", Success: 200, Want: "S S S S S S 404 404 S 404 401 401 403 S 403"},
	{Method: "DELETE", Path: "/v1/agents/{fresh}", Success: 202, Want: rbacManage, fresh: rbacFreshAgent, Note: "a disposable agent"},
	{Method: "POST", Path: "/v1/agents/{agent}/wake", Success: 202, Want: rbacOperate, body: `{}`},
	{Method: "POST", Path: "/v1/agents/{agent}/sleep", Success: 202, Want: rbacOperate, body: `{}`},
	{Method: "POST", Path: "/v1/agents/{agent}/idle-policy", Success: 200, Want: rbacOperate, body: `{"idle_timeout_seconds":0}`},
	{Method: "POST", Path: "/v1/agents/{agent}/release", Success: 200, Want: rbacConfigure, body: `{"harness":{"name":"reference","version":"1.0.1"}}`},
	{Method: "GET", Path: "/v1/agents/{agent}/directory", Success: 200, Want: rbacSeeAgent},
	{Method: "PUT", Path: "/v1/agents/{agent}/directory", Success: 200, Want: "S S S 403 403 403 403 403 403 404 401 401 400 403 403", body: `{"visible":true,"description":"Matrix agent.","skills":[10302],"domains":[111]}`},
	{Method: "GET", Path: "/v1/agents/{agent}/capabilities", Success: 200, Want: rbacSeeAgent},
	{Method: "PUT", Path: "/v1/agents/{agent}/capabilities", Success: 200, Want: "S S S 403 403 403 403 403 403 404 401 401 400 403 403", body: `{"allowed":["llm.invoke","agents.delegate","agents.discover"]}`},
	{Method: "GET", Path: "/v1/organizations/current/capabilities", Success: 200, Want: "S S 403 S 403 403 403 403 S S 401 401 403 403 403", Note: "the caller's own organization"},
	{Method: "PUT", Path: "/v1/organizations/current/capabilities", Success: 200, Want: rbacCreateAdmin, body: `{"allowed":["llm.invoke","agents.delegate","agents.discover"]}`, Note: "the caller's own organization"},
	{Method: "GET", Path: "/v1/agents/{agent}/inbound", Success: 200, Want: rbacSeeAgent},
	{Method: "PUT", Path: "/v1/agents/{agent}/inbound", Success: 200, Want: rbacTeamSetting, body: `{"mode":"manual"}`, Note: "a team holds the agent: it has no owner"},

	{Method: "GET", Path: "/v1/agents/{agent}/assignments", Success: 200, Want: rbacManage},
	{Method: "POST", Path: "/v1/agents/{agent}/assignments", Success: 201, Want: rbacManage, body: `{"principal_id":"{member}","permissions":["read_metadata"]}`, fresh: rbacFreshMember, Note: "to a disposable member"},
	{Method: "POST", Path: "/v1/agents/{agent}/assignments/{assignment}/revoke", revokes: "assignment", Success: 200, Want: rbacManage, body: `{}`, fresh: rbacFreshAssignment, Note: "a disposable assignment"},
	{Method: "POST", Path: "/v1/agents/{agent}/assignments/{assignment}/replace", revokes: "assignment", Success: 201, Want: rbacManage, body: `{"permissions":["read_metadata","invoke"]}`, fresh: rbacFreshAssignment, Note: "a disposable assignment"},
	{Method: "POST", Path: "/v1/agents/{agent}/assignments/{assignment}/reassign", revokes: "assignment", Success: 201, Want: rbacManage, body: `{"principal_id":"{member}"}`, fresh: rbacFreshReassignment, Note: "a disposable assignment, to a disposable member"},

	{Method: "POST", Path: "/v1/agents/{agent}/messages", Success: 202, Want: rbacInvoke, body: `{"content":[{"type":"text","text":"matrix"}]}`},
	{Method: "POST", Path: "/v1/agents/{agent}/invocations", Success: 202, Want: "403 403 403 403 S S 404 404 S 404 401 401 400 S 403", body: `{"content":[{"type":"text","text":"matrix"}]}`},
	{Method: "GET", Path: "/v1/agents/{agent}/invocations", Success: 200, Want: "S S S S S F 404 404 S 404 401 401 400 S 403", hides: []string{"{inv}"}, Note: "a requester sees only its own"},
	{Method: "GET", Path: "/v1/agents/{agent}/conversations", Success: 200, Want: "F F F F S F 404 404 F 404 401 401 400 S 403", hides: []string{"{conv}"}, Note: "the caller's own only, whatever its role"},
	{Method: "GET", Path: "/v1/invocations/{inv}", Success: 200, Want: rbacRequester, Note: "the caller's own, else the user's"},
	{Method: "GET", Path: "/v1/operations/{inv}", Success: 200, Want: "S S S S S 404 404 404 S 404 401 401 403 S 403", Note: "the caller's own, else the user's"},
	{Method: "GET", Path: "/v1/invocations/{inv}/events", Success: 200, Want: rbacContent, Note: "the caller's own, else the user's"},
	{Method: "GET", Path: "/v1/operations/{inv}/events", Success: 200, Want: "404 404 404 404 S 404 404 404 404 404 401 401 403 403 403", Note: "the caller's own, else the user's"},
	{Method: "GET", Path: "/v1/invocations/{inv}/result", Success: 200, Want: rbacContent, Note: "the caller's own, else the user's"},
	{Method: "GET", Path: "/v1/operations/{inv}/result", Success: 200, Want: rbacContent, Note: "the caller's own, else the user's"},
	{Method: "POST", Path: "/v1/invocations/{fresh}/cancel", Success: 200, Want: rbacSender, fresh: rbacFreshScheduled, Note: "a disposable invocation of the user, the application member's own for it"},
	{Method: "POST", Path: "/v1/invocations/{fresh}/replay", Success: 202, Want: rbacManage, body: `{}`, fresh: rbacFreshDeadLetter, Note: "a disposable dead letter of the user"},

	{Method: "GET", Path: "/v1/agents/{agent}/requests/{held}/diagnostics", Success: 200, Want: rbacDecideHeld, fresh: rbacFreshHeld},
	{Method: "GET", Path: "/v1/agents/{agent}/held-requests", Success: 200, Want: rbacDecideHeld},
	{Method: "POST", Path: "/v1/agents/{agent}/held-requests/{held}/accept", Success: 200, Want: rbacDecideHeld, body: `{}`, fresh: rbacFreshHeld, Note: "a disposable held request"},
	{Method: "POST", Path: "/v1/agents/{agent}/held-requests/{held}/decline", Success: 200, Want: rbacDecideHeld, body: `{}`, fresh: rbacFreshHeld, Note: "a disposable held request"},
	{Method: "GET", Path: "/v1/agents/{agent}/received-requests", Success: 200, Want: rbacOwnAgentContent},
	{Method: "GET", Path: "/v1/agents/{agent}/received-requests/{held}/activity", Success: 200, Want: rbacOwnAgentContent, fresh: rbacFreshHeld},
	{Method: "GET", Path: "/v1/sent-requests", Success: 200, Want: "F F F F S F F F F F 401 401 400 S 403", hides: []string{"{sent}"}, Note: "the caller's own only, whatever its role"},
	{Method: "GET", Path: "/v1/sent-requests/{sent}", Success: 200, Want: rbacSender, Note: "the caller's own, else the user's"},
	{Method: "GET", Path: "/v1/sent-requests/{sent}/activity", Success: 200, Want: rbacSender, Note: "the caller's own, else the user's"},
	{Method: "POST", Path: "/v1/sent-requests/{sent}/share-brief", Success: 200, Want: rbacSender, body: `{}`, Note: "the caller's own, else the user's"},
	{Method: "POST", Path: "/v1/invocations/{inv}/share-request-briefs", Success: 200, Want: rbacSender, body: `{}`, Note: "the caller's own, else the user's"},

	{Method: "POST", Path: "/v1/agents/{agent}/attachments", Success: 201, Want: "403 403 403 403 S S 404 404 S 404 401 401 404 S 403", body: "matrix file", upload: true},
	{Method: "GET", Path: "/v1/attachments/{file}", Success: 200, Want: rbacRequester, Note: "the caller's own, else the user's"},
	{Method: "DELETE", Path: "/v1/attachments/{fresh}", Success: 200, Want: rbacSender, fresh: rbacFreshFile, Note: "a disposable file of the user, the application member's own for it"},
	{Method: "POST", Path: "/v1/attachments/{file}/link", Success: 201, Want: rbacLink, Note: "the caller's own, else the user's"},
	{Method: "POST", Path: "/v1/invocations/{inv}/result/link", Success: 201, Want: rbacLink, Note: "the caller's own, else the user's"},
	{Method: "GET", Path: "/v1/invocations/{made}/files", Success: 200, Want: rbacLink, Note: "the caller's own invocation that returned a file, else the user's"},
	{Method: "POST", Path: "/v1/invocations/{made}/files/{produced}/link", Success: 201, Want: rbacLink, Note: "the caller's own returned file, else the user's"},
	{Method: "GET", Path: "/v1/downloads/dl_matrix", Success: 200, Want: "404 404 404 404 404 404 404 404 404 404 404 404 404 404 404", Note: "the link is the credential: a bearer opens nothing"},
	{Method: "HEAD", Path: "/v1/downloads/dl_matrix", Success: 200, Want: "404 404 404 404 404 404 404 404 404 404 404 404 404 404 404", Note: "the link is the credential: a bearer opens nothing"},

	{Method: "GET", Path: "/v1/users", Success: 200, Want: rbacLegacyOnly, Note: "historical owner domain"},
	{Method: "POST", Path: "/v1/users", Success: 201, Want: rbacLegacyOnly, body: `{"display_name":"X"}`, Note: "historical owner domain"},
	{Method: "POST", Path: "/v1/users/usr_matrix/tokens", Success: 201, Want: rbacLegacyOnly, body: `{"expires_at":"{expires}"}`, fresh: rbacName, Note: "historical owner domain"},
	{Method: "GET", Path: "/v1/me", Success: 200, Want: rbacLegacyOnly, Note: "historical owner domain"},
	{Method: "GET", Path: "/v1/me/messaging-settings", Success: 200, Want: rbacLegacyOnly, Note: "historical owner domain"},
	{Method: "PUT", Path: "/v1/me/messaging-settings", Success: 200, Want: rbacLegacyOnly, body: `{"discoverable":false,"inbound_mode":"manual"}`, Note: "historical owner domain"},
	{Method: "GET", Path: "/v1/me/inbox", Success: 200, Want: rbacLegacyOnly, Note: "historical owner domain"},
	{Method: "GET", Path: "/v1/me/inbox/messages/msg_matrix", Success: 200, Want: rbacLegacyOnly, Note: "historical owner domain"},
	{Method: "POST", Path: "/v1/me/inbox/requests/req_matrix/accept", Success: 200, Want: rbacLegacyOnly, body: `{}`, Note: "historical owner domain"},
	{Method: "POST", Path: "/v1/me/inbox/requests/req_matrix/decline", Success: 200, Want: rbacLegacyOnly, body: `{}`, Note: "historical owner domain"},
	{Method: "GET", Path: "/v1/agent-requests/req_matrix", Success: 200, Want: rbacLegacyOnly, Note: "historical owner domain"},
	{Method: "POST", Path: "/v1/agent-requests/req_matrix/cancel", Success: 202, Want: rbacLegacyOnly, body: `{}`, Note: "historical owner domain"},
}, append(append(append([]rbacRoute{}, applicationRoutesMatrix...), directoryRoutesMatrix...), managedAgentRoutesMatrix...)...)

func TestRBACMatrixIsWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range rbacRoutes {
		key := r.Method + " " + r.Path
		if seen[key] {
			t.Fatal("route listed twice", key)
		}
		seen[key] = true
		if cells := strings.Fields(r.Want); len(cells) != len(rbacActors) {
			t.Fatal(key, "has", len(cells), "expectations for", len(rbacActors), "callers")
		}
		if strings.Contains(r.Want, rbacFiltered) && len(r.hides) == 0 {
			t.Fatal(key, "filters without naming what it hides")
		}
	}
}

// TestRBACMatrixCoversEveryRoute keeps the matrix complete and real: a route
// added to the server without a row fails, and so does a row for a route the
// server does not serve.
func TestRBACMatrixCoversEveryRoute(t *testing.T) {
	served := rbacServerRoutes()
	listed := map[string]bool{}
	for _, r := range rbacRoutes {
		listed[rbacPattern(r.Path)] = true
		if _, ok := served[rbacPattern(r.Path)]; !ok {
			t.Error("RBAC row for a route the server does not serve:", r.Path)
		}
	}
	for shape, pattern := range served {
		if !listed[shape] {
			t.Error("route without an RBAC row:", pattern)
		}
	}
}

// rbacServerRoutes maps each route shape to the server's own pattern. The
// server is built without a database: routing needs none.
func rbacServerRoutes() map[string]string {
	s, err := NewForHost(&controlplane.Store{}, &controlplane.Accounts{}, "local")
	if err != nil {
		panic(err)
	}
	served := map[string]string{}
	for _, pattern := range s.routes {
		if pattern != "/" {
			served[rbacPattern(pattern)] = pattern
		}
	}
	return served
}

var rbacPlaceholder = regexp.MustCompile(`\{[a-z_]+\}`)

// rbacPattern reduces a path to its shape, so that /v1/agents/{agent} and the
// server's /v1/agents/{id} match, and fixed test identifiers match too.
func rbacPattern(path string) string {
	path, _, _ = strings.Cut(path, "?")
	parts := strings.Split(path, "/")
	for i, p := range parts {
		if rbacPlaceholder.MatchString(p) || strings.Contains(p, "_matrix") {
			parts[i] = "*"
		}
	}
	return strings.Join(parts, "/")
}

// rbacMatrixMarkdown renders the matrix for docs/api/rbac.md, with the
// server's path patterns.
func rbacMatrixMarkdown() string {
	served := rbacServerRoutes()
	var b strings.Builder
	b.WriteString("| Route | " + strings.Join(rbacActors, " | ") + " |\n")
	b.WriteString("|---|" + strings.Repeat("---|", len(rbacActors)) + "\n")
	for _, r := range rbacRoutes {
		path := served[rbacPattern(r.Path)]
		if path == "" {
			path = r.Path
		}
		route := "`" + r.Method + " " + path + "`"
		if r.Note != "" {
			route += " (" + r.Note + ")"
		}
		cells := []string{}
		for _, c := range strings.Fields(r.Want) {
			switch c {
			case rbacOK:
				c = "yes"
			case rbacFiltered:
				c = "filtered"
			}
			cells = append(cells, c)
		}
		b.WriteString("| " + route + " | " + strings.Join(cells, " | ") + " |\n")
	}
	return b.String()
}

const (
	rbacDoc   = "../../docs/api/rbac.md"
	rbacBegin = "<!-- rbac-matrix:begin -->\n"
	rbacEnd   = "<!-- rbac-matrix:end -->\n"
)

// TestRBACMatrixIsDocumented checks that docs/api/rbac.md shows this matrix.
// AGENTCAPSULE_WRITE_RBAC_DOC=1 rewrites the table in place. It needs no
// database and runs in CI. The PostgreSQL campaign copies docs/api; a copy of
// the sources without docs/ has nothing to compare, and the test says so
// rather than skip, which that campaign refuses.
func TestRBACMatrixIsDocumented(t *testing.T) {
	if _, err := os.Stat("../../docs"); errors.Is(err, fs.ErrNotExist) {
		t.Log("this copy of the sources has no docs/ directory")
		return
	}
	raw, err := os.ReadFile(rbacDoc)
	if err != nil {
		t.Fatal(err)
	}
	doc := string(raw)
	begin, end := strings.Index(doc, rbacBegin), strings.Index(doc, rbacEnd)
	if begin < 0 || end < begin {
		t.Fatal("docs/api/rbac.md lacks the matrix markers")
	}
	want := rbacMatrixMarkdown()
	if doc[begin+len(rbacBegin):end] == want {
		return
	}
	if os.Getenv("AGENTCAPSULE_WRITE_RBAC_DOC") == "1" {
		doc = doc[:begin+len(rbacBegin)] + want + doc[end:]
		if err = os.WriteFile(rbacDoc, []byte(doc), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	t.Fatal("docs/api/rbac.md is out of date; rerun with AGENTCAPSULE_WRITE_RBAC_DOC=1")
}

type rbacFixture struct {
	l, second *apiDelegationFixture
	server    *Server
	transit   *controlplane.Transit
	db        *pgxpool.Pool
	minimum   time.Time
	signedAt  time.Time
	jwt       map[string]string // actor -> delegated JWT
	static    map[string]string // actor -> long-lived credential
	subjects  map[string]string // human actor -> subject in its organization
	ids       map[string]string // placeholder -> resource of the first organization
	own       map[string]map[string]string
	n         int
	appIssuer string // the issuer of the application whose member is app-member
}

func (f *rbacFixture) next() string {
	f.n++
	return fmt.Sprintf("matrix-%d", f.n)
}

// token returns the actor's credential. Delegated JWTs live five minutes, so
// they are signed again when the run grows long.
func (f *rbacFixture) token(t *testing.T, actor string) string {
	t.Helper()
	if v, ok := f.static[actor]; ok {
		return v
	}
	if f.jwt == nil || time.Since(f.signedAt) > 2*time.Minute {
		at := time.Now().UTC().Truncate(time.Second)
		if at.Before(f.minimum) {
			at = f.minimum
		}
		waitAPITenantClock(t, f.l.dsn, at)
		f.jwt, f.signedAt = map[string]string{}, time.Now()
		jti := f.next()
		for actor, subject := range f.subjects {
			if actor == "foreign" {
				f.jwt[actor] = f.second.sign(t, at, actor+jti, subject, allAgentScopes)
			} else {
				f.jwt[actor] = f.l.sign(t, at, actor+jti, subject, allAgentScopes)
			}
		}
		if f.appIssuer != "" {
			f.jwt["app-member"] = signAppToken(t, f.appIssuer, "alice", "agentcapsule-api")
		}
	}
	return f.jwt[actor]
}

// tokenFor is the actor's credential for one call: a route's disposable
// target may give its own (token@actor), such as the member and the backend
// of the application it creates.
func (f *rbacFixture) tokenFor(t *testing.T, actor string, fresh map[string]string) string {
	t.Helper()
	if v, ok := fresh["token@"+actor]; ok {
		return v
	}
	return f.token(t, actor)
}

func (f *rbacFixture) call(t *testing.T, actor, method, path, key, body string) *httptest.ResponseRecorder {
	t.Helper()
	return call(t, f.server, method, path, f.token(t, actor), key, body)
}

// must calls as actor and decodes a success into out.
func (f *rbacFixture) must(t *testing.T, actor, method, path, body string, want int, out any) {
	t.Helper()
	key := ""
	if method != "GET" {
		key = f.next()
	}
	r := f.call(t, actor, method, path, key, body)
	if r.Code != want {
		t.Fatal(method, path, r.Code, r.Body.String())
	}
	if out != nil {
		if err := json.Unmarshal(r.Body.Bytes(), out); err != nil {
			t.Fatal(method, path, err)
		}
	}
}

func (f *rbacFixture) member(t *testing.T, role string) controlplane.Member {
	t.Helper()
	var m controlplane.Member
	f.must(t, "owner", "POST", "/v1/members", apiMemberBody(f.l, f.next(), role), 201, &m)
	return m
}

func (f *rbacFixture) assign(t *testing.T, target string, team bool, perms ...string) controlplane.AgentAssignment {
	t.Helper()
	field := "principal_id"
	if team {
		field = "team_id"
	}
	body, _ := json.Marshal(map[string]any{field: target, "permissions": perms})
	var a controlplane.AgentAssignment
	f.must(t, "owner", "POST", "/v1/agents/"+f.ids["agent"]+"/assignments", string(body), 201, &a)
	return a
}

func (f *rbacFixture) invoke(t *testing.T, actor string) string {
	t.Helper()
	var inv controlplane.Invocation
	f.must(t, actor, "POST", "/v1/agents/"+f.ids["agent"]+"/invocations", `{"conversation_id":"matrix-`+actor+`","content":[{"type":"text","text":"private question"}]}`, 202, &inv)
	return inv.ID
}

// complete plays the worker: the agent answers the invocation.
func (f *rbacFixture) complete(t *testing.T, op string) {
	t.Helper()
	ctx := t.Context()
	var mailbox string
	if err := f.db.QueryRow(ctx, "SELECT id FROM agent_mailboxes WHERE instruction_id=$1", op).Scan(&mailbox); err != nil {
		t.Fatal(err)
	}
	attempt, err := f.transit.ClaimInstruction(ctx, mailbox, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.transit.AuthorizeInstruction(ctx, mailbox, attempt.Token); err != nil {
		t.Fatal(err)
	}
	if err = f.transit.AcknowledgeInstruction(ctx, mailbox, attempt.Token, []byte(`{"content":[{"type":"text","text":"private answer"}]}`)); err != nil {
		t.Fatal(err)
	}
}

// produce has the actor invoke the agent, which returns a file (ADR 025):
// the invocation and the file. The agent's VM stops again afterwards.
func (f *rbacFixture) produce(t *testing.T, actor string) (string, string) {
	t.Helper()
	vm := producedVM(t, f.l.store, f.ids["agent"])
	op := f.invoke(t, actor)
	id := returnFiles(t, f.l.store, f.transit, vm, op, producedFile{"matrix.txt", []byte("private file")})[0]
	stopProducedVM(t, f.l.store, vm)
	return op, id
}

func (f *rbacFixture) upload(t *testing.T, actor string) string {
	t.Helper()
	r := rbacRequest(t, f.server, "POST", "/v1/agents/"+f.ids["agent"]+"/attachments", f.token(t, actor), f.next(), "private file", true)
	var file controlplane.Attachment
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &file) != nil {
		t.Fatal("upload", r.Code, r.Body.String())
	}
	return file.ID
}

func rbacRequest(t *testing.T, s *Server, method, path, token, key, body string, upload bool) *httptest.ResponseRecorder {
	t.Helper()
	if !upload {
		return call(t, s, method, path, token, key, body)
	}
	r := httptest.NewRequest(method, path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+token)
	r.Header.Set("Idempotency-Key", key)
	r.Header.Set("Content-Type", "text/plain")
	r.Header.Set("X-Attachment-Name", "matrix.txt")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, r)
	return w
}

func rbacName(t *testing.T, f *rbacFixture) map[string]string {
	name := f.next()
	sum := sha256.Sum256([]byte(name))
	return map[string]string{"name": name, "digest": hex.EncodeToString(sum[:]), "expires": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}
}

// rbacFreshSession is a session of its own chain, from an enrollment: a
// credential issues one live child only (finding L-01).
func rbacFreshSession(t *testing.T, f *rbacFixture) map[string]string {
	identity := rbacName(t, f)
	proof := platformSecret("acpe_")
	if err := f.l.store.IssuePlatformEnrollment(t.Context(), "api-platform", proof, 15*time.Minute); err != nil {
		t.Fatal(err)
	}
	var result controlplane.OperatorCredential
	r := call(t, f.server, "POST", "/v1/platform/sessions", proof, f.next(), `{"token_sha256":"`+identity["digest"]+`"}`)
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &result) != nil {
		t.Fatal("fresh session", r.Code, r.Body.String())
	}
	return map[string]string{"fresh": result.ID}
}

func rbacFreshOrganization(t *testing.T, f *rbacFixture) map[string]string {
	name := f.next()
	r := call(t, f.server, "POST", "/v1/organizations", f.l.platform, name, `{"name":"`+name+`","initial_owner":{"issuer":"https://client.example","subject":"x","display_name":"X"}}`)
	var o controlplane.CreateOrganizationResponse
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &o) != nil {
		t.Fatal("organization", r.Code, r.Body.String())
	}
	return map[string]string{"fresh": o.ID}
}

func rbacFreshRelease(t *testing.T, f *rbacFixture) map[string]string {
	name := f.next()
	sum := sha256.Sum256([]byte(name))
	id, err := f.l.store.RegisterLocalRelease(t.Context(), controlplane.HarnessReference{Name: "matrix", Version: name}, "sha256:"+hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatal(err)
	}
	return map[string]string{"fresh": id}
}

func rbacFreshMember(t *testing.T, f *rbacFixture) map[string]string {
	return map[string]string{"member": f.member(t, "agent_user").PrincipalID}
}

func rbacFreshTeam(t *testing.T, f *rbacFixture) map[string]string {
	var team controlplane.Team
	f.must(t, "owner", "POST", "/v1/teams", `{"name":"`+f.next()+`"}`, 201, &team)
	return map[string]string{"fresh": team.ID}
}

func rbacFreshTeamAndMember(t *testing.T, f *rbacFixture) map[string]string {
	v := rbacFreshTeam(t, f)
	v["member"] = f.member(t, "agent_user").PrincipalID
	return v
}

func rbacFreshTeamMembership(t *testing.T, f *rbacFixture) map[string]string {
	v := rbacFreshTeamAndMember(t, f)
	f.must(t, "owner", "POST", "/v1/teams/"+v["fresh"]+"/members", teamMemberBody(v["member"]), 201, nil)
	return v
}

func rbacFreshServiceAccount(t *testing.T, f *rbacFixture) map[string]string {
	var s controlplane.ServiceAccount
	f.must(t, "owner", "POST", "/v1/service-accounts", `{"name":"`+f.next()+`","role":"agent_user"}`, 201, &s)
	return map[string]string{"fresh": s.ID}
}

func rbacFreshServiceToken(t *testing.T, f *rbacFixture) map[string]string {
	var tok controlplane.IssuedServiceToken
	f.must(t, "owner", "POST", "/v1/service-accounts/"+f.ids["spare"]+"/tokens", `{"scopes":["agent:read"],"expires_at":"`+time.Now().Add(time.Hour).UTC().Format(time.RFC3339)+`"}`, 201, &tok)
	return map[string]string{"token": tok.ID}
}

func rbacFreshProvider(t *testing.T, f *rbacFixture) map[string]string {
	var p controlplane.LLMProvider
	f.must(t, "owner", "POST", "/v1/llm/providers", `{"name":"`+f.next()+`","kind":"openai_compatible","base_url":"https://llm.example.org/v1","secret":"matrix-credential-0123456789"}`, 201, &p)
	return map[string]string{"fresh": p.ID}
}

func rbacFreshCorpusBuild(t *testing.T, f *rbacFixture) map[string]string {
	t.Helper()
	var c controlplane.Corpus
	f.must(t, "owner", "POST", "/v1/corpora", fmt.Sprintf(`{"name":%q,"source":{"kind":"github","url":"https://github.com/matrix/school","ref":"main"}}`, f.next()), 201, &c)
	var b controlplane.CorpusBuild
	f.must(t, "owner", "POST", "/v1/corpora/"+c.ID+"/builds", "{}", 202, &b)
	return map[string]string{"fresh": b.ID, "corpus": c.ID}
}
func rbacFreshCorpusReview(t *testing.T, f *rbacFixture) map[string]string {
	t.Helper()
	vars := rbacFreshCorpusBuild(t, f)
	j := controlplane.CorpusWork{ID: vars["fresh"], Phase: "PACKAGING", Token: f.next()}
	if err := f.db.QueryRow(t.Context(), `UPDATE corpus_builds SET state='PACKAGING',host_id='local',commit_sha=repeat('a',40),builder='builder@1',lease_token=$2,lease_until=now()+interval '1 hour' WHERE id=$1 RETURNING tenant_id`, j.ID, j.Token).Scan(&j.Tenant); err != nil {
		t.Fatal(err)
	}
	r := controlplane.CorpusResult{Bytes: 4096, UUID: "11111111-1111-1111-1111-111111111111", Digest: "sha256:" + strings.Repeat("a", 64), Files: map[string][]byte{"report.json": []byte("{}"), "INDEX.md": []byte("# Contents")}}
	if err := f.transit.CompleteCorpusReview(t.Context(), j, r); err != nil {
		t.Fatal(err)
	}
	return vars
}
func rbacFreshCorpusRelease(t *testing.T, f *rbacFixture) map[string]string {
	t.Helper()
	vars := rbacFreshCorpusReview(t, f)
	var release controlplane.CorpusRelease
	f.must(t, "owner", "POST", "/v1/corpus-builds/"+vars["fresh"]+"/publish", `{"version":1}`, 201, &release)
	vars["fresh"] = release.ID
	return vars
}

func rbacFreshSourceCredential(t *testing.T, f *rbacFixture) map[string]string {
	var c controlplane.SourceCredential
	f.must(t, "owner", "POST", "/v1/source-credentials", `{"name":"`+f.next()+`","kind":"gitlab","host":"gitlab.example.org","secret":"matrix-forge-token-0123456789"}`, 201, &c)
	return map[string]string{"fresh": c.ID}
}

func rbacFreshAlias(t *testing.T, f *rbacFixture) map[string]string {
	alias := f.next()
	f.must(t, "owner", "POST", "/v1/llm/aliases", `{"alias":"`+alias+`","provider_id":"`+f.ids["provider"]+`","upstream_model":"model-x"}`, 201, nil)
	return map[string]string{"fresh": alias}
}

func rbacFreshBudget(t *testing.T, f *rbacFixture) map[string]string {
	alias := rbacFreshAlias(t, f)["fresh"]
	var b controlplane.LLMBudget
	f.must(t, "owner", "POST", "/v1/llm/budgets", `{"alias":"`+alias+`","period":"day","limit_tokens":1000,"mode":"soft"}`, 201, &b)
	return map[string]string{"fresh": b.ID}
}

func rbacFreshGrant(t *testing.T, f *rbacFixture) map[string]string {
	v := rbacFreshAlias(t, f)
	var g controlplane.LLMAliasGrant
	f.must(t, "owner", "POST", "/v1/llm/aliases/"+v["fresh"]+"/grants", `{"agent_id":"`+f.ids["agent"]+`"}`, 201, &g)
	v["grant"] = g.ID
	return v
}

// rbacFreshCall plays the gateway: the agent reserves a model call whose
// outcome stays unknown, which only the organization can resolve.
func rbacFreshCall(t *testing.T, f *rbacFixture) map[string]string {
	res, err := f.server.accounts.ReserveLLM(t.Context(), f.l.org.ID, f.ids["agent"], f.ids["alias"], f.next(), 100, 200)
	if err != nil {
		t.Fatal(err)
	}
	if err = f.server.accounts.MarkLLMUnknown(t.Context(), f.l.org.ID, res.ID); err != nil {
		t.Fatal(err)
	}
	return map[string]string{"fresh": res.ID}
}

func rbacFreshGrowth(t *testing.T, f *rbacFixture) map[string]string {
	agent := f.activeAgent(t, f.next())
	var g controlplane.VolumeGrowth
	f.must(t, "owner", "POST", "/v1/agents/"+agent+"/volume-growth", `{"size_mib":192}`, 202, &g)
	return map[string]string{"fresh": g.ID}
}

func rbacFreshAgent(t *testing.T, f *rbacFixture) map[string]string {
	return map[string]string{"fresh": f.activeAgent(t, f.next())}
}

// activeAgent drives a reservation to LIVE like apiActiveTenantAgent, and
// also replays the revocations published since the first agent was created,
// which a new store must acknowledge before it may serve.
func (f *rbacFixture) activeAgent(t *testing.T, name string) string {
	t.Helper()
	return f.activeAgentOf(t, f.l, f.token(t, "owner"), name)
}

// activeAgentOf is activeAgent for the organization of lab, whose owner
// holds token.
func (f *rbacFixture) activeAgentOf(t *testing.T, lab *apiDelegationFixture, token, name string) string {
	t.Helper()
	return f.provision(t, apiTenantAgent(t, lab, token, name))
}

// provision completes the provisioning of reserved agent id, as the worker
// would: it is then LIVE and asleep.
func (f *rbacFixture) provision(t *testing.T, id string) string {
	t.Helper()
	ctx, s := t.Context(), f.l.store
	jobs, err := s.PendingProvisioning(ctx, "local", 200)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range jobs {
		if e.AgentID != id {
			continue
		}
		if err = s.RecordProvisionedVolume(ctx, controlplane.ProvisionedVolume{AgentID: id, HostID: e.HostID, VolumeID: e.VolumeID, OperationID: e.OperationID, Device: 1, Inode: 100}); err != nil {
			t.Fatal(err)
		}
		p, err := s.ClaimFencePlacement(ctx, id, e.HostID, "fixture", time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		vm := "0123456789abcdef"
		if err = s.ConfirmFencePlacement(ctx, id, e.HostID, "fixture", p.Generation, vm); err != nil {
			t.Fatal(err)
		}
		if err = s.RecordEnrollmentInitialized(ctx, controlplane.EnrollmentBoot{Incarnation: 1, AgentID: id, HostID: e.HostID, VolumeID: e.VolumeID, Generation: p.Generation, VMID: vm}); err != nil {
			t.Fatal(err)
		}
		subjects, err := s.EnrollmentPendingFences(ctx, id, e.HostID, e.VolumeID)
		if err != nil {
			t.Fatal(err)
		}
		for _, subject := range subjects {
			if err = s.RecordEnrollmentFence(ctx, controlplane.EnrollmentFence{Incarnation: 1, AgentID: id, VolumeID: e.VolumeID, HostID: e.HostID, VMID: vm, Subject: subject, Generation: p.Generation}); err != nil {
				t.Fatal(err)
			}
		}
		if err = s.BeginPlacementStop(ctx, id, e.HostID, p.Generation); err != nil {
			t.Fatal(err)
		}
		if err = s.ObservePlacementStopped(ctx, id, e.HostID, p.Generation, true); err != nil {
			t.Fatal(err)
		}
		if err = s.ActivateProvisionedAgent(ctx, e); err != nil {
			t.Fatal(err)
		}
		return id
	}
	t.Fatal("reservation not found")
	return ""
}

func rbacFreshAssignment(t *testing.T, f *rbacFixture) map[string]string {
	m := f.member(t, "agent_user")
	return map[string]string{"assignment": f.assign(t, m.PrincipalID, false, "read_metadata").ID}
}

func rbacFreshReassignment(t *testing.T, f *rbacFixture) map[string]string {
	v := rbacFreshAssignment(t, f)
	v["member"] = f.member(t, "agent_user").PrincipalID
	return v
}

func rbacFreshScheduled(t *testing.T, f *rbacFixture) map[string]string {
	v := map[string]string{}
	at := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	for key, actor := range map[string]string{"fresh": "user", "fresh@app-member": "app-member"} {
		var inv controlplane.Invocation
		f.must(t, actor, "POST", "/v1/agents/"+f.ids["agent"]+"/invocations", `{"content":[{"type":"text","text":"later"}],"run_at":"`+at+`"}`, 202, &inv)
		v[key] = inv.ID
	}
	return v
}

// rbacFreshDeadLetter is an invocation of the user that died without reaching
// the agent, as its retirement leaves it (ADR 017).
func rbacFreshDeadLetter(t *testing.T, f *rbacFixture) map[string]string {
	var inv controlplane.Invocation
	f.must(t, "user", "POST", "/v1/agents/"+f.ids["agent"]+"/invocations", `{"content":[{"type":"text","text":"dead"}]}`, 202, &inv)
	for _, q := range []string{
		`UPDATE agent_mailboxes SET delivery_state='DEAD',attempts=attempt_limit WHERE instruction_id=$1`,
		`DELETE FROM outbox WHERE mailbox_id=(SELECT id FROM agent_mailboxes WHERE instruction_id=$1)`,
		`UPDATE platform_operations SET status='FAILED',error_code='delivery_failed',completed_at=clock_timestamp() WHERE id=$1`,
		`UPDATE owner_instructions SET close_reason='attempts_exhausted' WHERE operation_id=$1`,
	} {
		if _, err := f.db.Exec(t.Context(), q, inv.ID); err != nil {
			t.Fatal(err)
		}
	}
	return map[string]string{"fresh": inv.ID}
}

func rbacFreshHeld(t *testing.T, f *rbacFixture) map[string]string {
	key := f.next()
	r, err := f.l.store.Submit(t.Context(), f.ids["sender"], key, controlplane.Submission{RecipientAgentID: f.ids["agent"], MandateID: "matrix-mandate",
		PayloadRef: "payload-" + key, PayloadHash: [32]byte{1}, ExpiresAt: time.Now().Add(time.Hour)})
	if err != nil || r.State != controlplane.PendingApproval {
		t.Fatal("held request", r, err)
	}
	return map[string]string{"held": r.RequestID}
}

func rbacFreshFile(t *testing.T, f *rbacFixture) map[string]string {
	return map[string]string{"fresh": f.upload(t, "user"), "fresh@app-member": f.upload(t, "app-member")}
}

// newRBACFixture builds two organizations. The first holds one agent, its
// assignments, invocations with private results and files, a team, technical
// accounts and model settings; the second only its owner.
func newRBACFixture(t *testing.T) *rbacFixture {
	t.Helper()
	ctx := t.Context()
	l, minimum, _ := apiAgentsLab(t)
	f := &rbacFixture{l: l, minimum: minimum, ids: map[string]string{}, own: map[string]map[string]string{},
		subjects: map[string]string{"owner": "alice"}, static: map[string]string{"platform": l.platform}}
	// Every revoking route appends its record to the authority service
	// (ADR 006 wave 5): here one whose replica holds each record at once.
	l.store.RecordAccessWith(&fakeAuthority{onReplica: true})
	if err := l.store.ConfigureHostStorage(ctx, "local", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := l.store.RegisterLocalRelease(ctx, controlplane.HarnessReference{Name: "reference", Version: "1.0.1"}, "sha256:"+strings.Repeat("c", 64)); err != nil {
		t.Fatal(err)
	}
	transit, err := controlplane.NewTransit(l.store, "v1", map[string][]byte{"v1": bytes.Repeat([]byte{0x52}, 32)}, 7*24*time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = transit.ActivateKeys(ctx); err != nil {
		t.Fatal(err)
	}
	f.transit = transit
	if f.server, err = NewForHostWithTransit(l.store, l.server.accounts, "local", transit); err != nil {
		t.Fatal(err)
	}
	if f.db, err = pgxpool.New(ctx, l.dsn); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(f.db.Close)

	// The second organization and its owner, under their own trust.
	second := *l
	r := call(t, l.server, "POST", "/v1/organizations", l.platform, "matrix-second", `{"name":"second","initial_owner":{"issuer":"https://client.example","subject":"alice","display_name":"Alice"}}`)
	if r.Code != 201 || json.Unmarshal(r.Body.Bytes(), &second.org) != nil {
		t.Fatal("second organization", r.Code, r.Body.String())
	}
	second.trust.TenantID, second.trust.Audience = second.org.ID, "second-capsule"
	v, err := delegatedidentity.NewVerifier(delegatedidentity.Config{Trusts: []delegatedidentity.Trust{l.trust, second.trust}})
	if err != nil {
		t.Fatal(err)
	}
	f.server.SetDelegatedIdentityVerifier(v)
	l.server = f.server
	installed, err := l.store.ChangeDelegationAuthority(ctx, controlplane.DelegationChange{OperationID: "matrix-second-install", Actor: "test-operator", Action: "install",
		TenantID: second.org.ID, Issuer: second.trust.Issuer, Audience: second.trust.Audience, Trust: &second.trust})
	if err != nil {
		t.Fatal(err)
	}
	if installed.MinimumIAT.After(f.minimum) {
		f.minimum = installed.MinimumIAT
	}
	f.second = &second
	f.subjects["foreign"] = "alice"
	f.ids["org"] = l.org.ID

	for _, actor := range []struct{ name, role string }{{"admin", "org_admin"}, {"operator", "agent_operator"}, {"auditor", "auditor"},
		{"user", "agent_user"}, {"team", "agent_user"}, {"former", "agent_user"}, {"unassigned", "agent_user"}, {"revoked", "agent_user"}} {
		subject := "matrix-" + actor.name
		m := apiAddMember(t, l, f.token(t, "owner"), subject, actor.role)
		f.subjects[actor.name] = subject
		f.ids[actor.name+"_principal"] = m.PrincipalID
		f.jwt = nil
	}
	f.ids["agent"] = apiActiveTenantAgent(t, l, f.token(t, "owner"), "matrix-agent")
	f.ids["sender"] = apiActiveTenantAgent(t, l, f.token(t, "owner"), "matrix-sender")

	var team controlplane.Team
	f.must(t, "owner", "POST", "/v1/teams", `{"name":"matrix-team"}`, 201, &team)
	f.ids["team"] = team.ID
	f.must(t, "owner", "POST", "/v1/teams/"+team.ID+"/members", teamMemberBody(f.ids["team_principal"]), 201, nil)
	all := []string{"read_metadata", "invoke", "read_content"}
	f.assign(t, team.ID, true, all...)

	// The former assignee invokes and uploads, then loses the assignment.
	former := f.assign(t, f.ids["former_principal"], false, all...)
	f.own["former"] = map[string]string{"inv": f.invoke(t, "former"), "file": f.upload(t, "former"), "conv": "matrix-former"}
	f.complete(t, f.own["former"]["inv"])
	var lost struct {
		Revocations []controlplane.AccessRevocation `json:"revocations"`
	}
	f.must(t, "owner", "POST", "/v1/agents/"+f.ids["agent"]+"/assignments/"+former.ID+"/revoke", `{}`, 200, &lost)
	if len(lost.Revocations) != 1 {
		t.Fatal("the former assignee's revocation", lost)
	}
	f.ids["revocation"] = lost.Revocations[0].ID

	f.assign(t, f.ids["user_principal"], false, all...)
	f.own["user"] = map[string]string{"inv": f.invoke(t, "user"), "file": f.upload(t, "user"), "conv": "matrix-user"}
	f.complete(t, f.own["user"]["inv"])
	f.ids["inv"], f.ids["file"], f.ids["conv"] = f.own["user"]["inv"], f.own["user"]["file"], f.own["user"]["conv"]
	f.own["user"]["made"], f.own["user"]["produced"] = f.produce(t, "user")
	f.ids["made"], f.ids["produced"] = f.own["user"]["made"], f.own["user"]["produced"]

	// The revoked member was assigned too; its organization then revoked it.
	f.assign(t, f.ids["revoked_principal"], false, all...)
	f.must(t, "owner", "POST", "/v1/members/"+f.ids["revoked_principal"]+"/revoke", `{}`, 200, nil)

	// The technical account: a broad role, a narrow token, an invoke assignment.
	var account controlplane.ServiceAccount
	f.must(t, "owner", "POST", "/v1/service-accounts", `{"name":"matrix bot","role":"org_admin"}`, 201, &account)
	f.assign(t, account.ID, false, "read_metadata", "invoke")
	expires := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	scopes := `["org:read","member:read","team:read","agent:read","agent:operate","agent:invoke","agent:content:read","audit:read"]`
	var live, dead controlplane.IssuedServiceToken
	f.must(t, "owner", "POST", "/v1/service-accounts/"+account.ID+"/tokens", `{"scopes":`+scopes+`,"expires_at":"`+expires+`"}`, 201, &live)
	f.must(t, "owner", "POST", "/v1/service-accounts/"+account.ID+"/tokens", `{"scopes":`+scopes+`,"expires_at":"`+expires+`"}`, 201, &dead)
	f.must(t, "owner", "POST", "/v1/service-accounts/"+account.ID+"/tokens/"+dead.ID+"/revoke", `{}`, 200, nil)
	f.static["service"], f.static["revoked-token"] = live.Token, dead.Token
	var spare controlplane.ServiceAccount
	f.must(t, "owner", "POST", "/v1/service-accounts", `{"name":"matrix spare","role":"agent_user"}`, 201, &spare)
	f.ids["spare"] = spare.ID

	var provider controlplane.LLMProvider
	f.must(t, "owner", "POST", "/v1/llm/providers", `{"name":"matrix","kind":"openai_compatible","base_url":"https://llm.example.org/v1","secret":"matrix-credential-0123456789"}`, 201, &provider)
	f.ids["provider"] = provider.ID
	f.ids["alias"] = rbacFreshAlias(t, f)["fresh"]
	f.ids["budget"] = rbacFreshBudget(t, f)["fresh"]
	f.ids["call"] = rbacFreshCall(t, f)["fresh"]
	f.ids["source_credential"] = rbacFreshSourceCredential(t, f)["fresh"]

	rbacSetupDeployment(t, f)
	corpusFixture := rbacFreshCorpusReview(t, f)
	f.ids["review"], f.ids["corpus"] = corpusFixture["fresh"], corpusFixture["corpus"]
	if _, err := f.db.Exec(ctx, `INSERT INTO harness_releases(id,name,version,artifact_digest,source,reference,rootfs_digest,rootfs_bytes,signer,base)
 VALUES('rel_'||repeat('7',32),'matrix-enricher','1','sha256:'||repeat('1',64),'oci','registry.example/matrix','sha256:'||repeat('2',64),4096,'sha256:'||repeat('3',64),'agentcapsule-guest/2')`); err != nil {
		t.Fatal(err)
	}
	var enricher controlplane.CorpusEnricher
	f.must(t, "owner", "POST", "/v1/corpus-enrichers", `{"name":"matrix","harness":{"name":"matrix-enricher","version":"1"}}`, 201, &enricher)
	f.ids["enricher"] = enricher.ID
	var extension controlplane.CorpusExtension
	f.must(t, "owner", "POST", "/v1/corpus-builds/"+f.ids["review"]+"/extensions", fmt.Sprintf(`{"enricher_id":%q}`, enricher.ID), 202, &extension)
	f.ids["extension"] = extension.ID
	f.ids["corpus_release"] = rbacFreshCorpusRelease(t, f)["fresh"]
	f.ids["corpus_agent"] = f.activeAgent(t, f.next())
	if _, err := f.db.Exec(t.Context(), "UPDATE agent_specs SET system_image='matrix@1' WHERE agent_id=$1", f.ids["corpus_agent"]); err != nil {
		t.Fatal(err)
	}

	var imported controlplane.HarnessImport
	f.must(t, "platform", "POST", "/v1/harness-imports", `{"reference":"ghcr.io/acme/matrix@sha256:`+strings.Repeat("a", 64)+`"}`, 202, &imported)
	f.ids["import"] = imported.ID

	// Requests from the sender agent wait for approval on the agent.
	if _, err = f.db.Exec(ctx, `UPDATE agents SET discoverable=true WHERE id=$1`, f.ids["agent"]); err != nil {
		t.Fatal(err)
	}
	if _, err = f.db.Exec(ctx, `INSERT INTO mandates(id,agent_id,origin_event_id,max_requests,remaining,expires_at)
        VALUES ('matrix-mandate',$1,'matrix-event',1000,1000,clock_timestamp()+interval '1 hour')`, f.ids["sender"]); err != nil {
		t.Fatal(err)
	}

	// An application whose policy gives the agent to a team with every
	// permission; its member, activated through it, invokes and uploads.
	app := activationFixture(t, f)
	f.appIssuer, f.jwt = app["issuer"], nil
	f.static["app-backend"] = app["backend"]
	f.own["app-member"] = map[string]string{"inv": f.invoke(t, "app-member"), "file": f.upload(t, "app-member"), "conv": "matrix-app-member"}
	f.complete(t, f.own["app-member"]["inv"])
	f.own["app-member"]["made"], f.own["app-member"]["produced"] = f.produce(t, "app-member")
	rbacSentRequests(t, f)
	rbacDirectoryFixture(t, f)
	return f
}

// resolve fills a path or body for one call.
func (f *rbacFixture) resolve(t *testing.T, s, actor string, fresh map[string]string) string {
	t.Helper()
	return rbacPlaceholder.ReplaceAllStringFunc(s, func(p string) string {
		name := p[1 : len(p)-1]
		if v, ok := fresh[name+"@"+actor]; ok {
			return v
		}
		if v, ok := fresh[name]; ok {
			return v
		}
		if v, ok := f.own[actor][name]; ok {
			return v
		}
		if v, ok := f.ids[name]; ok {
			return v
		}
		t.Fatal("unknown placeholder", p)
		return ""
	})
}

// rbacAuditRange is an audit export's range: the last and the next hour.
func rbacAuditRange(*testing.T, *rbacFixture) map[string]string {
	now := time.Now().UTC()
	return map[string]string{"from": now.Add(-time.Hour).Format(time.RFC3339), "to": now.Add(time.Hour).Format(time.RFC3339)}
}

func TestCorpusOfAnotherOrganizationCannotBeMounted(t *testing.T) {
	f := newRBACFixture(t)
	second := *f.second
	second.server = f.server
	agent := f.activeAgentOf(t, &second, f.token(t, "foreign"), "foreign-corpus-consumer")
	if _, err := f.db.Exec(t.Context(), "UPDATE agent_specs SET system_image='matrix@1' WHERE agent_id=$1", agent); err != nil {
		t.Fatal(err)
	}
	var release controlplane.CorpusRelease
	f.must(t, "owner", "GET", "/v1/corpus-releases/"+f.ids["corpus_release"], "", 200, &release)
	f.must(t, "foreign", "GET", "/v1/corpus-releases/"+release.ID, "", 404, nil)
	f.must(t, "foreign", "POST", "/v1/corpus-builds/"+f.ids["review"]+"/try", fmt.Sprintf(`{"agent_id":%q}`, agent), 404, nil)

	path := "/v1/agents/" + agent + "/corpora"
	var problem struct {
		Code string `json:"code"`
	}
	f.must(t, "foreign", "POST", path, fmt.Sprintf(`{"corpora":[{"name":%q,"version":%d}]}`, release.Name, release.Version), 422, &problem)
	if problem.Code != "corpus_unavailable" {
		t.Fatalf("foreign release returned %q", problem.Code)
	}
	var bound controlplane.AgentCorpora
	f.must(t, "foreign", "GET", path, "", 200, &bound)
	if bound.AgentID != agent || len(bound.Corpora) != 0 {
		t.Fatalf("bindings after trying a foreign corpus: %+v", bound)
	}
}

// TestRBACMatrix runs every route against every caller and checks the status.
// A filtered answer must also name none of the route's hidden resources.
func TestRBACMatrix(t *testing.T) {
	f := newRBACFixture(t)
	doc := loadOpenAPI(t)
	for i, route := range rbacRoutes {
		want := strings.Fields(route.Want)
		for j, actor := range rbacActors {
			var fresh map[string]string
			if route.fresh != nil {
				fresh = route.fresh(t, f)
			}
			path := f.resolve(t, route.Path, actor, fresh)
			body := f.resolve(t, route.body, actor, fresh)
			key := ""
			if route.Method != "GET" {
				key = fmt.Sprintf("rbac-%d-%s", i, actor)
			}
			r := rbacRequest(t, f.server, route.Method, path, f.tokenFor(t, actor, fresh), key, body, route.upload)
			expected := want[j]
			code := fmt.Sprint(r.Code)
			if (expected == rbacOK || expected == rbacFiltered) && r.Code == route.Success {
				code = expected
			}
			if code != expected {
				t.Errorf("%s %s as %s: %d, want %s: %s", route.Method, route.Path, actor, r.Code, expected, strings.TrimSpace(r.Body.String()))
				continue
			}
			if r.Code == route.Success {
				// A success that names when to come back says so in the contract.
				if _, op := doc.operation(route.Method, path); r.Header().Get("Retry-After") != "" && !doc.declaresHeader(op, fmt.Sprint(r.Code), "Retry-After") {
					t.Errorf("%s %s as %s: Retry-After, which openapi/openapi.yaml does not declare", route.Method, route.Path, actor)
				}
				// A revoking route reports the records it appended.
				var answer struct {
					Revocations []controlplane.AccessRevocation `json:"revocations"`
				}
				_ = json.Unmarshal(r.Body.Bytes(), &answer)
				var kinds []string
				for _, v := range answer.Revocations {
					kinds = append(kinds, v.Kind)
				}
				if got := strings.Join(kinds, " "); got != route.revokes {
					t.Errorf("%s %s as %s: revokes %q, want %q", route.Method, route.Path, actor, got, route.revokes)
				}
			}
			if expected == rbacFiltered {
				for _, hidden := range route.hides {
					if v := f.resolve(t, hidden, actor, fresh); strings.Contains(r.Body.String(), v) {
						t.Errorf("%s %s as %s: the answer names %s", route.Method, route.Path, actor, hidden)
					}
				}
			}
		}
	}
}

const rbacTemplateBody = `{"name":"{name}","system_image":"matrix@1","harness":{"name":"reference","version":"1.0.0"},"resources":{"vcpus":1,"memory_mib":256,"data_volume_mib":64}}`

func rbacSetupDeployment(t *testing.T, f *rbacFixture) {
	digests := controlplane.ImageDigests{Kernel: "sha256:" + strings.Repeat("c", 64), Initrd: "sha256:" + strings.Repeat("a", 64)}
	if err := f.l.store.ReportDeploymentHost(t.Context(), "local", controlplane.HostProvisioningBudget{MaxActive: 100, VCPUs: 100, MemoryMiB: 100000, UIDSlots: 1000}, []controlplane.ImageDigests{digests}); err != nil {
		t.Fatal(err)
	}
	f.must(t, "platform", "POST", "/v1/system-images", fmt.Sprintf(`{"reference":"matrix@1","kernel_digest":%q,"initrd_digest":%q,"features":["corpus.mount"]}`, digests.Kernel, digests.Initrd), 201, nil)
	f.must(t, "owner", "POST", "/v1/templates", strings.ReplaceAll(rbacTemplateBody, "{name}", "matrix-base"), 201, nil)
	vars := rbacPoolDeployment(t, f)
	f.ids["deployment"] = vars["fresh"]
	var pool controlplane.AgentPool
	f.must(t, "owner", "POST", "/v1/pools", fmt.Sprintf(`{"name":"fixture","deployment_id":%q}`, vars["fresh"]), 201, &pool)
	f.ids["pool"] = pool.ID
}
func rbacFreshDeployment(t *testing.T, f *rbacFixture) map[string]string {
	var plan controlplane.DeploymentPlan
	f.must(t, "owner", "POST", "/v1/deployment-plans", `{"template":"matrix-base@1","count":1}`, 201, &plan)
	return map[string]string{"fresh": plan.ID, "name": f.next()}
}
func rbacPoolDeployment(t *testing.T, f *rbacFixture) map[string]string {
	vars := rbacFreshDeployment(t, f)
	f.must(t, "owner", "POST", "/v1/deployment-plans/"+vars["fresh"]+"/apply", `{}`, 202, nil)
	return vars
}

func rbacFreshRollout(t *testing.T, f *rbacFixture) map[string]string {
	vars := rbacPoolDeployment(t, f)
	var rollout controlplane.Rollout
	f.must(t, "owner", "POST", "/v1/deployments/"+vars["fresh"]+"/rollouts", `{"template":"matrix-base@1","max_unavailable":1}`, 202, &rollout)
	vars["fresh"] = rollout.ID
	return vars
}
