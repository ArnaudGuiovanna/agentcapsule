#!/usr/bin/env python3
"""Validate the documented request bodies against openapi/openapi.yaml.

The TypeScript SDK builds its request types from the contract, so a body the
server takes must satisfy its schema under JSON Schema 2020-12, the dialect
of OpenAPI 3.1. This checks, with the jsonschema of
scripts/openapi-requirements.txt:

* every JSON body that docs/api/examples.md sends with curl (the page that
  TestHTTPExamplesRunAsWritten runs against the API, so the server took
  each of them);
* every `example` of a request body in the contract;
* the bodies the SDK clients send (SDK_BODIES below), which the SDK
  compatibility audit sent to the real API.

REFUSED lists bodies the server refuses: each must fail its schema, so that
the check cannot pass by validating nothing.

Run it with the validation tools' interpreter:
python scripts/check-openapi-examples.py
"""
import re
import shlex
import sys
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT202012

ROOT = Path(__file__).resolve().parent.parent
CONTRACT = ROOT / "openapi" / "openapi.yaml"
EXAMPLES = ROOT / "docs" / "api" / "examples.md"
BASE = "urn:agentcapsule:openapi"
ID = "0123456789abcdef0123456789abcdef"

# The values the page's shell variables stand for: an identifier of the kind
# the field takes, unless the variable names something else.
VARIABLES = {
    "ISSUER": "https://identity.example",
    "TOKEN_EXPIRES": "2026-12-31T00:00:00Z",
    "AUDIT_FROM": "2026-11-01T00:00:00Z",
    "AUDIT_TO": "2026-11-02T00:00:00Z",
    "FILE": "att_" + ID,
}

# What the SDK clients send, as the audit's probe sent it.
SDK_BODIES = [
    ("POST", "/v1/agents/agt_1/invocations", {"content": [{"type": "text", "text": "Sum the totals."}], "attachments": ["att_" + ID],
                                              "run_at": "2026-12-01T10:00:00Z", "ttl_seconds": 600, "work_timeout_seconds": 600}),
    ("POST", "/v1/agents/agt_1/invocations", {"content": [{"type": "json", "json": {"region": "west"}}]}),
    ("POST", "/v1/agents/agt_1/held-requests/arq_1/accept", {}),
    ("POST", "/v1/agents/agt_1/held-requests/arq_1/decline", {}),
    ("POST", "/v1/applications/app_1/invitations", {"policy_id": "pol_1", "team_id": "team_1", "email": "alice@example.test",
                                                    "expires_at": "2026-12-01T10:00:00Z"}),
    ("POST", "/v1/applications/app_1/accept", {"proof": "x" * 43}),
    ("PUT", "/v1/applications/app_1/activations/act_1", {"version": 2, "team_id": "team_2"}),
    ("PUT", "/v1/applications/app_1/activations/act_1", {"version": 3, "disabled": True}),
    # v0.1.26 (ADR 028): the owner's settings and the manager's agents.
    ("PUT", "/v1/agents/agt_1/name", {"name": "Pi de Melvin"}),
    ("PUT", "/v1/agents/agt_1/inbound", {"mode": "auto"}),
    ("POST", "/v1/applications/app_1/managed-teams/team_1/agents", {"template": "compagnon@3", "name": "Pi d'Inès",
                                                                     "assignee": {"principal_id": "prn_1"}}),
    ("POST", "/v1/applications/app_1/managed-teams/team_1/agents", {"template": "compagnon@3", "name": "Compta", "assignee": {"team": True}}),
    ("POST", "/v1/applications/app_1/managed-agents/agt_1/assign", {"principal_id": "prn_1"}),
    ("POST", "/v1/applications/app_1/managed-agents/agt_1/assign", {"team": True}),
    ("POST", "/v1/applications/app_1/managed-agents/agt_1/withdraw", {}),
    ("PUT", "/v1/applications/app_1/managed-agents/agt_1/name", {"name": "Pi de l'accueil"}),
    ("PUT", "/v1/applications/app_1/managed-agents/agt_1/inbound", {"mode": "manual"}),
    ("PUT", "/v1/applications/app_1/managed-agents/agt_1/visibility", {"visible": False}),
]

# What the server refuses, which the schemas must refuse too.
REFUSED = [
    ("POST", "/v1/agents/agt_1/invocations", {"content": [{"type": "text", "text": "x"}], "priority": 1}),
    ("POST", "/v1/agents/agt_1/invocations", {"attachments": ["att_" + ID]}),
    ("POST", "/v1/agents/agt_1/invocations", {"content": [{"type": "text", "text": "x"}], "attachments": ["file.txt"]}),
    ("POST", "/v1/agents/agt_1/held-requests/arq_1/accept", {"reason": "ok"}),
    ("PUT", "/v1/applications/app_1/activations/act_1", {"team_id": "team_2"}),
    ("PUT", "/v1/agents/agt_1/name", {"name": ""}),
    ("PUT", "/v1/agents/agt_1/name", {"name": "x" * 61}),
    ("PUT", "/v1/agents/agt_1/visibility", {"visible": "no"}),
    ("POST", "/v1/applications/app_1/managed-teams/team_1/agents", {"template": "compagnon@3", "name": "X",
                                                                     "assignee": {"principal_id": "prn_1", "team": True}}),
    ("POST", "/v1/applications/app_1/managed-teams/team_1/agents", {"template": "compagnon@3", "name": "X", "assignee": {"team": True},
                                                                     "resources": {"vcpus": 8, "memory_mib": 8192, "data_volume_mib": 32768}}),
    ("POST", "/v1/applications/app_1/managed-agents/agt_1/assign", {"team": False}),
    ("POST", "/v1/applications/app_1/template-approvals", {"template": "compagnon@3", "max_agents": 0}),
]


def operation(doc, method, path):
    """The operation whose path template has the most literal segments that
    match path, as openapi_test.go finds it."""
    segments = path.split("?")[0].split("/")
    best, literals = None, -1
    for template in doc["paths"]:
        parts = template.split("/")
        if len(parts) != len(segments):
            continue
        n = 0
        for p, s in zip(parts, segments):
            if p.startswith("{"):
                continue
            if p != s:
                n = -1
                break
            n += 1
        if n > literals:
            best, literals = template, n
    if best is None or method.lower() not in doc["paths"][best]:
        return None, None
    return best, method.lower()


def pointer(*parts):
    return "/".join(str(p).replace("~", "~0").replace("/", "~1") for p in parts)


class Checker:
    def __init__(self, doc):
        self.doc = doc
        self.registry = Registry().with_resource(BASE, Resource.from_contents(doc, default_specification=DRAFT202012))
        self.failures = []
        self.checked = 0

    def body_schema(self, template, method):
        body = self.doc["paths"][template][method].get("requestBody")
        if body is None:
            return None
        ref = ["paths", template, method, "requestBody"]
        if "$ref" in body:
            name = body["$ref"].split("/")[-1]
            body, ref = self.doc["components"]["requestBodies"][name], ["components", "requestBodies", name]
        if "application/json" not in body.get("content", {}):
            return None
        return {"$ref": BASE + "#/" + pointer(*ref, "content", "application/json", "schema")}

    def errors(self, method, path, body):
        template, verb = operation(self.doc, method, path)
        if template is None:
            return [f"no operation {method} {path}"]
        schema = self.body_schema(template, verb)
        if schema is None:
            return [f"{method} {template} takes no JSON body"]
        validator = Draft202012Validator(schema, registry=self.registry)
        return [f"{method} {template}: {e.message} at {list(e.absolute_path)}" for e in validator.iter_errors(body)]

    def accept(self, where, method, path, body):
        self.checked += 1
        for e in self.errors(method, path, body):
            self.failures.append(f"{where}: {e}")

    def refuse(self, where, method, path, body):
        self.checked += 1
        if not self.errors(method, path, body):
            self.failures.append(f"{where}: {method} {path} {body} satisfies its schema, which the server refuses")


def substitute(word):
    """Replaces the page's $NAME by what it stands for."""
    def value(m):
        name = m.group(1) or m.group(2)
        return VARIABLES.get(name, name.lower() + "_" + ID)
    return re.sub(r"\$\{([A-Z_]+)\}|\$([A-Z_][A-Z0-9_]*)", value, word)


def page_bodies(text):
    """(line, method, path, body) of every JSON body the page sends with curl."""
    out = []
    lines = text.split("\n")
    i = 0
    while i < len(lines):
        if lines[i] != "```sh":
            i += 1
            continue
        start, block = i + 1, []
        i += 1
        while lines[i] != "```":
            block.append(lines[i])
            i += 1
        command, first = "", start
        for n, line in enumerate(block):
            if not command:
                first = start + n + 1
            command += line[:-1] + " " if line.endswith("\\") else line
            if line.endswith("\\"):
                continue
            # NAME=$(curl ... | jq ...) sends the same request as curl ...
            command = re.sub(r"^\s*[A-Z_]+=\$\(", "", command)
            words = shlex.split(command, comments=True) if command.strip() else []
            command = ""
            if "curl" not in words:
                continue
            words = words[words.index("curl"):]
            method, url, body = None, None, None
            for j, w in enumerate(words):
                if w in ("-X", "--request"):
                    method = words[j + 1]
                elif w in ("-d", "--data", "--data-raw"):
                    body = words[j + 1]
                elif w.startswith("$API/") or w.startswith("${API}/"):
                    url = w.split("/", 1)[1]
            if body is None or url is None:
                continue
            out.append((first, method or "POST", "/" + substitute(url), yaml.safe_load(substitute(body))))
    return out


def main():
    doc = yaml.safe_load(CONTRACT.read_text())
    checker = Checker(doc)
    page = page_bodies(EXAMPLES.read_text())
    if len(page) < 20:
        sys.exit(f"{EXAMPLES}: only {len(page)} bodies found; the parser no longer reads the page")
    for line, method, path, body in page:
        checker.accept(f"docs/api/examples.md:{line}", method, path, body)
    for template, item in doc["paths"].items():
        for method, op in item.items():
            media = op.get("requestBody", {}).get("content", {}).get("application/json", {}) if isinstance(op, dict) else {}
            if "example" in media:
                checker.accept(f"openapi.yaml {method.upper()} {template} example", method.upper(), template, media["example"])
    for method, path, body in SDK_BODIES:
        checker.accept("SDK body", method, path, body)
    for method, path, body in REFUSED:
        checker.refuse("refused body", method, path, body)
    for failure in checker.failures:
        print(failure)
    print(f"{checker.checked} bodies checked, {len(checker.failures)} failures")
    sys.exit(1 if checker.failures else 0)


if __name__ == "__main__":
    main()
