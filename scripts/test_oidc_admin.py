"""Application clients, members and enrollments from the host helper.

`host oidc client|user` drive Keycloak's loopback administration (here a
fake one with state), with the bootstrap administrator or a named permanent
one whose password arrives inside the helper program. `host enrollment issue`
runs agentcapsule-admin (here a fake one) and answers the proof only.
"""
import base64
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch
import urllib.parse
import uuid

ROOT = Path(__file__).resolve().parents[1]
HELPERS = ROOT / "internal/hostops"
REALM = "/admin/realms/agentcapsule"
# RFC 7638 section 3.1: this key's SHA-256 thumbprint.
RFC_N = ("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMs"
         "tn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL"
         "5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")
RFC_THUMBPRINT = "SHA256:NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"
SMALL_N = base64.urlsafe_b64encode((1 << 1023 | 1).to_bytes(128, "big")).decode().rstrip("=")
PASSWORD = "member-secret-1"  # gitleaks:allow test fixture, not a credential
SCOPES = ("email", "profile", "org:read", "agent:read", "agent:invoke", "agent:content:read", "member:accept", "member:invite",
          "managed-team:read", "managed-member:read", "managed-member:manage", "owned-agent:configure", "managed-agent:manage")


def name_attribute(name):
    # Keycloak's default user profile: members edit their own names, and
    # must give them.
    return dict(name=name, displayName="${" + name + "}", validations={"length": {"max": 255}, "person-name-prohibited-characters": {}},
                required={"roles": ["user"]}, permissions={"view": ["admin", "user"], "edit": ["admin", "user"]}, multivalued=False)


def default_user_profile():
    return dict(attributes=[dict(name="username", permissions={"view": ["admin", "user"], "edit": ["admin", "user"]}),
                            dict(name="email", required={"roles": ["user"]}, permissions={"view": ["admin", "user"], "edit": ["admin", "user"]}),
                            name_attribute("firstName"), name_attribute("lastName")],
                groups=[dict(name="user-metadata", displayHeader="User metadata")])


class FakeKeycloak(http.server.BaseHTTPRequestHandler):
    """The admin endpoints the helper uses, with their state."""
    state = None

    def reply(self, status, body=None):
        raw = json.dumps(body).encode() if body is not None else b""
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def payload(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        self.state["bodies"].append((self.command, self.path, raw.decode()))
        return raw

    def log_message(self, *args):
        pass

    def route(self):
        s = self.state
        url = urllib.parse.urlsplit(self.path)
        query = urllib.parse.parse_qs(url.query)
        parts = url.path.split("/")
        s["calls"].append((self.command, url.path))
        if url.path == "/realms/master/protocol/openid-connect/token":
            form = urllib.parse.parse_qs(self.payload().decode())
            user, password = form.get("username", [""])[0], form.get("password", [""])[0]
            if form.get("client_id") != ["admin-cli"] or s["admins"].get(user) != password:
                return self.reply(401, {"error": "invalid_grant"})
            return self.reply(200, {"access_token": "token-" + user})
        if url.path == "/realms/agentcapsule/protocol/openid-connect/certs":
            return self.reply(200, {"keys": s["jwks"]})
        if self.headers.get("Authorization", "").removeprefix("Bearer token-") not in s["admins"]:
            return self.reply(401)
        body = json.loads(self.payload() or b"null") if self.command in ("POST", "PUT") else None
        if url.path == REALM:
            if self.command == "PUT":
                s["realm"].update(body)
                return self.reply(204)
            return self.reply(200, s["realm"])
        if not url.path.startswith(REALM + "/"):
            return self.reply(404)
        rest = parts[4:]
        if rest == ["client-scopes"] and self.command == "POST":
            if body["name"] in s["scopes"]:
                return self.reply(409)
            s["scopes"].append(body["name"])
            s["scope_bodies"].append(body)
            s["scope_mappers"][body["name"]] = [dict(m, id=str(uuid.uuid4())) for m in body.get("protocolMappers", [])]
            return self.reply(201)
        if rest == ["client-scopes"]:
            return self.reply(200, [dict(id="cs-" + n, name=n, protocolMappers=s["scope_mappers"].get(n, [])) for n in s["scopes"]])
        if rest[0] == "client-scopes" and rest[2:4] == ["protocol-mappers", "models"]:
            name = urllib.parse.unquote(rest[1]).removeprefix("cs-")
            if name not in s["scopes"]:
                return self.reply(404)
            mappers = s["scope_mappers"].setdefault(name, [])
            if self.command == "GET":
                return self.reply(200, mappers)
            if self.command == "POST":
                if any(m["name"] == body["name"] for m in mappers):
                    return self.reply(409)
                mappers.append(dict(body, id=str(uuid.uuid4())))
                return self.reply(201)
            if self.command == "PUT":
                found = [m for m in mappers if m["id"] == rest[4]]
                found[0].update(body)
                return self.reply(204)
        if rest == ["users", "profile"]:
            if self.command == "PUT":
                s["user_profile"] = body
            return self.reply(200, s["user_profile"])
        if rest == ["clients"] and self.command == "GET":
            name = query.get("clientId", [None])[0]
            return self.reply(200, [self.client_rep(c) for c in s["clients"].values() if name in (None, c["clientId"])])
        if rest == ["clients"] and self.command == "POST":
            if any(c["clientId"] == body["clientId"] for c in s["clients"].values()):
                return self.reply(409)
            ident = str(uuid.uuid4())
            client = {k: v for k, v in body.items() if k not in ("protocolMappers", "defaultClientScopes", "optionalClientScopes")}
            client["id"] = ident
            client["mappers"] = [dict(m, id=str(uuid.uuid4())) for m in body.get("protocolMappers", [])]
            client["default"] = list(body.get("defaultClientScopes", [])) + list(s["added_default_scopes"])
            client["optional"] = list(body.get("optionalClientScopes", []))
            s["clients"][ident] = client
            return self.reply(201)
        if rest[0] == "clients" and len(rest) >= 2:
            client = s["clients"].get(rest[1])
            if client is None:
                return self.reply(404)
            if len(rest) == 2 and self.command == "PUT":
                client.update({k: v for k, v in body.items() if k not in ("protocolMappers", "defaultClientScopes", "optionalClientScopes", "id")})
                return self.reply(204)
            if rest[2:4] == ["protocol-mappers", "models"]:
                if self.command == "GET":
                    return self.reply(200, client["mappers"])
                if self.command == "POST":
                    client["mappers"].append(dict(body, id=str(uuid.uuid4())))
                    return self.reply(201)
                if self.command == "DELETE":
                    client["mappers"] = [m for m in client["mappers"] if m["id"] != rest[4]]
                    return self.reply(204)
            if rest[2] in ("default-client-scopes", "optional-client-scopes"):
                kind = rest[2].split("-")[0]
                if self.command == "GET":
                    return self.reply(200, [dict(id="cs-" + n, name=n) for n in client[kind]])
                name = urllib.parse.unquote(rest[3]).removeprefix("cs-")
                if self.command == "PUT":
                    client[kind].append(name)
                else:
                    client[kind].remove(name)
                return self.reply(204)
        if rest == ["users"] and self.command == "GET":
            name = query["username"][0]
            return self.reply(200, [self.user_rep(u) for u in s["users"].values() if u["username"] == name])
        if rest == ["users"] and self.command == "POST":
            if any(u["username"] == body["username"] or u.get("email") == body.get("email") for u in s["users"].values()):
                return self.reply(409)
            ident = str(uuid.uuid4())
            s["users"][ident] = dict(body, id=ident)
            return self.reply(201)
        if rest[0] == "users" and len(rest) >= 2:
            user = s["users"].get(rest[1])
            if user is None:
                return self.reply(404)
            if len(rest) == 2 and self.command == "GET":
                return self.reply(200, self.user_rep(user))
            if len(rest) == 2 and self.command == "PUT":
                user.update({k: v for k, v in body.items() if k != "id"})
                return self.reply(204)
            if rest[2:] == ["reset-password"]:
                user["credentials"] = [body]
                return self.reply(204)
            if rest[2:] == ["logout"]:
                s["logouts"].append(rest[1])
                return self.reply(204)
        self.reply(404)

    @staticmethod
    def client_rep(client):
        rep = {k: v for k, v in client.items() if k not in ("mappers", "default", "optional")}
        return dict(rep, protocolMappers=client["mappers"], defaultClientScopes=client["default"],
                    optionalClientScopes=client["optional"])

    @staticmethod
    def user_rep(user):
        return {k: v for k, v in user.items() if k != "credentials"}

    do_GET = do_POST = do_PUT = do_DELETE = route


class HelperTest(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.api = {"__name__": "host_test"}
        for file in ("setup.py", "diagnose.py", "portable.py", "oidcadmin.py", "host.py"):
            exec(compile((HELPERS / file).read_bytes(), file, "exec"), self.api)
        self.etc = self.root / "etc"
        self.etc.mkdir()
        self.state = self.root / "state"
        self.state.mkdir(mode=0o700)
        self.api.update(STATE=self.state, ACTIVE=self.root / "active", ETC=self.etc, UNIT_DIR=self.root / "units")


class OIDCAdminTests(HelperTest):
    def setUp(self):
        super().setUp()
        self.kc = dict(admins={"operator": "bootstrap-secret", "ops-admin": "permanent-secret"},  # gitleaks:allow test fixture
                       clients={}, users={}, calls=[], bodies=[], logouts=[], added_default_scopes=[],
                       scopes=list(SCOPES), scope_bodies=[], user_profile=default_user_profile(),
                       scope_mappers={"profile": [dict(m, id=str(uuid.uuid4())) for m in self.api["PROFILE_MAPPERS"]]},
                       realm=dict(self.api["BRUTE_FORCE"], realm="agentcapsule", revokeRefreshToken=False, refreshTokenMaxReuse=0),
                       jwks=[dict(kty="RSA", use="sig", alg="RS256", kid="rfc", n=RFC_N, e="AQAB"),
                             dict(kty="RSA", use="enc", alg="RSA-OAEP", kid="enc", n=RFC_N, e="AQAB"),
                             dict(kty="RSA", use="sig", alg="RS256", kid="small", n=SMALL_N, e="AQAB"),
                             dict(kty="EC", use="sig", alg="ES256", kid="ec", crv="P-256", x="x", y="y")])
        handler = type("Handler", (FakeKeycloak,), dict(state=self.kc))
        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        self.api["OIDC_LOOPBACK"] = f"http://127.0.0.1:{server.server_port}"
        (self.etc / "oidc.env").write_text("KC_HOSTNAME=https://id.example.net:9444\nKC_BOOTSTRAP_ADMIN_USERNAME=operator\n"
                                           "KC_BOOTSTRAP_ADMIN_PASSWORD=bootstrap-secret\n")  # gitleaks:allow test fixture
        self.token = self.api["oidc_admin_token"](None, {})

    def run_helper(self, argv, private=None):
        self.api["HELPER_INPUT"] = json.dumps(private or {}).encode()
        self.addCleanup(self.api.pop, "HELPER_INPUT", None)
        with patch.dict(self.api, preflight=lambda: None):
            return self.api["main"](argv, "v0.1.18")

    def mutations(self):
        return [c for c in self.kc["calls"] if c[0] != "GET" and "/token" not in c[1]]

    def test_profile_is_the_bundled_monapp_client(self):
        realm = json.loads((ROOT / "deploy/oidc/realm.json").read_text())
        monapp = next(c for c in realm["clients"] if c["clientId"] == "monapp")
        for key, value in self.api["APP_CLIENT"].items():
            if key != "bearerOnly":
                self.assertEqual(monapp[key], value, key)
        self.assertEqual(monapp["attributes"], self.api["APP_ATTRIBUTES"])
        self.assertEqual(monapp["webOrigins"], ["+"])
        self.assertEqual({k: realm[k] for k in self.api["REALM_PROFILE"]}, self.api["REALM_PROFILE"])
        self.assertEqual(realm["accessTokenLifespan"], 300)
        self.assertEqual(tuple(monapp["defaultClientScopes"]), self.api["APP_DEFAULT_SCOPES"])
        self.assertEqual(tuple(monapp["optionalClientScopes"]), self.api["APP_OPTIONAL_SCOPES"])
        self.assertEqual(tuple(monapp["protocolMappers"]), self.api["APP_MAPPERS"])

    def test_client_is_created_once_then_unchanged(self):
        uris = ["https://app.example.net/cb", "https://app.example.net:8443/alt", "https://App.Example.net:443/x"]
        result = self.run_helper(["host", "oidc", "client", "create", "web", "--redirect-uri", uris[0],
                                  "--redirect-uri", uris[1], "--redirect-uri", uris[2]])
        self.assertEqual(result["status"], "created")
        self.assertEqual(result["web_origins"], ["+"])
        self.assertEqual(result["cors_origins"], ["https://app.example.net", "https://app.example.net:8443"])
        self.assertIs(result["refresh_token_rotation"], False)
        self.assertEqual(result["issuer"], "https://id.example.net:9444/realms/agentcapsule")
        self.assertEqual(result["signing_keys"], [{"kid": "rfc", "key_fingerprint": RFC_THUMBPRINT}])
        client = next(iter(self.kc["clients"].values()))
        self.assertEqual(client["redirectUris"], sorted(uris))
        self.assertTrue(client["publicClient"] and client["standardFlowEnabled"])
        self.assertFalse(client["directAccessGrantsEnabled"] or client["implicitFlowEnabled"] or client["fullScopeAllowed"])
        self.assertEqual(client["attributes"]["pkce.code.challenge.method"], "S256")
        self.assertEqual(client["attributes"]["post.logout.redirect.uris"], "+")
        self.assertEqual(client["webOrigins"], ["+"])
        self.assertEqual(client["default"], ["email", "profile"])
        self.assertEqual(len(client["optional"]), 11)
        self.assertEqual({m["protocolMapper"] for m in client["mappers"]}, {"oidc-audience-mapper", "oidc-sub-mapper"})
        self.kc["calls"].clear()
        again = self.run_helper(["host", "oidc", "client", "create", "web", "--redirect-uri", uris[2],
                                 "--redirect-uri", uris[1], "--redirect-uri", uris[0]])
        self.assertEqual(again["status"], "unchanged")
        self.assertEqual(self.mutations(), [])

    def test_other_settings_are_refused_until_update(self):
        self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        client = next(iter(self.kc["clients"].values()))
        client["directAccessGrantsEnabled"] = True
        self.kc["calls"].clear()
        with self.assertRaisesRegex(ValueError, r"other settings \(directAccessGrantsEnabled, redirect_uris\).*--update"):
            self.api["oidc_client_create"](self.token, "web", ["https://new.example.net/cb"])
        self.assertEqual(self.mutations(), [])
        result = self.api["oidc_client_create"](self.token, "web", ["https://new.example.net/cb"], update=True)
        self.assertEqual(result["status"], "updated")
        self.assertFalse(client["directAccessGrantsEnabled"])
        self.assertEqual(client["redirectUris"], ["https://new.example.net/cb"])
        self.assertEqual(self.api["oidc_client_create"](self.token, "web", ["https://new.example.net/cb"], update=True)["status"],
                         "unchanged")

    def test_update_restores_scopes_and_mappers(self):
        self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        client = next(iter(self.kc["clients"].values()))
        client["default"].append("roles")
        client["optional"].remove("member:invite")
        client["mappers"][0]["config"]["included.custom.audience"] = "other-api"
        with self.assertRaisesRegex(ValueError, "default_scopes, optional_scopes, protocol_mappers"):
            self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        self.assertEqual(self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"], update=True)["status"],
                         "updated")
        self.assertEqual(client["default"], ["email", "profile"])
        self.assertIn("member:invite", client["optional"])
        self.assertEqual(sorted(m["config"].get("included.custom.audience", "") for m in client["mappers"]), ["", "agentcapsule-api"])

    def test_explicit_origins_and_logout_uris_are_replaced_on_update(self):
        # A client from an earlier realm.json: Keycloak derived its origins.
        self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        client = next(iter(self.kc["clients"].values()))
        client["webOrigins"] = ["https://app.example.net"]
        del client["attributes"]["post.logout.redirect.uris"]
        with self.assertRaisesRegex(ValueError, r"\(webOrigins, post\.logout\.redirect\.uris\)"):
            self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"], update=True)
        self.assertEqual((client["webOrigins"], client["attributes"]["post.logout.redirect.uris"]), (["+"], "+"))

    def test_realm_update_turns_on_refresh_token_rotation_once(self):
        self.kc["realm"]["refreshTokenMaxReuse"] = 2
        result = self.run_helper(["host", "oidc", "realm", "update"])
        self.assertEqual((result["status"], result["changed"]), ("updated", ["revokeRefreshToken", "refreshTokenMaxReuse"]))
        self.assertIs(self.kc["realm"]["revokeRefreshToken"], True)
        self.assertEqual(self.kc["realm"]["refreshTokenMaxReuse"], 0)
        puts = [b for b in self.kc["bodies"] if b[0] == "PUT" and b[1] == REALM]
        self.assertEqual(json.loads(puts[-1][2]), {"revokeRefreshToken": True, "refreshTokenMaxReuse": 0})
        self.kc["calls"].clear()
        self.assertEqual(self.run_helper(["host", "oidc", "realm", "update"])["status"], "unchanged")
        self.assertEqual(self.mutations(), [])
        self.assertIs(self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])["refresh_token_rotation"], True)

    def test_realm_update_declares_the_application_scopes_once(self):
        # A realm imported from a release before the manager scopes (ADR 027).
        # A realm and a client from a release before the manager scopes (ADR 027).
        older = ("managed-team:read", "managed-member:read", "managed-member:manage")
        self.kc["realm"]["revokeRefreshToken"] = True
        self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        client = next(iter(self.kc["clients"].values()))
        client["optional"] = [n for n in client["optional"] if n not in older]
        self.kc["scopes"] = [n for n in SCOPES if n not in older]
        with self.assertRaisesRegex(ValueError, "the realm lacks the client scope managed-team:read"):
            self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"], update=True)
        result = self.run_helper(["host", "oidc", "realm", "update"])
        self.assertEqual((result["status"], result["changed"], result["client_scopes_added"]), ("updated", [], list(older)))
        self.assertEqual(self.kc["scope_bodies"], [dict(name=n, protocol="openid-connect", attributes={"include.in.token.scope": "true"})
                                                   for n in older])
        # The realm update offers them to the application client too.
        self.assertEqual(result["clients_updated"], ["web"])
        self.assertEqual(sorted(client["optional"]), sorted(self.api["APP_OPTIONAL_SCOPES"]))
        self.kc["calls"].clear()
        again = self.run_helper(["host", "oidc", "realm", "update"])
        self.assertEqual((again["status"], again["client_scopes_added"], again["clients_updated"]), ("unchanged", [], []))
        self.assertEqual(self.mutations(), [])
        self.assertEqual(self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"], update=True)["status"], "unchanged")

    def test_realm_update_offers_a_new_scope_to_profile_clients_only(self):
        # ADR 028: owned-agent:configure, added after the clients were made.
        self.kc["realm"]["revokeRefreshToken"] = True
        for name in ("web", "other"):
            self.api["oidc_client_create"](self.token, name, ["https://" + name + ".example.net/cb"])
        clients = {c["clientId"]: c for c in self.kc["clients"].values()}
        for client in clients.values():
            client["optional"].remove("owned-agent:configure")
        # A client outside the profile is left to `client create --update`.
        clients["other"]["directAccessGrantsEnabled"] = True
        self.kc["scopes"].remove("owned-agent:configure")
        result = self.run_helper(["host", "oidc", "realm", "update"])
        self.assertEqual((result["client_scopes_added"], result["clients_updated"]), (["owned-agent:configure"], ["web"]))
        self.assertIn("owned-agent:configure", clients["web"]["optional"])
        self.assertNotIn("owned-agent:configure", clients["other"]["optional"])
        self.assertTrue(clients["other"]["directAccessGrantsEnabled"])
        self.assertEqual(self.api["oidc_client_create"](self.token, "other", ["https://other.example.net/cb"], update=True)["status"],
                         "updated")
        self.assertIn("owned-agent:configure", clients["other"]["optional"])

    def test_realm_declares_every_application_scope(self):
        realm = json.loads((ROOT / "deploy/oidc/realm.json").read_text())
        declared = {s["name"]: s for s in realm["clientScopes"]}
        for name in self.api["APP_OPTIONAL_SCOPES"]:
            self.assertEqual({k: declared[name][k] for k in ("protocol", "attributes")}, self.api["APP_SCOPE"], name)

    def test_scopes_keycloak_adds_to_a_new_client_are_removed(self):
        self.kc["added_default_scopes"] = ["roles"]
        self.assertEqual(self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])["status"], "created")
        self.assertEqual(next(iter(self.kc["clients"].values()))["default"], ["email", "profile"])

    def test_realm_declares_the_members_names(self):
        # ADR 028 §3.2: the bundled realm imports at its first start with a
        # profile scope whose mappers write the names in the access token,
        # a default scope of the application client.
        realm = json.loads((ROOT / "deploy/oidc/realm.json").read_text())
        profile = next(s for s in realm["clientScopes"] if s["name"] == "profile")
        self.assertEqual(profile, self.api["PROFILE_SCOPE"])
        self.assertEqual({m["config"].get("claim.name", "name") for m in profile["protocolMappers"]}, {"name", "given_name", "family_name"})
        self.assertTrue(all(m["config"]["access.token.claim"] == "true" for m in profile["protocolMappers"]))

    def test_realm_leaves_the_names_to_administrators(self):
        # The user profile the realm imports: a member reads their names and
        # cannot change them, nor is asked for them.
        realm = json.loads((ROOT / "deploy/oidc/realm.json").read_text())
        provider = realm["components"]["org.keycloak.userprofile.UserProfileProvider"]
        self.assertEqual([p["providerId"] for p in provider], ["declarative-user-profile"])
        config = json.loads(provider[0]["config"]["kc.user.profile.config"][0])
        attributes = {a["name"]: a for a in config["attributes"]}
        self.assertEqual(sorted(attributes), ["email", "firstName", "lastName", "username"])
        for name in self.api["NAME_ATTRIBUTES"]:
            self.assertEqual(attributes[name]["permissions"], {"view": ["admin", "user"], "edit": ["admin"]})
            self.assertNotIn("required", attributes[name])
        self.kc["user_profile"] = config
        self.kc["realm"]["revokeRefreshToken"] = True
        self.assertIs(self.api["apply_name_permissions"](self.token), False)

    def test_realm_update_gives_the_members_names(self):
        # A realm and a client from a release before ADR 028: no profile
        # scope, and members edit their own names.
        self.kc["realm"]["revokeRefreshToken"] = True
        self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        client = next(iter(self.kc["clients"].values()))
        client["default"].remove("profile")
        client["optional"].remove("managed-agent:manage")
        self.kc["scopes"] = [n for n in SCOPES if n not in ("profile", "managed-agent:manage")]
        del self.kc["scope_mappers"]["profile"]
        result = self.run_helper(["host", "oidc", "realm", "update"])
        self.assertEqual((result["status"], result["client_scopes_added"], result["clients_updated"]),
                         ("updated", ["profile", "managed-agent:manage"], ["web"]))
        self.assertEqual(self.kc["scope_bodies"][0], self.api["PROFILE_SCOPE"])
        self.assertEqual((client["default"], client["optional"][-1]), (["email", "profile"], "managed-agent:manage"))
        for attribute in self.kc["user_profile"]["attributes"]:
            if attribute["name"] in ("firstName", "lastName"):
                self.assertEqual(attribute["permissions"], {"view": ["admin", "user"], "edit": ["admin"]})
                self.assertNotIn("required", attribute)
            else:
                self.assertIn("user", attribute["permissions"]["edit"])
        self.kc["calls"].clear()
        again = self.run_helper(["host", "oidc", "realm", "update"])
        self.assertEqual((again["status"], again["client_scopes_added"], again["profile_mappers_updated"]), ("unchanged", [], False))
        self.assertEqual(self.mutations(), [])

    def test_realm_update_corrects_the_profile_mappers(self):
        # A profile scope that keeps the names out of the access token.
        self.kc["realm"]["revokeRefreshToken"] = True
        mappers = self.kc["scope_mappers"]["profile"]
        given = next(m for m in mappers if m["name"] == "given name")
        given["config"] = dict(given["config"], **{"access.token.claim": "false"})
        mappers.remove(next(m for m in mappers if m["name"] == "family name"))
        result = self.run_helper(["host", "oidc", "realm", "update"])
        self.assertIs(result["profile_mappers_updated"], True)
        self.assertEqual(given["config"]["access.token.claim"], "true")
        self.assertEqual(sorted(m["name"] for m in mappers), ["family name", "full name", "given name"])

    def test_names_and_redirect_uris_are_checked_before_any_change(self):
        for name in ("admin-cli", "account", "agentcapsule-api", "../x", ""):
            with self.subTest(name=name), self.assertRaises(ValueError):
                self.api["oidc_client_create"](self.token, name, ["https://app.example.net/cb"])
        for uri in ("http://app.example.net/cb", "https://app.example.net/*", "https://app.example.net/cb?x=1",
                    "https://app.example.net/cb#f", "https://user@app.example.net/cb", "https:///cb", "https://app.example.net:99999/"):
            with self.subTest(uri=uri), self.assertRaisesRegex(ValueError, "redirect URI"):
                self.api["oidc_client_create"](self.token, "web", [uri])
        with self.assertRaisesRegex(ValueError, "1 to 16"):
            self.api["oidc_client_create"](self.token, "web", [f"https://a{i}.example.net/" for i in range(17)])
        self.assertEqual(self.mutations(), [])

    def test_list_marks_application_clients(self):
        self.api["oidc_client_create"](self.token, "web", ["https://app.example.net/cb"])
        self.kc["clients"]["builtin"] = dict(id="builtin", clientId="admin-cli", publicClient=True, enabled=True,
                                             mappers=[], default=[], optional=[])
        clients = self.run_helper(["host", "oidc", "client", "list"])["clients"]
        self.assertEqual([(c["client_id"], c["application_profile"]) for c in clients], [("admin-cli", False), ("web", True)])

    def test_member_is_created_with_a_verified_email_then_unchanged(self):
        result = self.run_helper(["host", "oidc", "user", "create", "Alice", "--email", "Alice@Example.net",
                                  "--first-name", "Alice", "--last-name", "Martin"], {"password": PASSWORD})
        self.assertEqual((result["username"], result["email"], result["status"]), ("alice", "alice@example.net", "created"))
        self.assertNotIn(PASSWORD, json.dumps(result))
        user = next(iter(self.kc["users"].values()))
        self.assertTrue(user["emailVerified"] and user["enabled"])
        self.assertEqual(user["credentials"], [dict(type="password", value=PASSWORD, temporary=False)])
        self.assertNotIn("requiredActions", user)
        self.kc["calls"].clear()
        again = self.api["oidc_user_create"](self.token, "alice", "alice@example.net", "another", first_name="Alice")
        self.assertEqual(again["status"], "unchanged")
        self.assertEqual(self.mutations(), [])
        self.assertEqual(user["credentials"][0]["value"], PASSWORD, "an unchanged member keeps its password")

    def test_temporary_password_requires_a_new_one(self):
        self.api["oidc_user_create"](self.token, "bob", "bob@example.net", PASSWORD, temporary=True)
        user = next(iter(self.kc["users"].values()))
        self.assertEqual(user["requiredActions"], ["UPDATE_PASSWORD"])
        self.assertTrue(user["credentials"][0]["temporary"])

    def test_member_with_other_settings_is_refused_until_update(self):
        self.api["oidc_user_create"](self.token, "bob", "bob@example.net", PASSWORD)
        user = next(iter(self.kc["users"].values()))
        user["emailVerified"] = False
        with self.assertRaisesRegex(ValueError, r"other settings \(email, email_verified\).*--update"):
            self.api["oidc_user_create"](self.token, "bob", "robert@example.net", PASSWORD)
        result = self.api["oidc_user_create"](self.token, "bob", "robert@example.net", "new-secret", temporary=True, update=True)
        self.assertEqual(result["status"], "updated")
        self.assertEqual((user["email"], user["emailVerified"]), ("robert@example.net", True))
        self.assertEqual(user["credentials"], [dict(type="password", value="new-secret", temporary=True)])
        self.assertIn("UPDATE_PASSWORD", user["requiredActions"])

    def test_member_inputs_are_checked(self):
        for name, email in (("bad name", "a@example.net"), ("alice", "no-at"), ("alice", "a@b"), ("-x", "a@example.net")):
            with self.subTest(name=name, email=email), self.assertRaises(ValueError):
                self.api["oidc_user_create"](self.token, name, email, PASSWORD)
        with self.assertRaisesRegex(ValueError, "--password-file"):
            self.run_helper(["host", "oidc", "user", "create", "alice", "--email", "a@example.net"])
        self.assertEqual(self.mutations(), [])

    def test_disable_ends_sessions_once(self):
        self.api["oidc_user_create"](self.token, "bob", "bob@example.net", PASSWORD)
        result = self.run_helper(["host", "oidc", "user", "disable", "bob"])
        self.assertEqual(result["status"], "disabled")
        user = next(iter(self.kc["users"].values()))
        self.assertIs(user["enabled"], False)
        self.assertEqual(self.kc["logouts"], [user["id"]])
        self.assertEqual(self.api["oidc_user_disable"](self.token, "bob")["status"], "unchanged")
        with self.assertRaisesRegex(ValueError, "no user"):
            self.api["oidc_user_disable"](self.token, "carol")

    def test_retired_bootstrap_requires_a_named_administrator(self):
        (self.etc / "oidc.env").write_text("KC_HOSTNAME=https://id.example.net:9444\n")
        with self.assertRaisesRegex(ValueError, "--admin NAME --admin-password-file"):
            self.run_helper(["host", "oidc", "client", "list"])
        with self.assertRaisesRegex(ValueError, "go together"):
            self.run_helper(["host", "oidc", "client", "list", "--admin", "ops-admin"])
        with self.assertRaisesRegex(ValueError, "refused the permanent administrator"):
            self.run_helper(["host", "oidc", "client", "list", "--admin", "ops-admin"], {"admin_password": "wrong"})
        self.kc["calls"].clear()
        self.run_helper(["host", "oidc", "user", "create", "alice", "--email", "a@example.net", "--admin", "ops-admin"],
                        {"admin_password": "permanent-secret", "password": PASSWORD})  # gitleaks:allow test fixture
        self.assertEqual(self.kc["calls"][0], ("POST", "/realms/master/protocol/openid-connect/token"))
        logins = [b for b in self.kc["bodies"] if b[1].endswith("/token")]
        self.assertIn("username=ops-admin", logins[-1][2])

    def test_named_administrator_is_used_even_with_the_bootstrap_present(self):
        self.run_helper(["host", "oidc", "client", "list", "--admin", "ops-admin"], {"admin_password": "permanent-secret"})  # gitleaks:allow test fixture
        logins = [b for b in self.kc["bodies"] if b[1].endswith("/token")]
        self.assertIn("username=ops-admin", logins[-1][2])

    def test_refused_bootstrap_credentials_name_the_alternative(self):
        self.kc["admins"]["operator"] = "rotated"
        with self.assertRaisesRegex(ValueError, "refused the bootstrap administrator"):
            self.run_helper(["host", "oidc", "client", "list"])

    def test_signing_key_thumbprints_follow_rfc_7638(self):
        self.assertEqual(self.api["oidc_signing_keys"](), [{"kid": "rfc", "key_fingerprint": RFC_THUMBPRINT}])


class PrivateInputTests(HelperTest):
    def test_helper_input_must_be_a_string_map(self):
        self.api["HELPER_INPUT"] = b'{"password": 3}'
        with self.assertRaisesRegex(ValueError, "private helper input"):
            self.api["helper_input"]()
        self.api["HELPER_INPUT"] = b'{"password": "p"}'
        self.assertEqual(self.api["helper_input"](), {"password": "p"})
        del self.api["HELPER_INPUT"]
        self.assertEqual(self.api["helper_input"](), {})

    def test_private_input_follows_the_helper_into_the_portable_userspace(self):
        # A fake leader: /proc/self/fd/N/root/run/systemd/private is a socket.
        leader = self.root / "leader"
        (leader / "root/run/systemd").mkdir(parents=True)
        (leader / "ns").mkdir()
        for ns in ("mnt", "pid", "net", "uts", "ipc", "cgroup"):
            (leader / "ns" / ns).write_bytes(b"")
        with contextlib.closing(socket.socket(socket.AF_UNIX)) as manager:
            manager.bind(str(leader / "root/run/systemd/private"))
            self.api.update(HELPER_INPUT=b'{"password": "p"}', HELPER_SOURCE=b"HELPER_RAN = True")
            with patch.dict(self.api, container_leader=lambda: os.open(leader, os.O_RDONLY | os.O_DIRECTORY)), \
                    patch("subprocess.run") as child:
                child.return_value.returncode = 0
                with self.assertRaises(SystemExit):
                    self.api["enter_userspace"](["host", "oidc", "client", "list"], "v0.1.18")
        argv, source = child.call_args.args[0], child.call_args.kwargs["input"]
        self.assertNotIn("password", " ".join(argv))
        scope = {}
        exec(compile(source, "program", "exec"), scope)
        self.assertEqual(json.loads(scope["HELPER_INPUT"]), {"password": "p"})
        self.assertTrue(scope["HELPER_RAN"])


class EnrollmentTests(HelperTest):
    def setUp(self):
        super().setUp()
        active = self.root / "active"
        active.mkdir()
        self.record = self.root / "admin-call.json"
        self.admin = active / "agentcapsule-admin"
        self.fake_admin('print("enrollment_ready")')

    def fake_admin(self, ending):
        self.admin.write_text(f"""#!/usr/bin/env python3
import json, os, sys
args = sys.argv[1:]
path = args[args.index("-token-file") + 1]
with open(path, "x") as f:
    f.write("acpe_" + "A" * 43)
json.dump(dict(args=args, dsn=os.environ.get("AGENTCAPSULE_DATABASE_URL")), open({str(self.record)!r}, "w"))
{ending}
""")
        self.admin.chmod(0o700)

    def issue(self):
        with patch.dict(self.api, preflight=lambda: None):
            return self.api["main"](["host", "enrollment", "issue"], "v0.1.18")

    def test_proof_is_returned_and_left_nowhere_on_the_host(self):
        self.api["save"](self.state / "profile.json", {"platform_account": "operator-alice"})
        result = self.issue()
        self.assertEqual(result, {"schema": "agentcapsule.host/v1", "platform_account": "operator-alice",
                                  "enrollment_proof": "acpe_" + "A" * 43, "lifetime_minutes": 15})
        call = json.loads(self.record.read_text())
        self.assertEqual(call["args"][:3], ["issue-enrollment", "-platform-account", "operator-alice"])
        self.assertEqual(call["dsn"], "host=/run/postgresql port=55432 dbname=agentcapsule user=agentcapsule")
        self.assertTrue(Path(call["args"][4]).is_relative_to(self.state))
        self.assertEqual(sorted(p.name for p in self.state.iterdir()), ["profile.json"])

    def test_default_platform_account(self):
        self.api["save"](self.state / "profile.json", {})
        self.assertEqual(self.issue()["platform_account"], "sysadmin")

    def test_requires_an_installed_profile(self):
        with self.assertRaisesRegex(ValueError, "no installed profile"):
            self.issue()
        self.assertFalse(self.record.exists())

    def test_unexpected_admin_answer_fails(self):
        self.api["save"](self.state / "profile.json", {})
        self.fake_admin('print("something else")')
        with self.assertRaisesRegex(ValueError, "did not issue"):
            self.issue()
        self.assertEqual(sorted(p.name for p in self.state.iterdir()), ["profile.json"])


if __name__ == "__main__":
    unittest.main()
