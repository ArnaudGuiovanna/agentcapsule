"""Link applications to the bundled identity provider without its console.

`host oidc client` and `host oidc user` manage the realm's application
clients and members through Keycloak's loopback administration (setup.py
keycloak()). The administrator is the bootstrap one from oidc.env while it
exists, then a named permanent administrator: the workstation sends its
password, and a member's, inside this program (HELPER_INPUT), never as an
argument. `host enrollment issue` hands a fresh platform enrollment back to
the workstation only.
"""

OIDC_REALM = "agentcapsule"
# What the bundled `monapp` client sets (deploy/oidc/realm.json), for every
# application client: a public browser client, code flow with S256 PKCE only,
# the application scopes on request, the API audience and the subject.
# "+" stands for the redirect URIs: their origins may call the token
# endpoint from a browser (CORS), and they are the post-logout redirects.
APP_CLIENT = dict(protocol="openid-connect", enabled=True, publicClient=True, bearerOnly=False,
                  standardFlowEnabled=True, implicitFlowEnabled=False, directAccessGrantsEnabled=False,
                  serviceAccountsEnabled=False, fullScopeAllowed=False, webOrigins=["+"])
APP_ATTRIBUTES = {"pkce.code.challenge.method": "S256", "post.logout.redirect.uris": "+"}
# The realm's sign-in and refresh settings: brute-force detection, and a
# refresh token used once (rotation, RFC 9700 4.14.2) for public clients.
REALM_PROFILE = dict(BRUTE_FORCE, revokeRefreshToken=True, refreshTokenMaxReuse=0)
# Grants Keycloak can turn on per client; the bundled client leaves them off.
APP_GRANTS_OFF = ("oauth2.device.authorization.grant.enabled", "oidc.ciba.grant.enabled",
                  "standard.token.exchange.enabled")
APP_DEFAULT_SCOPES = ("email", "profile")
APP_OPTIONAL_SCOPES = ("org:read", "agent:read", "agent:invoke", "agent:content:read", "member:accept", "member:invite",
                       "managed-team:read", "managed-member:read", "managed-member:manage", "owned-agent:configure",
                       "managed-agent:manage")
# How the realm declares each application scope (realm.json): granted on
# request, and named in the access token's scope claim.
APP_SCOPE = dict(protocol="openid-connect", attributes={"include.in.token.scope": "true"})
# The member's names in the access token (ADR 028 §3.2): the profile scope,
# a default scope of every application client, writes OpenID Connect's
# name, given_name and family_name, which the API reads at sign-in.
PROFILE_CLAIMS = {"access.token.claim": "true", "id.token.claim": "true", "userinfo.token.claim": "true",
                  "introspection.token.claim": "true"}
PROFILE_MAPPERS = (
    dict(name="full name", protocol="openid-connect", protocolMapper="oidc-full-name-mapper", config=dict(PROFILE_CLAIMS)),
    dict(name="given name", protocol="openid-connect", protocolMapper="oidc-usermodel-attribute-mapper",
         config=dict(PROFILE_CLAIMS, **{"user.attribute": "firstName", "claim.name": "given_name", "jsonType.label": "String"})),
    dict(name="family name", protocol="openid-connect", protocolMapper="oidc-usermodel-attribute-mapper",
         config=dict(PROFILE_CLAIMS, **{"user.attribute": "lastName", "claim.name": "family_name", "jsonType.label": "String"})),
)
PROFILE_SCOPE = dict(APP_SCOPE, name="profile", protocolMappers=[dict(m) for m in PROFILE_MAPPERS])
# A member's names, which administrators alone edit: a member cannot take
# another person's name in the account console (ADR 028 §3.2).
NAME_ATTRIBUTES = ("firstName", "lastName")
APP_MAPPERS = (
    dict(name="PaaS API audience", protocol="openid-connect", protocolMapper="oidc-audience-mapper",
         config={"included.custom.audience": "agentcapsule-api", "access.token.claim": "true", "id.token.claim": "false"}),
    dict(name="Subject", protocol="openid-connect", protocolMapper="oidc-sub-mapper",
         config={"access.token.claim": "true", "id.token.claim": "true", "introspection.token.claim": "true"}),
)
# Keycloak's own clients and the API audience are never application clients.
RESERVED_CLIENTS = ("account", "account-console", "admin-cli", "broker", "realm-management",
                    "security-admin-console", "agentcapsule-api")
CLIENT_NAME = r"[A-Za-z0-9][A-Za-z0-9._-]{0,99}"
USER_NAME = r"[a-z0-9][a-z0-9._@+-]{0,99}"
EMAIL = r"[^@\s]{1,64}@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+"


def add_oidc_admin(oidc):
    clients = oidc.add_parser("client").add_subparsers(dest="action", required=True)
    create = clients.add_parser("create", help="create an application client with the bundled profile")
    create.add_argument("name")
    create.add_argument("--redirect-uri", action="append", required=True, dest="redirect_uris")
    create.add_argument("--update", action="store_true", help="apply the profile and redirect URIs to an existing client")
    clients.add_parser("list", help="list the realm's clients")
    users = oidc.add_parser("user").add_subparsers(dest="action", required=True)
    create = users.add_parser("create", help="create a member with a verified email")
    create.add_argument("username")
    create.add_argument("--email", required=True)
    create.add_argument("--first-name", help="the member's names, which only administrators edit; without them the "
                                             "member keeps the default name")
    create.add_argument("--last-name")
    create.add_argument("--temporary-password", action="store_true", help="require a new password at first sign-in")
    create.add_argument("--update", action="store_true", help="apply the email and password to an existing user")
    users.add_parser("disable", help="disable a member and end its sessions").add_argument("username")
    realm = oidc.add_parser("realm").add_subparsers(dest="action", required=True)
    realm.add_parser("update", help="apply the bundled realm's sign-in and refresh-token settings, declare its "
                                    "application scopes and members' names, offer them to the application clients, "
                                    "and leave the names to administrators")
    for parser in (*clients.choices.values(), *users.choices.values(), *realm.choices.values()):
        parser.add_argument("--admin", help="permanent administrator of the master realm")


def helper_input():
    # Private values the workstation placed in this program, never in argv.
    raw = globals().get("HELPER_INPUT")
    if not raw:
        return {}
    value = json.loads(raw)
    if not isinstance(value, dict) or not all(isinstance(k, str) and isinstance(v, str) for k, v in value.items()):
        raise ValueError("invalid private helper input")
    return value


def oidc_admin_token(admin, private):
    if bool(admin) != ("admin_password" in private):
        raise ValueError("--admin and --admin-password-file go together")
    if admin:
        if not re.fullmatch(r"[^\s\x00-\x1f]{1,255}", admin):
            raise ValueError("invalid administrator name")
        user, password, who = admin, private["admin_password"], "permanent"
    else:
        values = read_oidc_env() if (ETC / "oidc.env").is_file() else {}
        user, password, who = values.get(BOOTSTRAP_KEYS[0]), values.get(BOOTSTRAP_KEYS[1]), "bootstrap"
        if not user or not password:
            raise ValueError("the bootstrap administrator is retired: name a permanent administrator with "
                             "--admin NAME --admin-password-file FILE|-")
    status, grant = keycloak("POST", "/realms/master/protocol/openid-connect/token",
                             form=dict(grant_type="password", client_id="admin-cli", username=user, password=password))
    if status in (400, 401):
        raise ValueError(f"the identity provider refused the {who} administrator's credentials")
    if status != 200 or not isinstance(grant, dict) or not grant.get("access_token"):
        raise ValueError("the identity provider's administration did not answer on loopback")
    return grant["access_token"]


def realm_call(token, method, path, body=None, expect=(200, 204), what="request"):
    status, data = keycloak(method, "/admin/realms/" + OIDC_REALM + path, token, body=body)
    if status not in expect:
        raise ValueError(f"the identity provider refused the {what} (HTTP {status})")
    return status, data


def quoted(value):
    return urllib.parse.quote(value, safe="")


def web_origin(uri):
    parts = urllib.parse.urlsplit(uri)
    port = parts.port
    return "https://" + parts.hostname.lower() + ("" if port in (None, 443) else ":" + str(port))


def check_redirect_uris(uris):
    # The registration's rule (internal/controlplane httpsEndpoint): exact
    # HTTPS URIs without credentials, query, fragment or wildcard.
    if not 1 <= len(uris) <= 16:
        raise ValueError("give 1 to 16 --redirect-uri values")
    for uri in uris:
        try:
            parts = urllib.parse.urlsplit(uri)
            parts.port
        except ValueError:
            raise ValueError("invalid redirect URI") from None
        if (len(uri) > 2048 or parts.scheme != "https" or not parts.hostname or "@" in parts.netloc or parts.query
                or parts.fragment or "#" in uri or "*" in uri or any(c.isspace() or ord(c) < 32 for c in uri)):
            raise ValueError("a redirect URI must be an exact HTTPS URI without credentials, query, fragment or wildcard")
    return sorted(set(uris))


def oidc_signing_keys():
    # The realm's public keys as the issuer publishes them, with the RFC 7638
    # thumbprint `app register --key-fingerprint` confirms.
    status, jwks = keycloak("GET", "/realms/" + OIDC_REALM + "/protocol/openid-connect/certs")
    if status != 200 or not isinstance(jwks, dict) or not isinstance(jwks.get("keys"), list):
        raise ValueError("the identity provider did not publish its keys on loopback")
    keys = []
    for key in jwks["keys"]:
        if not isinstance(key, dict) or key.get("kty") != "RSA" or key.get("use") != "sig" or key.get("alg") not in (None, "RS256"):
            continue
        n, e = key.get("n"), key.get("e")
        try:
            bits = int.from_bytes(base64.urlsafe_b64decode(n + "=" * (-len(n) % 4)), "big").bit_length()
        except (TypeError, ValueError):
            continue
        if not 2048 <= bits <= 8192 or not isinstance(e, str) or not key.get("kid"):
            continue
        canonical = json.dumps({"e": e, "kty": "RSA", "n": n}, separators=(",", ":"), sort_keys=True).encode()
        thumbprint = base64.urlsafe_b64encode(hashlib.sha256(canonical).digest()).decode().rstrip("=")
        keys.append({"kid": key["kid"], "key_fingerprint": "SHA256:" + thumbprint})
    return keys


def oidc_issuer():
    hostname = read_oidc_env().get("KC_HOSTNAME") if (ETC / "oidc.env").is_file() else None
    return hostname.rstrip("/") + "/realms/" + OIDC_REALM if hostname else None


def find_client(token, name):
    _, found = realm_call(token, "GET", "/clients?search=false&clientId=" + quoted(name), expect=(200,), what="client search")
    matches = [c for c in found or [] if c.get("clientId") == name]
    return matches[0] if matches else None


def client_scope_names(token, client, kind):
    _, scopes = realm_call(token, "GET", f"/clients/{quoted(client['id'])}/{kind}-client-scopes", expect=(200,),
                           what="client scope listing")
    return {s.get("name"): s.get("id") for s in scopes or []}


def client_mappers(token, client):
    _, mappers = realm_call(token, "GET", f"/clients/{quoted(client['id'])}/protocol-mappers/models", expect=(200,),
                            what="mapper listing")
    return mappers or []


def mapper_matches(mapper, wanted):
    config = mapper.get("config") or {}
    return (mapper.get("name") == wanted["name"] and mapper.get("protocolMapper") == wanted["protocolMapper"]
            and mapper.get("protocol") == wanted["protocol"] and all(config.get(k) == v for k, v in wanted["config"].items()))


def client_differences(token, client, uris):
    """The settings of an existing client that differ from the profile."""
    diff = [k for k, v in APP_CLIENT.items() if client.get(k) != v]
    attributes = client.get("attributes") or {}
    diff += [k for k, v in APP_ATTRIBUTES.items() if attributes.get(k) != v]
    diff += [k for k in APP_GRANTS_OFF if attributes.get(k) == "true"]
    if uris is not None and set(client.get("redirectUris") or []) != set(uris):
        diff.append("redirect_uris")
    if set(client_scope_names(token, client, "default")) != set(APP_DEFAULT_SCOPES):
        diff.append("default_scopes")
    if set(client_scope_names(token, client, "optional")) != set(APP_OPTIONAL_SCOPES):
        diff.append("optional_scopes")
    mappers = client_mappers(token, client)
    if len(mappers) != len(APP_MAPPERS) or not all(any(mapper_matches(m, w) for m in mappers) for w in APP_MAPPERS):
        diff.append("protocol_mappers")
    return diff


def apply_client_profile(token, client, uris):
    ident = quoted(client["id"])
    rep = {k: v for k, v in client.items() if k not in ("protocolMappers", "defaultClientScopes", "optionalClientScopes")}
    attributes = dict(rep.get("attributes") or {}, **APP_ATTRIBUTES)
    attributes.update({k: "false" for k in APP_GRANTS_OFF})
    rep.update(APP_CLIENT, redirectUris=uris, attributes=attributes)
    realm_call(token, "PUT", "/clients/" + ident, body=rep, what="client update")
    for mapper in client_mappers(token, client):
        if not any(mapper_matches(mapper, w) for w in APP_MAPPERS):
            realm_call(token, "DELETE", f"/clients/{ident}/protocol-mappers/models/{quoted(mapper['id'])}", what="mapper removal")
    mappers = client_mappers(token, client)
    for wanted in APP_MAPPERS:
        if not any(mapper_matches(m, wanted) for m in mappers):
            realm_call(token, "POST", f"/clients/{ident}/protocol-mappers/models", body=wanted, expect=(201,), what="mapper creation")
    _, realm_scopes = realm_call(token, "GET", "/client-scopes", expect=(200,), what="client scope listing")
    scope_ids = {s.get("name"): s.get("id") for s in realm_scopes or []}
    # A scope is either default or optional: remove before adding.
    current = {kind: client_scope_names(token, client, kind) for kind in ("default", "optional")}
    for kind, wanted in (("default", APP_DEFAULT_SCOPES), ("optional", APP_OPTIONAL_SCOPES)):
        for name, scope in current[kind].items():
            if name not in wanted:
                realm_call(token, "DELETE", f"/clients/{ident}/{kind}-client-scopes/{quoted(scope)}", what="scope removal")
    for kind, wanted in (("default", APP_DEFAULT_SCOPES), ("optional", APP_OPTIONAL_SCOPES)):
        for name in wanted:
            if name in current[kind]:
                continue
            if name not in scope_ids:
                raise ValueError("the realm lacks the client scope " + name)
            realm_call(token, "PUT", f"/clients/{ident}/{kind}-client-scopes/{quoted(scope_ids[name])}", what="scope assignment")


def oidc_client_create(token, name, redirect_uris, update=False):
    if not re.fullmatch(CLIENT_NAME, name) or name in RESERVED_CLIENTS:
        raise ValueError("choose an application client name other than Keycloak's own clients and agentcapsule-api")
    uris = check_redirect_uris(redirect_uris)
    client, status = find_client(token, name), None
    if client is None:
        attributes = dict(APP_ATTRIBUTES, **{k: "false" for k in APP_GRANTS_OFF})
        body = dict(APP_CLIENT, clientId=name, redirectUris=uris, attributes=attributes,
                    defaultClientScopes=list(APP_DEFAULT_SCOPES), optionalClientScopes=list(APP_OPTIONAL_SCOPES),
                    protocolMappers=[dict(m) for m in APP_MAPPERS])
        created, _ = keycloak("POST", "/admin/realms/" + OIDC_REALM + "/clients", token, body=body)
        if created not in (201, 409):
            raise ValueError(f"the identity provider refused the client creation (HTTP {created})")
        client = find_client(token, name)
        if client is None:
            raise ValueError("the created client is missing")
        status = "created" if created == 201 else None
    diff = client_differences(token, client, uris)
    if diff and not (status == "created" or update):
        raise ValueError(f"client {name} exists with other settings ({', '.join(diff)}); "
                         "rerun with --update to apply the application profile and these redirect URIs")
    if diff:
        # Keycloak can attach the realm's default scopes to a new client.
        apply_client_profile(token, client, uris)
        client = find_client(token, name)
        left = client_differences(token, client, uris)
        if left:
            raise ValueError("the identity provider kept other settings for " + name + ": " + ", ".join(left))
        status = status or "updated"
    return dict(client_id=name, status=status or "unchanged", redirect_uris=uris, web_origins=["+"],
                cors_origins=sorted({web_origin(u) for u in uris}), post_logout_redirect_uris=["+"],
                default_scopes=list(APP_DEFAULT_SCOPES), optional_scopes=list(APP_OPTIONAL_SCOPES),
                audience="agentcapsule-api", pkce="S256", refresh_token_rotation=not realm_differences(token))


def oidc_client_list(token):
    _, clients = realm_call(token, "GET", "/clients", expect=(200,), what="client listing")
    items = []
    for client in clients or []:
        name = client.get("clientId")
        items.append(dict(client_id=name, enabled=bool(client.get("enabled")), public=bool(client.get("publicClient")),
                          redirect_uris=sorted(client.get("redirectUris") or []), web_origins=sorted(client.get("webOrigins") or []),
                          application_profile=name not in RESERVED_CLIENTS and not client_differences(token, client, None)))
    return sorted(items, key=lambda c: c["client_id"] or "")


def realm_differences(token):
    _, realm = realm_call(token, "GET", "", expect=(200,), what="realm read")
    return [k for k, v in REALM_PROFILE.items() if (realm or {}).get(k) != v]


def missing_client_scopes(token):
    """The client scopes the realm does not declare: the application scopes
    and profile (email is in every realm.json since the first)."""
    _, realm_scopes = realm_call(token, "GET", "/client-scopes", expect=(200,), what="client scope listing")
    names = {s.get("name") for s in realm_scopes or []}
    return [name for name in ("profile", *APP_OPTIONAL_SCOPES) if name not in names]


def scope_mappers(token, scope_id):
    _, mappers = realm_call(token, "GET", f"/client-scopes/{quoted(scope_id)}/protocol-mappers/models", expect=(200,),
                            what="mapper listing")
    return mappers or []


def apply_profile_mappers(token, scope_id):
    """Gives the realm's profile scope the mappers of the members' names
    (PROFILE_MAPPERS), correcting one of the same name; answers whether it
    changed one."""
    changed = False
    mappers = scope_mappers(token, scope_id)
    for wanted in PROFILE_MAPPERS:
        if any(mapper_matches(m, wanted) for m in mappers):
            continue
        same = [m for m in mappers if m.get("name") == wanted["name"]]
        if same:
            body = dict(same[0], protocol=wanted["protocol"], protocolMapper=wanted["protocolMapper"],
                        config=dict(same[0].get("config") or {}, **wanted["config"]))
            realm_call(token, "PUT", f"/client-scopes/{quoted(scope_id)}/protocol-mappers/models/{quoted(same[0]['id'])}",
                       body=body, what="mapper update")
        else:
            realm_call(token, "POST", f"/client-scopes/{quoted(scope_id)}/protocol-mappers/models", body=dict(wanted),
                       expect=(201,), what="mapper creation")
        changed = True
    mappers = scope_mappers(token, scope_id)
    left = [w["name"] for w in PROFILE_MAPPERS if not any(mapper_matches(m, w) for m in mappers)]
    if left:
        raise ValueError("the identity provider kept other mappers in the profile scope: " + ", ".join(left))
    return changed


def apply_name_permissions(token):
    """Lets administrators, not members, edit a member's first and last
    names in the realm's user profile (ADR 028 §3.2). A member cannot fill
    a name they may not edit: the names are required of no one, and a
    member without them keeps the API's default name. Answers whether it
    changed the user profile."""
    _, config = realm_call(token, "GET", "/users/profile", expect=(200,), what="user profile read")
    if not isinstance(config, dict):
        raise ValueError("the identity provider did not give its user profile")
    changed = False
    for attribute in config.get("attributes") or []:
        if attribute.get("name") not in NAME_ATTRIBUTES:
            continue
        permissions = attribute.get("permissions") or {}
        if permissions.get("edit") != ["admin"]:
            attribute["permissions"] = dict(permissions, edit=["admin"])
            changed = True
        if attribute.get("required"):
            attribute.pop("required")
            changed = True
    if changed:
        realm_call(token, "PUT", "/users/profile", body=config, expect=(200,), what="user profile update")
    return changed


def clients_lacking_scopes(token):
    """The application clients whose only difference from the profile is
    scopes they do not have yet (a release added them), each with the
    default and optional scopes it lacks. A client with other differences
    is left to `client create NAME --update`."""
    _, clients = realm_call(token, "GET", "/clients", expect=(200,), what="client listing")
    lacking = []
    for client in clients or []:
        if client.get("clientId") in RESERVED_CLIENTS:
            continue
        current = {kind: client_scope_names(token, client, kind) for kind in ("default", "optional")}
        missing = {kind: [n for n in wanted if n not in current[kind]]
                   for kind, wanted in (("default", APP_DEFAULT_SCOPES), ("optional", APP_OPTIONAL_SCOPES))}
        if not (missing["default"] or missing["optional"]):
            continue
        if not set(current["default"]) <= set(APP_DEFAULT_SCOPES) or not set(current["optional"]) <= set(APP_OPTIONAL_SCOPES):
            continue
        if set(client_differences(token, client, None)) <= {"default_scopes", "optional_scopes"}:
            lacking.append((client, missing))
    return lacking


def oidc_realm_update(token):
    # The realm is imported at the first start only: an installation from
    # an earlier realm.json gets these settings and scopes here, and its
    # application clients get the new scopes (owned-agent:configure,
    # managed-agent:manage and profile, ADR 028). A client with other
    # differences gets them after `client create NAME --update`.
    diff = realm_differences(token)
    if diff:
        realm_call(token, "PUT", "", body={k: REALM_PROFILE[k] for k in diff}, what="realm update")
        left = realm_differences(token)
        if left:
            raise ValueError("the identity provider kept other realm settings: " + ", ".join(left))
    added = missing_client_scopes(token)
    for name in added:
        body = PROFILE_SCOPE if name == "profile" else dict(APP_SCOPE, name=name)
        realm_call(token, "POST", "/client-scopes", body=body, expect=(201,), what="client scope creation")
    left = missing_client_scopes(token)
    if left:
        raise ValueError("the identity provider lacks the client scopes " + ", ".join(left))
    _, realm_scopes = realm_call(token, "GET", "/client-scopes", expect=(200,), what="client scope listing")
    scope_ids = {s.get("name"): s.get("id") for s in realm_scopes or []}
    mappers = apply_profile_mappers(token, scope_ids["profile"])
    names = apply_name_permissions(token)
    offered = []
    for client, missing in clients_lacking_scopes(token):
        for kind, wanted in missing.items():
            for name in wanted:
                realm_call(token, "PUT", f"/clients/{quoted(client['id'])}/{kind}-client-scopes/{quoted(scope_ids[name])}",
                           what="scope assignment")
        offered.append(client["clientId"])
    left = [client["clientId"] for client, _ in clients_lacking_scopes(token)]
    if left:
        raise ValueError("the identity provider kept other scopes for " + ", ".join(left))
    return dict(status="updated" if diff or added or mappers or names or offered else "unchanged", changed=diff,
                client_scopes_added=added, profile_mappers_updated=mappers, names_editable_by_members=False,
                clients_updated=sorted(offered), refresh_token_rotation=True, brute_force_protected=True)


def find_user(token, username):
    _, found = realm_call(token, "GET", "/users?exact=true&username=" + quoted(username), expect=(200,), what="user search")
    matches = [u for u in found or [] if u.get("username") == username]
    if not matches:
        return None
    _, user = realm_call(token, "GET", "/users/" + quoted(matches[0]["id"]), expect=(200,), what="user lookup")
    return user


def check_user(username, email, names):
    username = username.lower()
    if not re.fullmatch(USER_NAME, username):
        raise ValueError("invalid username")
    if len(email) > 254 or not re.fullmatch(EMAIL, email):
        raise ValueError("invalid email address")
    if any(v is not None and not re.fullmatch(r"[^\x00-\x1f]{1,100}", v) for v in names.values()):
        raise ValueError("invalid first or last name")
    return username, email.lower(), {k: v for k, v in names.items() if v is not None}


def set_password(token, user, password, temporary):
    realm_call(token, "PUT", f"/users/{quoted(user['id'])}/reset-password",
               body=dict(type="password", value=password, temporary=temporary), what="password change")


def oidc_user_create(token, username, email, password, temporary=False, update=False, first_name=None, last_name=None):
    username, email, names = check_user(username, email, dict(firstName=first_name, lastName=last_name))
    if not password or len(password) > 1024:
        raise ValueError("give the member's password with --password-file FILE|-")
    user = find_user(token, username)
    if user is None:
        body = dict(username=username, email=email, emailVerified=True, enabled=True, **names,
                    credentials=[dict(type="password", value=password, temporary=temporary)])
        if temporary:
            body["requiredActions"] = ["UPDATE_PASSWORD"]
        status, _ = keycloak("POST", "/admin/realms/" + OIDC_REALM + "/users", token, body=body)
        if status == 409:
            raise ValueError("another user of the realm has this username or email")
        if status != 201:
            raise ValueError(f"the identity provider refused the user creation (HTTP {status})")
        return dict(username=username, email=email, email_verified=True, enabled=True, status="created",
                    temporary_password=temporary)
    diff = [k for k, ok in (("email", (user.get("email") or "").lower() == email),
                            ("email_verified", user.get("emailVerified") is True),
                            ("enabled", user.get("enabled") is True),
                            *((k, user.get(k) == v) for k, v in names.items())) if not ok]
    if not update:
        if diff:
            raise ValueError(f"user {username} exists with other settings ({', '.join(diff)}); "
                             "rerun with --update to apply them and set this password")
        return dict(username=username, email=email, email_verified=True, enabled=True, status="unchanged",
                    temporary_password=False)
    rep = dict(user, email=email, emailVerified=True, enabled=True, **names)
    if temporary:
        rep["requiredActions"] = sorted(set(rep.get("requiredActions") or []) | {"UPDATE_PASSWORD"})
    status, _ = keycloak("PUT", "/admin/realms/" + OIDC_REALM + "/users/" + quoted(user["id"]), token, body=rep)
    if status == 409:
        raise ValueError("another user of the realm has this email")
    if status not in (200, 204):
        raise ValueError(f"the identity provider refused the user update (HTTP {status})")
    set_password(token, user, password, temporary)
    return dict(username=username, email=email, email_verified=True, enabled=True, status="updated",
                temporary_password=temporary)


def oidc_user_disable(token, username):
    username = username.lower()
    if not re.fullmatch(USER_NAME, username):
        raise ValueError("invalid username")
    user = find_user(token, username)
    if user is None:
        raise ValueError(f"the realm has no user {username}")
    if user.get("enabled") is False:
        return dict(username=username, enabled=False, status="unchanged")
    realm_call(token, "PUT", "/users/" + quoted(user["id"]), body=dict(user, enabled=False), what="user update")
    realm_call(token, "POST", f"/users/{quoted(user['id'])}/logout", what="session removal")
    return dict(username=username, enabled=False, status="disabled")


def oidc_admin(args):
    private = helper_input()
    token = oidc_admin_token(args.admin, private)
    report = {"schema": SCHEMA, "realm": OIDC_REALM}
    if args.sub == "client" and args.action == "create":
        report.update(oidc_client_create(token, args.name, args.redirect_uris, args.update))
        issuer = oidc_issuer()
        if issuer:
            report["issuer"] = issuer
        report["signing_keys"] = oidc_signing_keys()
    elif args.sub == "client":
        report["clients"] = oidc_client_list(token)
    elif args.sub == "realm":
        report.update(oidc_realm_update(token))
    elif args.action == "create":
        report.update(oidc_user_create(token, args.username, args.email, private.get("password"),
                                       args.temporary_password, args.update, args.first_name, args.last_name))
    else:
        report.update(oidc_user_disable(token, args.username))
    return report


def issue_host_enrollment():
    # A new single-use, time-limited enrollment for the installation's
    # platform account (agentcapsule-admin issue-enrollment). The proof
    # leaves this host only in the helper's answer to the workstation.
    if not (STATE / "profile.json").is_file():
        raise ValueError("this host has no installed profile")
    profile = normalize_profile(read(STATE / "profile.json"))
    with tempfile.TemporaryDirectory(dir=STATE) as tmp:
        path = Path(tmp) / "enrollment.token"
        ready = output(ACTIVE / "agentcapsule-admin", "issue-enrollment", "-platform-account", profile["platform_account"],
                       "-token-file", path, env=db_env(profile))
        proof = path.read_text().strip()
    if ready != "enrollment_ready" or not re.fullmatch(r"acpe_[A-Za-z0-9_-]{43}", proof):
        raise ValueError("agentcapsule-admin did not issue an enrollment")
    return {"schema": SCHEMA, "platform_account": profile["platform_account"], "enrollment_proof": proof,
            "lifetime_minutes": 15}
