#!/bin/sh
# The installation owner's steps for the TypeScript acceptance run: the only
# ones that need root. Run it as yourself in a terminal, not with sudo: the
# CLI asks for sudo for its host helper only, so every file it writes stays
# yours. It prints no secret: the enrollment proof goes to a private file
# and is redeemed at once, the passwords are read from private files.
#
#   sh owner-root-steps.sh setup   EVIDENCE_DIR NEW_CLI [INSTALLED_CLI]
#   sh owner-root-steps.sh cleanup EVIDENCE_DIR NEW_CLI
#
# EVIDENCE_DIR holds cli-config/ (AGENTCAPSULE_CONFIG_DIR), secrets/ with
# the members' password files (0600) and owner/, where the answers go.
# NEW_CLI is the CLI built from this tree (host enrollment, host oidc).
# INSTALLED_CLI, the installation's CLI, logs the platform context in.
#
# setup:
#   1. issues a platform enrollment and logs the context sdk-platform in
#      with it at once (single use, valid 15 minutes), then deletes it;
#   2. copies the identity provider's public TLS certificate;
#   3. creates the realm's public client sdk-acceptance with the test
#      redirect URI, which nothing serves: the test captures the redirect;
#   4. creates the test members sdk-alice, sdk-bob and sdk-carol with a
#      verified e-mail at acme.test, a fictional domain.
# cleanup: disables the three test members and ends their sessions.
set -eu

usage() {
	echo "usage: $0 setup|cleanup EVIDENCE_DIR NEW_CLI [INSTALLED_CLI]" >&2
	exit 2
}
[ $# -ge 3 ] || usage
mode=$1 ev=$2 cli=$3 installed=${4:-agentcapsule}
case $mode in setup | cleanup) ;; *) usage ;; esac
[ -d "$ev/secrets" ] && [ -d "$ev/cli-config" ] && [ -d "$ev/owner" ] || {
	echo "missing $ev/secrets, $ev/cli-config or $ev/owner" >&2
	exit 1
}
[ -x "$cli" ] || {
	echo "$cli is not an executable CLI" >&2
	exit 1
}

# The fixture's fictional names: examples/monapp-ts/src/prepare.ts (FIXTURE).
client=sdk-acceptance
redirect=https://monapp.acme.test/sdk-acceptance/callback
members="sdk-alice:Alice sdk-bob:Bob sdk-carol:Carol"

umask 077
export AGENTCAPSULE_CONFIG_DIR="$ev/cli-config"

if [ "$mode" = cleanup ]; then
	for entry in $members; do
		user=${entry%%:*}
		echo "Disabling the test member $user"
		"$cli" host oidc user disable "$user" >"$ev/owner/disable-$user.json"
	done
	echo "Done: the answers are in $ev/owner."
	exit 0
fi

for entry in $members; do
	user=${entry%%:*}
	file="$ev/secrets/$user.password"
	[ -f "$file" ] && [ -z "$(find "$file" -perm /077)" ] || {
		echo "$file must exist with mode 0600" >&2
		exit 1
	}
done

# The API's public certificate names the host.
host=$(openssl x509 -in /etc/agentcapsule/api.crt -noout -ext subjectAltName | sed -n 's/.*DNS:\([^, ]*\).*/\1/p' | head -n 1)
[ -n "$host" ] || {
	echo "/etc/agentcapsule/api.crt names no DNS host" >&2
	exit 1
}

echo "1/4 Platform enrollment for the context sdk-platform"
proof="$ev/secrets/enrollment.token"
rm -f "$proof"
"$cli" host enrollment issue --output-file "$proof" >"$ev/owner/enrollment.json"
if ! "$installed" context show sdk-platform >/dev/null 2>&1; then
	"$installed" context add sdk-platform --url "https://$host:9443" --kind platform --ca /etc/agentcapsule/api.crt >/dev/null
fi
"$installed" --context sdk-platform login --enrollment-file "$proof" >"$ev/owner/platform-login.json"
rm -f "$proof"

echo "2/4 The identity provider's public TLS certificate"
for cert in /etc/agentcapsule/oidc-tls/tls.crt /var/lib/agentcapsule-userspace/system/guest/etc/agentcapsule/oidc-tls/tls.crt; do
	if sudo test -f "$cert"; then
		sudo cat "$cert" >"$ev/owner/oidc-ca.pem"
		break
	fi
done
if [ ! -s "$ev/owner/oidc-ca.pem" ] || grep -q 'PRIVATE KEY' "$ev/owner/oidc-ca.pem" || ! openssl x509 -in "$ev/owner/oidc-ca.pem" -noout 2>/dev/null; then
	rm -f "$ev/owner/oidc-ca.pem"
	echo "no public certificate found for the identity provider" >&2
	exit 1
fi
chmod 0644 "$ev/owner/oidc-ca.pem"
openssl x509 -in "$ev/owner/oidc-ca.pem" -noout -fingerprint -sha256

echo "3/4 The realm's client $client"
"$cli" host oidc client create "$client" --redirect-uri "$redirect" >"$ev/owner/client.json"

echo "4/4 The test members"
for entry in $members; do
	user=${entry%%:*} first=${entry#*:}
	"$cli" host oidc user create "$user" --email "$user@acme.test" --first-name "$first" --last-name Acceptance \
		--password-file "$ev/secrets/$user.password" >"$ev/owner/user-$user.json"
	echo "  $user: $(sed -n 's/.*"status": *"\([a-z]*\)".*/\1/p' "$ev/owner/user-$user.json" | head -n 1)"
done
echo "Done: the answers are in $ev/owner."
