# Install and operate a single host

Install the CLI on the machine that will run the PaaS, then check `agentcapsule version`. The released CLI uses its own tag to select the signed server files. Use `--to TAG` to select an exact release. [Download the CLI](../README.md#installation) · [Verify a release](release.md#verify-a-release)

### Choose the installation mode for your release

| Release and host | How to install |
|---|---|
| Native Ubuntu 24.04 x86-64 bundle, including tags v0.1.0 and v0.1.1 | From a root shell, run `agentcapsule install`. Follow the returned ID with `agentcapsule host operation wait HOST_ID`. |
| CLI from this branch and a release with the signed private Linux userspace | In your normal terminal, run `agentcapsule install`. The CLI requests sudo, displays progress and prints the API URL after the demo microVM responds. Repeating the same command follows the original operation and resumes its checkpoints if it failed. |
| Automation or SSH | Run as root locally or pass `--ssh USER@HOST` with noninteractive sudo on the target. Use the operation ID in the JSON receipt to wait. |

The portable path targets x86-64 Linux with systemd, cgroup v2 (CPU, memory and PIDs), a usable KVM device, TAP support and persistent local storage. For local installation, the CLI can bootstrap its interpreter from the signed userspace when the host lacks a suitable Python 3. A first installation over SSH requires Python 3 on the target. Qualification on the Ubuntu 26.04 WSL2 target, a Debian KVM host and an existing Ubuntu 24.04 installation is in progress. Check the release's signed file list for `agentcapsule-userspace-linux-amd64.tar.gz` before choosing a release for another distribution.

On a new portable installation, systemd boots a private Linux filesystem under `/var/lib/agentcapsule-userspace`. Its own package database holds the service dependencies. The PaaS uses the host kernel and KVM. The host exposes the API and identity provider on the configured ports. For a private userspace startup failure, inspect `journalctl -u agentcapsule-userspace.service -u agentcapsule-userspace-network.service`.

For a script on the local host, run the following from a root shell with the CLI in its PATH. Redirecting stdout, passing `--json`, or passing `--non-interactive` selects the asynchronous receipt and suppresses the sudo prompt. An interactive install uses a terminal for stdin, stdout and stderr.

```sh
umask 077
agentcapsule install --json > install.json
op=$(jq -er '.operation_id' install.json)
agentcapsule host operation wait "$op" > receipt.json
jq -e '.state == "succeeded" and .invocation_verified == true' receipt.json
jq '{url, off_host_backup_verified}' receipt.json
```

For SSH, the CLI uses your SSH configuration, known host keys and non-interactive sudo on the target. Profile and offline asset paths refer to files on that target.

```sh
agentcapsule install --ssh admin@host --profile /root/platform.json --plan-only
agentcapsule install --ssh admin@host --profile /root/platform.json
agentcapsule host operation wait host_ID --ssh admin@host
```

The plan verifies the signed release metadata. The second command returns the
same `operation_id` and starts installation. Use that ID in place of
`host_ID` to wait for the result. Omit `--profile` to use the defaults
described below. The helper records its
input, checkpoints and outcome under `/var/lib/agentcapsule-install`. The
systemd instance continues after SSH disconnects and resumes after reboot.
For a failed phase, inspect `agentcapsule host operation show HOST_ID`, correct the reported problem and resume. Native installations also log to `journalctl -u agentcapsule-host@host_ID`. If the CLI itself contains a fix for the
failed phase, add `--refresh-helper` to resume using that verified CLI. All operations emit `agentcapsule.host/v1`
JSON. The operation returns distinct evidence for service startup, the
starter microVM's echo and backups. The probe uses a dedicated organization,
member and encrypted volume. Repeated updates use the same probe agent.

During an update, the host closes the API and keeps the worker available to finish active operations and immediately due invocations. Future scheduled invocations stay in PostgreSQL. Once the worker has stopped and the queue has been checked again, a separate marker holds the worker, authority and private services through offline migration. Both markers survive reboot. The host opens API admissions after the worker and identity provider return.

## Profile

An empty JSON object selects local PostgreSQL 16 on port 55432, a stand-alone
authority, private Directory and SLIM services, HTTPS with a generated local
certificate, and the public starter harness carried by the signed guest.
The probe reserves one agent with one vCPU, 256 MiB RAM and 128 MiB disk.
The normal profile provisions Keycloak and a dedicated realm database in the
same PostgreSQL cluster. Its HTTPS issuer defaults to port 9444. The PaaS
API defaults to 9443. Directory listens on loopback port 8443.

```json
{
  "schema": "agentcapsule.install/v1",
  "api_name": "agents.acme.example",
  "host_id": "worker-01",
  "platform_account": "operator-alice",
  "storage_mib": 32768,
  "max_active": 4,
  "tls_certificate": "/root/pki/api-chain.pem",
  "tls_key": "/root/pki/api-key.pem",
  "tls_ca": "/root/pki/ca.pem",
  "oidc_name": "identity.acme.example",
  "oidc_cert": "/root/pki/identity-chain.pem",
  "oidc_key": "/root/pki/identity-key.pem",
  "oidc_ca": "/root/pki/ca.pem",
  "monapp_redirect_uri": "https://monapp.acme.example/login/callback",
  "allow_internal_providers": ["models.acme.example:11434"]
}
```

The local cluster has three roles ([install.md](install.md#postgresql)):
`agentcapsule` owns the database and runs the migrations, as root;
`agentcapsule_api` and `agentcapsule_worker` own nothing and write only what
the API and the worker write. `pg_ident.conf` maps root to the owner and to
the worker's role, and the API's account to the API's role only. Each unit's
file in `/etc/agentcapsule` (`api.env`, `worker.env`) names its own role;
`admin.env` (0600) names the owner, for `agentcapsule-admin`. An update of an
installation that still connects every service as the owner creates the two
roles, rewrites both maps and both files, then migrates.

`database_url_file` selects an existing PostgreSQL role and database for
the PaaS: the owner's, which migrates. `api_database_url_file` and
`worker_database_url_file` give the API's and the worker's, and are required
with it: create those roles before the installation migrates. Supply each DSN
in a root-owned 0600 file. The API and worker apply their usual TLS policy. `registry_rules` sets the worker's existing registry
rules. `interop_certs` selects a prepared Directory/SLIM PKI directory.
`first_uid` and `last_uid` select the dedicated jailer UID range.

The initial platform enrollment proof is in
`/etc/agentcapsule/first-enrollment.token` (0600). Transfer it to the named
operator through a private channel. It expires after 15 minutes and can be
redeemed once. Keep the API certificate or its CA with the CLI context.
To enroll again, after a lost or expired proof or at the 30-day end of a
platform session chain, run `agentcapsule host enrollment issue --ssh admin@host
--output-file enrollment.token` on the workstation. It runs
`agentcapsule-admin issue-enrollment` for the profile's `platform_account`, in
the private filesystem on a portable installation, and writes the new proof
only to that new private file. Log in with it within 15 minutes:
`agentcapsule --context CONTEXT login --enrollment-file enrollment.token`.
On a portable installation the host receives a copy of the enrollment token and
the public API certificate at `/etc/agentcapsule/api.crt`. Service configuration
lives in the private filesystem. For example, root can read the Keycloak bootstrap
credentials at `/var/lib/agentcapsule-userspace/system/guest/etc/agentcapsule/oidc.env`
on the host. On a native installation the path is `/etc/agentcapsule/oidc.env`.
Both layouts use mode 0600. The identity provider has its own section
below. [Identity provider](#identity-provider)

See the backup guide for the two encrypted repositories, off-host credentials
and volume shipping. Provide `pgbackrest_config` and `rclone_config` in the
installation profile. Start `pgbackrest_config` from
[deploy/backup/pgbackrest.conf](../deploy/backup/pgbackrest.conf): its `pg1-`
lines already name the installer's cluster (`16/agentcapsule`, port 55432).
On portable installations, provision any additional certificate, key or credential
file referenced inside either configuration at its configured path in the private
filesystem under `/var/lib/agentcapsule-userspace/system/guest`.
A missing destination is reported in the install
result. The single-host authority can be paired to a replica using the
recovery procedure. Verify custody of the receipt key, transit keys and
authority recovery material independently. [Recovery](recovery.md)

`max_active` (2 by default) is how many VMs run at once on the host.
`storage_mib` is the disk that the agents' volumes may reserve on the host:
32,768 MiB by default from v0.1.22, 8,192 MiB before. An installation keeps
the values of its profile; change them with `host capacity set`, never by
an update.

`update plan` and `rollback plan` use the installed profile. With
`--profile FILE`, a key the file leaves out keeps its installed value, so the
file an installation was made with still works after a default changes. A
key the file changes is refused, and the error names it. Only an update may
change `pgbackrest_config` and `rclone_config`.

### Change the capacity of an installation

Run as root on the host, or with `--ssh USER@HOST`:

```sh
sudo agentcapsule host capacity show
sudo agentcapsule host capacity set --max-active 3
sudo agentcapsule host capacity set --storage-mib 40960
```

`show` prints `max_active`, `storage_mib`, the budget `set` checks against
(`budget`), and how many VMs of a size fit in it: 2 vCPUs and 2,048 MiB by
default, the Pi template's, or `--vm-vcpus` and `--vm-memory-mib`. The
budget is the `provisioning.deployment_vcpus` and `deployment_memory_mib` of
`worker.json` when they are set. Otherwise it is the CPUs the worker may use
and the memory available now less 10 % of the host's memory
(`available_mib`, `reserve_mib`). Without a configured budget, the worker
itself gives VMs the whole memory available when it starts.

`set` checks each new value, then runs as a host operation, like an update:

- `--max-active N` (1 to 1,000): N VMs of the given size, each with 256 MiB
  for its VMM, must fit the host's vCPUs and its available memory less 10 %
  of the host's memory, or the `provisioning.deployment_vcpus` and
  `deployment_memory_mib` of `worker.json` when they are set. The operation
  writes `max_active` in `worker.json` and restarts the worker, which reads
  it when it starts and gives it to the planner. Running VMs keep running.
  The operation waits up to 2 minutes for that start of the worker to log
  `maintenance_started`, which it does once it is set up. If the worker
  exits before, or does not log it in time, the previous `worker.json` is
  put back.
  The worker measures the available memory when it starts: change
  `max_active` while the agents sleep, or set the provisioning budgets.
- `--storage-mib N`: at most the size of the file system that holds the
  volumes. `agentcapsule-admin configure-host` sets it, and refuses a value
  below what the volumes already reserve.

The operation records both values in the installed profile. It refuses
during a maintenance and while an update or rollback is unfinished. It prints
its report; `agentcapsule host operation show host_ID` shows it later, and
`journalctl -u agentcapsule-host@host_ID` its log. A failed operation can be
resumed with `host operation resume`. An update or rollback plan made before
a capacity change is refused when applied: run `update plan` again, which
takes the new values from the installed profile.

## Identity provider

Keycloak listens on loopback only: its public port is served by
`agentcapsule-oidc-edge`, which forwards the realms' pages and endpoints and
nothing of the administration. Manage the realm `agentcapsule` from the
workstation with `agentcapsule host oidc`, run as root on the host like the
other host commands (`--ssh admin@host`). In a local terminal it asks for
sudo for the helper only, so files it writes stay yours. No console step is
needed to link an application.

| Command | Effect |
|---|---|
| `host oidc client create NAME --redirect-uri URI [--redirect-uri URI ...] [--update]` | Creates a public application client with the bundled `monapp` client's settings: code flow with S256 PKCE only, no direct or implicit grant, the eleven application scopes on request (four of them for a manager's area, [ADR 027](adr/027-manager-area.md) and [ADR 028](adr/028-directory-names-managed-agents.md), and `owned-agent:configure` for an agent's owner), `email` and `profile` by default, the `agentcapsule-api` audience and the subject in access tokens. `profile` puts the member's `name`, `given_name` and `family_name` in the access token, from which the PaaS takes the member's name. Its web origins and post-logout redirect URIs are `+`: the origins of its exact HTTPS redirect URIs may call the token endpoint from a browser, and logout may return to a redirect URI. The answer gives the issuer and each signing key's `kid` and fingerprint for `app register --key-fingerprint`. |
| `host oidc client list` | Lists the realm's clients; `application_profile` says whether a client has these settings. |
| `host oidc user create USERNAME --email EMAIL --password-file FILE\|- [--temporary-password] [--first-name NAME --last-name NAME] [--update]` | Creates an enabled member with a verified email, which the PaaS checks when the member accepts an invitation. `--temporary-password` asks for a new password at first sign-in. The first and last names are the member's name in the PaaS; only administrators edit them, never the member (ADR 028). Without them the member signs in all the same and keeps the name `Member`; give them later with `--update`. |
| `host oidc user disable USERNAME` | Disables the member and ends its Keycloak sessions. Revoke its PaaS access separately. |
| `host oidc realm update` | Applies the realm's brute-force detection and single-use refresh tokens, declares the application scopes and the `profile` scope the realm lacks (`client_scopes_added`), gives `profile` the mappers of the members' names (`profile_mappers_updated`), lets administrators only edit a member's names in the realm's user profile, and gives the scopes to each application client whose settings otherwise follow the profile (`clients_updated`). A client with other settings gets them after `client create NAME --redirect-uri URI --update`. |
| `host oidc retire-bootstrap-admin` | Deletes the bootstrap administrator once another administrator exists. |

A command whose result already holds reports `unchanged`. A client or member
with other settings is refused, with the differing settings named;
`--update` then applies the profile and the given redirect URIs, or the
member's email and names and the given password. A member that is
`unchanged` keeps its password.

The commands sign in with the bootstrap administrator from `oidc.env` while
it exists. To retire it, reach the administration console through SSH
(`ssh -L 9445:127.0.0.1:9445 admin@host`, then `http://localhost:9445/admin/`),
create a permanent administrator with the master realm's `admin` role, then
run `agentcapsule host oidc retire-bootstrap-admin --ssh admin@host`: it
deletes the bootstrap administrator and its two entries, and refuses while no
other administrator exists. Each install and update does the same on its own
once a permanent administrator exists, and turns on brute-force detection in
the master realm and the platform's (the operation's `oidc_bootstrap_admin`
says `kept` or `retired`). Afterwards, add `--admin NAME
--admin-password-file FILE|-` to each `host oidc` command. The CLI reads the
administrator's and the member's passwords on the workstation, from a private
file or standard input, and sends them inside the helper program over SSH,
never as arguments.

Keycloak imports the realm at its first start only. An installation set up
before these settings keeps reusable refresh tokens: after updating it, run
`agentcapsule host oidc realm update --ssh admin@host` once. Its `monapp`
client already answers its redirect origin, as Keycloak derived its web
origins from its redirect URI; `host oidc client create monapp --redirect-uri
URI --update` records the current profile. An installation set up before
v0.1.22 lacks the manager area's scopes: run `realm update` once, then
`client create NAME --redirect-uri URI --update` for each application client
`realm update` did not list in `clients_updated`, with its current redirect
URIs (`client list` shows them). The realm and discovery URL are described in
the identity provider guide. [OIDC provider](../deploy/oidc/README.md)

**After updating to v0.1.26**, run once:

```sh
agentcapsule host oidc realm update --ssh admin@host --admin NAME --admin-password-file -
```

(without `--admin` while the bootstrap administrator exists). It declares
`owned-agent:configure`, which the SDK's sign-in asks for so that a member
renames their own agent and sets its consent, and `managed-agent:manage`,
which a manager's sign-in asks for to create and configure the team's agents
([ADR 028](adr/028-directory-names-managed-agents.md)), and offers both to
the application clients (`clients_updated`). Until then, Keycloak refuses a
sign-in that asks for them. It also creates the `profile` scope, which the
realm imported before v0.1.26 lacks, and makes it a default scope of the
application clients: from the members' next sign-in, their access tokens
carry their first and last names, and the PaaS shows these names instead of
`Member`. Members no longer edit their names: an administrator sets them
with `host oidc user create USERNAME --email EMAIL --password-file FILE
--first-name NAME --last-name NAME --update`. `update apply` does not do any
of it: once the bootstrap administrator is retired, the host holds no
administrator's password. A client with other settings than the profile
gets the scopes after `client create NAME --redirect-uri URI --update`.
Another identity provider must offer both scopes to the application's client
and put the members' `name`, `given_name` and `family_name` in the access
token, and keep members from changing them.

### Keycloak does not start after an abrupt stop

A power cut or a forced stop of the host can leave the `agentcapsule-oidc`
container in Podman's database without its storage layer: `podman container
inspect agentcapsule-oidc` then fails with `layer not known`, and the unit
cannot start. The container is disposable: Keycloak keeps its data in
PostgreSQL. From v0.1.22, the unit's helper reads the container's full ID
from `podman ps` and removes the container by that ID when the unit's private
ID file or the journal's Podman creation record from this unit shows that the
platform created it. It keeps and reports any other container. The unit
retries every 5 seconds until Keycloak starts.

On v0.1.21, systemd stops retrying after five failed starts and sign-in stays
down. On a portable installation, run the commands below in the private
userspace: `L` is its init process, the parent of the API process. Remove the
container only when inspect reports the missing layer and nothing else on the
host uses the name `agentcapsule-oidc`.

```sh
L=$(ps -o ppid= -p "$(pgrep -o -f 'agentcapsule-api -listen')" | tr -d ' ')
sudo nsenter -t "$L" -a -r -w podman container inspect agentcapsule-oidc
sudo nsenter -t "$L" -a -r -w podman rm --force agentcapsule-oidc
sudo nsenter -t "$L" -a -r -w systemctl reset-failed agentcapsule-oidc.service
sudo nsenter -t "$L" -a -r -w systemctl restart agentcapsule-oidc.service
```

On a native installation, run the same `podman` and `systemctl` commands as
root, without `nsenter`.

## Verify and load offline assets

For a private release or an offline target, download the host assets on a
connected workstation with an existing GitHub CLI login authorized to read the
release. Set `tag` to the verified CLI's release tag. Use an empty directory.

```sh
gh release download "$tag" --repo ArnaudGuiovanna/agentcapsule --dir assets \
  -p agentcapsule-bundle.json -p agentcapsule-server-linux-amd64.tar.gz \
  -p agentcapsule-packages-linux-amd64.tar -p agentcapsule-images-linux-amd64.tar.gz \
  -p cosign-linux-amd64 -p SHA256SUMS -p SHA256SUMS.sigstore.json
```

For a new portable installation, also download the signed userspace into the same directory.

```sh
gh release download "$tag" --repo ArnaudGuiovanna/agentcapsule --dir assets \
  -p agentcapsule-userspace-linux-amd64.tar.gz
```

Copy the files to one directory on the target, for example
`/srv/agentcapsule-release`. The CLI embeds the Sigstore trusted root
whose verified TUF target SHA-256 is
`6494e21ea73fa7ee769f85f57d5a3e6a08725eae1e38c755fc3517c9e6bc0b66`.
Use `--trusted-root` to select an independently trusted replacement. The CLI
checks the verifier's pinned digest and the workflow identity for the exact
tag. It verifies the archive digests and checks every extracted server file
against the signed inventory. A resumed update rechecks its prepared server
directory before using its dependencies and activating the release. The package tar holds
the APT dependency closure. The image archive uses the immutable manifest
references and the runtime verifies the loaded image's config digest.
Host checks verify the architecture, cgroup controllers and KVM. Legacy native installation also checks the Ubuntu version.

```sh
agentcapsule install --ssh admin@host --offline /srv/agentcapsule-release --to "$tag" --plan-only
agentcapsule install --ssh admin@host --offline /srv/agentcapsule-release --to "$tag"
```

Local development builds accept `--development-key /root/dev.pub` with
`--offline` and an explicit `vX.Y.Z-dev.N` tag. Their `SHA256SUMS.dev.sig`
is an Ed25519 signature over `SHA256SUMS`, generated by
`openssl pkeyutl -sign -rawin -inkey dev.key -in SHA256SUMS -out SHA256SUMS.dev.sig`.
The private build trust remains tied to this installation. Official tags use
the GitHub workflow certificate: the release workflow of the tag, run by the
push of that tag in this repository, in the protected `release` environment
([release.md](release.md#the-release-environment)).

**No downgrade (L-13).** The host records the highest release it has
installed (`/var/lib/agentcapsule-install/highest-release.json`). An install
or an update to an older release is refused, and so is the install, on an
empty host, of a release older than the CLI's own; `--allow-older` on
`install` or `update plan` overrides both. A rollback (`rollback plan`) is the
way back to an older release and does not lower the record. The "latest"
release that the CLI reads from GitHub, without authentication, is subject to
the same floor.

## Update and recovery

An existing native Ubuntu 24.04 deployment continues through its native update path. A portable installation runs update, rollback, archive and restore within its existing private userspace. Use the same host CLI and operation receipts to manage either layout.

```sh
agentcapsule update check
agentcapsule update plan --to v0.1.0
agentcapsule update apply --plan host_ID
agentcapsule rollback plan --to v0.1.0-rc.1
agentcapsule rollback apply --plan host_ID
agentcapsule host operation wait host_ID
agentcapsule self update --to v0.1.0
agentcapsule archive --agent agt_ID --archive-id arc_ID
agentcapsule restore test --agent agt_ID --archive-id arc_ID
agentcapsule restore apply --agent agt_ID --archive-id arc_ID --restore-id rst_ID
```

The PaaS updater first prepares and verifies artifacts and a full backup.
Current server bundles include the migration names and SQL checksums exported
by the candidate admin binary, including the baseline schema. During an update,
the CLI compares that signed history with PostgreSQL before downloading the
server archives. The plan reports `database_ledger_verified` when the installed
rows match. An older candidate can report `migration_filenames`, with the SQL
checksum check deferred to the database migration. An incompatible service
protocol or migration mode stops the plan.
It closes admissions, waits for existing work, stops affected services,
switches the installation symlink, applies the new binary's exact schema
history, gives the worker the release's guest ([below](#the-guest-after-an-update)),
and sends an invocation. A failed migration leaves a
named operation to resume. A restore uses the current authority and durable
restore ID and retains destruction and revocation state. The service
returns the observed result of the restore. The SQL database also holds the
OIDC realm when both are on the managed cluster. [Recovery](recovery.md)

### The guest after an update

An agent boots the kernel and initrd pair it is pinned to. An agent of a
template is pinned to its system image's pair. An agent without a system
image, such as the installation's probe, boots the worker's default pair;
its built-in harness release is that initrd. The worker keeps a verified
copy of each pair and refuses another file under the same name. So an
update never replaces the default pair.

The `guest` phase runs after `configure`, with the worker and its helper
stopped. It changes `/etc/agentcapsule/worker.json` as follows:

- `firecracker` and `jailer` name the release's files under
  `/opt/agentcapsule-releases/TAG`, with the SHA-256 of its `bundle.json`.
  When a digest changes, the phase deletes the pinned copy
  (`/var/lib/agentcapsule/vmm/bin/firecracker` or `jailer`); the helper
  copies the new file at its start. A running VM keeps the copy in its jail.
- When the release's kernel and initrd have the default pair's digests, the
  default pair names the release's files. Otherwise the release's pair is
  added to `system_images`. The worker copies and reports every pair at its
  start.
- The default pair and every pair offered before stay. Release directories
  are never deleted.

No agent changes its guest during the update. A VM running at the switch
keeps its guest; a sleeping agent boots its own pair at its next start. To
move agents to the release's guest, approve a system image with the
release's pair, publish a template revision on it, and run
`rollout start DEPLOYMENT --template NAME@N`. The rollout drains, stops and
validates each agent with a boot, and keeps its volume. `agent release` and
`agent resize` keep the agent's pair. For Pi, `host pi enable` names the
release's pair in `pi-linux@TAG` ([Pi](pi.md#upgrade-two-existing-pi-agents)).

A rollback runs the same phase after the switch, for the release it returns
to. A binary rollback requires the same kernel, initrd, Firecracker and
jailer in both releases, so the phase only renames the files. Without them,
the rollback plan asks for a coordinated restoration.

`host operation show host_ID` prints the record: `guest.before` and
`guest.after` (`kernel`, `initrd`, `firecracker`, `jailer` and
`system_images`, each with its path and SHA-256), and `guest.repinned`, the
pinned copies deleted. Use the CLI of the release you update to: an older
CLI runs an older helper, which has no `guest` phase. To finish an operation
that an older CLI started and that failed, resume it with
`host operation resume host_ID --refresh-helper` from the newer CLI. The
`guest` phase then runs with the services stopped, and the `services` phase
and the probe run again after it, even if the older helper had completed them.

### Back up on the host of a single-machine test installation

An update or a rollback backs up first. By default it requires the off-host
pgBackRest repositories of the profile and refuses without them. On a
single-machine test installation, pass `--local-backup` to `update plan` or
`rollback plan` instead:

```sh
agentcapsule update plan --to v0.1.0 --local-backup
agentcapsule update apply --plan host_ID
```

The plan records the option: `local_backup: true` in its request, and
`backup_scope: on_host` with a `backup_warning` in its receipt (`off_host`
without the option). Apply cannot change it; make a new plan instead.

- With `pgbackrest_config` in the profile, the operation runs its usual
  pgBackRest backups and checks, and accepts repositories on this host.
- Without it, the operation runs `pg_dumpall` against the managed PostgreSQL
  cluster (`16/agentcapsule`, port 55432): the platform's database, the
  identity provider's and the roles. The dump goes to
  `/var/lib/agentcapsule-install/backups/host_ID/cluster.sql`, readable by
  root only. The operation stops unless `pg_dumpall` succeeds and the file
  ends with its completion line. The receipt records the path, size, SHA-256
  and time in `local_database_dump`. The three newest dumps are kept.
- An installation with an external database (`database_url_file`) cannot use
  `--local-backup`.

The backup stays on this machine: it does not protect against losing the
machine or its disk. Agent volumes are not copied; an update does not change
them. The dump is taken before admissions close, so work accepted after it is
not in it. Production installations keep off-host repositories.

To restore a dump, use the release that was active when it was taken. As
root, where the cluster runs (inside the private userspace on a portable
installation), stop the API, the worker and the identity provider, drop the
two databases and replay the dump:

```sh
systemctl stop agentcapsule-api agentcapsule-worker agentcapsule-oidc
runuser -u postgres -- psql -X -h /run/postgresql -p 55432 -d postgres \
  -c 'DROP DATABASE agentcapsule' -c 'DROP DATABASE keycloak'
runuser -u postgres -- psql -X -h /run/postgresql -p 55432 -d postgres \
  < /var/lib/agentcapsule-install/backups/host_ID/cluster.sql
```

psql reports that the existing roles already exist; those errors are
expected. Then start the services again.

### Rolling PostgreSQL upgrades

On a shared PostgreSQL installation, an admin can apply an expand migration
while API and worker processes from the preceding build continue to serve.
Deploy the first build with migration 0084 using the maintenance procedure
above. Earlier binaries require their exact ledger. After that upgrade:

1. Back up the installation and compare the signed migration manifests. An
   expand preserves the reads and writes of both builds. Apply it with the
   candidate admin's `migrate` command.
2. Check readiness on the old and new services, then replace API and worker
   processes one host at a time. A signed host plan reports
   `database_expand_verified` if another host has already applied the
   candidate's compatible prefix. The host updater still drains its local
   services before replacing them.
3. Drain every older process before a contract migration. An older service
   refuses readiness at the first undeclared or incompatible row. An admin
   always requires its complete known history before managing the schema.
   The host binary rollback checks below continue to cover the entire release.

Migration authors declare compatibility with `-- agentcapsule:expand` on
the first line of the SQL file. Each expand commits separately and shares the
application's store gate. Use a later contract to remove old fields or enforce
constraints that older writers cannot meet. Migrations without a declaration
take the exclusive gate. Keep the historical SQL and its checksum intact.

For a large existing table, put a plain B-tree index in its own migration.
Use the first line `-- agentcapsule:expand-index`, followed by one statement
such as `CREATE INDEX CONCURRENTLY jobs_by_state ON jobs (state, id);`.
The admin waits for active writers and the entire build. Interrupting the
command releases its session and leaves the ledger at the last committed step.
This form accepts ordinary lowercase identifiers and named columns in default
order. A retry checks PostgreSQL's index definition, keeps a completed build
and rebuilds an interrupted one. More complex index definitions require
a reviewed online migration procedure or a maintenance window.

Use `rollback plan --to TAG` to select an older release. An eligible plan
reports `binary_rollback_compatible: true` and `database_ledger_verified`.
The active build must have an authenticated activation receipt. Both signed
builds must identify the same platform state and authority compatibility epoch,
server protocol, complete SQL history, host packages, OCI images, service
definitions, configuration files, guest kernel, initrd, VMM and jailer. The
Pi catalog (`config/pi-catalog.json`) is the exception: each release's names
that release and its packages, and no service reads it. After a rollback,
`host pi enable` reads the catalog of the release rolled back to, with that
release's CLI. The helper verifies each
tag's signing identity and requires the same signing authority across the
switch. For locally signed development builds, pass `--offline` and
`--development-key` to the plan. Apply takes its operation ID.

The rollback operation verifies the candidate, makes the configured off-host
backup (or the local one of `--local-backup`), closes admissions, drains the
workers and checks the live SQL history
again. It switches the active binary directory and opens services using
their existing configuration, authority identities, volume ownership and
revocation records. The operation then verifies the original starter agent.
A late data-format refusal reopens the source release. Inspect a failed
operation with `host operation show` before resuming it. Plans are bound to
one activation, including when a later transition returns to the same tag.

When either signed build lacks the format declaration, a dependency differs
or the database has already migrated beyond the candidate, the plan refuses
the binary switch. Select a coordinated PostgreSQL and volume recovery point
and use the current independent authorities to retain destroyed keys and
revocations. Writes made after the chosen recovery point may be lost.
[Restore procedure and recovery window](recovery.md)

The CLI updater verifies the signed digest for its own OS and architecture
using the operator's cosign installation, with the same signer checks as the
host, then stages the replacement beside the current executable. Offline CLI
updates take the same `--offline`, `--trusted-root` and `--to` options. It
refuses a release older than the running CLI or than the highest release it
has installed, recorded in `self-update.json` of the CLI's configuration
directory, unless `--allow-older` is given.

**Certificates (L-14).** The certificates the installer generates (the API's,
the identity provider's when no `oidc_cert` is given, and the private
services' when no `interop_certs` is given) last 365 days. Each update renews
those that expire within 30 days: the API's and the identity provider's keep
their keys, the private services get new authorities. The configure phase
lists them in `renewed_certificates`. A renewed self-signed API certificate
must be given again to the clients that pin it (`context add --ca`).
`agentcapsule host diagnose certificates` reports, for every certificate,
its expiry, the days left, `ok`, `renewal_due` or `expired`, and whether an
update renews it (`update`) or the operator does (`operator`).

The archive and restore-apply commands stop the maintenance worker while the
one-shot operator process owns its listeners. They resume it when it was
previously running. A restore test runs beside the worker and reports its
archive digest, size and authority checks in the operation's storage result.
When restoring the installation's starter agent, add `--verify-starter` to
`restore apply`. The operation submits a fresh echo request after restoring
the volume and records the agent and invocation IDs. If the echo fails, a
resume retries that check from the completed restore checkpoint.

To qualify two signed builds on a dedicated instance, the repository provides
`scripts/verify-cli-host.py`. Pass the two asset directories and versions, the
CLI, an installation profile with backup repositories and a command that
reboots only that instance. The report records the guest boot IDs during the
interrupted installation and after the upgrade, the recovered checkpoints,
the encrypted-volume checks and a fresh invocation on the restored agent.
It checks the update's guest record and reports `guest_changed`. With
`--rollback`, it ends with a rollback plan to the first build. The plan must
be refused when the guest changed. Otherwise it is applied, or refused for
another difference, and an applied rollback's guest record and invocation
are checked.

Run `agentcapsule host diagnose images` to compare the service containers with the active release's image inventory. The report names each service and its immutable image ID. With Docker's containerd image store, the helper exports the image by that ID to a temporary file and checks the OCI configuration digest inside it. The disk space is released after each image. The qualification checks this report after installation and again after the upgraded guest reboots.

### Development qualification on WSL2

On 19 November 2026, a network-isolated Ubuntu 24.04 instance in WSL2 installed the development assets offline and booted Firecracker on KVM. Resuming the interrupted installation preserved the original operation. The API verified the starter's echo and pgBackRest verified full encrypted backups in two local repositories. The host reported `off_host_backup_verified: false` for those destinations.

The operator upgraded the server from `v0.1.0-dev.2` to `v0.1.0-dev.4`. PostgreSQL applied migrations 53 and 54, and the original probe agent returned a new echo. The `v0.1.0-dev.5` Linux CLI resumed the operation after fixing the Keycloak service restart. The realm's HTTPS discovery document was available again after a second, explicit service restart.

MonApp's HTTP acceptance client then used the installed API, Keycloak and worker. The test provisioned three agents for Alice and Bob, checked the response from the starter harness, enforced the private-result boundary and confirmed Alice's revocation. [Application scenario](api/applications.md) · [KVM batch measurements](api/deployments.md#measured-deployment-on-wsl2-with-kvm)

After the upgrade, the Ubuntu instance booted again from its existing disk. The test recorded a different guest boot ID, confirmed API and OIDC readiness over HTTPS and received a fresh echo from the original agent. The CLI archived its 128 MiB encrypted volume locally. `restore test` verified the manifest, digest, volume, copy and key. `restore apply` advanced the volume from incarnation 1 to 2 and reported zero lost outcomes. The same agent then answered a new invocation from the restored volume.

On 19–20 November, the same instance upgraded from `v0.1.0-dev.4` to the signed `v0.1.0-dev.6` server. The `dev.7` Linux CLI compared all 54 migration records with the live PostgreSQL ledger before applying the update. Both encrypted local backup sets passed verification. The original starter agent returned a fresh echo after activation.

The runtime check identified the containers for Directory, HAProxy, OASF, SLIM and Keycloak, plus the OASF schema initializer that exited successfully. The Docker containerd store returned `sha256:fd4266fc…` for Directory's image and `sha256:aa27974a…` for its OCI configuration. Exporting the running container’s immutable image verified that configuration against the signed media. The engine reported the same 15 ordered layer digests as the media. On the upgraded server, the CLI restored the original 128 MiB volume from incarnation 2 to 3, reported zero lost outcomes and received another echo from the same agent. The guest reboot reported above was on `dev.4`. [Signed development media](release.md#signed-linux-development-build-v010-dev6) · [Candidate image qualification](release-image-qualification.md)

MonApp then repeated the Alice and Bob scenario on the installed `dev.6` API and Keycloak 26.8.2. The CLI verified the registered issuer's published RS256 key and both members signed in using authorization code with S256 PKCE. The HTTP client exercised two distinct personal agents, their shared Support agent, private result access and the effect of Alice's departure. The CLI rotated the application's provisioning credential, revoked the registration and verified that the revoked registration failed its check. The run disabled its test organizations and removed its temporary Keycloak realm. [MonApp HTTP acceptance scenario](api/applications.md)

On 20 November, the same Ubuntu instance upgraded from `dev.6` to `dev.12`. The test verified the media signature and all 45 payloads, then signed the identical index with the development key already trusted by the instance. After the upgrade, the live PostgreSQL ledger matched all 55 signed migration records and both local backup sets passed verification. Ubuntu rebooted from the same disk, the WSL host kept its boot ID, and the original starter answered a new invocation. The CLI checked all six service images against the installed release. [Signed dev.12 media](release.md#signed-linux-development-build-v010-dev12)

On the upgraded instance, the CLI resized a standalone agent from 1 vCPU and 256 MiB to 2 vCPUs and 384 MiB. The test read the running Firecracker configuration and verified that generation 3 answered with the same encrypted 128 MiB volume. In a separate check, the CLI archived and restored the original starter's volume. Its incarnation advanced from 3 to 4, the restore reported zero lost outcomes, and the same starter answered a fresh invocation.

The final MonApp HTTP run provisioned three agents and authenticated Alice and Bob through Keycloak. It verified private result access, confirmed Alice's revocation after departure, and revoked the application's registration. The run disabled its two test organizations and removed its temporary Keycloak realm. All seven checks passed on `dev.12`. Both PostgreSQL backup repositories remained on the same physical host. [CLI progress](plan-cli.md#suivi-du-chantier)
