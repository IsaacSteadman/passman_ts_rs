# Deploying

`passman-deploy` runs passman_ts_rs on one Linux host with systemd and nginx:
a **staging** service that releases go to first, and a **production** service
that a release is promoted to once it works on staging. What's specific to a
host (domains, certificates, ports) is in a `deploy.json` that isn't in git
(see `deploy.example.json`); each environment's server access password is
made at install and kept in its data directory.

## Layout

| What                         | Where                                                                                  |
| ---------------------------- | -------------------------------------------------------------------------------------- |
| releases (root-owned)        | `/opt/passman-ts-rs/releases/<commit>-<time>/`                                          |
| what runs                    | `/opt/passman-ts-rs/live/<env>` → `deployments/<id>/` (`release` and `data` links)      |
| data (each env's own user)   | `/var/lib/passman-ts-rs[-staging]/versions/<time>-<release>/`                           |
| boot key release requests    | `/var/lib/passman-ts-rs[-staging]/boot-requests/` (not in backups or data versions)     |
| config of the tool           | `/etc/passman-ts-rs/deploy.json` (root, 0600)                                           |
| backups                      | `/var/backups/passman-ts-rs/<env>/ (.tar.zst or .pmbackup)` (root, 0700)                    |
| units                        | `passman-ts-rs.service`, `passman-ts-rs-staging.service`, `passman-ts-rs-backup.timer` |
| nginx                        | `/etc/nginx/conf.d/passman-ts-rs[-staging].conf`                                        |
| the tool                     | `/usr/local/sbin/passman-deploy` (→ `/usr/local/lib/passman-ts-rs/<commit>-<time>/`)    |

A data directory holds `config.json`, `policies.json` and `server_data/`.
The units run `live/<env>/release/bin/passman_ts_rs` on `live/<env>/data`,
so one link says both what release an environment runs and on which data.

## Hardening

- **Its own users.** Each environment's service runs as a system user of its
  own (`passman-ts-rs`, `passman-ts-rs-staging`), owning only its data
  directory (0700, files 0600). The code is root-owned and read-only to them.
- **systemd sandboxing.** No capabilities, no new privileges, a read-only
  system with only the data directory writable, no access to home
  directories, the other environment's data, the backups or the tool's
  config, private /tmp, devices, IPC and users, a system call filter, no
  W+X memory, IPv4/IPv6/Unix sockets only, and 1 GiB of memory at most
  (`systemd-analyze security passman-ts-rs` rates it 1.1, "OK").
- **nginx.** TLS 1.3 only, with X25519MLKEM768 (hybrid post-quantum) key
  exchange preferred; HSTS (redirecting plain HTTP is left to the host's
  catch-all port 80 server, as a port 80 server here would become the
  default for every host); only static files
  compressed (not API responses, against BREACH). The server listens on
  127.0.0.1 only and takes the client's address from `X-Real-IP` for rate
  limiting. Behind a TCP relay that passes TLS through (see `proxyProtocol`
  below), nginx takes the client's address from the relay's PROXY protocol
  header, believed only from the relay's own addresses.
- **No secrets in logs.** Credentials only travel in headers and bodies.
  nginx's access log leaves out query strings (which hold usernames; nginx's
  error log, which only gets errors such as the server not answering, does
  include the failing request's line); the server logs errors, not
  requests, to the journal.
- **Backups.** Every deploy, promote, rollback, restore and seed makes a new
  data version from a copy of the current one, so earlier data is kept as
  it was (the last 10 for production, 5 for staging; see "Data is never
  lost" for which ones are dropped). The timer checks every five minutes and archives
  changed data at the configured interval (default six hours, adjustable
  from one to six). It keeps 30 production and 15 staging archives by
  default. The change token covers file identity, size and change times,
  including boot audits and push settings. It is sampled before capture so
  edits during compression trigger a later backup. The service drains
  writers and briefly pauses mutations and boot approvals while copying,
  then resumes before compression. Reads of personal vaults continue.
  Scheduled backups fail if the live capture socket is unavailable. Install
  the new unit templates and restart the updated server to enable capture.
  Existing deployments also archive their previous data before stopping the
  service. Only releases without the capture socket use the stop window.
  Edits after capture remain in the data version copied at shutdown. All
  local archives count toward retention, including pre-deploy archives. Backup failure blocks promotion unless you deliberately run
  `promote --allow-failed-backup` in an emergency. Staging warns and proceeds.
  These local copies share a disk with the service. Waiting boot key release
  requests are left out: they last only while their machines check in
  (minutes at a time, and a machine asks again), so they're kept in
  `boot-requests/` beside the data versions, not in them.

## First time

1. DNS records for both domains, pointing at the host or at a relay in
   front of it (the nginx servers here listen on IPv4 only, so point AAAA
   records only at a relay that takes IPv6), and certificates that cover
   them. A wildcard certificate covers one level: `*.example.com` covers
   `pm.example.com` and `pm-staging.example.com`, not
   `pm.staging.example.com`, which needs its own. With certbot and
   Cloudflare DNS, for example:

   ```sh
   sudo certbot certonly --dns-cloudflare \
       --dns-cloudflare-credentials /etc/letsencrypt/cloudflare.ini \
       -d pm.staging.example.com
   ```

   An environment whose certificate doesn't cover its domain isn't added to
   nginx (the rest of the install goes ahead); run `install` again once it
   does.

2. Copy `deploy/deploy.example.json` to `deploy/deploy.json` and fill it in.
   Each environment needs `domain`, `certificate` and `certificateKey`;
   optional: `port` (3060 and 13060), `unit` and `user` (`passman-ts-rs`,
   `passman-ts-rs-staging`), `pushContact` (`https://<domain>`, the contact
   push services are given; `""` turns notifications off), `allow` (IP
   ranges allowed in nginx; everyone if empty), `nginxConf`,
   `keepDataVersions`, `keepBackups`.

   If the domains point at a relay that passes TLS through to this host
   (nginx's `stream` with `ssl_preread`, HAProxy in TCP mode), every client
   would look like the relay, sharing one rate limit. Have the relay send a
   PROXY protocol header to a port of its own here, and add (at the top
   level, next to `environments`):

   ```json
   "proxyProtocol": { "port": 9443, "trustedProxies": ["100.64.0.7"] }
   ```

   Both environments then also listen on that port, where a PROXY header is
   required, and take the client's address from it when the connection
   comes from one of `trustedProxies` (the relay's addresses as this host
   sees them). Port 443 keeps working without one, for reaching the host
   directly. For nginx as the relay: `proxy_pass <this host>:9443;` and
   `proxy_protocol on;` in the `stream` server that receives the client's
   connection (a relay hop after that one would only pass on its own
   address).

3. Follow the [release trust setup](../docs/release-trust.md) first. Install
   the independently trusted verifier and public key, build, sign offline,
   then verify the protected copy before executing anything from it.

   ```sh
   scripts/release.sh            # builds target/bundles/passman-ts-rs-<commit>
   # After signing offline, use an unused destination under /root.
   B=/root/verified-release
   sudo mkdir -m 0700 "$B" && sudo cp -R --no-preserve=ownership,mode /media/bundle/. "$B/" || exit 1
   sudo chmod -R go-w "$B"
   sudo chmod 0755 "$B/deploy/passman-deploy"
   sudo /usr/local/bin/passman-release verify /usr/local/share/passman-ts-rs/owner.pub "$B"
   sudo "$B/deploy/passman-deploy" install --config deploy/deploy.json
   sudo passman-deploy deploy staging $B
   sudo passman-deploy show-password staging   # to create accounts
   ```

4. Try staging, then `sudo passman-deploy promote`.

## Releases

```sh
git commit …; scripts/release.sh   # as yourself: it needs cargo and npm
# Sign the complete directory offline, then deploy the signed copy
sudo passman-deploy deploy staging /root/verified-release
# try it at the staging domain, then
sudo passman-deploy promote
```

`scripts/release.sh` builds the bundle for the commit checked out,
`target/bundles/passman-ts-rs-<commit>`, points `target/bundles/latest` at
it and ends by printing the commands to deploy it. `deploy` follows the link once and
copies what it points at into `/opt/passman-ts-rs/releases/`, so the bundle
can be deleted after.

`deploy` and `promote` stop the service, copy its data into a new version,
switch to the release and wait up to 30 seconds for it to answer (as that
release); if it doesn't, or anything else goes wrong (Ctrl-C or SIGTERM
included), they switch back to exactly the previous release and data (the
failed run's data is kept as `<version>.failed`) and say why (from the
journal). One `passman-deploy` runs at a time (the backup timer included).

- `sudo passman-deploy status`: what runs where, earlier releases, backups.
- `sudo passman-deploy rollback production`: the previous release, with
  the current data. `--data` also goes back to (a copy of) the data as it
  was before the last deploy (what changed since is kept in the newer
  version). Running it again goes back one more.
- `sudo passman-deploy seed-staging --yes`: gives staging a copy of
  production's accounts, vaults and policies (keeping staging's own config,
  server access password and push key), to try a release on real data.
  Production is stopped for the few seconds the copy takes. This command
  is disabled while either environment is enrolled or has a pending secret.
  An unused secret stops blocking the command after 15 minutes.
- `sudo passman-deploy backup [ENV…]`: force an archive now.
- `sudo passman-deploy restore ENV ARCHIVE`: runs `ENV` (on its current
  release) with the data from a backup archive. The data before is kept
  (`rollback ENV --data` goes back to a copy of it).

## Enrolling deployment infrastructure

Create a normal user first. Run `sudo passman-deploy enroll-infrastructure production`
on the host (use `staging` separately). Enter the single-use output in the
shared vaults panel within 15 minutes. The form appears while enrollment
is pending. If it expires, run the command again. The first member can
write settings and manage members. Ordinary boot approvals need no enrollment
in this vault.

Only invite people trusted with **all** recovery credentials. Every member
can read them, including read-only members. Writers can change the interval
and encrypted contents, including history. Treat history as editable. Managers must also be writers and can change the
destination and uploader credential. The service reads current uploader
settings in plaintext on disk. Its signed copy is covered by the vault
version signature. The reader credential stays encrypted in the browser.
Configuration history holds up to 20 changes in the current membership
epoch and starts over on a membership change. Deleting values or history
does not remove copies from older backups or other devices.

Cloud uploads are opt-in after key activation. Protect local
deployment archives as carefully as the live data directory. Restoring an
archive carrying an infrastructure binding into another environment is refused.

## Updating passman-deploy

Each release carries its own copy of the tool and templates (`deploy/`).
`deploy` doesn't change the installed tool, units or nginx configuration (they
serve both environments); it says when the release's differ, and

```sh
sudo /opt/passman-ts-rs/releases/<release>/deploy/passman-deploy install
```

(from the root-owned copy of the release) puts them in place: the tool goes
into a new directory and `/usr/local/sbin/passman-deploy` is switched to it
in one rename, then the units and nginx configuration are rewritten and the
deployed services restarted and checked. If any of that fails, the previous
installation is put back. Template changes (to the units or nginx) reach
production at that point, not through staging, so try them on staging's
`install` output (`systemctl cat`, `nginx -T`) first. `install` won't change
a deployed environment's `unit` or `user` (that would start it on new, empty
data). Add `--config deploy/deploy.json` to change the configuration.

## Interruptions and power cuts

Every change the tool makes is written to a temporary name, flushed to disk
and renamed into place (and the directory flushed), and what runs is one link
per environment, so a run that's killed, or a power cut, leaves each
environment on either what it ran before or what it was switching to, each a
complete release and complete data. systemd starts the enabled services at
boot as usual. A switch is recorded in `state.json` before it starts, so the
next `deploy`, `promote`, `rollback`, `restore`, `seed-staging` or `install`
finishes it (if it switched and the release answers) or undoes it. Those commands start any service a run stopped and
didn't start again (a copy for a deploy, promote or seed stops one for
a few seconds); `status` shows when either is needed. An interrupted
`install` has to be run again before anything else runs (the backup timer
included). SIGTERM and SIGHUP are handled like Ctrl-C.

The server writes the same way: a file is written under a temporary name,
fsynced and renamed, and the directory fsynced, before a request is answered
as done; a shared vault change that spans several files is ordered so the
server finishes or undoes it when it next loads the vault.

## Data is never lost

The tool deletes a data version only when its content was carried into a
newer one (a deploy, promote or plain rollback copies the live data, with the
service stopped, and runs on the copy), and only beyond the last
`keepDataVersions`. A version that was left behind instead, by `rollback
--data`, `restore`, `seed-staging` or a failed switch, may hold changes the
live data doesn't, so it's kept until you remove it by hand; `status` lists
them. Backup archives beyond `keepBackups` are deleted (the data in them is
in the data versions, or in newer archives).

## Deployment recovery

The initial recipient is pending. In the infrastructure vault, save the
configuration, download a full encrypted personal backup, and reopen that
file with **Verify copy and activate key**. History is optional. The
recovery copy contains the pending private key, so it works immediately
after activation. Keep independent copies on multiple trusted devices.
The signing key is specific to the deployment and readable by the host.
Its public key is pinned in the personal copy. Only the recipient public
key is exposed to the uploader. An administrator who controls the running
host can sign misleading backups, and a compromised web client can steal
unlocked secrets. Keep a verified offline client and test restores.

Before activation, local archives are ordinary private tar.zst files and
contain service secrets. Earlier files remain unencrypted. After activation,
the next backup streams compressed data through X-Wing envelope encryption
and XChaCha20-Poly1305 STREAM into a signed `.pmbackup` file. The backup
directory records that encryption is required, including across rollbacks.
Do not remove that marker. To rotate, choose **Prepare new backup key pair**,
download another personal copy and verify it. Existing keys stay in the
encrypted keyring even if history is omitted. Older personal copies cannot
open archives made for a newer recipient.

On a trusted device, open the offline backup dialog, choose the personal
copy, then choose a deployment archive before unlocking. For archives over
128 MiB or low-memory devices, use a verified native build on encrypted
storage instead. The native command prompts locally and requires Python 3
and zstd. The output is an unencrypted archive containing credentials.

```sh
python3 scripts/recover.py target/release/passman_ts_rs recovery.passman copy.pmbackup restored.tar.zst
tar --zstd -xOf restored.tar.zst backup.json
sudo passman-deploy restore production restored.tar.zst
```

Inspect the environment, release and capture time before restoring. A valid
signature does not prove freshness. Old snapshots can revive revoked
machines or memberships and lose recent audit entries. Keep the restored
server isolated until those registrations and permissions are reconciled.

The preview builds before archive support had no signing identity. Start
with fresh enrollment on an empty installation. Never roll an enrolled
deployment back to such a build. If restored data predates activation, open
the infrastructure vault and verify a full personal recovery copy again
before resuming encrypted backups. The helper checks the retained signed
membership chain from its oldest retained record. As with shared vaults,
the host's copy of that first record is a trust boundary.

## Optional OneDrive for Business

Install the updated deploy tool and units. In the app, follow the Microsoft
cloud setup guide. Use separate folders and application grants for staging
and production. Each environment needs its own uploader and reader.
A write grant allows listing, replacement and deletion. Keep independent
offline copies. Save the destination and credentials, verify a fresh personal
copy, then enable uploads. Repeat verification when the recovery settings
change. The reader is only used by the unlocked Android app.

Run `sudo passman-deploy backup staging` and check the infrastructure vault.
The local job passes only the encrypted file and writer configuration to
a temporary, unprivileged upload service through a root-only Unix socket.
Uploaded means Graph accepted the file. Integrity verified means a full
download matched the SHA-256 of the encrypted bytes. Verify recoverability
separately by opening a copy offline. A failed job leaves the previous
generation unchanged for retry. Members with push enabled receive an alert
on the first failure until success. A stopped host cannot send these alerts.
Monitor the systemd timer independently.

Production uploads are never automatically pruned. Staging tracks the last
15 verified uploads per destination and deletes older tracked items only
with matching ETags. Losing the local index or interrupting an upload can
leave extra objects. Local archive rotation is separate. The Android offline
dialog can list and save encrypted OneDrive copies using the reader app.
Reopen the personal copy with the downloaded archive to verify it.

With OneDrive enabled, production promotion requires successful readback
as well as a local archive. Use the emergency override only after assessing
the local copy. Before rolling back to a release that predates OneDrive
support, disable uploads and save the settings first. A staging object
modified after verification is left alone and removed from tracking.
