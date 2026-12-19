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
| releases (root-owned)        | `/opt/passman-ts-rs/releases/<commit>-<time>/`, with `production` and `staging` links   |
| data (each env's own user)   | `/var/lib/passman-ts-rs[-staging]/versions/<time>-<release>/`, `current` links to one   |
| config of the tool           | `/etc/passman-ts-rs/deploy.json` (root, 0600)                                           |
| backups                      | `/var/backups/passman-ts-rs/<env>/<env>-<time>.tar.zst` (root, 0700)                    |
| units                        | `passman-ts-rs.service`, `passman-ts-rs-staging.service`, `passman-ts-rs-backup.timer` |
| nginx                        | `/etc/nginx/conf.d/passman-ts-rs[-staging].conf`                                        |
| the tool                     | `/usr/local/sbin/passman-deploy` (→ `/usr/local/lib/passman-ts-rs/`)                    |

A data directory holds `config.json`, `policies.json` and `server_data/`.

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
  it was (the last 10 for production, 5 for staging). A timer also archives
  each environment's data daily at about 03:30 (30 kept for production, 7
  for staging). A shared vault change writes several files, so a copy is
  only taken with the service stopped: it's down for the few seconds that
  takes (clients retry). They're on the same disk: copy
  `/var/backups/passman-ts-rs` elsewhere too.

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

3. Build a release, then install from it and deploy it to staging:

   ```sh
   scripts/release.sh            # prints target/bundles/passman-ts-rs-<commit>
   B=target/bundles/passman-ts-rs-<commit>
   sudo $B/deploy/passman-deploy install --config deploy/deploy.json
   sudo passman-deploy deploy staging $B
   sudo passman-deploy show-password staging   # to create accounts
   ```

4. Try staging, then `sudo passman-deploy promote`.

## Releases

```sh
git commit …; scripts/release.sh
sudo passman-deploy deploy staging target/bundles/passman-ts-rs-<commit>
# try it at the staging domain, then
sudo passman-deploy promote
```

`deploy` and `promote` stop the service, copy its data into a new version,
switch to the release and wait up to 30 seconds for it to answer (as that
release); if it doesn't, or anything else goes wrong (Ctrl-C included), they
switch back to exactly the previous release and data (the failed run's data
is kept as `<version>.failed`) and say why (from the journal). A run that's
killed outright is noticed, and squared up with what's running, by the next
one. One `passman-deploy` runs at a time (the backup timer included).

- `sudo passman-deploy status`: what runs where, earlier releases, backups.
- `sudo passman-deploy rollback production`: the previous release, with
  the current data. `--data` also goes back to (a copy of) the data as it
  was before the last deploy (what changed since is kept in the newer
  version). Running it again goes back one more.
- `sudo passman-deploy seed-staging --yes`: gives staging a copy of
  production's accounts, vaults and policies (keeping staging's own config,
  server access password and push key), to try a release on real data.
  Production is stopped for the few seconds the copy takes. Vaults are
  encrypted in the browser, so the server never sees what's in them either
  way.
- `sudo passman-deploy backup [ENV…]`: archive now (what the timer runs).
- `sudo passman-deploy restore ENV ARCHIVE`: runs `ENV` (on its current
  release) with the data from a backup archive. The data before is kept:
  `rollback ENV --data` goes back to it.

When `deploy/` changes (the tool or its templates), run `install` from the
new release (`sudo $B/deploy/passman-deploy install`) to update the tool,
units and nginx configuration; it restarts the services and checks they
answer. If any of that fails, it puts the previous installation back. It
won't change a deployed environment's `unit` or `user` (that would start it
on new, empty data).
