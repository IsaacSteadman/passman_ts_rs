# Owner-signed releases

## Establish trust once

On a trusted computer with a reviewed checkout, apply the Tokio patch as
described in the README. Build the verifier independently. Keep this binary,
a reviewed copy of `scripts/verified-client.py` and the public key with your
offline recovery media. A verifier supplied by a download cannot establish
trust in that download.

```sh
cargo build --release --locked --bin passman-release
target/release/passman-release keygen /offline/owner.seed /offline/owner.pub
```

Key generation is a one-time owner operation. Store the seed offline on
encrypted media, separately from the deployment and cloud backup keys.
Keep a second protected copy. Record the public fingerprint independently.
Install the trusted verifier and public key on the deployment host.

```sh
sudo install -D -m 0755 target/release/passman-release /usr/local/bin/passman-release
sudo install -D -m 0644 /offline/owner.pub /usr/local/share/passman-ts-rs/owner.pub
```

## Build and sign

Run `scripts/release.sh` as an ordinary user on a reviewed commit. If
distributing Android, build with the existing private Android release
keystore, check the APK with Android's apksigner, then put the final signed
APK in the bundle before signing the directory. Include final extension
packages there too. Do not package local configuration, seeds or keystores.
Transfer the complete bundle to the offline signer and inspect its contents.

```sh
passman-release sign /offline/owner.seed /media/bundle
passman-release verify /offline/owner.pub /media/bundle
```

The manifest lists relative paths and SHA-512 hashes. Ed25519 and ML-DSA-65
must both verify. The verifier rejects extra files, modified or missing
assets and symlinks. Preserve the exact directory when distributing it.
Use a fresh protected directory, and verify again before running the
installer, opening the APK or executing a recovery helper. Never run the
deploy script from an unverified checkout as root.

## Moving an existing unsigned installation

Make and independently verify a protected copy of the new signed bundle
using [the deployment guide](../deploy/README.md). Keep a separate backup
of the current data. For this one-time transition use the old installed tool,
which must preserve the manifest files. Check staging before promoting.

```sh
B=/root/verified-release
sudo passman-deploy deploy staging "$B"
sudo /usr/local/bin/passman-release verify /usr/local/share/passman-ts-rs/owner.pub /opt/passman-ts-rs/live/staging/release
# After testing staging and authorizing the production upgrade
sudo passman-deploy promote
sudo /usr/local/bin/passman-release verify /usr/local/share/passman-ts-rs/owner.pub /opt/passman-ts-rs/live/production/release
sudo "$B/deploy/passman-deploy" install
```

Until installation completes the old units lack the startup check and the
new backup service is unavailable. Enroll only after installation. If the
old deploy tool cannot preserve the signed tree, use a fresh installation
and restore trusted data. Never sign an unknown live tree to pass this check.

The new installer verifies existing releases before replacing units.
Activation and service startup check signatures again. Unsigned rollback
targets are rejected. Any older signed release is still eligible, including
ones with known defects. Check the printed commit and manifest digest
against the intended release. Dirty builds cannot be signed.

## Verified browser

Run the independently trusted launcher with a local signed copy. Omit
`--server` for offline recovery. Use a fresh private browser window and
close it before exiting the launcher. Do not save a device login or
subscribe to push on this temporary origin.

```sh
python3 -I scripts/verified-client.py /usr/local/bin/passman-release /offline/owner.pub /media/bundle --server https://pm.example.com
```

The launcher verifies the bundle, checks the loaded web files against the
verified hashes and serves those bytes from memory on loopback. It checks
the upstream's advertised manifest against the local release and only
proxies data API requests to that HTTPS origin. The built-in Android pages
are covered by the signed APK and outer release manifest. The normal web
URL still trusts the host to deliver client code.

The public endpoints `/.well-known/passman/manifest` and
`/.well-known/passman/signature` identify a signed release. A compromised
host can replay those files. They do **not** attest the running executable,
prove freshness or replace independent client verification. A remote
execution guarantee would need a separate measured-boot attestation
mechanism. Check the expected release commit before use.

## Publication checklist

Run `python3 scripts/check-public-history.py` against the complete local Git
history, inspect flagged locations, review author information, third-party
licenses and distribution artifacts. The script only checks selected
patterns in reachable local objects. It cannot certify that every credential
has been found or examine hosted metadata, private forks or CI logs.
Publish the source and signed artifacts separately from all live data.

## Client signing

A standalone offline vault can hold one owner seed. Choose **Release
signing** to generate it or import an existing 32-byte owner.seed. Save
the encrypted vault, reopen it and compare the fingerprint before trusting
the exported owner.pub. Protect any plaintext seed export and restrict it
to mode 0600 before using the command line. The normal web client supports
signing after a trust acknowledgment. This warning cannot prevent a hostile
server from reading a key when you unlock the vault. Use an
independently trusted client for production keys.

On the trusted build machine prepare the manifest after finalizing the bundle.

```sh
passman-release prepare /media/bundle /media/bundle/MANIFEST.json
```

Transfer MANIFEST.json to the client. Inspect the paths and compare the
entire SHA-512 digest with the trusted build output over an independent
channel. Approve the manifest and save MANIFEST.sig next to MANIFEST.json.
The client verifies the signature on the manifest. It does not inspect
the actual binaries. Before executing any file, independently verify all
files with the previously pinned key.

```sh
passman-release verify /offline/owner.pub /media/bundle
```

Use either this workflow or the CLI sign command on a fresh unsigned
bundle. Both refuse to overwrite an existing manifest.
