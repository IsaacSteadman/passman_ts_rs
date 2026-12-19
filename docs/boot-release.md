# Boot key release

A machine whose disks are encrypted with a key kept only in a Passman vault
(RM4A, see its `docs/crypto/key-release-protocol.md`) asks for the key on
every boot. Its owner sees the request in the web app (and as a push
notification), with what the machine's TPM says it booted, and approves or
denies it. The key travels from the owner's browser to the machine encrypted
to a one-time key the machine made for that boot; the server only passes
messages and never sees it.

The code is in `passman_crypto/src/boot.rs` (shared by the server, the
browser through WebAssembly, and the machine's side), `src/boot.rs` and
`src/routes/boot.rs` (the server) and `frontend/bootRelease.ts` (the web
app). `examples/boot_sim.rs` is a simulated machine.

## Keys

| Key              | What it is                                                 | Where it lives                                                                             |
| ---------------- | ---------------------------------------------------------- | ------------------------------------------------------------------------------------------ |
| disk key         | the symmetric key (64 bytes for RM4A)                      | a *Symmetric key* cell in the owner's vault                                                |
| key id           | first 16 bytes of HMAC-SHA3-256(disk key, "rm4a key-id v1") | the disk's header; names the key without revealing it                                      |
| AK               | the TPM's attestation key (P-256 or RSA ≥ 2048)            | the TPM; its public key in the enrollment                                                  |
| DK               | device key, Ed25519 + ML-DSA-65                            | sealed to the machine's TPM; public key in the enrollment                                  |
| VK               | release key, Ed25519 + ML-DSA-65                           | its secret in the owner's vault (`boot.machines[id].vkSecret`); its public key in the UKI  |
| one-time key     | ML-KEM-768 + X25519                                        | the machine's memory, one per request                                                      |

A hybrid (DK, VK) key is made from a 32-byte secret: HKDF-SHA3-256 with
salt `rm4a hybrid signing key v1` gives the Ed25519 secret (info `ed25519`)
and the ML-DSA-65 seed (info `ml-dsa-65`). Its public key is a version byte
`0x01`, then Ed25519's 32 bytes, then ML-DSA-65's 1952 (1985 bytes in all).
A signature is Ed25519's 64 bytes then ML-DSA-65's 3309; Ed25519 signs
`context ‖ 0x00 ‖ message`, ML-DSA-65 signs `message` with `context` as its
FIPS 204 context string, and both must verify. A key's fingerprint is
SHA3-256("rm4a key fingerprint v1\0" ‖ public key), in hex.

The one-time public key is ML-KEM-768's encapsulation key (1184 bytes) then
the X25519 public key (32).

## Enrolling a machine

When it's installed, the machine prints its enrollment:

```json
{
  "v": 1,
  "machineId": "rack-1",
  "akPublicKey": "-----BEGIN PUBLIC KEY----- … (or base64url DER)",
  "dkPublicKey": "<base64url, 1985 bytes>",
  "ekCertificates": ["-----BEGIN CERTIFICATE----- …"],
  "pcrs": { "bank": "sha256", "values": { "0": "<hex>", "2": "<hex>", … } }
}
```

A machine id is 1 to 63 lowercase letters, digits and dashes, not starting
with a dash. In the web app, *Boot Key Release → Enroll machine…* takes this,
the symmetric key cells it may be sent, and a name for its PCR values. The
browser makes the VK, keeps the machine (policy, VK secret, EK certificates)
in the vault, and registers the policy on the server:

```json
{
  "machineId": "rack-1",
  "akPublicKey": "<base64url DER>",
  "dkPublicKey": "<base64url>",
  "vkPublicKey": "<base64url>",
  "enforcedPcrs": [0, 2, 4, 7, 11],
  "pcrSets": [{ "name": "enrolled", "values": { "0": "<hex>", … } }],
  "keyIds": ["<hex>"]
}
```

*Download VK* saves VK's public key (the 1985 raw bytes) for the machine's
boot image. A machine has 1 to 4 disk keys and up to 16 approved PCR sets,
with different names; every set must have a value for each enforced PCR.
Sets keep the values of every PCR reported, so a PCR that's only reported
now (like PCR 1) can be enforced later with *Enforced PCRs…*.

## A boot

1. `POST /boot/v1/challenge` `{"machineId": "rack-1"}` →
   `{"nonce": "<base64url, 32 bytes>", "expiresInSecs": 300}`. A nonce is
   good for one request, for 5 minutes, and only until a request with
   another of the machine's nonces is taken (so a request held up on its
   way can't replace a newer one).
2. The machine makes a one-time key and a check-in key (a hybrid Ed25519 +
   ML-DSA-65 signing key, like DK; `boot_sim` derives it from the one-time
   secret as SHA3-256("rm4a-check-in-key" ‖ secret), but only its public
   key is in the protocol), has its TPM quote the SHA-256 PCR bank (RM4A's:
   0, 1, 2, 4, 7, 11) with qualifying data SHA3-256("rm4a-q" ‖ nonce ‖
   one-time public key ‖ check-in public key), and signs the request with
   DK (context `rm4a-release-req-v1`). What's signed is the frames (each a
   4-byte little-endian length, then the bytes) of: the machine id, the
   nonce, the one-time public key, the check-in public key, the TPMS_ATTEST,
   the TPMT_SIGNATURE, `sha256`, the PCRs (frames of index byte ‖ 32-byte
   value, in index order) and the key ids (concatenated).
3. `POST /boot/v1/request`:

   ```json
   {
     "machineId": "rack-1",
     "nonce": "<base64url>",
     "ephemeralKey": "<base64url, 1216 bytes>",
     "checkInKey": "<base64url, 1985 bytes>",
     "quote": { "attest": "<base64url>", "signature": "<base64url>" },
     "pcrs": { "bank": "sha256", "values": { "0": "<hex>", … } },
     "keyIds": ["<hex>"],
     "signature": "<base64url>"
   }
   ```

   The server checks it against the registered policy (DK's signature, the
   quote's signature by AK, that the quote is of this nonce, one-time key
   and check-in key, that the PCR values are the ones quoted and cover the
   enforced PCRs, that only this machine's keys are asked for) and answers
   `202 {"status": "pending", "nonce": …, "challenge": "<base64url, 32
   bytes>"}`. PCRs that match no approved set don't make it fail: the owner
   is shown the difference. A newer request from the same machine replaces
   the one before.

   The quote's clock info says which boot this is: the TPM's reset count
   changes at every boot (the server only compares it for equality: TPMs
   obfuscate it, consistently, for keys outside the endorsement hierarchy),
   and its clock counts the milliseconds the machine has been on. The server
   keeps the reset count and clock of the boot's first request with the
   machine. A boot gets **72 hours by the TPM's clock from its first
   request**: a later request in the same boot (the machine was offline for a
   while, or `rm4a-unlock` started again) gets what's left, and one after the
   72 hours gets `410 {"type": "E_TOO_LATE"}`; only a reboot asks again. A
   new boot (another reset count, or a clock that went back) starts over.
4. The owner is notified (about a machine back in a boot that already
   asked: at most once every 10 minutes, a restart of the server included), and the web app shows the request, when it
   was last checked in, and when its boot first asked. The browser
   checks it again with the policy from the vault (not the server's copy) and
   shows which approved set the PCRs match, or the closest and how each PCR
   differs. *Approve* sends the keys; *Approve and trust these PCRs* also
   adds the request's values as an approved set (after a kernel or firmware
   update); *Deny* asks for a reason, which the machine is shown.
5. Approving, the browser encapsulates to the one-time key (ML-KEM-768's
   ciphertext `ctKem`, and `ctX`, a fresh X25519 public key), derives the AES
   key as HKDF-SHA3-256(no salt, ss_kem ‖ ss_x, info = frames of
   `rm4a-release-v1`, nonce, one-time public key, ctKem, ctX), encrypts each
   disk key with AES-256-GCM (nonce: 8 zero bytes then the key's index as a
   big-endian u32; AAD: frames of nonce, machine id, key id), and signs with
   VK (context `rm4a-release-resp-v1`) the frames of machine id, nonce, ctKem,
   ctX and the keys (frames of the frames of key id and ciphertext). The
   server checks VK's signature before passing it on.
6. While it waits, the machine checks in: `POST /boot/v1/check-in?wait=55`
   with

   ```json
   {"nonce": "<the request's>", "challenge": "<the latest>", "signature": "<base64url>"}
   ```

   signed with the check-in key (context `rm4a-check-in-v1`) over the frames
   of the machine id, the nonce and the challenge. It waits up to 55 seconds
   for the answer, then gives one of these, each with the `"challenge"` the
   next check-in signs:

   ```json
   {"status": "pending", "challenge": "…"}
   {"status": "approved", "response": {"ctKem": "…", "ctX": "…", "keys": [{"keyId": "<hex>", "ciphertext": "<base64url>"}], "signature": "…"}, "challenge": "…"}
   {"status": "denied", "reason": "not this time", "challenge": "…"}
   {"status": "expired", "challenge": "…"}
   ```

   A challenge works once; a check-in signing an older one gets `409
   {"type": "E_CHALLENGE", "challenge": <the latest>}` and should sign that.
   A check-in for a request that's gone, or that a newer request from the
   machine replaced while it waited, gets a 404.
   Only the request's check-in key can keep it alive, so nobody who has seen
   the nonce can.

   The machine checks VK's signature with the public key in its boot image,
   decapsulates, decrypts, and checks each key against its id. It keeps its
   one-time and check-in keys in memory while it waits (a reboot loses them,
   and starts a new request). An answer can be fetched for 5 minutes after
   it's given.

   **A request lasts only while its machine checks in.** One without a
   check-in for 2 minutes is deleted (from disk too) and disappears from the
   owner's list; the audit log says so. When the machine is back it asks
   again (step 1), in the same boot, and gets the rest of its 72 hours. So the
   owner only sees requests from machines that are online and waiting now.

   Requests are kept on disk while they last, apart from the account data
   (`PASSMAN_BOOT_REQUESTS_DIR`; under the deployment's systemd state
   directory, not in `server_data`), so they aren't in backups or copied
   between deployments: a restart of the server (a deploy, a backup) keeps
   them, and the machine's next check-in gets a 409 with a new challenge
   (challenges are only kept in memory). Only the deny token's hash is
   stored. A machine that can't connect, or gets a 5xx or 429, should wait a
   few seconds and check in again; a 404 means the request is gone and it
   starts over from step 1.

Failures are `{"type": "E_…", "message": …}`. An unknown machine, a request
that fails the checks or a check-in with a bad signature (`E_REFUSED`)
counts as a failed login for the client's IP in the rate limiter, so machine
ids can't be found by guessing and the endpoints can't be used to make the
server do much work. A check-in for a request that's gone (404), a stale
challenge (409) and a boot past its 72 hours (410) don't: they're what a
real machine gets.

The owner's routes take the account's credentials like the rest of the API:
`GET /boot/v1/machines`, `PUT` and `DELETE /boot/v1/machines/{id}`,
`GET /boot/v1/machines/{id}/audit`, `GET /boot/v1/requests`,
`POST /boot/v1/requests/{nonce}/approve` (the response above) and
`POST /boot/v1/requests/{nonce}/deny` `{"reason": …}`.

## Notifications

A boot request is pushed to every device where the owner turned on
notifications (*Boot Key Release → Notifications*), with the Web Push API,
so it works in browsers and installed web apps that support it (Chrome,
Edge, Firefox, and Safari on macOS, and on iOS 16.4 and later for the web app
added to the home screen). The Android app's web view doesn't do Web Push;
use a browser on the phone for notifications.

Notifications are end-to-end encrypted twice:

- **Post-quantum, by Passman.** When a device subscribes, it makes an X-Wing
  (ML-KEM-768 + X25519) key and sends the public half; the server
  encapsulates to it and keeps only the shared secret, from which both derive
  the notification key (HKDF-SHA256, salt `passman push v1`, info the
  subscription id). The device keeps the key in IndexedDB as a
  non-extractable WebCrypto key. Every notification is
  AES-256-GCM-encrypted with it (AAD: the subscription id) before it leaves
  the server.
- **By Web Push** (RFC 8291, `aes128gcm`, with VAPID, RFC 8292), so the push
  service (Google's, Mozilla's, Apple's, Microsoft's) only sees ciphertext
  of a fixed size.

The notification says which machine, when, from which IP, and whether its
PCRs match an approved set. Its *Deny* button denies the request without
unlocking the vault (with a single-use token in the notification); approving
always opens the app, as only the unlocked vault holds the disk key and VK.

Push is off unless `PushContact` is set in `config.json` (a `mailto:` or
`https://` contact for the push services, sent in VAPID's `sub`). The server
only sends to the push services in `PushHosts` (`fcm.googleapis.com`,
`updates.push.services.mozilla.com`, `*.push.apple.com`,
`*.notify.windows.com` by default), so it can't be made to send requests
elsewhere. Its VAPID key is kept in `server_data/.push/vapid.json`.

## Trying it

```sh
cargo build --release --example boot_sim
B=target/release/examples/boot_sim
$B enroll --state sim.json --id rack-1 > enrollment.json   # paste into "Enroll machine…"
# after enrolling: "Download VK" in the machine's card saves rack-1-vk.pub
$B boot --state sim.json --server http://localhost:8080 --vk rack-1-vk.pub --key-id <hex>
$B boot … --change-pcr 4   # as after a kernel update: the PCRs won't match
```

`boot` waits for the owner, checking in, then prints `{"status":
"approved", "keys": …}` and exits 0, or prints the denial or error and exits
2. Each run is a new boot; `--same-boot 1` runs again in the boot before (as
`rm4a-unlock` starting over would), which gets what's left of its 72 hours. `tests/boot.spec.ts`
runs through enrolling, approving, a PCR change and denying with it.

## Limitations

- **Recovery.** A full encrypted personal backup now contains the original
  release secrets, policies and disk-key tables. Plain exports lack the
  release secrets. After restoring, check the
  enrolled keys and PCRs against trusted records before using **Update server**
  on a replacement server. A file cannot establish that it contains the
  latest policy. Server ownership, audit records and first-request clocks
  are outside the personal vault. Use the deployment backup for server state.
- **Sharing.** Copying an enrollment gives recipients the private release key.
  The current server still routes requests to the registered account. Sharing
  doesn't grant server approval permissions or change the signed boot image.
  Removing a member cannot revoke a copied secret. To revoke a release key,
  replace it and update the trusted public key in the signed boot image.
  Rotate any disk keys exposed to that member too.
- **AK isn't proven to be in the TPM.** The enrollment's AK is trusted as the
  owner pastes it (from the machine's console, at install); there's no
  `TPM2_ActivateCredential` exchange with the EK. The EK certificates are
  kept for reference only.
- **Intrusion state** isn't reported yet (RM4A iteration 2); the request
  view says so.
- **AK and the TLS certificate are classical** (ECC or RSA). DK's ML-DSA-65
  signature over the whole request, the ML-KEM-768 key exchange and VK's
  ML-DSA-65 signature are what protect against a quantum attacker; DK is
  sealed to the same PCRs the quote covers.

## Direct Android recovery

A full personal backup can approve a boot without a live server. It must
contain the machine enrollment and the requested symmetric keys in the same
vault. Keep a fresh encrypted copy after changing either. Use a trusted
Android device with the independently verified app. On first launch choose
offline recovery, open the personal copy, and expand the machine. Connect
the phone via USB Ethernet or another private link and choose its interface.

The machine listens on **TCP 49372**. Enter a local IP or an Ethernet MAC.
The MAC shortcut assumes that the boot image configures the interface with
modified EUI-64 link-local addressing (Linux addr_gen_mode 0). For stable
privacy addresses, enter the actual IPv6 address without the scope suffix.
The app applies the selected interface's scope. The address locates the
machine. Its enrolled device key, TPM signature and PCR policy authenticate
the request. If Android does not configure the adapter or Wi-Fi isolates
clients, use a relay.

For example, on a trusted workstation with phone-facing address
192.168.1.10, forward to the target on the SSH host's eth0 interface.

```sh
ssh -N -o ExitOnForwardFailure=yes -L '192.168.1.10:49372:[fe80::211:22ff:fe33:4455%eth0]:49372' user@relay
```

Restrict the forwarding listener to the phone on a private network. Enter
192.168.1.10 in the app. Close the tunnel after use. The relay can observe
machine metadata or deny service. Only the requesting machine can open the
answer. Confirm the target on its console and check the backup date before
approving. Offline copies cannot learn later revocations or update the
server audit. There is no 72-hour boot limit for direct recovery. A single
exchange expires after two minutes and a new attempt requires a new quote.

### Boot image integration

`passman_crypto::direct::listen` accepts only scoped IPv6 link-local or
loopback binds. Enable it deliberately in a signed boot image. Accept one
connection at a time and call `direct::exchange` with the pinned release
public key and a callback which generates a fresh one-time secret, obtains
a real TPM quote and signs the corresponding ReleaseRequest with DK. See
`boot::client` and `examples/boot_sim.rs`. Retry failed exchanges with a
new connection, rate-limit failures and close the listener on unlock.
Do not log keys. The simulator uses a software TPM and prints the result
for testing. Never use it as the real unlock program.

1. Android sends ASCII `PMB1` and 32 random bytes.
2. The machine replies with a big-endian u32 byte count and UTF-8 JSON
   ReleaseRequest for those bytes. Both JSON frames are limited to 64 KiB.
3. Android checks the nonce, machine, device signature, quote, key list,
   and an exact approved PCR set. It warns if the TPM clock is unsafe. After explicit confirmation
   it sends a similarly framed ReleaseResponse, as in online approval.
4. The machine checks the signature, decrypts and checks key IDs, then
   returns ASCII `OK`. The acknowledgement is informational only. Verify
   actual startup on the console.

Retry binding after EADDRNOTAVAIL while the cable is absent or the address
is tentative. Rebind on carrier changes. A peer can request a quote before
proving identity, observe PCRs, and occupy a slot. Restrict access to a
trusted link and rate-limit new attempts. Cancel obsolete attempts before
accepting a replacement. Keep the phone awake. A VPN blocking local traffic
or an Android kernel without an adapter driver or a usable route may require
a relay. Test the planned phone and physical adapter before relying on them.
