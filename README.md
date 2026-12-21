# passman_ts_rs

For deployment and recovery, see [signed releases and the verified web client](docs/release-trust.md),
[deployment backups](deploy/README.md#deployment-recovery) and
[direct Android approval](docs/boot-release.md#direct-android-recovery).

## Building

This project builds against a patched tokio (adds `RwLock::upgrade`, see
`patches/tokio-1.48.0.patch`). Before running any `cargo` command on a fresh
checkout, and after the patch changes, run:

```sh
./scripts/patch-crates.sh
```

It downloads the published crate, verifies its SHA-256, applies the patch and
writes the result to `.patched-crates/` (gitignored), where
`[patch.crates-io]` in `Cargo.toml` points.

## Running the server

The server reads `config.json` and `policies.json` from its data directory
(`PASSMAN_DATA_DIR`, else `CARGO_MANIFEST_DIR`) and keeps its data in
`server_data/` there; it serves the web app from `PASSMAN_DIST_DIR` (else
`dist/` next to `Cargo.toml`). It listens on `127.0.0.1`, on the port in the
`PORT` environment variable (which the deployment sets), else `Port` in
`config.json` (8080 by default), behind a reverse proxy that terminates TLS
and passes the client's address in `X-Real-IP`. See [deploy/](deploy/) for
running it with systemd and nginx.

`config.json`:

| Field                    | Default  | Meaning                                                                 |
| ------------------------ | -------- | ----------------------------------------------------------------------- |
| `ServerAccessPassword`   | required | unlimited access (accounts, shared vaults)                              |
| `MinimumClientVersions` | `{}` | Optional minimum versions, e.g. `{"web":"1.0.0","extension":"1.0.0","android":"1.0.0"}`. When set, UI API requests must identify a client. Static files and machine boot requests remain available. |
| `Port`                   | `8080`   | when `PORT` isn't set                                                   |
| `MaxBufferedUploadBytes` | 256 MiB  | shared vault uploads held in memory at once (more are refused with 503) |
| `RateLimit`              | below    | request rates, bans and throttling                                      |
| `PushContact`            | none     | `mailto:` or `https://` contact for push services; push is off without  |
| `PushHosts`              | below    | push services notifications may be sent to                              |

**Rate limiting.** Each client IP (an IPv6 /64 counts as one) may make
`RequestsPerSecond` requests (20) with bursts of `RequestBurst` (200). Failed
logins (a wrong server or policy password, or a wrong account password)
count against the IP: after `BadIpFailures` (3) within `FailureWindowSecs`
(15 min) it is a "bad" IP, and after `FailuresToBan` (10) it is banned for
`BanSecs` (15 min), twice as long each further time within a day, up to
`MaxBanSecs` (24 h). An account with `AccountFailuresToThrottle` (5) failures
from anywhere is throttled until a window passes without failures: an IP
that hasn't logged into it in the last `TrustedIpDays` (30) waits
`AccountDelaysSecs` (1, 5, 10, 30, then 60 s) before each attempt at it, twice
as long if it's a bad IP, whose failures there then count double. The account
is never locked, so its owner always gets in after a short wait (the apps
wait by themselves), and at once from where they logged in before. Every
table is bounded (`MaxTrackedIps`, `MaxTrackedAccounts`, `MaxIpsPerAccount`).
`"RateLimit": {"Enabled": false}` turns it off, for local testing only.

**Web app headers.** Pages get a Content Security Policy allowing only the
app's own scripts and styles (and, by hash, the page's own inline ones),
WebAssembly, and no framing; every response gets `nosniff` and no referrer.
The web app is served by the server it talks to, so it can't protect against
a compromised server the way the extension and the Android app (whose code
comes with them) do.

## Accounts and keys

An account's keys are derived in the browser from its username and password:
one Argon2id (64 MiB, 3 passes) of the password, salted with the username and
an app-wide salt, split with HKDF into an auth key and an encryption key. The
server only sees the auth key, and stores its SHA-512 (a slow hash would add
nothing: the encrypted vault stored next to it can be attacked at one Argon2id
per guess anyway, and it would let anyone with the server password load the
server). The vault is encrypted with XChaCha20-Poly1305 and carries a revision
number, so a device that has seen a version refuses an older one from the
server.

## Working without a connection

For an online account, use **Remember** before going offline. Unlock the
remembered account to edit its cached personal and shared tables. Pending
changes remain encrypted on the device and sync when the server returns.
Resolve conflicting edits before discarding the device copy. An unremembered
session cannot safely retain pending changes across a reload.

For independent files, choose **Open offline backup or vault** on the login
page, **Open offline backup** during Android setup, or **Offline vaults and
signing** in the extension. The editor runs in the existing client. An
installed extension or Android app includes the code. The web app needs
a cached page or an independently verified local bundle.

- **Create offline vault** uses its own password. Add tables, edit entries,
  inspect history or transfer tables. The transfer panel imports personal
  tables from encrypted files or supported plaintext exports. Plaintext
  export includes sensitive table cells. Release seeds stay outside tables.
- **Save encrypted file** writes a new .passman copy. Confirm the download
  succeeded before closing. **Save on device** stores an encrypted copy in
  IndexedDB or Android app-private storage under a visible name. Saving to an existing name requires
  opening that device copy first. Separate tabs cannot silently overwrite
  a newer saved version. Temporary origins, private sessions and clearing
  application data can lose access to device storage. Keep a file backup.
- Saves are manual. Save before hiding the page or leaving the app. The
  editor locks after five minutes of inactivity or when hidden. On automatic
  lock it tries to save committed edits as a separate encrypted **Unsaved**
  device copy. Remove drafts when no longer needed. If device storage fails,
  the tab offers recovery while it remains open. Closing the browser, storage
  limits or an interrupted write can still lose edits. Standalone vaults have
  no password recovery.
- Online exports carry their origin inside the encrypted snapshot. Old
  unmarked exports are treated as online backups. They open read-only.
  **Edit local copy** asks for confirmation before allowing changes. Saved
  copies keep the original backup date, unlock credentials and a permanent
  local-copy label. They never sync, even if the same account is remembered.
  Editing a shared table in a copy cannot change online membership or policy.

For owner keys see [client release signing](docs/release-trust.md#client-signing).

## Personal backups and transfers

In **Import & Export**, choose a separate backup password (the default)
or your vault username and current master password. The file records the
unlock mode. Your username stays encrypted. Account mode checks the master
password locally and uses a separate backup salt and derivation context.
After a password change, old copies still require the credentials from
when they were created. Anyone with a copy can attempt offline guesses.
Use a separate password for transfers to avoid disclosing your master password.

Choose **Open offline backup or vault** on the login screen or during Android setup.
The viewer shows tables and enrollment names without contacting the server
or importing the file. It closes after five minutes or when hidden. The Android app
also supports direct approval over a local connection. For offline use the
web app must already be available or launched from a verified bundle.

**OneDrive backup setup** in the web and Android apps and browser extension
explains tenant provisioning. Enable uploads separately in the enrolled
infrastructure vault after verifying an encrypted personal recovery copy.
The Android reader can retrieve deployment archives without the live server.

A full backup includes the personal vault's tables, history (including
deleted values), revision, sharing identity and contacts, machine policies and
private release keys. It also captures the current contents and current-epoch
history of accepted shared vaults loaded on this device. Let sharing finish
syncing first. Clear **Include personal and shared vault history** to leave
earlier and deleted values out of this download. This leaves live history
unchanged. Encrypted selections always omit history. Keep the file and password accessible independently of Passman.

For full personal recovery, use the same username and namespace in an empty
account, select the file, unlock it and explicitly choose full restore. Only
use a trusted backup of your own account. The next save advances the revision.
Check the save status and sign in again. Recover shared tables and enrollments
as personal copies separately. This doesn't recreate shared memberships,
archived epochs, server-side machine registrations, audit logs or credentials.
For whole-server recovery use [deployment backups](deploy/README.md).

For manual transfer, check individual tables or machines and download an
encrypted selection. Machine transfers include the private release key.
Select the tables containing the matching disk keys separately. Plain JSON
exports are limited to checked tables and expose all their secrets. Imports
add independent copies. Check the desired enrollments in the preview.
Duplicate machine IDs stop the import.

To share, choose a writable shared vault and copy the checked items. Use
**Refresh choices** after changes. All members can retain the private keys.
Upgrade all writers before sharing machines, since older clients can drop
enrollments when rewriting a shared vault. Review the
[boot release limitations](docs/boot-release.md#limitations).

## Keys in the vault

Besides passwords, MFA keys and passkeys, a password cell can hold:

- **A symmetric key** (a disk encryption key, say): 128, 256 or 512 random
  bits made in the browser, or up to 128 bytes imported (hex or base64),
  shown with its key id
  (the first 16 bytes of HMAC-SHA3-256(key, "rm4a key-id v1"), which names
  it without revealing it). It can be shown, copied, or saved as a raw or
  base64 file.
- **A key pair**: RSA (2048, 3072, 4096), ECDSA P-256 or P-384, Ed25519,
  ML-DSA (44, 65, 87) or SLH-DSA (SHA2-128s, SHA2-256s), made in the
  browser or imported (unencrypted PEM, PKCS#1, SEC1 or PKCS#8, or PKCS#8
  DER), optionally with a certificate (imported, or self-signed in the
  app). Secure Boot keys are what it's for: the cell exports the public key,
  the certificate (PEM or DER) and, after a warning, the private key, and
  signs files, raw or (RSA and ECDSA keys with a certificate) as a detached
  CMS signature without signed attributes, which efitools'
  `sign-efi-sig-list -i` takes to finish a signed UEFI variable update.

Like every secret in the vault they're encrypted, synced, shared, merged,
kept in the history and exported (and in encrypted backups). Columns of them
aren't taken for a login's password.

## Boot key release

Machines whose disks are encrypted with a key kept in the vault (RM4A) ask
for it on every boot, and the owner approves or denies each request, seeing
what the machine's TPM says it booted. See
[docs/boot-release.md](docs/boot-release.md): the protocol, the end-to-end
encrypted push notifications, and a simulated machine to try it with.

## Post-quantum cryptography

- **Shared vaults**: identities sign with Ed25519 + ML-DSA-65 and receive
  vault keys with X-Wing (X25519 + ML-KEM-768).
- **Boot key release**: Ed25519 + ML-DSA-65 device and release keys, and
  ML-KEM-768 + X25519 for the disk key.
- **Notifications**: an X-Wing-derived key inside Web Push's encryption.
- **Passkeys**: ML-DSA-44, 65 or 87 when a site asks for it first.
- **Key cells**: ML-DSA and SLH-DSA key pairs.
- **TLS**: the deployment's nginx offers X25519MLKEM768 first, and the server
  prefers it when sending notifications.
- **The vault itself** is symmetric (Argon2id, HKDF, XChaCha20-Poly1305 with
  256-bit keys), which a quantum computer doesn't break.

Known gaps: the TLS certificate is ECC, the machines' Secure Boot keys are
RSA, and a TPM's attestation key is ECC or RSA (the device key's ML-DSA
signature covers the same request); Web Push's own layer (RFC 8291, VAPID)
and ES256 passkeys for sites that don't take ML-DSA are classical.

## Browser extensions

`extension/` holds extensions for Chromium browsers (Chrome, Edge, Brave, …),
Firefox and Safari. `npm run build:extension` builds them into
`dist-extension/`: `chromium/` and `firefox/` (also zipped, for the Chrome Web
Store and addons.mozilla.org) and `safari/`, which `scripts/package-safari.sh`
wraps in the Xcode project Safari needs (on a Mac). To try one, load the
folder unpacked: `chrome://extensions` → Developer mode → Load unpacked, or
`about:debugging` → This Firefox → Load Temporary Add-on (pick
`manifest.json`).

The popup unlocks the account on the user's Passman server (asking for
permission to reach that server), then:

- lists the logins for the current tab's site (a row with a link to that
  site, or a subdomain of it, and a username, password or MFA key), from the
  user's own vault and from shared vaults, which it checks as the web app
  does (and marks when a manager isn't verified);
- fills them into the page, only on their own site and never from an https
  login into an http page, and fills or copies MFA codes;
- finds any login by searching (copying only: filling elsewhere could hand a
  password to a lookalike site);
- saves what was typed on the page, or a generated password, as a new login
  in the user's own vault, or as the new password of the saved login with
  that username.

The page is only touched when the user opens the popup on it (`activeTab`),
so the extension doesn't need access to every site. The unlocked session is
kept in the browser's session storage (in memory) until the browser closes,
the computer is locked, or it goes unused for the time chosen in the popup
(15 minutes unless changed). Open the popup with Alt+Shift+P.

## Android app

`android/` is an Android app (Android 11 and later) with the web app inside,
plus what a web page can't do. `npm run build:android` builds the debug APK
(`android/app/build/outputs/apk/debug/`); `npm run build:android -- --release`
the release one, signed if `android/keystore.properties` names a keystore
(`storeFile`, `storePassword`, `keyAlias`, `keyPassword`). It needs JDK 17 or
later (`JAVA_HOME`) and the Android SDK (`ANDROID_HOME`, or `sdk.dir` in
`android/local.properties`). On first start the app asks for the server's
address.

- **The code comes with the app.** The pages are in the APK, not loaded from
  the server, so whoever controls the server (or its certificate) can't serve
  a page that sends away passwords. The web view may load nothing but those
  pages; a Content Security Policy limits them to their own scripts, and
  they reach the network only through the app, which sends requests to the
  server alone (`frontend/nativeApp.ts`).
- **Certificate pinning (optional).** When choosing the server, the app shows
  its certificate key, and can trust only that key from then on. Only the
  certificate authorities that come with Android are trusted, not ones a user
  or device profile installed; plain HTTP isn't allowed (except to a
  development server in debug builds).
- **Biometric unlock with the Android Keystore.** The account's keys are
  encrypted with an AES key in StrongBox (or the TEE) that can't be read out,
  can only be used right after a strong biometric check, only while the
  device is unlocked, and is deleted by Android when fingerprints or faces are
  added or removed. Unlike the web app's passkeys, it is never synced.
- **Autofill.** Passman can be Android's autofill service ("Fill with
  Passman" in apps' and browsers' login forms). The vault is only unlocked
  after the user picks it, on Passman's own screen. A browser's word for which
  site is open is only taken from known browsers, checked by signing
  certificate (`scripts/update-browsers.mjs`); apps are identified by package
  name and signing certificate, saved as `android://<hash>@<package>/` links,
  so a lookalike app gets nothing. Linking an existing login to an app asks
  first, saying whether the login's site lists the app as its own (Digital
  Asset Links). After a form is sent, Passman offers to save what was typed.
- **Passkeys (Android 14 and later).** Passman can be a Credential Manager
  provider ("Passwords, passkeys & accounts" in the settings): it saves the
  passkeys sites and apps register in the vault, and signs in with them (see
  [Passkeys](#passkeys)). As with autofill, it's offered as one entry
  ("Passkey from Passman") and the vault is unlocked on Passman's own screen.
  A page's passkeys are only used by known browsers, for pages on the
  passkey's domain, and the browser's client data is only signed for them;
  for any other app Passman makes the client data itself (with the app's
  `android:apk-key-hash:` origin), and only uses the passkeys of sites that
  list the app as their own in their Digital Asset Links
  (`android/…/passkey/`).
- **The screen.** No screenshots or screen recording of Passman, a blank
  thumbnail in recent apps, and no other app's windows over it. Keyboards
  are asked not to learn from what's typed.
- **Clipboard.** Copied passwords and codes are marked sensitive (hidden from
  the clipboard preview) and cleared after 45 seconds.
- **No backups.** Nothing of Passman's goes into Android backups or
  device-to-device transfers.

`tests/android.spec.ts` runs on an emulator or device (and is skipped without
one). It needs a screen lock and an enrolled fingerprint, which the tests
present with `adb emu finger touch 1`, and the server on this computer
(reached as `10.0.2.2:8080`). `android/demo` is a separate app with a login
form for trying autofill, and a screen that registers and uses a passkey for
`https://demo.example` through Credential Manager, as a browser would: debug
builds of Passman take apps signed with their own key for browsers (release
builds never do). The tests make Passman the only Credential Manager provider
(`settings put secure credential_service …`).

## Passkeys

Passkeys are kept in the vault, in password columns next to the login's
password: a cell `{"type": "passkey", "value": …}` whose value is the passkey
as JSON, with the fields of FIDO's Credential Exchange Format (`credentialId`,
`rpId`, `username`, `userDisplayName`, `userHandle`, and `key`, the PKCS#8
private key). So they're encrypted, synced, shared, merged, kept in the
history and exported like every other secret. The web app shows which site
and account a passkey is for, never its key; a passkey can't be typed or
copied, only removed (by making the cell a password again; the history keeps
it).

Passman is the authenticator (`frontend/passkeys.ts`): it makes P-256 (ES256)
keys, which every site that takes passkeys accepts, or ML-DSA keys (COSE
-48 to -50) for a site that lists one of those first, with "none"
attestation and no AAGUID. Passkeys are flagged as synced (backed up) and keep no
signature counter, so signing in never changes the vault: it works offline
and from read-only shared vaults. Everything about who asks and what's signed
(the client data and its origin) is the platform's job, so the same code
works wherever the platform hands over a site's domain and the hash of the
client data. A new passkey goes in the login for the site with the same
username, replaces the passkey for the same account (as WebAuthn says), or
gets a row of its own; it's saved before the site gets it.

## iOS

There is no iOS app yet, and an iOS passkey provider has to come inside one
(an AutoFill Credential Provider extension, iOS 17 or later), so iOS can't use
Passman's passkeys today. What's ready for it:

- **The vault format and the authenticator** are shared: an iOS extension
  stores and uses the same passkeys, synced with Android and the web app.
- **The authenticator matches iOS's API.** iOS checks who's asking itself
  (associated domains, Safari) and gives the provider a domain and the hash
  of the client data, which is what `createPasskey` and `assertPasskey` take;
  what they return is what `ASPasskeyRegistrationCredential` (credential id,
  attestation object) and `ASPasskeyAssertionCredential` (authenticator data,
  signature, user handle, credential id) need.
- **The passkey screen** (`android/web/autofill.html`) is platform-neutral: it
  asks the app for the request (`autofillContext`: mode `passkey-create` or
  `passkey-get`, the domain, the account, accepted algorithms, the
  credentials the site already has or accepts, the client data hash) and
  answers with `passkeyRegistration`, `passkeyAssertion` or `passkeyError`.
  An extension's view controller would fill these in from
  `ASPasskeyCredentialRequest` (`prepareInterface(forPasskeyRegistration:)`)
  and `ASPasskeyCredentialRequestParameters`
  (`prepareCredentialList(for:requestParameters:)`), and offer no
  credentials without the user (`provideCredentialWithoutUserInteraction`),
  as the vault is locked.

What's left needs a Mac with Xcode and an Apple developer account (for the
AutoFill Credential Provider entitlement and an App Group): the app and its
extension hosting the pages in a `WKWebView`, with the native parts the
Android app has (requests to the server with optional pinning, biometric
unlock with a Secure Enclave key, the screen and clipboard protections), and
the device's remembered accounts and cached vaults moved out of the web
view's IndexedDB into the App Group's container, as an extension can't see
the app's web view storage.

## Shared vaults

Users can share vaults with each other. The server only stores ciphertext and
signed data, and isn't trusted with who may do what: members' browsers check
everything they download (the server checks the same things, with the same
code in `passman_crypto/src/sharing.rs`, before storing it).

- **Identities.** Setting up sharing creates an identity, kept in the user's
  own vault: Ed25519 + ML-DSA-65 signing keys (both must sign) and an X-Wing
  (X25519 + ML-KEM-768) key for receiving vault keys. Its public half is
  published on the server.
- **Verification.** Before adding someone, a member verifies their identity's
  fingerprint: in person by scanning each other's QR codes (which hold only the
  username and fingerprint), or by reading a safety number to each other on a
  call. Vaults managed by someone the user hasn't verified carry a warning.
- **Invitations.** Anyone can add a user to a vault, so it first shows as an
  invitation (who added them, the members and whether they're verified), and
  isn't used anywhere (in the vault list, the extension or autofill) until
  they accept it, which needs the inviter to be verified. Accepting is
  recorded in the user's own vault, so the server can't accept for them.
  Declining is leaving.
- **Member lists** are a chain of records, each signed by a member who could
  manage members in the previous one (and who stays in it). Every record
  starts an epoch with a new random key, wrapped for each member, so removed
  members can't read anything saved afterwards and new members can't read
  anything saved before. Members can edit or only read, and can manage
  members or not. The server keeps a vault's latest records only; a device
  without the older ones checks the chain from the oldest kept, which, like a
  vault's first record, is trusted on first sight.
- **Leaving.** A member leaves (or declines) with a statement they sign, or
  a manager signs one for them; it's only valid in the epoch it was made in.
  The server stops serving them the vault at once, and a manager's browser
  removes them (with a new key) once it has checked the statement, so the
  server can't get anyone removed on its own.
- **Versions** of a vault are signed by their author, who must be allowed to
  edit. Each epoch's history is kept separately (encrypted with that epoch's
  key), so members only see the history from when they joined. Members who
  can edit can delete entries from the current epoch's history (as anyone
  can from their own vault's), but not from past epochs'.
- **Size.** What counts toward a vault's size is its encrypted tables and
  history, including past epochs' (not the signatures around them). To fit,
  the server drops the oldest past epochs' history first, then the app drops
  the oldest entries of the current history, down to the vault's minimum
  (a setting in the vault); the app warns before either happens, and before a
  save that would still be too large (and so is refused).
- **Offline.** For accounts remembered on the device, shared vaults are kept
  there too and can be changed offline; changes are saved when back online,
  as long as the user can still edit the vault (otherwise they can be copied
  to their own vault). A device that has a vault refuses an older member list
  or version from the server.

A `LIMITED_POLICY` in `policies.json` limits shared vaults separately from
accounts. A vault's limits are those of the policy it was created under, set
when it's created and kept with it, whichever credentials its members use:

| Field                    | Default   | Meaning                                                                        |
| ------------------------ | --------- | ------------------------------------------------------------------------------ |
| `MaxSharedVaultsPerUser` | `4`       | shared vaults each user may create (counted until deleted, even if they leave) |
| `MaxSharedVaults`        | unlimited | shared vaults under the policy in all                                          |
| `NumSharedVaults`        | `0`       | maintained by the server                                                       |
| `MaxSharedVaultDataSize` | 16 KiB    | encrypted contents (tables and history) per shared vault                       |
| `MaxSharedVaultMembers`  | `8`       | members per shared vault                                                       |
| `MaxSharedVaultRecords`  | `16`      | member list records kept per vault (older ones go, with their history)         |

The server access password and `ROOT_POLICY` have no limits but the server's
own (64 MiB, 256 members, 64 records); a `NULL_POLICY` (or a removed policy)
leaves its shared vaults readable (and leavable) but not changeable. Shared
vault data lives in `server_data/.shared/`; identity bundles are kept only
while they're someone's current identity or named in a record kept.
