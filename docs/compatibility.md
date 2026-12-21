# Passman compatibility contract

Pre-release data lacks format fields. Start the first deployment with fresh server data and clear device, site and app data.

## Reading and writing

Require safe integers with `1 ≤ readVersion ≤ writeVersion ≤ format`. Compare the local reader version with both gates before interpreting or rewriting content.

| Condition | Action |
| --- | --- |
| Invalid fields or inconsistent bounds | Reject as damaged |
| Below `readVersion` | Require Update Passman |
| At least `readVersion` but below `writeVersion` | Open read-only, retain pending edits |
| At least `writeVersion` | Allow writes subject to permissions and verification |

Bump `format` for a new document format. Raise `readVersion` when older readers would misinterpret it. Raise `writeVersion` when they could damage it by editing. Leave both gates alone for ignorable additions. Check the original gates before stamping the writer's format. Preserve unknown fields at every level on every write path, including merges, password changes, rotations, backups, imports and offline drafts.

Keep failure kinds distinct. Use `credentials` for rejected credentials, `invalid` for failed verification or downgrade, `damaged` for malformed data, `update` for unsupported formats or identifiers, `offline` for unreachable servers and `server` for server errors. Never retry an unknown format as a bad password or with weaker protection.

## Rollout

1. Deploy servers that understand the new protocol.
2. Ship clients that read the new data.
3. Enable new writes only after readers are available.

Clients send `Passman-Client` as `web/1.0.0`, `extension/1.0.0` or `android/1.0.0`. Configure per-client SemVer floors in `MinimumClientVersions`. With the gate enabled, missing, malformed, unknown or too-old client headers on UI APIs receive HTTP 426 `update-required`. Keep static app downloads available.

`DATA_FORMAT` is 1. The server initializes a missing `server_data/.format` and refuses to start on a different marker. Every server-written layout change bumps the marker together with an explicit one-way migration. Include the marker in backups and restore matching data for rollback.

## Sharing

Freeze the length-prefixed JSON body and signature frames, signing domains and envelope meanings. All bodies retain `v`, `vaultId` and `author`.

- `record` retains `seq` and `prev` (hash of the previous wire record, null at sequence zero). Require the previous record's manager and exactly the next sequence.
- `version` retains `epoch`, lifetime `version` and `rekey`. Require a writer for edits or a manager for re-encryption. Tables and history follow the signature. Archives omit tables.
- `leave` retains the current `seq` and `member`. Require that member or a manager.

Check the envelope against verified state and verify the raw body with the authorized fingerprint's bundle. Only then enforce strict canonical parsing for known bodies. Bad signatures and inconsistent envelopes are invalid. An authenticated future body requires an update. A fresh device cannot authenticate an unknown anchor from earlier state, so accept and cache nothing. Keep a previously readable vault and drafts read-only, without disconnecting or removing it. An older server rejects unsupported submissions with `server-update-required` (client kind `server`).

Fingerprint the entire identity bundle. An unknown bundle byte blocks actions requiring those keys, including adding the member or rotating their epoch key. No member capability advertisements are required. Absence means baseline support.

## Cryptographic suites

Identifiers select compiled allowlists only. Never accept parameters from data. Unknown IDs require an update. Reject anything below `MIN_KDF` or a device pin. Use `NEWEST_KDF` for new keys. Raise pins after successful changes in `RememberedAccount.suite`, the `passman-kdf` IndexedDB store and extension settings.

Passwords and usernames are NFKC-normalized in Rust (`passman_crypto::normalize`) before every derivation, and the server only accepts usernames already in that form. Normalization is part of every suite. Unicode's stability policy keeps assigned characters' forms fixed. Only characters unassigned in the current `unicode-normalization` tables can change, so check its release notes when updating it. The known-answer tests catch any change.

Remove retired suites from the normal login allowlist. Only an explicit user-confirmed upgrade may use one. A fresh device has no pin to detect a server misreporting the suite.

### Adding suite 2

- Define parameters only in Rust. Extend `supported_kdf`, bump `NEWEST_KDF`, update frontend `newestSuite` and `suites`, and extend Android's `UnlockKeys.associatedData` allowlist.
- After successful unlock with an older supported suite, derive again with the newest and rotate through the password-change request using the same password. Raise the pins on success.
- During saves, sharing, account API calls, extension sessions and Android autofill, a higher supported suite in `kdf-mismatch` means another device changed the keys. Handle it like `E_AUTH` (password changed). Only suite 1 exists today.
- Add `tests/fixtures/v2/` and keep opening v1.

## Fixtures

Freeze one folder per release format. Tests read committed files and compare plaintext and identities. Never regenerate a frozen folder. Generate future versions and invalid signatures in tests so the same readers prove both compatibility and rejection.
