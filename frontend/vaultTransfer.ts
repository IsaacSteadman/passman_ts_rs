import { chooseSuite, newestSuite } from "./kdf";
import { Failure, type FailureKind } from "./failure";
import { checkVault, forWrite } from "./vaultFormat";
import { boot_check_policy, boot_signing_public } from "passman_crypto";
import { identityBundle } from "./sharingCrypto";
// Moving tables in and out of the vault: encrypted backups, unencrypted
// exports, and CSV files from other password managers. Imported files are
// untrusted, so their contents are checked before they reach the vault.

import type {
  BootMachine,
  VaultRoot,
  LinkCellData,
  PassTableColumn,
  PassTableData,
  PasswordCellData,
} from "./PassTable";
import { knownPasswordType } from "./tableFormat";
import { isKeyCellType, validKeyCell } from "./keyCells";
import { decodePasskey } from "./passkeys";
import {
  fromBase64Url,
  toBase64Url,
  SALT_LEN,
  decryptBlob,
  deriveKey,
  encryptBlob,
} from "./passman_crypto_glue";

const EXPORT_FORMAT = "passman-export";
const BACKUP_FORMAT = "passman-backup";

/** Files larger than this aren't read. */
export const MAX_IMPORT_BYTES = 20 * 1024 * 1024;

// ── Exports and backups ──────────────────────────────────────────────────────

interface ExportDocument {
  format: typeof EXPORT_FORMAT;
  version: 1;
  exported: string;
  tables: PassTableData[];
}

/** Version 1: the key is Argon2id (the app's parameters) of the password
 *  with `salt`; `data` is an XChaCha20-Poly1305 blob of a snapshot. */
interface BackupFile {
  kdf: number;
  format: typeof BACKUP_FORMAT;
  version: 1;
  mode: BackupMode;
  salt: string;
  data: string;
}

/** Only the tables: the history holds earlier and deleted values. */
export function exportTables(tables: PassTableData[]): string {
  const doc: ExportDocument = {
    format: EXPORT_FORMAT,
    version: 1,
    exported: new Date().toISOString(),
    tables,
  };
  return JSON.stringify(doc, null, 2);
}

export interface Snapshot {
  origin?: "online-backup" | "detached" | "standalone";
  releaseSeed?: string;
  edited?: string;
  created?: string;
  vault: VaultRoot;
  account?: { username: string; serverNs: string | null };
  shared?: { name: string; vault: VaultRoot }[];
}

export function validateMachines(machines: BootMachine[]): void {
  const ids = new Set<string>();
  if (!Array.isArray(machines)) throw new ImportError("Invalid machine list.");
  for (const m of machines) {
    try {
      boot_check_policy(JSON.stringify(m.policy));
      if (
        typeof m.vkSecret !== "string" ||
        toBase64Url(boot_signing_public(fromBase64Url(m.vkSecret))) !==
          m.policy.vkPublicKey ||
        ids.has(m.policy.machineId) ||
        typeof m.created !== "string" ||
        typeof m.updated !== "string" ||
        (m.ekCertificates !== undefined &&
          (!Array.isArray(m.ekCertificates) ||
            !m.ekCertificates.every((c) => typeof c === "string")))
      )
        throw new Error();
      ids.add(m.policy.machineId);
    } catch {
      throw new ImportError(
        "Invalid or duplicate enrollment, or mismatched release key.",
      );
    }
  }
}

function checkSnapshot(v: VaultRoot): void {
  checkVault(v);
  if (
    !Array.isArray(v.tables) ||
    !Array.isArray(v.history) ||
    v.history.some(
      (h) =>
        !isRecord(h) ||
        typeof h.kind !== "string" ||
        typeof h.timestamp !== "string" ||
        typeof h.tableId !== "string",
    ) ||
    (v.revision !== undefined &&
      (!Number.isSafeInteger(v.revision) ||
        v.revision < 0 ||
        v.revision >= Number.MAX_SAFE_INTEGER))
  )
    throw new ImportError("Invalid vault metadata.");
  const ids = new Set<string>();
  v.tables.forEach((t, i) => {
    const checked = parseTable(t, i);
    if (
      !Array.isArray(t.rowIds) ||
      (t.columns.length && t.rowIds.length !== checked.rowIds.length)
    )
      throw new ImportError("Invalid row IDs.");
    for (const id of [t.id, ...t.rowIds, ...t.columns.map((c) => c.id)]) {
      if (typeof id !== "string" || !id || ids.has(id))
        throw new ImportError("Invalid or duplicate ID.");
      ids.add(id);
    }
  });
  if (v.boot !== undefined) validateMachines(v.boot.machines);
  if (v.sharing !== undefined) {
    if (
      !isRecord(v.sharing.contacts) ||
      typeof v.sharing.identitySecret !== "string"
    )
      throw new ImportError("Invalid sharing identity.");
    identityBundle(v.sharing.identitySecret);
  }
}

export type BackupMode = "password" | "account";

function backupKey(
  kdf: number,
  mode: BackupMode,
  password: string,
  salt: Uint8Array,
  username?: string,
) {
  if (mode === "account" && !username)
    throw new ImportError("Enter the original vault username.");
  return deriveKey(
    mode === "account"
      ? JSON.stringify(["passman-backup-account-v1", username, password])
      : password,
    salt,
    chooseSuite({ reported: kdf }),
  );
}

export function encryptBackup(
  snapshot: Snapshot,
  password: string,
  mode: BackupMode,
  username?: string,
): string {
  const salt = crypto.getRandomValues(new Uint8Array(SALT_LEN));
  const key = backupKey(newestSuite, mode, password, salt, username);
  try {
    return sealSnapshot(
      {
        ...snapshot,
        origin: snapshot.origin ?? "online-backup",
        created: new Date().toISOString(),
      },
      mode,
      salt,
      key,
      newestSuite,
    );
  } finally {
    key.fill(0);
  }
}

export function sealSnapshot(
  snapshot: Snapshot,
  mode: BackupMode,
  salt: Uint8Array,
  key: Uint8Array,
  kdf: number,
): string {
  checkSnapshot(snapshot.vault);
  snapshot.shared?.forEach((s) => checkSnapshot(s.vault));
  const data = encryptBlob(
    key,
    new TextEncoder().encode(
      JSON.stringify({
        format: "passman-snapshot",
        version: 1,
        ...snapshot,
        mode,
        kdf,
        vault: forWrite(snapshot.vault),
        shared: snapshot.shared?.map((item) => ({
          ...item,
          vault: forWrite(item.vault),
        })),
        edited: new Date().toISOString(),
      }),
    ),
  );
  const backup: BackupFile = {
    format: BACKUP_FORMAT,
    version: 1,
    mode,
    kdf,
    salt: toBase64(salt),
    data: toBase64(data),
  };
  const file = JSON.stringify(backup);
  if (file.length > MAX_IMPORT_BYTES)
    throw new ImportError(
      "Backup exceeds the import limit. Export smaller selections.",
    );
  return file;
}

export class ImportError extends Failure {
  constructor(message: string, kind: FailureKind = "damaged") {
    super(kind, message);
  }
}

/** A file read for importing: tables ready to add, or a backup that needs
 *  its password first. */
export type ImportSource =
  | { kind: "tables"; tables: PassTableData[]; warnings: string[] }
  | {
      kind: "backup";
      kdf: number;
      mode: BackupMode;
      unlock(
        password: string,
        username?: string,
        retain?: (key: Uint8Array, salt: Uint8Array) => void,
      ): Snapshot;
    };

export async function readImportFile(file: File): Promise<ImportSource> {
  if (file.size > MAX_IMPORT_BYTES)
    throw new ImportError("The file is too large to import (over 20 MB).");
  const text = await file.text();
  if (/^﻿?\s*\{/.test(text)) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(text);
    } catch {
      throw new ImportError("The file isn't valid JSON.");
    }
    return fromJson(parsed);
  }
  return { kind: "tables", ...tablesFromCsv(text, file.name) };
}

function fromJson(parsed: unknown): ImportSource {
  if (!isRecord(parsed))
    throw new ImportError("This isn't a Passman export or backup.");
  if (parsed.format === BACKUP_FORMAT) {
    if (parsed.version !== 1)
      throw new ImportError("Update Passman to open this backup.", "update");
    if (typeof parsed.salt !== "string" || typeof parsed.data !== "string")
      throw new ImportError("This backup is damaged.");
    let kdf: number;
    try {
      kdf = chooseSuite({ reported: parsed.kdf });
    } catch (e) {
      if (e instanceof Failure && e.kind === "update")
        throw new ImportError(
          "This backup was made by a newer version of Passman. Update Passman to open it.",
          "update",
        );
      throw new ImportError("Invalid backup key protection.", "invalid");
    }
    const mode = parsed.mode;
    if (mode !== "password" && mode !== "account")
      throw new ImportError(
        "Update Passman to use this backup unlock mode.",
        "update",
      );
    const salt = fromBase64(parsed.salt);
    const data = fromBase64(parsed.data);
    if (salt.byteLength !== SALT_LEN)
      throw new ImportError("This backup is damaged.");
    return {
      kind: "backup",
      kdf,
      mode,
      unlock(password, username, retain) {
        const key = backupKey(kdf, mode, password, salt, username);
        try {
          let plaintext: Uint8Array;
          try {
            plaintext = decryptBlob(key, data);
          } catch (e) {
            if (e instanceof Failure) throw e;
            throw new ImportError(
              mode === "account"
                ? "Wrong username or master password, or a damaged backup."
                : "Wrong backup password, or a damaged backup.",
              "credentials",
            );
          }
          let doc;
          try {
            doc = JSON.parse(new TextDecoder().decode(plaintext));
          } catch {
            throw new ImportError("This backup is damaged.");
          }
          if (
            doc?.format !== "passman-snapshot" ||
            doc.version !== 1 ||
            doc.mode !== parsed.mode
          )
            throw new ImportError(
              "Update Passman to open this backup format.",
              "update",
            );
          if (doc.kdf !== kdf)
            throw new ImportError(
              "Invalid backup: mismatched key protection.",
              "invalid",
            );
          const snapshot = doc as Snapshot;
          checkSnapshot(snapshot.vault);
          if (snapshot.shared !== undefined) {
            if (!Array.isArray(snapshot.shared))
              throw new ImportError("Invalid shared vault list.");
            for (const item of snapshot.shared) {
              if (typeof item.name !== "string")
                throw new ImportError("Invalid shared vault name.");
              checkSnapshot(item.vault);
            }
          }
          if (
            snapshot.origin !== "standalone" &&
            snapshot.origin !== "detached"
          )
            snapshot.origin = "online-backup";
          if (snapshot.releaseSeed !== undefined)
            identityBundle(snapshot.releaseSeed);
          retain?.(key.slice(), salt.slice());
          return snapshot;
        } finally {
          key.fill(0);
        }
      },
    };
  }
  if (parsed.format === EXPORT_FORMAT) {
    if (parsed.version !== 1)
      throw new ImportError("Update Passman to open this export.", "update");
    if (!Array.isArray(parsed.tables))
      throw new ImportError("This export is damaged.");
    return {
      kind: "tables",
      tables: parsed.tables.map(parseTable),
      warnings: [],
    };
  }
  throw new ImportError("This isn't a Passman export or backup.");
}

/** Checks a table from a file; ids are replaced when importing. */
function parseTable(value: unknown, index: number): PassTableData {
  const where = `Table ${index + 1}`;
  if (!isRecord(value) || typeof value.name !== "string")
    throw new ImportError(`${where} has no name.`);
  if (!Array.isArray(value.columns))
    throw new ImportError(`${where} has no columns.`);
  const columns = value.columns.map((column, c): PassTableColumn => {
    const at = `${where}, column ${c + 1}`;
    if (
      !isRecord(column) ||
      typeof column.label !== "string" ||
      !Array.isArray(column.data)
    )
      throw new ImportError(`${at} is damaged.`);
    const { label, data } = column;
    switch (column.type) {
      case "textarea":
        if (!data.every((cell) => typeof cell === "string"))
          throw new ImportError(`${at} has a value that isn't text.`);
        return { ...column, id: "", label, type: "textarea", data };
      case "link":
        return {
          ...column,
          id: "",
          label,
          type: "link",
          data: data.map(parseLink(at)),
        };
      case "password":
        return {
          ...column,
          id: "",
          label,
          type: "password",
          data: data.map(parsePassword(at)),
        };
      default:
        if (typeof column.type !== "string")
          throw new ImportError(`${at} has an invalid type.`);
        return { ...column, id: "" } as PassTableColumn;
    }
  });
  const rows = columns[0]?.data.length ?? 0;
  if (columns.some((column) => column.data.length !== rows))
    throw new ImportError(`${where} has columns of different lengths.`);
  return {
    ...value,
    id: "",
    name: value.name,
    rowIds: Array.from({ length: rows }, () => ""),
    columns,
  };
}

const parseLink =
  (at: string) =>
  (cell: unknown): LinkCellData => {
    if (
      !isRecord(cell) ||
      typeof cell.url !== "string" ||
      (cell.text !== undefined && typeof cell.text !== "string")
    )
      throw new ImportError(`${at} has a damaged link.`);
    return cell.text === undefined
      ? { ...cell, url: cell.url }
      : { ...cell, url: cell.url, text: cell.text };
  };

const parsePassword =
  (at: string) =>
  (cell: unknown): PasswordCellData => {
    if (!isRecord(cell) || typeof cell.type !== "string")
      throw new ImportError(`${at} has a damaged password.`);
    if (!knownPasswordType(cell.type)) return cell as PasswordCellData;
    if (typeof cell.value !== "string")
      throw new ImportError(`${at} has a damaged password.`);
    if (isKeyCellType(cell.type)) {
      if (!validKeyCell(cell.type, cell.value))
        throw new ImportError(`${at} has a damaged key.`);
      return { ...cell, type: cell.type, value: cell.value };
    }
    if (cell.type === "passkey") {
      const passkey = decodePasskey(cell.value);
      if (passkey == null)
        throw new ImportError(`${at} has a damaged passkey.`);
    }
    return { ...cell, type: cell.type, value: cell.value };
  };

/** Gives the tables new ids (so they never clash with the vault's) and
 *  names that aren't already used. */
export function prepareForVault(
  tables: PassTableData[],
  existingNames: string[],
): PassTableData[] {
  const used = new Set(existingNames);
  return tables.map((table) => {
    let name = table.name;
    for (let n = 1; used.has(name); n++)
      name = `${table.name} (imported${n > 1 ? ` ${n}` : ""})`;
    used.add(name);
    return {
      ...structuredClone(table),
      id: crypto.randomUUID(),
      name,
      rowIds: table.rowIds.map(() => crypto.randomUUID()),
      columns: table.columns.map((column) => ({
        ...structuredClone(column),
        id: crypto.randomUUID(),
      })),
    };
  });
}

// ── CSV from other password managers ─────────────────────────────────────────

/** Parses CSV (RFC 4180: quoted fields may hold commas, quotes and line
 *  breaks). */
export function parseCsv(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  let i = text.charCodeAt(0) === 0xfeff ? 1 : 0;
  for (; i < text.length; i++) {
    const char = text[i];
    if (quoted) {
      if (char !== '"') field += char;
      else if (text[i + 1] === '"') {
        field += '"';
        i++;
      } else quoted = false;
    } else if (char === '"') quoted = true;
    else if (char === ",") {
      row.push(field);
      field = "";
    } else if (char === "\n" || char === "\r") {
      if (char === "\r" && text[i + 1] === "\n") i++;
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
    } else field += char;
  }
  if (field !== "" || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows.filter((r) => r.some((value) => value.trim() !== ""));
}

type Role = "name" | "url" | "username" | "password" | "totp" | "notes";

/** Header names used by Bitwarden, 1Password, Chrome, Firefox and Safari,
 *  lower case without punctuation. */
const ROLE_HEADERS: Record<Role, string[]> = {
  name: ["name", "title"],
  url: ["url", "loginuri", "uri", "website", "site"],
  username: ["username", "loginusername", "user", "login"],
  password: ["password", "loginpassword"],
  totp: ["totp", "logintotp", "otpauth", "otp"],
  notes: ["notes", "note", "extra", "comments"],
};
const ROLE_COLUMNS: { role: Role; label: string }[] = [
  { role: "name", label: "Name" },
  { role: "url", label: "Site" },
  { role: "username", label: "Username" },
  { role: "password", label: "Password" },
  { role: "totp", label: "MFA Key" },
  { role: "notes", label: "Notes" },
];
/** Bookkeeping columns with nothing worth keeping. */
const SKIPPED_HEADERS = new Set([
  "type",
  "guid",
  "httprealm",
  "formactionorigin",
  "timecreated",
  "timelastused",
  "timepasswordchanged",
  "reprompt",
  "favorite",
  "archived",
]);

const normalizeHeader = (header: string) =>
  header.toLowerCase().replace(/[^a-z0-9]/g, "");

export function tablesFromCsv(
  text: string,
  fileName: string,
): { tables: PassTableData[]; warnings: string[] } {
  const [header, ...rows] = parseCsv(text);
  if (header == null || rows.length === 0)
    throw new ImportError("The file has no entries to import.");

  // which file column fills each role; the rest are kept as text columns
  const roleIndex = new Map<Role, number>();
  const extraIndexes: number[] = [];
  header.forEach((title, index) => {
    const key = normalizeHeader(title);
    const role = (Object.keys(ROLE_HEADERS) as Role[]).find((r) =>
      ROLE_HEADERS[r].includes(key),
    );
    if (role != null && !roleIndex.has(role)) roleIndex.set(role, index);
    else if (!SKIPPED_HEADERS.has(key) && key !== "") extraIndexes.push(index);
  });
  if (!roleIndex.has("password") && !roleIndex.has("username"))
    throw new ImportError(
      "No username or password column found. Is this a password export?",
    );

  const warnings: string[] = [];
  let unsupportedMfa = 0;
  const cell = (row: string[], index: number) => row[index] ?? "";

  const columns: PassTableColumn[] = [];
  for (const { role, label } of ROLE_COLUMNS) {
    const index = roleIndex.get(role);
    if (index == null) continue;
    const values = rows.map((row) => cell(row, index));
    if (role === "url")
      columns.push({ id: "", label, type: "link", data: values.map(toLink) });
    else if (role === "password")
      columns.push({
        id: "",
        label,
        type: "password",
        data: values.map((value) => ({ type: "password", value })),
      });
    else if (role === "totp")
      columns.push({
        id: "",
        label,
        type: "password",
        data: values.map((value) => {
          const { key, supported } = mfaKeyFrom(value);
          if (!supported) unsupportedMfa++;
          return { type: "mfa-key", value: key };
        }),
      });
    else columns.push({ id: "", label, type: "textarea", data: values });
  }
  for (const index of extraIndexes) {
    // e.g. a "fields" column nobody used
    if (rows.every((row) => cell(row, index).trim() === "")) continue;
    columns.push({
      id: "",
      label: header[index].trim(),
      type: "textarea",
      data: rows.map((row) => cell(row, index)),
    });
  }

  if (unsupportedMfa > 0)
    warnings.push(
      `${unsupportedMfa} MFA key${unsupportedMfa > 1 ? "s use" : " uses"} code settings this app doesn't support (only 6 digits, 30 seconds, SHA-1), so ${unsupportedMfa > 1 ? "their" : "its"} codes will be wrong.`,
    );
  return {
    tables: [
      {
        id: "",
        name: `Imported from ${fileName}`,
        rowIds: rows.map(() => ""),
        columns,
      },
    ],
    warnings,
  };
}

/** Exports usually include the scheme; "example.com" becomes https. Values
 *  that aren't allowed links are kept and shown as text. */
function toLink(value: string): LinkCellData {
  const url = value.trim();
  if (url === "" || /^[a-z][a-z0-9+.-]*:/i.test(url)) return { url };
  if (/^[^\s/]+\.[^\s]+$/.test(url)) return { url: `https://${url}` };
  return { url };
}

/** The Base32 key from a raw key or an otpauth:// URI, and whether its
 *  code settings are the ones this app generates. */
function mfaKeyFrom(value: string): { key: string; supported: boolean } {
  const trimmed = value.trim();
  if (!/^otpauth:/i.test(trimmed)) return { key: trimmed, supported: true };
  try {
    const params = new URL(trimmed).searchParams;
    const supported =
      ["", "SHA1"].includes((params.get("algorithm") ?? "").toUpperCase()) &&
      ["", "6"].includes(params.get("digits") ?? "") &&
      ["", "30"].includes(params.get("period") ?? "");
    return { key: params.get("secret") ?? "", supported };
  } catch {
    return { key: trimmed, supported: false };
  }
}

// ── Helpers ──────────────────────────────────────────────────────────────────

function isRecord(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000)
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  return btoa(binary);
}

function fromBase64(text: string): Uint8Array {
  try {
    return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
  } catch {
    throw new ImportError("This backup is damaged.");
  }
}

/** Number of entries (rows) across the tables. */
export function countEntries(tables: PassTableData[]): number {
  return tables.reduce((sum, table) => sum + table.rowIds.length, 0);
}
