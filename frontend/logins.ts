import { Failure } from "./failure";
import { checkVault } from "./vaultFormat";
import { classifyTable } from "./tableFormat";
// Logins in a vault's tables, as the browser extensions and the Android app's
// autofill see them. Tables are free-form, so a row is a login when it has a
// link (the site) and a username, password or MFA key; which column holds the
// username is told by its label, as for CSV imports (vaultTransfer.ts).
//
// Logins for Android apps link to "android://<hash>@<package name>/" (the
// form Google's password manager uses), where the hash is the base64url
// SHA-256 of the app's signing certificate: another app can take the package
// name, but can't be signed with that certificate.
//
// Passkeys are cells of password columns (see passkeys.ts), usually in a
// "Passkey" column next to the login's password. Unlike passwords they're
// tied to their site by the passkey itself, not by the row's links.

import type {
  CellValue,
  HistoryEntry,
  PassTableColumn,
  PassTableData,
  VaultRoot,
} from "./PassTable";
import { getDefaultCellValue, setCellValue } from "./PassTable";
import { decodePasskey, passkeyCell, type Passkey } from "./passkeys";

export interface Login {
  /** Where it comes from: the user's own vault, or a shared vault. */
  source: { kind: "own" } | { kind: "shared"; vaultId: string; name: string };
  tableId: string;
  rowId: string;
  name: string;
  urls: string[];
  username: string;
  password: string;
  /** The Base32 MFA key, for one-time codes. */
  mfaKey: string;
  passkeys: Passkey[];
}

const normalize = (label: string) =>
  label.toLowerCase().replace(/[^a-z0-9]/g, "");

const USERNAME_LABELS = [
  "username",
  "user",
  "login",
  "loginname",
  "email",
  "emailaddress",
  "userid",
  "account",
];
const NAME_LABELS = ["name", "title", "sitename"];
const MFA_LABEL = /mfa|totp|otp|2fa|authenticator/;
const PASSKEY_LABEL = /passkey/;

/** Whether `column` is for passkeys: it holds some, or is named for them. */
function isPasskeyColumn(column: PassTableColumn): boolean {
  return (
    column.type === "password" &&
    (PASSKEY_LABEL.test(normalize(column.label)) ||
      column.data.some((cell) => cell.type === "passkey"))
  );
}

function usernameColumn(table: PassTableData) {
  const text = table.columns.filter((c) => c.type === "textarea");
  return (
    text.find((c) => USERNAME_LABELS.includes(normalize(c.label))) ??
    text.find((c) => /user|email|login/.test(normalize(c.label)))
  );
}

function nameColumn(table: PassTableData) {
  return table.columns.find(
    (c) => c.type === "textarea" && NAME_LABELS.includes(normalize(c.label)),
  );
}

/** The column new passwords go in (not one holding MFA keys or
 *  passkeys). */
function passwordColumn(table: PassTableData) {
  const columns = table.columns.filter(
    (c) =>
      c.type === "password" &&
      !MFA_LABEL.test(normalize(c.label)) &&
      !isPasskeyColumn(c) &&
      !c.data.some(
        (cell) =>
          cell.type === "mfa-key" ||
          cell.type === "symmetric-key" ||
          cell.type === "key-pair",
      ),
  );
  return columns.find((c) => /pass/.test(normalize(c.label))) ?? columns[0];
}

/** Every login in `tables`. */
export function loginsIn(
  tables: PassTableData[],
  source: Login["source"],
): Login[] {
  const logins: Login[] = [];
  for (const table of tables) {
    if (classifyTable(table) !== "writable") continue;
    const userCol = usernameColumn(table);
    const nameCol = nameColumn(table);
    table.rowIds.forEach((rowId, row) => {
      const urls: string[] = [];
      let linkText = "";
      let password = "";
      let mfaKey = "";
      const passkeys: Passkey[] = [];
      for (const column of table.columns) {
        if (column.type === "link") {
          const link = column.data[row];
          if (link?.url) {
            urls.push(link.url);
            linkText ||= link.text ?? "";
          }
        } else if (column.type === "password") {
          const cell = column.data[row];
          if (cell == null || cell.value === "") continue;
          if (cell.type === "mfa-key") mfaKey ||= cell.value;
          else if (cell.type === "passkey") {
            const passkey = decodePasskey(cell.value);
            if (passkey != null) passkeys.push(passkey);
          } else if (cell.type === "password") password ||= cell.value;
        }
      }
      const username =
        userCol?.type === "textarea" ? (userCol.data[row] ?? "").trim() : "";
      if (
        urls.length === 0 &&
        !password &&
        !username &&
        !mfaKey &&
        passkeys.length === 0
      )
        return;
      const named =
        nameCol?.type === "textarea" ? (nameCol.data[row] ?? "").trim() : "";
      logins.push({
        source,
        tableId: table.id,
        rowId,
        name:
          named ||
          linkText ||
          hostOf(urls[0] ?? "") ||
          passkeys[0]?.rpId ||
          table.name,
        urls,
        username,
        password,
        mfaKey,
        passkeys,
      });
    });
  }
  return logins;
}

function hostOf(url: string): string {
  try {
    return new URL(url).hostname;
  } catch {
    return "";
  }
}

/** URLs saved without a scheme ("example.com") are taken as https. */
function parseSaved(url: string): URL | null {
  const text = url.trim();
  try {
    return new URL(
      /^[a-z][a-z0-9+.-]*:/i.test(text) ? text : `https://${text}`,
    );
  } catch {
    return null;
  }
}

/**
 * Whether a login saved for `saved` may be filled on a page at `page`: the
 * same host or a subdomain of it ("example.com" covers
 * "login.example.com"), the same port if the saved one names a port, and
 * never from https into an http page.
 */
export function urlMatches(saved: string, page: URL): boolean {
  const url = parseSaved(saved);
  if (url == null) return false;
  if (url.protocol !== "https:" && url.protocol !== "http:") return false;
  if (page.protocol !== "https:" && page.protocol !== "http:") return false;
  if (url.protocol === "https:" && page.protocol === "http:") return false;
  if (url.port !== "" && url.port !== page.port) return false;
  const host = url.hostname.replace(/^www\./, "");
  return page.hostname === host || page.hostname.endsWith(`.${host}`);
}

/** Whether every one of `terms` (see vaultSearch.ts) is in the login's
 *  name, username or links. */
export function loginHasTerms(login: Login, terms: string[]): boolean {
  const text = [login.name, login.username, ...login.urls]
    .join("\n")
    .normalize("NFKD")
    .replace(/\p{M}/gu, "")
    .toLocaleLowerCase();
  return terms.every((term) => text.includes(term));
}

export function loginMatches(login: Login, page: URL): boolean {
  return login.urls.some((url) => urlMatches(url, page));
}

/** An Android app, as Android identifies it. */
export interface AndroidApp {
  packageName: string;
  /** The base64url (with padding) SHA-256 of its signing certificate. */
  certHash: string;
}

/** The link saved for logins to `app`. */
export function appLink(app: AndroidApp): string {
  return `android://${app.certHash}@${app.packageName}/`;
}

/** Whether a login saved for `saved` is for `app`. (Parsed by hand: older
 *  browsers' URL parsers, Android's web view among them, don't split
 *  "android://…" into a user name and host.) */
export function appMatches(saved: string, app: AndroidApp): boolean {
  const match = /^android:\/\/([^@/?#]+)@([^/?#]+)\/?$/i.exec(saved.trim());
  if (match == null) return false;
  let certHash: string;
  try {
    certHash = decodeURIComponent(match[1]);
  } catch {
    return false;
  }
  return match[2] === app.packageName && certHash === app.certHash;
}

/** Where a login is saved for: a web page or an app. */
export interface Site {
  /** What goes in the link column. */
  link: string;
  /** The name for a new login. */
  name: string;
  /** Whether `login` is for this site. */
  matches(login: Login): boolean;
}

export function webSite(page: URL): Site {
  return {
    link: page.origin,
    name: page.hostname.replace(/^www\./, ""),
    matches: (login) => loginMatches(login, page),
  };
}

export function appSite(app: AndroidApp, label: string): Site {
  return {
    link: appLink(app),
    name: label,
    matches: (login) => login.urls.some((url) => appMatches(url, app)),
  };
}

/** Tables a new login or passkey can go in: those with a link column and a
 *  password or passkey column. */
export function loginTables(vault: VaultRoot): PassTableData[] {
  return vault.tables.filter(
    (t) =>
      classifyTable(t) === "writable" &&
      t.columns.some((c) => c.type === "link") &&
      (passwordColumn(t) != null || t.columns.some(isPasskeyColumn)),
  );
}

export const NEW_TABLE = "new";

/** Changes made to a vault, recorded as history entries. */
class VaultEdit {
  readonly entries: HistoryEntry[] = [];
  private readonly timestamp = new Date().toISOString();

  constructor(private readonly vault: VaultRoot) {
    checkVault(vault, true);
  }

  /** The table `tableId`, or a new "Logins" table if it's `NEW_TABLE`. */
  table(tableId: string): PassTableData {
    const found = this.vault.tables.find((t) => t.id === tableId);
    if (found && classifyTable(found) !== "writable")
      throw new Failure("update", "Read-only table. Update Passman.");
    if (found) return found;
    const table: PassTableData = {
      id: crypto.randomUUID(),
      rowIds: [],
      name: uniqueName(this.vault, "Logins"),
      columns: [],
    };
    this.vault.tables.push(table);
    this.entries.push({
      kind: "table-add",
      timestamp: this.timestamp,
      tableId: table.id,
      tableName: table.name,
    });
    return table;
  }

  /** `found`, or a new column of `table`. */
  column(
    table: PassTableData,
    found: PassTableColumn | undefined,
    label: string,
    type: PassTableColumn["type"],
  ): PassTableColumn {
    if (found) return found;
    const column = {
      id: crypto.randomUUID(),
      label,
      type,
      data: table.rowIds.map(() => getDefaultCellValue(type)),
    } as PassTableColumn;
    table.columns.push(column);
    this.entries.push({
      kind: "col-add",
      timestamp: this.timestamp,
      tableId: table.id,
      tableName: table.name,
      colId: column.id,
      colLabel: column.label,
    });
    return column;
  }

  /** Adds an empty row to `table` and returns its index. */
  addRow(table: PassTableData): number {
    const rowId = crypto.randomUUID();
    table.rowIds.push(rowId);
    const row = table.rowIds.length - 1;
    for (const column of table.columns)
      setCellValue(column, row, getDefaultCellValue(column.type));
    this.entries.push({
      kind: "row-add",
      timestamp: this.timestamp,
      tableId: table.id,
      tableName: table.name,
      rowId,
      rowIndex: row,
    });
    return row;
  }

  set(
    table: PassTableData,
    column: PassTableColumn,
    row: number,
    value: CellValue,
  ): void {
    const previousValue = column.data[row];
    setCellValue(column, row, value);
    this.entries.push({
      kind: "cell-edit",
      timestamp: this.timestamp,
      tableId: table.id,
      tableName: table.name,
      colId: column.id,
      colLabel: column.label,
      rowId: table.rowIds[row],
      rowIndex: row,
      previousValue,
      newValue: value,
    });
  }

  /** Adds the entries to the vault's history and returns them. */
  finish(): HistoryEntry[] {
    pushHistory(this.vault, this.entries);
    return this.entries;
  }
}

/** The table and row index of `login` in `vault`, if it's still there. */
function rowOf(
  vault: VaultRoot,
  login: Login,
): { table: PassTableData; row: number } | null {
  const table = vault.tables.find((t) => t.id === login.tableId);
  if (table && classifyTable(table) !== "writable") return null;
  const row = table?.rowIds.indexOf(login.rowId) ?? -1;
  return table == null || row < 0 ? null : { table, row };
}

/**
 * Saves a login in the user's own vault: changes the password of the login
 * for `site` with this username if there is one, else adds a row to the
 * table `tableId` (or to a new "Logins" table if it's `NEW_TABLE`), adding
 * any column it lacks. Changes `vault` and returns the history entries.
 */
export function saveLogin(
  vault: VaultRoot,
  login: { site: Site; username: string; password: string },
  tableId: string,
): { entries: HistoryEntry[]; updated: boolean } {
  const edit = new VaultEdit(vault);
  const existing = loginsIn(vault.tables, { kind: "own" }).find(
    (l) =>
      l.username === login.username &&
      login.site.matches(l) &&
      l.password !== "",
  );
  const found = existing && rowOf(vault, existing);
  if (found) {
    const { table, row } = found;
    // the column the password was read from
    const column = table.columns.find(
      (c) =>
        c.type === "password" &&
        c.data[row]?.type === "password" &&
        c.data[row].value === existing!.password,
    );
    if (column) {
      edit.set(table, column, row, { type: "password", value: login.password });
      return { entries: edit.finish(), updated: true };
    }
  }

  const table = edit.table(tableId);
  const siteCol = edit.column(
    table,
    table.columns.find((c) => c.type === "link"),
    "Site",
    "link",
  );
  const userCol = edit.column(
    table,
    usernameColumn(table),
    "Username",
    "textarea",
  );
  const passCol = edit.column(
    table,
    passwordColumn(table),
    "Password",
    "password",
  );
  const row = edit.addRow(table);
  edit.set(table, siteCol, row, { url: login.site.link });
  const nameCol = nameColumn(table);
  if (nameCol) edit.set(table, nameCol, row, login.site.name);
  if (login.username) edit.set(table, userCol, row, login.username);
  edit.set(table, passCol, row, { type: "password", value: login.password });
  return { entries: edit.finish(), updated: false };
}

/** Where a new passkey goes in the user's own vault. */
export type PasskeyPlacement =
  /** In place of the passkey for the same account on the site, as WebAuthn
   *  has a new one replace it. */
  | { kind: "replace"; login: Login }
  /** In the login for the site with the same username. */
  | { kind: "add"; login: Login }
  /** In a new row. */
  | { kind: "new" };

/** The empty passkey cell of `row`, if `table` has one. */
function freePasskeyColumn(
  table: PassTableData,
  row: number,
): PassTableColumn | undefined {
  return table.columns.find(
    (c) =>
      isPasskeyColumn(c) && c.type === "password" && c.data[row]?.value === "",
  );
}

export function passkeyPlacement(
  vault: VaultRoot,
  passkey: Pick<Passkey, "rpId" | "userHandle" | "username">,
): PasskeyPlacement {
  const logins = loginsIn(vault.tables, { kind: "own" });
  const same = logins.find((l) =>
    l.passkeys.some(
      (p) => p.rpId === passkey.rpId && p.userHandle === passkey.userHandle,
    ),
  );
  if (same) return { kind: "replace", login: same };
  const site = webSite(new URL(`https://${passkey.rpId}`));
  const login = logins.find((l) => {
    if (l.username !== passkey.username || !site.matches(l)) return false;
    const found = rowOf(vault, l);
    if (found == null) return false;
    // its table has no passkey column yet, or one with room in this row
    return (
      !found.table.columns.some(isPasskeyColumn) ||
      freePasskeyColumn(found.table, found.row) != null
    );
  });
  return login ? { kind: "add", login } : { kind: "new" };
}

/**
 * Saves a passkey in the user's own vault where `passkeyPlacement` says,
 * adding a row to the table `tableId` (or a new "Logins" table) if it goes in
 * a new one, and any column the table lacks. Changes `vault` and returns the
 * history entries.
 */
export function savePasskey(
  vault: VaultRoot,
  passkey: Passkey,
  tableId: string,
): { entries: HistoryEntry[]; placement: PasskeyPlacement["kind"] } {
  const edit = new VaultEdit(vault);
  const placement = passkeyPlacement(vault, passkey);
  const found = placement.kind === "new" ? null : rowOf(vault, placement.login);
  if (found && placement.kind === "replace") {
    const { table, row } = found;
    const column = table.columns.find((c) => {
      const cell = c.type === "password" ? c.data[row] : null;
      if (cell?.type !== "passkey") return false;
      const old = decodePasskey(cell.value);
      return (
        old?.rpId === passkey.rpId && old.userHandle === passkey.userHandle
      );
    });
    if (column) {
      edit.set(table, column, row, passkeyCell(passkey));
      return { entries: edit.finish(), placement: "replace" };
    }
  }
  if (found && placement.kind === "add") {
    const { table, row } = found;
    const column = edit.column(
      table,
      freePasskeyColumn(table, row),
      "Passkey",
      "password",
    );
    edit.set(table, column, row, passkeyCell(passkey));
    return { entries: edit.finish(), placement: "add" };
  }

  const table = edit.table(tableId);
  const siteCol = edit.column(
    table,
    table.columns.find((c) => c.type === "link"),
    "Site",
    "link",
  );
  const userCol = edit.column(
    table,
    usernameColumn(table),
    "Username",
    "textarea",
  );
  const keyCol = edit.column(
    table,
    table.columns.find(isPasskeyColumn),
    "Passkey",
    "password",
  );
  const row = edit.addRow(table);
  edit.set(table, siteCol, row, { url: `https://${passkey.rpId}` });
  const nameCol = nameColumn(table);
  if (nameCol) edit.set(table, nameCol, row, passkey.rpId);
  if (passkey.username) edit.set(table, userCol, row, passkey.username);
  edit.set(table, keyCol, row, passkeyCell(passkey));
  return { entries: edit.finish(), placement: "new" };
}

function uniqueName(vault: VaultRoot, base: string): string {
  const names = new Set(vault.tables.map((t) => t.name));
  let name = base;
  for (let i = 2; names.has(name); i++) name = `${base} ${i}`;
  return name;
}

/** Keeps the last 100 entries, as the web app does. */
function pushHistory(vault: VaultRoot, entries: HistoryEntry[]): void {
  vault.history.push(...entries);
  if (vault.history.length > 100)
    vault.history.splice(0, vault.history.length - 100);
}

/**
 * Adds `link` to the row of `login` (from the user's own vault): in its first
 * empty link cell, or in a new "App" link column. Changes `vault` and returns
 * the history entries, or null if the login is no longer there.
 */
export function addLink(
  vault: VaultRoot,
  login: Login,
  link: string,
): HistoryEntry[] | null {
  const found = rowOf(vault, login);
  if (found == null) return null;
  const { table, row } = found;
  const edit = new VaultEdit(vault);
  const column = edit.column(
    table,
    table.columns.find((c) => c.type === "link" && !c.data[row]?.url),
    "App",
    "link",
  );
  edit.set(table, column, row, { url: link });
  return edit.finish();
}
