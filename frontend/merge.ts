import { Failure } from "./failure";
import type { SharedContent } from "./sharingCrypto";
import { classifyTable } from "./tableFormat";
// Three-way merge of a vault, used when a save is refused because another
// session saved first. The server only sees ciphertext, so merging happens
// here: `base` is the version this session last loaded or saved, `local` is
// this session's current data and `remote` is the newer version on the server.
// Tables, columns and rows are matched by id and cells by (row id, column id),
// so a change on one side merges cleanly with an unrelated change on the
// other. A conflict is the same item changed differently on both sides, or
// deleted on one side and changed on the other; it resolves to `remote`.

import type {
  BootData,
  BootMachine,
  CellValue,
  HistoryEntry,
  LinkCellData,
  PassTableColumn,
  PassTableData,
  PasswordCellData,
  SharingContact,
  SharingData,
  VaultRoot,
} from "./PassTable";

export interface MergeResult {
  /** The merged vault; conflicts are resolved in favour of `remote`. */
  merged: VaultRoot;
  /** One description per conflict; empty when the merge was clean. */
  conflicts: string[];
}

const HISTORY_LIMIT = 100;

/** JSON with object keys sorted, so equal values always compare equal. */
function canonical(value: unknown): string {
  return JSON.stringify(value, (_key, v: unknown) =>
    v != null && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(
          Object.entries(v).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
        )
      : v,
  );
}

function same(a: unknown, b: unknown): boolean {
  return canonical(a) === canonical(b);
}

/** Whether two vaults hold the same things (whatever their revisions). */
export function vaultsEqual(a: VaultRoot, b: VaultRoot): boolean {
  return same({ ...a, revision: undefined }, { ...b, revision: undefined });
}

/** Merges one value; `undefined` means absent on that side. */
function merge3<T>(
  base: T | undefined,
  local: T | undefined,
  remote: T | undefined,
): { value: T | undefined; conflict: boolean } {
  if (same(local, remote)) return { value: local, conflict: false };
  if (same(local, base)) return { value: remote, conflict: false };
  if (same(remote, base)) return { value: local, conflict: false };
  return { value: remote, conflict: true };
}

// Treat each extension field as an opaque JSON value. Absence is a
// change too. Object.fromEntries also handles keys such as "__proto__".
function extras(
  base: object | undefined,
  local: object | undefined,
  remote: object | undefined,
  known: string[],
  conflicts: string[],
  where: string,
) {
  const fields = (value?: object) =>
    new Map<string, unknown>(Object.entries(value ?? {}));
  const b = fields(base),
    l = fields(local),
    r = fields(remote);
  const result = new Map<string, unknown>();
  for (const key of new Set([...l.keys(), ...r.keys()])) {
    if (known.includes(key)) continue;
    const { value, conflict } = merge3(b.get(key), l.get(key), r.get(key));
    if (conflict)
      conflicts.push(`${where}: field "${key}" changed in both sessions`);
    if (value !== undefined) result.set(key, structuredClone(value));
  }
  return Object.fromEntries(result);
}

// Keep related known fields (e.g. a secret's type and value) atomic.
function mergeRecord<T extends object>(
  base: T | undefined,
  local: T | undefined,
  remote: T | undefined,
  known: string[],
  conflicts: string[],
  where: string,
) {
  if (!local || !remote) return merge3(base, local, remote);
  const select = (item: T) =>
    Object.fromEntries(Object.entries(item).filter(([k]) => known.includes(k)));
  const result = merge3(base && select(base), select(local), select(remote));
  return {
    conflict: result.conflict,
    value: {
      ...extras(base, local, remote, known, conflicts, where),
      ...result.value,
    } as T,
  };
}

function defaultCell(type: PassTableColumn["type"]): CellValue {
  if (type === "textarea") return "";
  if (type === "link") return { url: "" };
  if (type === "password") return { type: "password", value: "" };
  throw new Failure("update", "Update Passman to merge this column.");
}

function makeColumn(
  id: string,
  label: string,
  type: PassTableColumn["type"],
  data: CellValue[],
): PassTableColumn {
  if (type === "textarea") return { id, label, type, data: data as string[] };
  if (type === "link") return { id, label, type, data: data as LinkCellData[] };
  if (type === "password")
    return { id, label, type, data: data as PasswordCellData[] };
  throw new Failure("update", "Update Passman to merge this column.");
}

/** Index of a table's rows and columns by id. */
class TableView {
  private readonly rowIndex: Map<string, number>;
  readonly cols: Map<string, PassTableColumn>;

  constructor(readonly table: PassTableData) {
    this.rowIndex = new Map(table.rowIds.map((id, i) => [id, i]));
    this.cols = new Map(table.columns.map((c) => [c.id, c]));
  }

  hasRow(rowId: string): boolean {
    return this.rowIndex.has(rowId);
  }

  cell(rowId: string, colId: string): CellValue | undefined {
    const row = this.rowIndex.get(rowId);
    const col = this.cols.get(colId);
    return row === undefined || col === undefined ? undefined : col.data[row];
  }

  /** Whether `side` changed any cell of this row compared with `base`. */
  static rowChanged(
    side: TableView,
    base: TableView | undefined,
    rowId: string,
  ): boolean {
    for (const col of side.cols.values()) {
      const before = base?.cell(rowId, col.id) ?? defaultCell(col.type);
      if (!same(side.cell(rowId, col.id), before)) return true;
    }
    return false;
  }

  /** Whether `side` renamed this column or changed any of its cells. */
  static colChanged(
    side: TableView,
    base: TableView | undefined,
    colId: string,
  ): boolean {
    const col = side.cols.get(colId)!;
    const baseCol = base?.cols.get(colId);
    if (
      baseCol &&
      !same({ ...baseCol, data: undefined }, { ...col, data: undefined })
    )
      return true;
    return side.table.rowIds.some((rowId) => {
      const before = base?.cell(rowId, colId) ?? defaultCell(col.type);
      return !same(side.cell(rowId, colId), before);
    });
  }
}

/** Remote's order, with each item only `local` has placed next to its local
 *  neighbour: after the nearest item before it, else before the nearest item
 *  after it, else at the end. */
function mergeOrder(
  localIds: string[],
  remoteIds: string[],
  kept: Set<string>,
): string[] {
  const result = remoteIds.filter((id) => kept.has(id));
  localIds.forEach((id, i) => {
    if (!kept.has(id) || result.includes(id)) return;
    const before = localIds
      .slice(0, i)
      .reverse()
      .find((other) => result.includes(other));
    const after = localIds.slice(i + 1).find((other) => result.includes(other));
    const at =
      before !== undefined
        ? result.indexOf(before) + 1
        : after !== undefined
          ? result.indexOf(after)
          : result.length;
    result.splice(at, 0, id);
  });
  for (const id of kept) if (!result.includes(id)) result.push(id);
  return result;
}

/**
 * Decides which of the ids seen on either side survive. An id deleted on one
 * side survives only if the other side changed it (a conflict, which keeps the
 * remote version).
 */
function keptIds(
  baseIds: Set<string>,
  localIds: Set<string>,
  remoteIds: Set<string>,
  changedLocally: (id: string) => boolean,
  changedRemotely: (id: string) => boolean,
  onConflict: (id: string, deletedLocally: boolean) => void,
): Set<string> {
  const kept = new Set<string>();
  for (const id of new Set([...localIds, ...remoteIds])) {
    const inLocal = localIds.has(id);
    const inRemote = remoteIds.has(id);
    if (inLocal && inRemote) {
      kept.add(id);
    } else if (!baseIds.has(id)) {
      kept.add(id); // added on one side
    } else if (inLocal) {
      // deleted remotely
      if (changedLocally(id)) onConflict(id, false);
    } else if (changedRemotely(id)) {
      // deleted locally, changed remotely: keep the remote version
      onConflict(id, true);
      kept.add(id);
    }
  }
  return kept;
}

function mergeTable(
  base: PassTableData | undefined,
  local: PassTableData | undefined,
  remote: PassTableData | undefined,
  conflicts: string[],
): PassTableData {
  // a table present on only one side is taken as is
  if (!local || !remote) return structuredClone((local ?? remote)!);

  if (
    [base, local, remote].some((t) => t && classifyTable(t) === "read-only")
  ) {
    const result = merge3(base, local, remote);
    if (result.conflict)
      conflicts.push(
        `Read-only table "${remote.name}" changed in both sessions`,
      );
    return structuredClone(result.value!);
  }
  const b = base && new TableView(base);
  const l = new TableView(local);
  const r = new TableView(remote);
  const where = `Table "${remote.name}"`;

  const name = merge3(base?.name, local.name, remote.name);
  if (name.conflict)
    conflicts.push(`${where}: renamed differently in both sessions`);

  const keptCols = keptIds(
    new Set(b?.cols.keys()),
    new Set(l.cols.keys()),
    new Set(r.cols.keys()),
    (id) => TableView.colChanged(l, b, id),
    (id) => TableView.colChanged(r, b, id),
    (id, deletedLocally) => {
      const label = (r.cols.get(id) ?? l.cols.get(id))!.label;
      conflicts.push(
        deletedLocally
          ? `${where}: column "${label}" was deleted here but changed in the other session`
          : `${where}: column "${label}" was changed here but deleted in the other session`,
      );
    },
  );
  const keptRows = keptIds(
    new Set(base?.rowIds),
    new Set(local.rowIds),
    new Set(remote.rowIds),
    (id) => TableView.rowChanged(l, b, id),
    (id) => TableView.rowChanged(r, b, id),
    (id, deletedLocally) => {
      const n = (r.hasRow(id) ? remote : local).rowIds.indexOf(id) + 1;
      conflicts.push(
        deletedLocally
          ? `${where}: row ${n} was deleted here but changed in the other session`
          : `${where}: row ${n} was changed here but deleted in the other session`,
      );
    },
  );

  const colIds = mergeOrder(
    local.columns.map((c) => c.id),
    remote.columns.map((c) => c.id),
    keptCols,
  );
  const rowIds = mergeOrder(local.rowIds, remote.rowIds, keptRows);

  const columns = colIds.map((colId) => {
    const bc = b?.cols.get(colId);
    const lc = l.cols.get(colId);
    const rc = r.cols.get(colId);
    // a column on only one side was added there (or deleted on the other and
    // kept by a conflict), so its label is taken as is
    const label =
      lc && rc
        ? merge3(bc?.label, lc.label, rc.label)
        : { value: (rc ?? lc)!.label, conflict: false };
    if (label.conflict)
      conflicts.push(
        `${where}: column "${rc!.label}" was renamed differently in both sessions`,
      );
    const type = (rc ?? lc)!.type;
    const data = rowIds.map((rowId, i) => {
      const lv = lc && l.cell(rowId, colId);
      const rv = rc && r.cell(rowId, colId);
      if (lv === undefined && rv === undefined) return defaultCell(type);
      if (lv === undefined) return rv!;
      if (rv === undefined) return lv;
      const before = b?.cell(rowId, colId);
      const cell =
        typeof lv === "object" && typeof rv === "object"
          ? mergeRecord(
              typeof before === "object" ? before : undefined,
              lv,
              rv,
              type === "link" ? ["url", "text"] : ["type", "value"],
              conflicts,
              where,
            )
          : merge3(before, lv, rv);
      if (cell.conflict)
        conflicts.push(
          `${where}, row ${i + 1}, column "${rc!.label}": changed differently in both sessions`,
        );
      return cell.value!;
    });
    const fields =
      lc && rc
        ? extras(bc, lc, rc, ["id", "type", "label", "data"], conflicts, where)
        : structuredClone((rc ?? lc)!);
    return {
      ...fields,
      ...makeColumn(colId, label.value!, type, structuredClone(data)),
    };
  });

  return {
    ...extras(
      base,
      local,
      remote,
      ["id", "name", "rowIds", "columns"],
      conflicts,
      where,
    ),
    id: remote.id,
    name: name.value!,
    rowIds,
    columns,
  };
}

/** Identifies a history entry (for finding it in another copy of the
 *  history). */
export function historyKey(entry: HistoryEntry): string {
  return canonical(entry);
}

/** `history` without `removed`'s entries. */
export function withoutEntries(
  history: HistoryEntry[],
  removed: HistoryEntry[],
): HistoryEntry[] {
  const keys = new Set(removed.map(historyKey));
  return history.filter((entry) => !keys.has(historyKey(entry)));
}

/** Both sides' history, oldest first: the entries new on either side since
 *  `base`, less those deleted on either side. */
function mergeHistory(
  base: HistoryEntry[],
  local: HistoryEntry[],
  remote: HistoryEntry[],
  conflicts: string[],
): HistoryEntry[] {
  // History is immutable here, but a newer writer can annotate entries.
  // Only match unambiguous events, since one action may log several edits.
  const event = (e: HistoryEntry) =>
    canonical([
      e.kind,
      e.timestamp,
      e.tableId,
      "rowId" in e && e.rowId,
      "colId" in e && e.colId,
    ]);
  function index(items: HistoryEntry[]) {
    const positions = new Map<string, number>();
    items.forEach((entry, i) => {
      const key = event(entry);
      positions.set(key, positions.has(key) ? -1 : i);
    });
    return positions;
  }
  const bi = index(base),
    li = index(local),
    ri = index(remote);
  local = [...local];
  remote = [...remote];
  base = base.map((entry) => {
    const key = event(entry);
    const left = li.get(key) ?? -1,
      right = ri.get(key) ?? -1;
    if (bi.get(key) === -1 || left < 0 || right < 0) return entry;
    const merged = extras(
      entry,
      local[left],
      remote[right],
      [],
      conflicts,
      "History",
    ) as HistoryEntry;
    local[left] = remote[right] = merged;
    return merged;
  });
  const keyed = (history: HistoryEntry[]) =>
    history.map((entry) => ({ entry, key: historyKey(entry) }));
  const l = keyed(local);
  const r = keyed(remote);
  const inBase = new Set(base.map(historyKey));
  const inLocal = new Set(l.map(({ key }) => key));
  const inRemote = new Set(r.map(({ key }) => key));
  const merged = [
    ...r.filter(({ key }) => !inBase.has(key) || inLocal.has(key)),
    ...l.filter(({ key }) => !inBase.has(key) && !inRemote.has(key)),
  ].map(({ entry }) => entry);
  merged.sort((a, b) =>
    a.timestamp < b.timestamp ? -1 : a.timestamp > b.timestamp ? 1 : 0,
  );
  return structuredClone(merged.slice(-HISTORY_LIMIT));
}

/** Merges the sharing identity, and the verified contacts one by one. */
function mergeSharing(
  base: SharingData | undefined,
  local: SharingData | undefined,
  remote: SharingData | undefined,
  conflicts: string[],
): SharingData | undefined {
  const secret = merge3(
    base?.identitySecret,
    local?.identitySecret,
    remote?.identitySecret,
  );
  if (secret.conflict) conflicts.push("Sharing was set up in both sessions");
  if (secret.value == null) return undefined;
  const contacts: Record<string, SharingContact> = {};
  const names = new Set([
    ...Object.keys(local?.contacts ?? {}),
    ...Object.keys(remote?.contacts ?? {}),
  ]);
  for (const name of names) {
    const contact = mergeRecord(
      base?.contacts[name],
      local?.contacts[name],
      remote?.contacts[name],
      ["fingerprint", "method", "verifiedAt"],
      conflicts,
      name,
    );
    if (contact.conflict)
      conflicts.push(
        `The verification of ${name} was changed in both sessions`,
      );
    if (contact.value != null) contacts[name] = structuredClone(contact.value);
  }
  // an acceptance is never taken back (leaving removes the vault instead):
  // keep the latest of each
  const accepted: NonNullable<SharingData["accepted"]> = {
    ...remote?.accepted,
  };
  for (const [id, entry] of Object.entries(local?.accepted ?? {})) {
    const other = accepted[id];
    const latest = other == null || entry.seq > other.seq ? entry : other;
    accepted[id] = {
      ...extras(
        base?.accepted?.[id],
        entry,
        other,
        ["seq", "hash"],
        conflicts,
        "Acceptance",
      ),
      seq: latest.seq,
      hash: latest.hash,
    };
  }
  const merged: SharingData = {
    ...extras(
      base,
      local,
      remote,
      ["identitySecret", "contacts", "accepted"],
      conflicts,
      "Sharing",
    ),
    identitySecret: secret.value,
    contacts,
  };
  if (Object.keys(accepted).length > 0) merged.accepted = accepted;
  return merged;
}

/** Merges the boot release machines one by one. */
function mergeBoot(
  base: BootData | undefined,
  local: BootData | undefined,
  remote: BootData | undefined,
  conflicts: string[],
): BootData | undefined {
  const byId = (data: BootData | undefined) =>
    new Map((data?.machines ?? []).map((m) => [m.policy.machineId, m]));
  const b = byId(base);
  const l = byId(local);
  const r = byId(remote);
  const ids = [
    ...new Set(
      [...(remote?.machines ?? []), ...(local?.machines ?? [])].map(
        (m) => m.policy.machineId,
      ),
    ),
  ];
  const machines: BootMachine[] = [];
  for (const id of ids) {
    const left = l.get(id),
      right = r.get(id);
    // Keep the machine and its release policy atomic, including the key
    // pair, while merging annotations at both levels independently.
    const known = (item?: BootMachine) => {
      if (!item) return;
      const { vkSecret, ekCertificates, created, updated } = item;
      const {
        machineId,
        akPublicKey,
        dkPublicKey,
        vkPublicKey,
        enforcedPcrs,
        pcrSets,
        keyIds,
      } = item.policy;
      return {
        vkSecret,
        ekCertificates,
        created,
        updated,
        policy: {
          machineId,
          akPublicKey,
          dkPublicKey,
          vkPublicKey,
          enforcedPcrs,
          pcrSets,
          keyIds,
        },
      };
    };
    const machine =
      left && right
        ? merge3<BootMachine>(known(b.get(id)), known(left), known(right))
        : merge3(b.get(id), left, right);
    if (machine.value && left && right) {
      const chosen = machine.value;
      machine.value = {
        ...extras(b.get(id), left, right, Object.keys(chosen), conflicts, id),
        ...chosen,
        policy: {
          ...extras(
            b.get(id)?.policy,
            left.policy,
            right.policy,
            Object.keys(chosen.policy),
            conflicts,
            id,
          ),
          ...chosen.policy,
        },
      };
    }
    if (machine.conflict)
      conflicts.push(`Boot release machine ${id} was changed in both sessions`);
    if (machine.value != null) machines.push(structuredClone(machine.value));
  }
  return local != null || remote != null
    ? {
        ...extras(base, local, remote, ["machines"], conflicts, "Boot"),
        machines,
      }
    : undefined;
}

/** Whether two JSON values are equal, whatever the order of object keys. */
export function valuesEqual(a: unknown, b: unknown): boolean {
  return same(a, b);
}

// Shared content has the same tables, history and boot data. Its other
// fields (name, infrastructure and retention) merge as individual values.
export function mergeVaults(
  base: SharedContent,
  local: SharedContent,
  remote: SharedContent,
): { merged: SharedContent; conflicts: string[] };
export function mergeVaults(
  base: VaultRoot,
  local: VaultRoot,
  remote: VaultRoot,
): MergeResult;
export function mergeVaults(
  base: VaultRoot,
  local: VaultRoot,
  remote: VaultRoot,
): MergeResult {
  const conflicts: string[] = [];
  const byId = (v: VaultRoot) => new Map(v.tables.map((t) => [t.id, t]));
  const b = byId(base);
  const l = byId(local);
  const r = byId(remote);

  const kept = keptIds(
    new Set(b.keys()),
    new Set(l.keys()),
    new Set(r.keys()),
    (id) => !same(l.get(id), b.get(id)),
    (id) => !same(r.get(id), b.get(id)),
    (id, deletedLocally) => {
      const name = (r.get(id) ?? l.get(id))!.name;
      conflicts.push(
        deletedLocally
          ? `Table "${name}" was deleted here but changed in the other session`
          : `Table "${name}" was changed here but deleted in the other session`,
      );
    },
  );
  const tables = mergeOrder(
    local.tables.map((t) => t.id),
    remote.tables.map((t) => t.id),
    kept,
  ).map((id) => mergeTable(b.get(id), l.get(id), r.get(id), conflicts));

  const merged: VaultRoot = {
    ...extras(
      base,
      local,
      remote,
      [
        "format",
        "readVersion",
        "writeVersion",
        "tables",
        "history",
        "sharing",
        "boot",
        "revision",
      ],
      conflicts,
      "Vault",
    ),
    format: Math.max(local.format, remote.format),
    readVersion: remote.readVersion,
    writeVersion: remote.writeVersion,
    tables,
    history: mergeHistory(
      base.history,
      local.history,
      remote.history,
      conflicts,
    ),
  };
  const sharing = mergeSharing(
    base.sharing,
    local.sharing,
    remote.sharing,
    conflicts,
  );
  if (sharing != null) merged.sharing = sharing;
  const boot = mergeBoot(base.boot, local.boot, remote.boot, conflicts);
  if (boot != null) merged.boot = boot;
  // the newer server version's; a save counts on from it
  if (remote.revision != null) merged.revision = remote.revision;

  return { merged, conflicts };
}
