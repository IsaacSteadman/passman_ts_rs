import { checkRecord, deviceFormat, storageError } from "./deviceFormat";
import { button, el } from "./dialog";
import { callNative, nativeBridge } from "./nativeApp";
import { saveLocal } from "./localFile";
import {
  renderPassTable,
  type HistoryEntry,
  type VaultRoot,
} from "./PassTable";
import { renderHistoryList } from "./historyList";
import {
  type Snapshot,
  readImportFile,
  prepareForVault,
  exportTables,
} from "./vaultTransfer";
import { releasePanel } from "./releasePanel";

// Only encrypted snapshots are persisted. Compare and write in one transaction
// so a stale editor in another tab cannot overwrite a newer device copy.
export type DeviceCopy = { name: string; version: string; data?: string };
export function deviceCopies(
  name?: string,
  previous?: string,
  data?: string,
): Promise<DeviceCopy[]> {
  if (nativeBridge())
    return callNative("offlineVaults", { name, previous, data });
  return new Promise((resolve, reject) => {
    const request = indexedDB.open("passman-local-files", 1);
    request.onupgradeneeded = () =>
      request.result.createObjectStore("files", { keyPath: "name" });
    request.onerror = () => reject(storageError(request.error));
    request.onsuccess = () => {
      const db = request.result;
      const tx = db.transaction("files", name ? "readwrite" : "readonly");
      const store = tx.objectStore("files");
      let result: DeviceCopy[] = [];
      tx.oncomplete = () => resolve(result);
      tx.onabort = () =>
        reject(
          tx.error ??
            new Error(
              "Device copy changed or name already exists. Reopen it or choose another name.",
            ),
        );
      db.close();
      if (!name) {
        const list = store.getAll();
        list.onsuccess = () => {
          try {
            list.result.forEach(checkRecord);
            result = list.result;
          } catch (e) {
            reject(e);
          }
        };
        return;
      }
      const current = store.get(name);
      current.onsuccess = () => {
        try {
          if (current.result) checkRecord(current.result);
        } catch (e) {
          reject(e);
          tx.abort();
          return;
        }
        if (current.result?.version !== previous) {
          tx.abort();
          return;
        }
        if (data === undefined) {
          store.delete(name);
          return;
        }
        const copy = {
          ...current.result,
          format: deviceFormat,
          name,
          data,
          version: crypto.randomUUID(),
        };
        store.put(copy);
        result = [copy];
      };
    };
  });
}

export function localEditor(
  snapshot: Snapshot,
  seal: () => string,
  device: DeviceCopy | undefined,
  dirty: (value: boolean) => void,
) {
  const panel = el("div", "pm-local-editor");
  const info = el(
    "p",
    "",
    "Local edits never sync. Save before closing. Auto-lock attempts to keep a separate encrypted draft on this device. Device storage may be cleared. Keep an encrypted file copy.",
  );
  const note = el("p");
  note.setAttribute("role", "status");
  const name = el("input");
  name.placeholder = "Device vault name";
  name.value = device?.name ?? "";
  const save = button("Save on device"),
    file = button("Save encrypted file", "primary");
  let revision = 0;
  function changed() {
    revision++;
    dirty(true);
    note.textContent = "Unsaved local changes.";
  }
  function saved(at: number, msg: string) {
    if (panel.isConnected && at === revision) {
      dirty(false);
      note.textContent = msg;
    }
  }
  save.onclick = async () => {
    const id = name.value.trim();
    if (!id) {
      note.textContent =
        "Choose a device vault name. The name is visible while locked.";
      return;
    }
    const at = revision;
    save.disabled = true;
    try {
      const [copy] = await deviceCopies(
        id,
        device?.name === id ? device.version : undefined,
        seal(),
      );
      device = copy;
      saved(at, "Encrypted copy saved on this device.");
    } catch (e) {
      note.textContent = String(e);
    } finally {
      save.disabled = false;
    }
  };
  file.onclick = async () => {
    const at = revision;
    try {
      await saveLocal(
        snapshot.origin === "standalone"
          ? "vault.passman"
          : "local-copy.passman",
        seal(),
      );
      saved(
        at,
        "Encrypted file requested. Check that it was saved before closing.",
      );
    } catch (e) {
      note.textContent = String(e);
    }
  };
  panel.append(info, file, name, save, note);
  if (snapshot.origin === "standalone")
    panel.append(releasePanel(snapshot, changed));
  function group(label: string, vault: VaultRoot) {
    const section = el("div"),
      tables = el("div"),
      history = el("details"),
      list = el("div");
    history.append(el("summary", "", "History"), list);
    function refresh() {
      renderHistoryList(list, { entries: vault.history });
    }
    const record = async (entry: HistoryEntry) => {
      vault.history.push(entry);
      changed();
      refresh();
    };
    const draw = () => {
      tables.replaceChildren();
      for (const table of vault.tables) {
        const card = el("div");
        renderPassTable(
          table,
          card,
          { onFetchBeforeEdit: async () => {}, onAction: record },
          () => {
            const index = vault.tables.indexOf(table);
            if (
              index < 0 ||
              !confirm(
                "Remove this local table? Its contents remain in history.",
              )
            )
              return;
            vault.tables.splice(index, 1);
            card.remove();
            void record({
              kind: "table-delete",
              timestamp: new Date().toISOString(),
              tableId: table.id,
              tableIndex: index,
              tableSnapshot: table,
            });
          },
        );
        tables.append(card);
      }
    };
    const add = button("Add Table");
    add.onclick = () => {
      const table = {
        id: crypto.randomUUID(),
        name: "New Table",
        columns: [],
        rowIds: [],
      };
      vault.tables.push(table);
      draw();
      void record({
        kind: "table-add",
        tableId: table.id,
        tableName: table.name,
        timestamp: new Date().toISOString(),
      });
    };
    const input = el("input");
    input.type = "file";
    input.accept = ".json,.csv,.passman";
    const transfer = el("details"),
      pass = el("input"),
      user = el("input"),
      load = button("Import tables"),
      out = button("Export unencrypted tables");
    pass.type = "password";
    pass.placeholder = "Import password";
    user.placeholder = "Original username if required";
    transfer.append(
      el("summary", "", "Transfer tables"),
      el(
        "p",
        "",
        "Imports personal tables from a .passman file, JSON or CSV. Plaintext exports include secrets.",
      ),
      input,
      user,
      pass,
      load,
      out,
    );
    load.onclick = async () => {
      try {
        const file = input.files?.[0];
        if (!file) throw new Error("Select a file first.");
        const source = await readImportFile(file);
        if (!panel.isConnected) return;
        const items =
          source.kind === "backup"
            ? source.unlock(pass.value, user.value).vault.tables
            : source.tables;
        for (const table of prepareForVault(
          items,
          vault.tables.map((t) => t.name),
        )) {
          vault.tables.push(table);
          void record({
            kind: "table-add",
            tableId: table.id,
            tableName: table.name,
            timestamp: new Date().toISOString(),
          });
        }
        draw();
        input.value = "";
      } catch (e) {
        note.textContent = String(e);
      } finally {
        pass.value = "";
      }
    };
    out.onclick = () => {
      if (
        confirm(
          "Export all tables in this section as plaintext, including passwords?",
        )
      )
        void saveLocal("tables.json", exportTables(vault.tables)).catch(
          (e) => (note.textContent = String(e)),
        );
    };
    draw();
    refresh();
    section.append(el("h3", "", label), tables, add, history, transfer);
    panel.append(section);
  }
  group("Personal tables", snapshot.vault);
  for (const item of snapshot.shared ?? []) group(item.name, item.vault);
  return panel;
}
