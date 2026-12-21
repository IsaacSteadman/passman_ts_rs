import { currentFormat, classifyVault, readOnlyMessage } from "./vaultFormat";
import { passwordProblem } from "./passwordStrength";
// The Import & Export section: encrypted backups, unencrypted exports and
// importing files (see vaultTransfer.ts).

import type { HistoryEntry, VaultRoot } from "./PassTable";
import {
  type Snapshot,
  ImportError,
  countEntries,
  encryptBackup,
  exportTables,
  prepareForVault,
  readImportFile,
} from "./vaultTransfer";

export interface ImportExportPanelHandle {
  /** Forgets passwords and anything read from a file (on locking). */
  clear(): void;
}

export function initImportExportPanel(
  getVault: () => VaultRoot | null,
  account: () => Snapshot["account"],
  verifyMaster: (password: string) => boolean,
  shared: () => NonNullable<Snapshot["shared"]>,
  share: (id: string, selection: VaultRoot) => Promise<void>,
  destinations: () => { id: string; name: string }[],
  recordChanges: (entries: HistoryEntry[]) => Promise<void>,
  suspendAutoLock: (task: () => Promise<void>) => Promise<void>,
): ImportExportPanelHandle {
  const details = document.querySelector(
    "details[name='import-export']",
  ) as HTMLDetailsElement;
  const field = <T extends Element>(selector: string) =>
    details.querySelector(selector) as T;

  // ── Encrypted backup ──────────────────────────────────────────────────────
  const backupForm = field<HTMLFormElement>("form[name='backup']");
  const backupPass = field<HTMLInputElement>("input[name='backup-pass']");
  const backupConfirm = field<HTMLInputElement>(
    "input[name='backup-pass-confirm']",
  );
  const includeHistory = field<HTMLInputElement>("input[name=backup-history]");
  const backupButton = field<HTMLButtonElement>(
    "button[name='download-backup']",
  );
  const backupStatus = field<HTMLElement>("[name='backup-status']");

  const useAccount = field<HTMLInputElement>(
    "input[name=backup-mode][value=account]",
  );
  function updateMode() {
    backupPass.value = backupConfirm.value = "";
    backupConfirm.parentElement!.hidden = useAccount.checked;
    field("label[for=backup-pass]").textContent = useAccount.checked
      ? "Current master password"
      : "Backup password";
    backupStatus.textContent = "";
  }
  backupForm
    .querySelectorAll("[name=backup-mode]")
    .forEach((r) => r.addEventListener("change", updateMode));
  const choices = field<HTMLElement>("[name=choices]");
  const dest = document.createElement("select");
  dest.setAttribute("aria-label", "Destination shared vault");
  const shareButton = document.createElement("button");
  shareButton.type = "button";
  shareButton.className = "pm-btn pm-btn-ghost";
  shareButton.textContent = "Copy selection to shared vault";
  field("fieldset[name=selection]").append(dest, shareButton);
  function refresh() {
    choices.replaceChildren();
    function add(kind: string, id: string, name: string) {
      const label = document.createElement("label");
      label.style.display = "block";
      const check = document.createElement("input");
      check.type = "checkbox";
      check.name = kind;
      check.value = id;

      label.append(check, " " + name);
      choices.append(label);
    }
    const v = getVault();
    for (const t of v?.tables ?? []) add("table", t.id, t.name);
    for (const m of v?.boot?.machines ?? [])
      add(
        "machine",
        m.policy.machineId,
        "Machine " + m.policy.machineId + " (private release key)",
      );
    dest.replaceChildren(
      new Option("Choose shared vault", ""),
      ...destinations().map((d) => new Option(d.name, d.id)),
    );
  }
  details.addEventListener("toggle", () => {
    if (details.open) refresh();
  });
  field("[name=refresh-selection]").addEventListener("click", refresh);
  function selection(v: VaultRoot): VaultRoot {
    const form = new FormData(backupForm);
    const machines =
      v.boot?.machines.filter((m) =>
        form.getAll("machine").includes(m.policy.machineId),
      ) ?? [];
    return {
      ...currentFormat,
      tables: v.tables.filter((t) => form.getAll("table").includes(t.id)),
      history: [],
      boot: { machines },
    };
  }
  shareButton.onclick = async () => {
    const v = getVault();
    if (!v) return;
    const items = selection(v);
    if (!dest.value || (!items.tables.length && !items.boot?.machines.length)) {
      backupStatus.textContent =
        "Select items and a writable shared vault. Refresh choices if needed.";
      return;
    }
    if (
      !confirm(
        `Copy tables [${items.tables.map((t) => t.name).join(", ")}] and private machine release keys [${items.boot?.machines.map((m) => m.policy.machineId).join(", ")}] to ${dest.selectedOptions[0].text}? All members can keep copies permanently, even after removal. Disk keys are included only in selected tables.`,
      )
    )
      return;
    shareButton.disabled = true;
    try {
      await share(dest.value, items);
      backupStatus.textContent =
        "Copied selection. Check sync status in Shared Vaults.";
    } catch (e) {
      backupStatus.textContent = String(e);
    } finally {
      shareButton.disabled = false;
    }
  };
  backupForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const vault = getVault();
    if (!vault) return;
    const partial =
      event.submitter?.getAttribute("name") === "download-selection";
    const snapshot: Snapshot = partial
      ? { vault: selection(vault) }
      : { vault, account: account(), shared: shared() };
    if (!partial && !includeHistory.checked) {
      snapshot.vault = { ...vault, history: [] };
      snapshot.shared = snapshot.shared?.map((item) => ({
        ...item,
        vault: {
          ...item.vault,
          history: [],
          ...("infrastructure" in item.vault && item.vault.infrastructure
            ? { infrastructure: { ...item.vault.infrastructure, changes: [] } }
            : {}),
        },
      }));
    }
    if (
      partial &&
      !snapshot.vault.tables.length &&
      !snapshot.vault.boot?.machines.length
    ) {
      backupStatus.textContent = "Select tables or machines first.";
      return;
    }
    // The value checked is the value used, even if the field changes meanwhile.
    const password = backupPass.value;
    if (!password) {
      backupStatus.textContent = "Choose a password for the backup.";
      return;
    }
    const accountMode = useAccount.checked;
    if (!accountMode && password !== backupConfirm.value) {
      backupStatus.textContent = "The passwords don't match.";
      return;
    }
    backupButton.disabled = true;
    try {
      // An account backup uses the master password, which was checked when
      // it was chosen. Anyone who gets a password backup can guess offline.
      if (!accountMode) {
        backupStatus.textContent = "Checking the password…";
        const username = account()?.username;
        const problem = await passwordProblem(
          "Backup password",
          password,
          username ? [username] : [],
        );
        if (problem) {
          backupStatus.textContent = problem;
          return;
        }
      }
      backupStatus.textContent = "Encrypting…";
      await nextFrame(); // show the status: deriving the key takes a moment
      if (getVault() !== vault || backupPass.value !== password) return;
      if (accountMode && !verifyMaster(password))
        throw new ImportError(
          "Incorrect current master password.",
          "credentials",
        );
      download(
        `passman-${partial ? "selection" : "backup"}-${today()}.passman`,
        encryptBackup(
          snapshot,
          password,
          accountMode ? "account" : "password",
          account()?.username,
        ),
        "application/octet-stream",
      );
      backupPass.value = backupConfirm.value = "";
      backupStatus.textContent =
        "Backup downloaded. Keep its password safe: the backup can't be opened without it.";
    } catch (e) {
      backupStatus.textContent = `Couldn't create the backup: ${e}`;
    } finally {
      backupButton.disabled = false;
    }
  });

  // ── Unencrypted export ────────────────────────────────────────────────────
  field<HTMLButtonElement>("button[name='download-export']").addEventListener(
    "click",
    () => {
      const vault = getVault();
      if (!vault) return;
      const selected = selection(vault);
      if (selected.boot?.machines.length) {
        backupStatus.textContent =
          "Use encrypted selection to transfer machine keys.";
        return;
      }
      const tables = selected.tables;
      if (!tables.length) {
        backupStatus.textContent = "Select tables first.";
        return;
      }
      if (
        !confirm(
          "This file won't be encrypted: anyone who gets it can read all your passwords. Delete it once you've imported it elsewhere.\n\nDownload it?",
        )
      )
        return;
      download(
        `passman-export-${today()}.json`,
        exportTables(tables),
        "application/json",
      );
    },
  );

  // ── Import ────────────────────────────────────────────────────────────────
  const importForm = field<HTMLFormElement>("form[name='import']");
  const fileInput = field<HTMLInputElement>("input[name='import-file']");
  const unlockField = field<HTMLElement>("[name='import-unlock']");
  const importUser = field<HTMLInputElement>("[name=import-user]");
  const importPass = field<HTMLInputElement>("input[name='import-pass']");
  const preview = field<HTMLElement>("[name='import-preview']");
  const unlockButton = field<HTMLButtonElement>("button[name='unlock-import']");
  const importButton = field<HTMLButtonElement>(
    "button[name='confirm-import']",
  );
  const cancelButton = field<HTMLButtonElement>("button[name='cancel-import']");
  const importStatus = field<HTMLElement>("[name='import-status']");

  /** A backup waiting for its password. */
  let unlockBackup: ((password: string, username?: string) => Snapshot) | null =
    null;
  /** Tables read from the file, waiting to be confirmed. */
  let pending: Snapshot | null = null;

  function resetImport(): void {
    unlockBackup = null;
    pending = null;
    importUser.value = importPass.value = "";
    fileInput.value = "";
    preview.replaceChildren();
    for (const el of [
      unlockField,
      preview,
      unlockButton,
      importButton,
      cancelButton,
    ])
      el.hidden = true;
  }

  function showPreview(snapshot: Snapshot, warnings: string[]): void {
    const { tables, boot } = snapshot.vault;
    unlockBackup = null;
    importUser.value = importPass.value = "";
    unlockField.hidden = unlockButton.hidden = true;
    if (!tables.length && !boot?.machines.length && !snapshot.account) {
      importStatus.textContent = "The file has nothing to import.";
      resetImport();
      return;
    }
    pending = snapshot;
    const entries = countEntries(tables);
    const summary = document.createElement("p");
    summary.textContent = `${entries} ${entries === 1 ? "entry" : "entries"} in ${tables.length} ${tables.length === 1 ? "table" : "tables"}:`;
    const names = document.createElement("ul");
    for (const table of tables) {
      const item = document.createElement("li");
      item.textContent = table.name;
      names.append(item);
    }
    preview.replaceChildren(summary, names);
    if (snapshot.account) {
      const count =
        snapshot.vault.history.length +
        (snapshot.shared ?? []).reduce(
          (sum, item) => sum + item.vault.history.length,
          0,
        );
      const history = document.createElement("p");
      history.textContent = `History entries in this backup: ${count}`;
      preview.append(history);
    }
    function option(name: string, text: string, value = "on") {
      const label = document.createElement("label");
      label.style.display = "block";
      const input = document.createElement("input");
      input.type = "checkbox";
      input.name = name;
      input.value = value;
      label.append(input, " " + text);
      preview.append(label);
    }
    if (snapshot.account)
      option(
        "skip-personal",
        "Skip personal tables when recovering shared copies",
      );
    const a = account();
    if (
      snapshot.account &&
      a &&
      snapshot.account.username === a.username &&
      snapshot.account.serverNs === a.serverNs
    )
      option(
        "restore",
        "Restore full personal vault into this empty account, including history, sharing identity and all machine release keys. Only restore your own trusted backup.",
      );
    for (const m of boot?.machines ?? [])
      option(
        "enrollment",
        "Import " + m.policy.machineId + " including its private release key",
        m.policy.machineId,
      );
    snapshot.shared?.forEach((item, i) =>
      option(
        "shared-copy",
        "Recover personal copies of tables and machine keys from " + item.name,
        String(i),
      ),
    );
    if (boot?.machines.length)
      warnings.push(
        "Review machine policies and disk keys before using Update server in Boot Key Release. Existing server ownership is unchanged.",
      );
    for (const warning of warnings) {
      const p = document.createElement("p");
      p.className = "pm-import-warning";
      p.textContent = `⚠ ${warning}`;
      preview.append(p);
    }
    preview.hidden = importButton.hidden = cancelButton.hidden = false;
    importButton.focus();
  }

  // choosing a file can hide the app (the system file picker on phones), so
  // don't lock meanwhile
  fileInput.addEventListener("click", () => {
    void suspendAutoLock(() => pickerClosed(fileInput));
  });

  fileInput.addEventListener("change", async () => {
    const file = fileInput.files?.[0];
    importStatus.textContent = "";
    unlockBackup = null;
    pending = null;
    preview.hidden = importButton.hidden = true;
    importUser.value = importPass.value = "";
    unlockField.hidden = unlockButton.hidden = true;
    preview.replaceChildren();
    if (file == null) return;
    try {
      const source = await readImportFile(file);
      if (fileInput.files?.[0] !== file) return;
      if (source.kind === "backup") {
        unlockBackup = source.unlock;
        unlockField.hidden = unlockButton.hidden = cancelButton.hidden = false;
        const needsUser = source.mode === "account";
        importUser.parentElement!.hidden = !needsUser;
        field("label[for=import-pass]").textContent = needsUser
          ? "Master password at backup time"
          : "Backup password";
        (needsUser ? importUser : importPass).focus();
      } else {
        showPreview(
          { vault: { ...currentFormat, tables: source.tables, history: [] } },
          source.warnings,
        );
      }
    } catch (e) {
      resetImport();
      importStatus.textContent =
        e instanceof ImportError ? e.message : `Couldn't read the file: ${e}`;
    }
  });

  importForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (unlockBackup != null) {
      unlockButton.disabled = true;
      importStatus.textContent = "Opening…";
      try {
        await nextFrame();
        const tables = unlockBackup(importPass.value, importUser.value);
        importStatus.textContent = "";
        showPreview(tables, []);
      } catch (e) {
        importStatus.textContent =
          e instanceof ImportError ? e.message : `Couldn't open it: ${e}`;
        importPass.select();
      } finally {
        unlockButton.disabled = false;
      }
      return;
    }
    const current = getVault();
    if (pending == null || current == null) return;
    const form = new FormData(importForm);
    const { vault } = pending;
    if (
      classifyVault(vault) !== "writable" ||
      pending.shared?.some((s) => classifyVault(s.vault) !== "writable")
    ) {
      importStatus.textContent = readOnlyMessage;
      return;
    }
    if (form.has("restore")) {
      if (
        current.tables.length ||
        current.history.length ||
        current.boot?.machines.length ||
        current.sharing
      ) {
        importStatus.textContent =
          "Full restore requires an empty account without a sharing identity.";
        return;
      }
      if (form.has("shared-copy") || form.has("skip-personal")) {
        importStatus.textContent =
          "Recover shared copies separately after restoring.";
        return;
      }
      if (
        !confirm(
          "Restore all personal data and private identities from this trusted backup? Check for outdated or revoked machines before updating the server.",
        )
      )
        return;
      const revision = Math.max(current.revision ?? 0, vault.revision ?? 0);
      Object.defineProperties(current, Object.getOwnPropertyDescriptors(vault));
      current.revision = revision;
      resetImport();
      refresh();
      await recordChanges([]);
      importStatus.textContent =
        "Imported personal vault. Check save status and sign in again to refresh sharing and boot settings.";
      return;
    }
    const copies =
      pending.shared?.filter((_, i) =>
        form.getAll("shared-copy").includes(String(i)),
      ) ?? [];
    const machines = [
      ...(vault.boot?.machines ?? []).filter((m) =>
        form.getAll("enrollment").includes(m.policy.machineId),
      ),
      ...copies.flatMap((c) => c.vault.boot?.machines ?? []),
    ];
    const all = [...(current.boot?.machines ?? []), ...machines];
    if (new Set(all.map((m) => m.policy.machineId)).size !== all.length) {
      importStatus.textContent = "Duplicate machine ID. No changes made.";
      return;
    }
    const added = prepareForVault(
      [
        ...(form.has("skip-personal") ? [] : vault.tables),
        ...copies.flatMap((c) => c.vault.tables),
      ],
      current.tables.map((table) => table.name),
    );
    if (!added.length && !machines.length) {
      importStatus.textContent = "Choose something to import.";
      return;
    }
    if (machines.length) current.boot = { ...current.boot, machines: all };
    const entries = countEntries(added);
    current.tables.push(...added);
    refresh();
    resetImport();
    importStatus.textContent = `Imported ${entries} ${entries === 1 ? "entry" : "entries"}. ${machines.length} machines imported. Review Boot Key Release after signing in again.`;
    const timestamp = new Date().toISOString();
    await recordChanges(
      added.map((table) => ({
        kind: "table-add",
        timestamp,
        tableId: table.id,
        tableName: table.name,
      })),
    );
  });

  cancelButton.addEventListener("click", () => {
    resetImport();
    importStatus.textContent = "";
  });

  return {
    clear(): void {
      resetImport();
      backupPass.value = backupConfirm.value = "";
      backupStatus.textContent = importStatus.textContent = "";
      field<HTMLInputElement>(
        "input[name=backup-mode][value=password]",
      ).checked = true;
      updateMode();
      includeHistory.checked = true;
      choices.replaceChildren();
      dest.replaceChildren();
      details.open = false;
    },
  };
}

/** Resolves once the file picker opened from `input` has closed. */
function pickerClosed(input: HTMLInputElement): Promise<void> {
  return new Promise((resolve) => {
    const done = () => {
      input.removeEventListener("change", done);
      input.removeEventListener("cancel", done);
      window.removeEventListener("focus", done);
      resolve();
    };
    input.addEventListener("change", done);
    input.addEventListener("cancel", done);
    // browsers without the cancel event: the window gets focus back
    window.addEventListener("focus", done);
  });
}

type FileSaver = (fileName: string, text: string, type: string) => void;

let fileSaver: FileSaver | null = null;

/** Replaces how exports are saved (the Android app's web view has no
 *  downloads). */
export function setFileSaver(saver: FileSaver): void {
  fileSaver = saver;
}

function download(fileName: string, text: string, type: string): void {
  if (fileSaver) {
    fileSaver(fileName, text, type);
    return;
  }
  const url = URL.createObjectURL(new Blob([text], { type }));
  const link = document.createElement("a");
  link.href = url;
  link.download = fileName;
  document.body.append(link);
  link.click();
  link.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

const today = () => new Date().toISOString().slice(0, 10);

const nextFrame = () =>
  new Promise<void>((resolve) =>
    requestAnimationFrame(() => setTimeout(resolve)),
  );
