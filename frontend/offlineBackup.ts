import { renderPassTable } from "./PassTable";
import { readImportFile, type ImportSource } from "./vaultTransfer";

export function initOfflineBackup() {
  const dialog = document.querySelector<HTMLDialogElement>("#offline-backup")!;
  const form = dialog.querySelector("form")!;
  const file = form.querySelector("input")!;
  const fields = form.querySelector("div")!;
  const user = form.querySelector<HTMLInputElement>("[name=offline-user]")!;
  const password = form.querySelector<HTMLInputElement>("[name=offline-pass]")!;
  const status = dialog.querySelector("p")!;
  const view = dialog.querySelector("section")!;
  let source: Extract<ImportSource, { kind: "backup" }> | undefined;
  let timer: number | undefined;
  function clear() {
    window.clearTimeout(timer);
    source = undefined;
    form.reset();
    form.hidden = false;
    fields.hidden = true;
    status.textContent = "";
    view.replaceChildren();
  }
  document.getElementById("open-offline")!.onclick = () => {
    clear();
    dialog.showModal();
  };
  dialog.querySelector("button")!.onclick = () => dialog.close();
  dialog.onclose = clear;
  function lock() {
    if (dialog.open) {
      clear();
      dialog.close();
    }
  }
  window.addEventListener("pagehide", lock);
  document.addEventListener("visibilitychange", () => {
    // Android also hides the page while selecting a file.
    if (document.hidden && (form.hidden || password.value)) lock();
  });
  file.onchange = async () => {
    fields.hidden = true;
    source = undefined;
    password.value = user.value = status.textContent = "";
    const chosen = file.files?.[0];
    if (!chosen) return;
    try {
      const input = await readImportFile(chosen);
      if (!dialog.open || file.files?.[0] !== chosen) return;
      if (input.kind !== "backup")
        throw new Error("Choose an encrypted .passman file.");
      source = input;
      fields.hidden = false;
      const account = input.mode === "account";
      user.parentElement!.hidden = !account;
      user.required = account;
      fields.querySelector("span")!.textContent = account
        ? "Master password at backup time"
        : "Backup password";
      (account ? user : password).focus();
    } catch (e) {
      status.textContent = String(e);
    }
  };
  form.onsubmit = (event) => {
    event.preventDefault();
    if (!source) return;
    try {
      const snapshot = source.unlock(password.value, user.value);
      const display = document.createDocumentFragment();
      for (const { name, vault } of [
        { name: "Personal tables", vault: snapshot.vault },
        ...(snapshot.shared ?? []),
      ]) {
        const title = document.createElement("h3");
        title.textContent = name;
        display.append(title);
        for (const table of vault.tables) {
          const card = document.createElement("div");
          renderPassTable(table, card, {
            readOnly: true,
            onFetchBeforeEdit: async () => {},
            onAction: async () => {},
          });
          display.append(card);
        }
        for (const machine of vault.boot?.machines ?? []) {
          const row = document.createElement("p");
          row.textContent = "Enrolled machine · " + machine.policy.machineId;
          display.append(row);
        }
      }
      source = undefined;
      form.reset();
      form.hidden = true;
      view.replaceChildren(display);
      status.textContent =
        "Read-only backup. Closes after five minutes or when you leave the app. Boot approval requires a live server.";
      timer = window.setTimeout(lock, 300000);
    } catch (e) {
      status.textContent = String(e);
      password.select();
    }
  };
}
