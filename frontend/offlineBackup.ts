import { directBoot } from "./directBoot";
import { archive_open } from "passman_crypto";
import { download } from "./dialog";
import { callNative, nativeBridge } from "./nativeApp";
import { fromBase64Url, toBase64Url } from "./passman_crypto_glue";
import type { Infrastructure } from "./sharingCrypto";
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
  const archiveLabel = document.createElement("label");
  const archive = document.createElement("input");
  archive.type = "file";
  archive.accept = ".pmbackup";
  archiveLabel.append("Optional encrypted deployment archive", archive);
  function clear() {
    window.clearTimeout(timer);
    source = undefined;
    form.reset();
    archiveLabel.remove();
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
      fields.prepend(archiveLabel);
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
      const selected = archive.files?.[0];
      if (selected) {
        const rings = (snapshot.shared ?? [])
          .map(
            (s) =>
              (s.vault as { infrastructure?: Infrastructure }).infrastructure
                ?.keyring,
          )
          .filter((r) => r !== undefined);
        if (!rings.length)
          throw new Error(
            "This personal recovery copy contains no deployment keys.",
          );
        const decrypt = document.createElement("button");
        decrypt.type = "button";
        decrypt.textContent =
          "Verify and download unencrypted deployment archive";
        const warning = document.createElement("p");
        warning.textContent =
          "Save only to a trusted, encrypted device. The tar archive contains server credentials and all users’ encrypted data. Check its date before restoring.";
        decrypt.onclick = async () => {
          decrypt.disabled = true;
          try {
            if (selected.size > 128 * 1024 * 1024)
              throw new Error(
                "Use the desktop recovery tool for archives over 128 MiB.",
              );
            const data = new Uint8Array(await selected.arrayBuffer());
            if (!decrypt.isConnected || !dialog.open) return;
            for (const ring of rings) {
              const keys = [
                ...ring.secrets,
                ...(ring.pending ? [ring.pending] : []),
              ];
              const bytes = new Uint8Array(32 * keys.length);
              keys.forEach((k, i) => bytes.set(fromBase64Url(k), 32 * i));
              try {
                const plain = archive_open(
                  data,
                  bytes,
                  fromBase64Url(ring.signer),
                );
                if (nativeBridge()) {
                  if (plain.length > 16 * 1024 * 1024)
                    throw new Error("Use desktop recovery for large files.");
                  await callNative("saveFile", {
                    name: "passman-restored.tar.zst",
                    type: "application/octet-stream",
                    binary: toBase64Url(plain),
                  });
                } else
                  download("passman-restored.tar.zst", new Uint8Array(plain));
                status.textContent =
                  "Archive signature and encryption verified. Check the restored environment and date.";
                return;
              } catch {
                /* A personal backup may contain several deployments. */
              } finally {
                bytes.fill(0);
              }
            }
            throw new Error(
              "Archive verification failed. Check the file and recovery key generation.",
            );
          } catch (e) {
            status.textContent = String(e);
          } finally {
            decrypt.disabled = false;
          }
        };
        display.append(warning, decrypt);
      }
      for (const { name, vault } of [
        { name: "Personal tables", vault: snapshot.vault },
        ...(snapshot.shared ?? []),
      ]) {
        const title = document.createElement("h3");
        title.textContent = name;
        display.append(title);
        const infra = (vault as { infrastructure?: Infrastructure })
          .infrastructure;
        if (infra?.recovery?.readerSecret && nativeBridge())
          display.append(cloudReader(infra));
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
          if (nativeBridge())
            display.append(directBoot(machine, vault.tables, snapshot.created));
        }
      }
      source = undefined;
      form.reset();
      form.hidden = true;
      view.replaceChildren(display);
      status.textContent =
        "Read-only backup. Closes after five minutes or when you leave the app. Direct boot approval is available in the Android app.";
      timer = window.setTimeout(lock, 300000);
    } catch (e) {
      status.textContent = String(e);
      password.select();
    }
  };
}

function cloudReader(infra: Infrastructure) {
  const panel = document.createElement("div");
  const list = document.createElement("button");
  list.type = "button";
  list.textContent = "List encrypted OneDrive backups";
  const note = document.createElement("p");
  note.textContent =
    "Uses your saved reader credential. After saving, reopen your personal copy and select the downloaded archive to verify it.";
  const { cloud, tenant, drive, folder } = infra.service;
  const params = {
    cloud,
    tenant,
    drive,
    folder,
    readerId: infra.recovery.readerId,
    readerSecret: infra.recovery.readerSecret,
  };
  panel.append(note, list);
  list.onclick = async () => {
    list.disabled = true;
    try {
      const items = await callNative<
        { id: string; createdDateTime: string; size: number }[]
      >("listBackups", params);
      if (!panel.isConnected) return;
      if (!items.length) note.textContent = "No deployment archives found.";
      for (const item of items.sort((a, b) =>
        b.createdDateTime.localeCompare(a.createdDateTime),
      )) {
        const save = document.createElement("button");
        save.type = "button";
        save.textContent =
          "Save " +
          new Date(item.createdDateTime).toLocaleString() +
          " · " +
          item.size +
          " bytes";
        save.onclick = async () => {
          try {
            await callNative("downloadBackup", {
              ...params,
              item: item.id,
              size: item.size,
            });
          } catch (e) {
            note.textContent = String(e);
          }
        };
        panel.append(save);
      }
    } catch (e) {
      note.textContent = String(e);
      list.disabled = false;
    }
  };
  return panel;
}
