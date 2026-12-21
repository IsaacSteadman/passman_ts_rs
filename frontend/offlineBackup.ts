import { currentFormat, classifyVault, readOnlyMessage } from "./vaultFormat";
import { savingNative, saveLocal } from "./localFile";
import { passwordProblem, preloadPasswordCheck } from "./passwordStrength";
import { directBoot } from "./directBoot";
import { archive_open } from "passman_crypto";
import { localEditor, deviceCopies, type DeviceCopy } from "./localVault";
import { button, el, closeDialogs, download } from "./dialog";
import { callNative, nativeBridge } from "./nativeApp";
import { fromBase64Url, toBase64Url } from "./passman_crypto_glue";
import type { Infrastructure } from "./sharingCrypto";
import { renderPassTable } from "./PassTable";
import {
  encryptBackup,
  sealSnapshot,
  readImportFile,
  type ImportSource,
} from "./vaultTransfer";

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
  const options = el("div", "pm-local-options"),
    create = el("form"),
    newPass = el("input"),
    repeat = el("input"),
    devices = el("div");
  const start = button("Create offline vault", "primary");
  start.type = "submit";
  for (const input of [newPass, repeat]) {
    input.type = "password";
    input.required = true;
    input.autocomplete = "new-password";
  }
  newPass.placeholder = "New offline password";
  repeat.placeholder = "Confirm offline password";
  create.append(newPass, repeat, start);
  options.append(
    el(
      "p",
      "",
      "For signing keys, open only in a trusted client. A compromised web server could read your unlocked vault.",
    ),
    devices,
    create,
  );
  form.before(options);
  let device: DeviceCopy | undefined, secret: Uint8Array | undefined;
  let sealDraft: (() => string) | undefined;
  let savingDraft: Promise<void> | undefined;
  let draftError = false;
  function offerDownload(encrypted: string) {
    const recover = button("Download unsaved encrypted draft from this tab");
    recover.onclick = () =>
      void saveLocal("unsaved.passman", encrypted).catch((e) => {
        status.textContent = String(e);
      });
    options.prepend(recover);
  }
  let dirty = false,
    picking = false;
  const changed = (value: boolean) => (dirty = value);
  function clear() {
    selection++;
    closeDialogs();
    dialog.querySelector("#pm-modal")?.remove();
    secret?.fill(0);
    secret = undefined;
    sealDraft = undefined;
    dirty = false;
    picking = false;
    options.hidden = false;
    create.reset();
    device = undefined;
    devices.replaceChildren();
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
    preloadPasswordCheck();
    if (draftError) {
      status.textContent =
        "The last automatic draft could not be encrypted. Reopen the last saved copy.";
      draftError = false;
    }
    void refreshDevices();
  };
  async function refreshDevices() {
    try {
      await savingDraft;
      const copies = await deviceCopies();
      if (!dialog.open || options.hidden) return;
      devices.replaceChildren();
      for (const copy of copies) {
        const open = button("Open device vault · " + copy.name),
          remove = button("Remove", "danger");
        open.onclick = async () => {
          try {
            const current = nativeBridge()
              ? (
                  await callNative<DeviceCopy[]>("offlineVaults", {
                    name: copy.name,
                    previous: copy.version,
                    open: true,
                  })
                )[0]
              : copy;
            if (typeof current?.data !== "string")
              throw new Error("Unreadable device vault.");
            if (open.isConnected && !options.hidden)
              await selectFile(new File([current.data], current.name), current);
          } catch (e) {
            status.textContent = String(e);
          }
        };
        remove.onclick = async () => {
          if (!confirm("Delete this device copy permanently?")) return;
          try {
            await deviceCopies(copy.name, copy.version);
            clear();
            await refreshDevices();
          } catch (e) {
            status.textContent = String(e);
          }
        };
        devices.append(open, remove);
      }
    } catch {
      devices.textContent =
        "Device storage unavailable. You can still use files.";
    }
  }
  create.onsubmit = async (event) => {
    event.preventDefault();
    try {
      const index = ++selection;
      if (newPass.value !== repeat.value)
        throw new Error("Passwords do not match.");
      const problem = await passwordProblem("Offline password", newPass.value);
      if (problem) {
        if (index === selection) status.textContent = problem;
        return;
      }
      const encrypted = encryptBackup(
        {
          origin: "standalone",
          vault: { ...currentFormat, tables: [], history: [] },
        },
        newPass.value,
        "password",
      );
      const input = await readImportFile(
        new File([encrypted], "vault.passman"),
      );
      if (
        index !== selection ||
        !dialog.open ||
        input.kind !== "backup" ||
        !newPass.value
      )
        return;
      source = input;
      device = undefined;
      archive.value = "";
      password.value = newPass.value;
      create.reset();
      if (unlock()) changed(true);
    } catch (e) {
      status.textContent = String(e);
    }
  };
  const mayClose = () => !dirty || confirm("Discard unsaved local changes?");
  dialog.addEventListener("keydown", (e) => {
    if (e.key !== "Escape" || !dirty || e.defaultPrevented) return;
    e.preventDefault();
    if (!e.repeat && mayClose()) dialog.close();
  });
  dialog.oncancel = (e) => {
    if (!mayClose()) e.preventDefault();
  };
  dialog.querySelector("button")!.onclick = () => {
    if (mayClose()) dialog.close();
  };
  window.addEventListener("beforeunload", (e) => {
    if (dirty) {
      e.preventDefault();
      e.returnValue = "";
    }
  });
  dialog.addEventListener(
    "click",
    (e) => {
      if (e.target instanceof HTMLInputElement && e.target.type === "file")
        picking = true;
    },
    true,
  );
  for (const event of ["change", "cancel"])
    dialog.addEventListener(event, () => (picking = false), true);
  dialog.onclose = clear;
  function lock() {
    if (dialog.open) {
      const active = document.activeElement;
      if (active instanceof HTMLElement && view.contains(active)) active.blur();
      if (dirty && sealDraft) {
        try {
          const encrypted = sealDraft();
          const name =
            "Unsaved " +
            new Date().toISOString() +
            " " +
            crypto.randomUUID().slice(0, 8);
          savingDraft = deviceCopies(name, undefined, encrypted).then(
            () => {},
            () => {
              offerDownload(encrypted);
            },
          );
        } catch {
          draftError = true;
        }
      }
      clear();
      dialog.close();
    }
  }
  window.addEventListener("pagehide", lock);
  document.addEventListener("visibilitychange", () => {
    // Android also hides the page while selecting a file.
    if (!document.hidden) {
      picking = false;
      return;
    }
    if (
      !picking &&
      !savingNative &&
      (form.hidden || password.value || newPass.value || repeat.value)
    )
      lock();
  });
  let selection = 0;
  file.onchange = () => void selectFile(file.files?.[0]);
  async function selectFile(chosen?: File, copy?: DeviceCopy) {
    const index = ++selection;
    device = copy;
    if (copy) file.value = "";
    archive.value = "";
    fields.hidden = true;
    source = undefined;
    password.value = user.value = status.textContent = "";

    if (!chosen) return;
    try {
      const input = await readImportFile(chosen);
      if (!dialog.open || index !== selection) return;
      if (input.kind !== "backup")
        throw new Error("Choose an encrypted .passman file.");
      source = input;
      status.textContent = copy ? "Device vault · " + copy.name : "";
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
  }
  function resetTimer() {
    window.clearTimeout(timer);
    timer = window.setTimeout(lock, 300000);
  }
  for (const event of ["input", "pointerdown", "keydown"])
    dialog.addEventListener(event, () => {
      if (form.hidden && view.querySelector(".pm-local-editor")) resetTimer();
    });
  form.onsubmit = (event) => {
    event.preventDefault();
    unlock();
  };
  function unlock() {
    if (!source) return;
    try {
      const { mode, kdf } = source;
      let salt: Uint8Array;
      const snapshot = source.unlock(password.value, user.value, (key, s) => {
        secret?.fill(0);
        secret = key;
        salt = s;
      });
      const displayEditor = () => {
        if (snapshot.origin === "online-backup") snapshot.origin = "detached";
        const key = secret!;
        sealDraft = () => sealSnapshot(snapshot, mode, salt, key, kdf);
        const editor = localEditor(snapshot, sealDraft, device, changed);
        view.replaceChildren(editor);
        status.textContent =
          (snapshot.origin === "detached"
            ? "Local copy of an online backup. Changes will not synchronize. "
            : "Standalone offline vault. ") +
          "Locks when hidden or after five minutes of inactivity.";
      };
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
      options.hidden = true;
      create.reset();
      devices.replaceChildren();
      form.reset();
      form.hidden = true;
      view.replaceChildren(display);
      status.textContent =
        "Read-only backup. Closes after five minutes or when you leave the app. Direct boot approval is available in the Android app.";
      if (
        [snapshot.vault, ...(snapshot.shared ?? []).map((s) => s.vault)].some(
          (v) => classifyVault(v) !== "writable",
        )
      )
        status.textContent = readOnlyMessage;
      else if (snapshot.origin === "standalone") displayEditor();
      else {
        status.textContent =
          (snapshot.origin === "detached"
            ? "Locally modified copy of an online vault. "
            : "Online vault backup. ") + status.textContent;
        const edit = button("Edit local copy");
        edit.onclick = () => {
          if (
            !confirm(
              "This backup came from an online vault. Local changes will not synchronize with the online vault or other copies. Continue editing a separate local copy?",
            )
          )
            return;
          displayEditor();
          resetTimer();
        };
        view.prepend(edit);
      }
      resetTimer();
      return true;
    } catch (e) {
      secret?.fill(0);
      secret = undefined;
      sealDraft = undefined;
      status.textContent = String(e);
      password.select();
    }
  }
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
