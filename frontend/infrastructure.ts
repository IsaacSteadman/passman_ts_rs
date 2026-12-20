import type { SharedVault } from "./sharedVaultModel";
import {
  type Infrastructure,
  identityBundle,
  newIdentitySecret,
  fingerprintOf,
} from "./sharingCrypto";
import { readImportFile } from "./vaultTransfer";
import { toBase64Url, fromBase64Url } from "./passman_crypto_glue";
import { valuesEqual } from "./merge";

export function infrastructureSettings(
  vault: SharedVault,
  current: Infrastructure,
) {
  const form = document.createElement("form");
  form.method = "dialog";
  const hint = document.createElement("p");
  hint.textContent =
    "Deployment infrastructure · All members can read recovery secrets. Service settings are signed but readable on the server. The uploader can modify or delete files in its assigned folder. Keep independent offline copies.";
  form.append(hint);
  const progress = document.createElement("p");
  const refresh = document.createElement("button");
  refresh.type = "button";
  refresh.textContent = "Refresh backup status";
  async function check() {
    try {
      const { state, updated, verified, failedSince } = await (
        await vault.client.ok("GET", "/infrastructure/backup-status")
      ).json();
      const date = (s: number) => new Date(s * 1000).toLocaleString();
      progress.textContent =
        (state
          ? "Latest backup · " + state + " · " + date(updated)
          : "No backup recorded.") +
        (verified ? " · Last verified upload " + date(verified) : "") +
        (failedSince ? " · Failing since " + date(failedSince) : "");
      if (
        ["collecting", "uploading", "uploaded"].includes(state) &&
        Date.now() / 1000 - updated > 7200
      ) {
        progress.textContent +=
          " · Stale status. Check the host and backup timer.";
        return;
      }
      if (
        state &&
        ["collecting", "uploading", "uploaded"].includes(state) &&
        progress.isConnected
      )
        window.setTimeout(() => {
          if (progress.isConnected) void check();
        }, 5000);
    } catch {
      progress.textContent = "Backup status unavailable.";
    }
  }
  refresh.onclick = () => void check();
  form.append(progress, refresh);
  void check();
  form.append(recoveryControls(vault, current));
  const draft = structuredClone(current);
  const moderator = vault.canManage() && vault.canWrite();
  const row = (text: string, input: HTMLInputElement | HTMLSelectElement) => {
    const label = document.createElement("label");
    label.className = "pm-form-field";
    label.append(text, input);
    input.disabled = !moderator;
    form.append(label);
  };
  const enabled = document.createElement("input");
  enabled.type = "checkbox";
  enabled.checked = current.service.upload ?? false;
  row("Upload encrypted deployment backups to OneDrive", enabled);
  enabled.disabled = !moderator || !current.service.recipient;
  const interval = document.createElement("input");
  interval.type = "number";
  interval.min = "1";
  interval.max = "6";
  interval.required = true;
  interval.value = String(current.service.intervalHours);
  row("Maximum hours between backups when data changes", interval);
  interval.disabled = !vault.canWrite();
  const cloud = document.createElement("select");
  for (const name of ["commercial", "gcc-high", "dod", "china"])
    cloud.add(new Option(name, name));
  cloud.value = current.service.cloud;
  row("Microsoft cloud", cloud);
  function text<T extends string>(
    obj: Record<T, string>,
    name: T,
    label: string,
  ) {
    const input = document.createElement("input");
    input.name = name;
    input.type = name.endsWith("Secret") ? "password" : "text";
    input.autocomplete = "off";
    input.maxLength = 1024;
    input.value = obj[name];
    input.oninput = () => (obj[name] = input.value);
    row(label, input);
  }
  text(draft.service, "tenant", "Tenant ID");
  text(draft.service, "drive", "Drive ID");
  text(draft.service, "folder", "Backup folder ID");
  text(draft.service, "writerId", "Writer application ID");
  text(draft.service, "writerSecret", "Writer credential · service readable");
  text(draft.recovery, "readerId", "Reader application ID · encrypted");
  text(draft.recovery, "readerSecret", "Reader credential · encrypted");
  if (vault.canWrite()) {
    const save = document.createElement("button");
    save.type = "submit";
    save.className = "pm-btn pm-btn-primary";
    save.textContent = "Save infrastructure settings";
    form.append(save);
    form.onsubmit = async (event) => {
      event.preventDefault();
      if (
        !valuesEqual(vault.data.infrastructure, current) ||
        vault.removed ||
        !vault.canWrite()
      ) {
        hint.textContent =
          "Settings or permissions changed. Reopen the vault to review them before saving.";
        return;
      }
      if (enabled.checked) draft.service.upload = true;
      else delete draft.service.upload;
      if (
        enabled.checked &&
        [
          draft.service.tenant,
          draft.service.drive,
          draft.service.folder,
          draft.service.writerId,
          draft.service.writerSecret,
          draft.recovery.readerId,
          draft.recovery.readerSecret,
        ].some((x) => !x.trim())
      ) {
        hint.textContent =
          "Complete the destination and both credentials before enabling uploads.";
        return;
      }
      draft.service.intervalHours = Number(interval.value);
      draft.service.cloud = cloud.value as typeof draft.service.cloud;
      if (valuesEqual(current, draft)) return;
      if (
        !valuesEqual(current.recovery, draft.recovery) ||
        ["tenant", "drive", "folder", "cloud"].some(
          (k) =>
            current.service[k as keyof Infrastructure["service"]] !==
            draft.service[k as keyof Infrastructure["service"]],
        )
      )
        delete draft.keyring.verified;
      draft.changes = [
        ...current.changes,
        {
          time: new Date().toISOString(),
          service: current.service,
          recovery: current.recovery,
        },
      ].slice(-20);
      vault.data.infrastructure = structuredClone(draft);
      await vault.save();
    };
  }
  const changes = document.createElement("details");
  const summary = document.createElement("summary");
  summary.textContent =
    "Encrypted configuration history (" + current.changes.length + ")";
  changes.append(summary);
  for (const change of [...current.changes].reverse()) {
    const item = document.createElement("details");
    const label = document.createElement("summary");
    label.textContent = change.time + " · reveal previous settings and secrets";
    const code = document.createElement("pre");
    item.ontoggle = () =>
      (code.textContent = item.open ? JSON.stringify(change, null, 2) : "");
    item.append(label, code);
    changes.append(item);
  }
  form.append(changes);
  return form;
}

function recoveryControls(vault: SharedVault, current: Infrastructure) {
  const controls = document.createElement("fieldset");
  const status = document.createElement("p");
  const ring = current.keyring;
  if (!ring) {
    status.textContent =
      "This preview vault needs new infrastructure enrollment before backups can be encrypted.";
    controls.append(status);
    return controls;
  }
  const active = current.service.recipient;
  status.textContent = active
    ? "Active backup recipient " +
      fingerprintOf(fromBase64Url(active)) +
      " · " +
      Math.max(0, ring.secrets.length - 1) +
      " retired keys."
    : "Deployment backups are still local and unencrypted.";
  controls.append(status);
  const prompt = document.createElement("p");
  prompt.textContent =
    ring.pending || !ring.verified
      ? "Recovery copy needed. Download a full encrypted .passman backup from Import & Export, then reopen it here. A pending key becomes active only after verification."
      : "Recovery copy verified " + new Date(ring.verified).toLocaleString();
  controls.append(prompt);
  if (!vault.canManage() || !vault.canWrite()) return controls;
  const apply = async (next: Infrastructure) => {
    if (
      !controls.isConnected ||
      vault.removed ||
      !vault.canManage() ||
      !vault.canWrite() ||
      !valuesEqual(current, vault.data.infrastructure)
    )
      throw new Error("Settings changed. Reopen the vault.");
    vault.data.infrastructure = next;
    await vault.save();
  };
  if (!ring.pending) {
    const rotate = document.createElement("button");
    rotate.type = "button";
    rotate.textContent = "Prepare new backup key pair";
    rotate.onclick = async () => {
      const next = structuredClone(current);
      next.keyring.pending = newIdentitySecret();
      try {
        await apply(next);
      } catch (e) {
        prompt.textContent = String(e);
      }
    };
    controls.append(rotate);
  }
  const file = document.createElement("input");
  file.type = "file";
  file.accept = ".passman";
  file.setAttribute("aria-label", "Recovery copy");
  const user = document.createElement("input");
  user.placeholder = "Original username";
  user.hidden = true;
  const password = document.createElement("input");
  password.type = "password";
  password.autocomplete = "off";
  password.placeholder = "Recovery copy password";
  const verify = document.createElement("button");
  verify.type = "button";
  verify.disabled = true;
  verify.textContent = ring.pending
    ? "Verify copy and activate key"
    : "Verify recovery copy";
  file.onchange = async () => {
    const selected = file.files?.[0];
    verify.disabled = true;
    if (!selected) return;
    try {
      const source = await readImportFile(selected);
      if (source.kind !== "backup")
        throw new Error("Select an encrypted .passman backup.");
      if (file.files?.[0] !== selected) return;
      user.hidden = source.mode !== "account";
      verify.disabled = false;
      verify.onclick = async () => {
        try {
          if (file.files?.[0] !== selected) return;
          const snapshot = source.unlock(password.value, user.value);
          // A verified copy can predate activation. Compare the actual
          // recovery material, independent of lifecycle metadata.
          const material = ({
            keyring,
            service,
            recovery,
          }: Infrastructure) => ({
            signer: keyring.signer,
            secrets: keyring.pending
              ? [keyring.pending, ...keyring.secrets]
              : keyring.secrets,
            recovery,
            destination: [
              service.cloud,
              service.tenant,
              service.drive,
              service.folder,
            ],
          });
          const match = snapshot.shared?.some(({ vault: v }) => {
            const saved = (v as { infrastructure?: Infrastructure })
              .infrastructure;
            return saved && valuesEqual(material(saved), material(current));
          });
          if (!match)
            throw new Error(
              "This copy lacks the current recovery keys or settings. Download a new full backup.",
            );
          const next = structuredClone(current);
          if (ring.pending) {
            next.service.recipient = toBase64Url(identityBundle(ring.pending));
            next.keyring.secrets.unshift(ring.pending);
            delete next.keyring.pending;
          }
          next.keyring.verified = new Date().toISOString();
          await apply(next);
        } catch (e) {
          prompt.textContent = String(e);
        } finally {
          password.value = "";
        }
      };
    } catch (e) {
      prompt.textContent = String(e);
    }
  };
  controls.append(file, user, password, verify);
  return controls;
}
