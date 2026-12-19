import type { SharedVault } from "./sharedVaultModel";
import type { Infrastructure } from "./sharingCrypto";
import { valuesEqual } from "./merge";

export function infrastructureSettings(
  vault: SharedVault,
  current: Infrastructure,
) {
  const form = document.createElement("form");
  form.method = "dialog";
  const hint = document.createElement("p");
  hint.textContent =
    "Deployment infrastructure · All members can read recovery secrets. Service settings are signed but readable on the server. Cloud uploads are not enabled yet.";
  form.append(hint);
  const draft = structuredClone(current);
  const moderator = vault.canManage() && vault.canWrite();
  const row = (text: string, input: HTMLInputElement | HTMLSelectElement) => {
    const label = document.createElement("label");
    label.className = "pm-form-field";
    label.append(text, input);
    input.disabled = !moderator;
    form.append(label);
  };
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
      draft.service.intervalHours = Number(interval.value);
      draft.service.cloud = cloud.value as typeof draft.service.cloud;
      if (valuesEqual(current, draft)) return;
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
