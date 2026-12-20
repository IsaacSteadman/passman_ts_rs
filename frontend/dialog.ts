// Small DOM helpers shared by the key and boot release dialogs.

export function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className = "",
  text?: string,
): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text != null) e.textContent = text;
  return e;
}

export function button(
  label: string,
  kind: "primary" | "ghost" | "danger" = "ghost",
): HTMLButtonElement {
  const b = el(
    "button",
    kind === "primary"
      ? "pm-btn pm-btn-primary"
      : kind === "danger"
        ? "pm-btn pm-btn-ghost pm-btn-danger"
        : "pm-btn pm-btn-ghost",
    label,
  );
  b.type = "button";
  return b;
}

/** A labelled form field. */
export function field(label: string, control: HTMLElement): HTMLDivElement {
  const div = el("div", "pm-field");
  const l = el("label", "", label);
  div.append(l, control);
  return div;
}

export function select<T extends string>(
  options: [T, string][],
  value: T,
): HTMLSelectElement {
  const s = el("select");
  for (const [v, label] of options) {
    const o = el("option", "", label);
    o.value = v;
    s.append(o);
  }
  s.value = value;
  return s;
}

const openDialogs = new Set<() => void>();

/** Closes every open dialog (on locking, so no key stays on screen). */
export function closeDialogs(): void {
  for (const close of [...openDialogs]) close();
}

export interface Dialog {
  body: HTMLElement;
  footer: HTMLElement;
  error: HTMLElement;
  close: () => void;
}

/** Opens a dialog with a Close button; `onClose` runs however it closes. */
export function modal(title: string, onClose: () => void = () => {}): Dialog {
  const backdrop = el("div", "pm-backdrop");
  const dialog = el("div", "pm-modal pm-wide-modal");
  dialog.setAttribute("role", "dialog");
  dialog.setAttribute("aria-label", title);
  const body = el("div");
  const error = el("p", "pm-modal-error");
  error.setAttribute("role", "alert");
  const footer = el("div", "pm-modal-footer");
  const close = () => {
    openDialogs.delete(close);
    backdrop.remove();
    onClose();
  };
  openDialogs.add(close);
  const closeButton = button("Close");
  closeButton.name = "close";
  closeButton.addEventListener("click", close);
  footer.append(closeButton);
  backdrop.addEventListener("click", (e) => {
    if (e.target === backdrop) close();
  });
  dialog.append(el("h3", "", title), body, error, footer);
  backdrop.append(dialog);
  (document.querySelector("#offline-backup[open]") ?? document.body).append(backdrop);
  return { body, footer, error, close };
}

/** Saves `data` as a file. */
export function download(
  name: string,
  data: Uint8Array<ArrayBuffer> | string,
  type = "application/octet-stream",
): void {
  const url = URL.createObjectURL(new Blob([data], { type }));
  const a = el("a");
  a.href = url;
  a.download = name;
  document.body.append(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 60_000);
}

/** Lets the user pick a file; its contents, or null if they didn't. */
export function pickFile(accept = ""): Promise<Uint8Array<ArrayBuffer> | null> {
  return new Promise((resolve, reject) => {
    const input = el("input");
    input.type = "file";
    if (accept) input.accept = accept;
    input.addEventListener("change", () => {
      const file = input.files?.[0];
      if (file == null) return resolve(null);
      file.arrayBuffer().then(
        (data) => resolve(new Uint8Array(data)),
        () => reject(new Error(`Couldn't read ${file.name}.`)),
      );
    });
    input.addEventListener("cancel", () => resolve(null));
    input.click();
  });
}

export function hex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

export function fromHex(text: string): Uint8Array<ArrayBuffer> | null {
  const clean = text.replace(/[\s:]/g, "");
  if (clean.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(clean)) return null;
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++)
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  return out;
}

/** Standard base64 (with padding), as PEM and most tools use. */
export function toBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary);
}

/** Reads base64 or base64url, with or without padding. */
export function fromBase64(text: string): Uint8Array<ArrayBuffer> | null {
  const clean = text.replace(/\s/g, "").replace(/-/g, "+").replace(/_/g, "/");
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(clean)) return null;
  try {
    const binary = atob(clean.padEnd(Math.ceil(clean.length / 4) * 4, "="));
    return Uint8Array.from(binary, (ch) => ch.charCodeAt(0));
  } catch {
    return null;
  }
}

export function pem(label: string, der: Uint8Array): string {
  const lines = toBase64(der).match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----\n`;
}

/** A filename-safe version of `name`. */
export function fileName(name: string, fallback: string): string {
  const clean = name.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "");
  return clean || fallback;
}
