// Keys kept in the vault: symmetric keys (e.g. a disk encryption key, which
// boot release hands to a machine, see bootRelease.ts) and key pairs (e.g.
// Secure Boot signing keys, with their certificates). Like passkeys, they're
// cells of password columns whose value is JSON.
//
// The keys are only ever decrypted in this page; signing happens here too
// (passman_crypto), so a key needn't leave the vault to be used. Exporting a
// private key writes it to a file in the clear, after asking.

import {
  button,
  download,
  el,
  field,
  fileName,
  fromBase64,
  fromHex,
  hex,
  modal,
  pem,
  pickFile,
  select,
  toBase64,
} from "./dialog";
import { wasm } from "./wasm";

/** passman_crypto_glue's, without loading the WebAssembly module here. */
function toBase64Url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64Url(text: string): Uint8Array<ArrayBuffer> {
  return fromBase64(text) ?? new Uint8Array();
}

export type KeyCellType = "symmetric-key" | "key-pair";

/** A symmetric key. */
export type SymmetricKeyData = {
  v: 1;
  /** The key (base64url). */
  key: string;
  /** Its id (hex): the first 16 bytes of HMAC-SHA3-256(key, "rm4a key-id
   *  v1"), as RM4A's disk headers name the key without revealing it. */
  keyId: string;
  /** What it's for. */
  label?: string;
  created: string;
};

/** A private key, its public key and optionally a certificate for it. */
export type KeyPairData = {
  v: 1;
  /** e.g. "rsa-2048", "ml-dsa-65" (see `keys::Algorithm`). */
  algorithm: string;
  /** PKCS#8 DER (base64url). */
  privateKey: string;
  /** SubjectPublicKeyInfo DER (base64url). */
  publicKey: string;
  /** SHA-256 of the public key (hex). */
  fingerprint: string;
  postQuantum: boolean;
  /** An X.509 certificate for the key, DER (base64url). */
  certificate?: string;
  label?: string;
  created: string;
};

type KeyPairInfo = {
  algorithm: string;
  privateKey: string;
  publicKey: string;
  fingerprint: string;
  postQuantum: boolean;
};

type CertificateInfo = {
  der: string;
  subject: string;
  issuer: string;
  serial: string;
  notBefore: string;
  notAfter: string;
  fingerprint: string;
  publicKey: string;
};

export const KEY_ALGORITHMS: [string, string][] = [
  ["rsa-2048", "RSA 2048 (UEFI Secure Boot)"],
  ["rsa-3072", "RSA 3072"],
  ["rsa-4096", "RSA 4096"],
  ["ecdsa-p256", "ECDSA P-256"],
  ["ecdsa-p384", "ECDSA P-384"],
  ["ed25519", "Ed25519"],
  ["ml-dsa-44", "ML-DSA-44 (post-quantum)"],
  ["ml-dsa-65", "ML-DSA-65 (post-quantum)"],
  ["ml-dsa-87", "ML-DSA-87 (post-quantum)"],
  ["slh-dsa-sha2-128s", "SLH-DSA-SHA2-128s (post-quantum, hash-based)"],
  ["slh-dsa-sha2-256s", "SLH-DSA-SHA2-256s (post-quantum, hash-based)"],
];

function algorithmName(algorithm: string): string {
  return (
    KEY_ALGORITHMS.find(([a]) => a === algorithm)?.[1].replace(
      / \(.*\)$/,
      "",
    ) ?? algorithm
  );
}

export function isKeyCellType(type: string): type is KeyCellType {
  return type === "symmetric-key" || type === "key-pair";
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

export function decodeSymmetricKey(value: string): SymmetricKeyData | null {
  try {
    const data: unknown = JSON.parse(value);
    if (
      !isObject(data) ||
      data.v !== 1 ||
      typeof data.key !== "string" ||
      typeof data.keyId !== "string" ||
      typeof data.created !== "string" ||
      (data.label != null && typeof data.label !== "string")
    )
      return null;
    return data as SymmetricKeyData;
  } catch {
    return null;
  }
}

export function decodeKeyPair(value: string): KeyPairData | null {
  try {
    const data: unknown = JSON.parse(value);
    if (
      !isObject(data) ||
      data.v !== 1 ||
      !KEY_ALGORITHMS.some(([id]) => id === data.algorithm) ||
      typeof data.privateKey !== "string" ||
      typeof data.publicKey !== "string" ||
      typeof data.fingerprint !== "string" ||
      typeof data.postQuantum !== "boolean" ||
      typeof data.created !== "string" ||
      (data.certificate != null && typeof data.certificate !== "string") ||
      (data.label != null && typeof data.label !== "string")
    )
      return null;
    return data as KeyPairData;
  } catch {
    return null;
  }
}

/** Whether `value` is a valid cell value of `type` (for imports). */
export function validKeyCell(type: KeyCellType, value: string): boolean {
  if (value === "") return true;
  if (type === "symmetric-key") {
    const data = decodeSymmetricKey(value);
    if (data == null) return false;
    const key = fromBase64(data.key);
    return (
      key != null &&
      key.length > 0 &&
      hex(wasm().symmetric_key_id(key)) === data.keyId.toLowerCase()
    );
  }
  const data = decodeKeyPair(value);
  if (data == null) return false;
  try {
    const info = JSON.parse(
      wasm().keypair_import(fromBase64Url(data.privateKey)),
    ) as KeyPairInfo;
    return info.algorithm === data.algorithm && info.publicKey === data.publicKey;
  } catch {
    return false;
  }
}

/** A symmetric key's cell value. */
export function symmetricKeyValue(key: Uint8Array, label?: string): string {
  const data: SymmetricKeyData = {
    v: 1,
    key: toBase64Url(key),
    keyId: hex(wasm().symmetric_key_id(key)),
    created: new Date().toISOString(),
  };
  if (label) data.label = label;
  return JSON.stringify(data);
}

/** RSA keys come from WebCrypto, which makes them far faster than the
 *  WebAssembly code can. */
async function generateKeyPair(algorithm: string): Promise<KeyPairInfo> {
  // Never parse a modulus length from a supplied algorithm string.
  const modulusLength = new Map([["rsa-2048", 2048], ["rsa-3072", 3072], ["rsa-4096", 4096]]).get(algorithm);
  if (modulusLength) {
    const pair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const pkcs8 = new Uint8Array(
      await crypto.subtle.exportKey("pkcs8", pair.privateKey),
    );
    return JSON.parse(wasm().keypair_import(pkcs8)) as KeyPairInfo;
  }
  return JSON.parse(wasm().keypair_generate(algorithm)) as KeyPairInfo;
}

function keyPairValue(
  info: KeyPairInfo,
  label: string,
  certificate?: string,
): string {
  const data: KeyPairData = {
    v: 1,
    algorithm: info.algorithm,
    privateKey: info.privateKey,
    publicKey: info.publicKey,
    fingerprint: info.fingerprint,
    postQuantum: info.postQuantum,
    created: new Date().toISOString(),
  };
  if (certificate) data.certificate = certificate;
  if (label) data.label = label;
  return JSON.stringify(data);
}

function parseCertificate(der: string): CertificateInfo | null {
  try {
    return JSON.parse(wasm().certificate_parse(fromBase64Url(der))) as CertificateInfo;
  } catch {
    return null;
  }
}

function shortId(text: string): string {
  return text.length > 16 ? `${text.slice(0, 16)}…` : text;
}

function placeholder(td: HTMLElement): void {
  td.append(el("span", "pm-placeholder", "—"));
}

// ── Showing keys ─────────────────────────────────────────────────────────────

/** A key cell as the table shows it: what the key is, never the key. */
export function renderKeyCell(
  td: HTMLElement,
  type: KeyCellType,
  value: string,
): void {
  if (!value) {
    placeholder(td);
    return;
  }
  if (type === "symmetric-key") {
    const data = decodeSymmetricKey(value);
    if (data == null) {
      td.append(el("span", "pm-key-cell", "Symmetric key (damaged)"));
      return;
    }
    const bits = (fromBase64(data.key)?.length ?? 0) * 8;
    const span = el(
      "span",
      "pm-key-cell",
      `${data.label ? `${data.label} · ` : ""}${bits}-bit key · id ${shortId(data.keyId)}`,
    );
    span.title = `Symmetric key, ${bits} bits\nId ${data.keyId}\nCreated ${new Date(data.created).toLocaleString()}`;
    const exportBtn = button("Export…");
    exportBtn.name = "export-key";
    exportBtn.addEventListener("click", (e) => {
      e.stopPropagation();
      showSymmetricExport(data);
    });
    td.append(span, " ", exportBtn);
    return;
  }
  const data = decodeKeyPair(value);
  if (data == null) {
    td.append(el("span", "pm-key-cell", "Key pair (damaged)"));
    return;
  }
  const cert = data.certificate ? parseCertificate(data.certificate) : null;
  const span = el(
    "span",
    "pm-key-cell",
    `${data.label ? `${data.label} · ` : ""}${algorithmName(data.algorithm)} · ${shortId(data.fingerprint)}`,
  );
  span.title = [
    `${algorithmName(data.algorithm)} key pair`,
    `Public key SHA-256 ${data.fingerprint}`,
    cert ? `Certificate ${cert.subject}, valid until ${cert.notAfter}` : "",
    `Created ${new Date(data.created).toLocaleString()}`,
  ]
    .filter(Boolean)
    .join("\n");
  td.append(span);
  if (data.postQuantum) td.append(" ", el("span", "pm-badge", "PQ"));
  if (cert) td.append(" ", el("span", "pm-badge", "cert"));
  const exportBtn = button("Export…");
  exportBtn.name = "export-key";
  exportBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    showKeyPairExport(data);
  });
  const signBtn = button("Sign…");
  signBtn.name = "sign-file";
  signBtn.addEventListener("click", (e) => {
    e.stopPropagation();
    showSignDialog(data);
  });
  td.append(" ", exportBtn, " ", signBtn);
}

function showSymmetricExport(data: SymmetricKeyData): void {
  const key = fromBase64(data.key) ?? new Uint8Array();
  const name = fileName(data.label ?? "", "key");
  const { body, footer } = modal("Export symmetric key");
  const shown = el("code", "pm-key-secret", "•".repeat(16));
  shown.setAttribute("name", "key-hex");
  const reveal = button("Show");
  reveal.addEventListener("click", () => {
    shown.textContent = hex(key);
    reveal.disabled = true;
  });
  body.append(
    el(
      "p",
      "pm-device-status",
      `${key.length * 8}-bit key, id ${data.keyId}. Anyone with the key can decrypt what it protects; export it only to where it has to be.`,
    ),
    shown,
    " ",
    reveal,
  );
  const copyHex = button("Copy hex");
  copyHex.addEventListener("click", () => {
    void navigator.clipboard?.writeText(hex(key));
  });
  const raw = button("Download raw");
  raw.addEventListener("click", () => download(`${name}.bin`, key));
  const b64 = button("Download base64");
  b64.addEventListener("click", () =>
    download(`${name}.b64`, `${toBase64(key)}\n`, "text/plain"),
  );
  footer.prepend(copyHex, raw, b64);
}

function showKeyPairExport(data: KeyPairData): void {
  const name = fileName(data.label ?? "", data.algorithm);
  const publicKey = fromBase64Url(data.publicKey);
  const { body } = modal("Export key pair");
  const cert = data.certificate ? parseCertificate(data.certificate) : null;
  body.append(
    el(
      "p",
      "pm-device-status",
      `${algorithmName(data.algorithm)}, public key SHA-256 ${data.fingerprint}.`,
    ),
  );
  if (cert)
    body.append(
      el(
        "p",
        "pm-device-status",
        `Certificate: ${cert.subject}, serial ${cert.serial}, valid ${cert.notBefore} to ${cert.notAfter}, SHA-256 ${cert.fingerprint}.`,
      ),
    );
  const actions = el("div", "pm-device-actions");
  const pub = button("Public key (PEM)");
  pub.addEventListener("click", () =>
    download(`${name}.pub.pem`, pem("PUBLIC KEY", publicKey), "text/plain"),
  );
  actions.append(pub);
  if (data.certificate) {
    const der = fromBase64Url(data.certificate);
    const certPem = button("Certificate (PEM)");
    certPem.addEventListener("click", () =>
      download(`${name}.crt`, pem("CERTIFICATE", der), "text/plain"),
    );
    const certDer = button("Certificate (DER)");
    certDer.addEventListener("click", () => download(`${name}.cer`, der));
    actions.append(certPem, certDer);
  }
  const priv = button("Private key (PEM)\u2026", "danger");
  priv.name = "export-private";
  priv.addEventListener("click", () => {
    if (
      !confirm(
        "This saves the private key unencrypted in a file. Anyone who gets the file can sign as this key. Continue?",
      )
    )
      return;
    download(
      `${name}.key`,
      pem("PRIVATE KEY", fromBase64Url(data.privateKey)),
      "text/plain",
    );
  });
  actions.append(priv);
  body.append(actions);
}

function showSignDialog(data: KeyPairData): void {
  const name = fileName(data.label ?? "", data.algorithm);
  const { body, error } = modal("Sign a file");
  // CMS as UEFI and OpenSSL's tools verify it: RSA and ECDSA only
  const cms = data.certificate != null && /^(rsa|ecdsa)-/.test(data.algorithm);
  const format = select<"raw" | "cms">(
    cms
      ? [
          ["cms", "CMS / PKCS#7 detached (DER, no signed attributes)"],
          ["raw", "Raw signature"],
        ]
      : [["raw", "Raw signature"]],
    cms ? "cms" : "raw",
  );
  const status = el("p", "pm-device-status");
  const pick = button("Choose file and sign", "primary");
  pick.name = "choose-file";
  pick.addEventListener("click", async () => {
    error.textContent = "";
    try {
      const file = await pickFile();
      if (file == null) return;
      const pkcs8 = fromBase64Url(data.privateKey);
      const signature =
        format.value === "cms" && data.certificate
          ? wasm().key_sign_cms(pkcs8, fromBase64Url(data.certificate), file)
          : wasm().key_sign(pkcs8, file);
      download(
        `${name}.${format.value === "cms" ? "p7s" : "sig"}`,
        new Uint8Array(signature),
      );
      status.textContent = `Signed ${file.length} bytes.`;
    } catch (e) {
      error.textContent = `Signing failed: ${e instanceof Error ? e.message : String(e)}`;
    }
  });
  body.append(
    el(
      "p",
      "pm-device-status",
      "The file is signed here; the key doesn't leave the vault. A CMS signature without signed attributes is what UEFI authenticated variable updates use (as sign-efi-sig-list makes); RSA signs with PKCS#1 v1.5 and SHA-256, ECDSA with SHA-256 (P-256) or SHA-384 (P-384), ML-DSA and SLH-DSA in their pure form.",
    ),
    field("Format", format),
    pick,
    status,
  );
}

// ── Editing keys ─────────────────────────────────────────────────────────────

/**
 * The editor of a key cell, for the table's edit mode: a summary of the
 * key, a button opening the key dialog, and a hidden input holding the
 * cell's value (read back when the row is saved).
 */
export function keyCellEditor(
  type: KeyCellType,
  value: string,
): { element: HTMLElement; input: HTMLInputElement } {
  const wrap = el("div", "pm-key-editor");
  const input = el("input");
  input.type = "hidden";
  input.name = "key-value";
  input.value = value;
  const summary = el("span", "pm-key-cell");
  const update = () => {
    summary.replaceChildren();
    if (input.value) renderKeySummary(summary, type, input.value);
    else summary.textContent = "No key yet";
  };
  const open = button(value ? "Change key…" : "Set up key…");
  open.name = "setup-key";
  open.addEventListener("click", () => {
    // the table keeps the cell in edit mode while the dialog is open
    const cell = wrap.closest<HTMLElement>("td");
    if (cell) cell.dataset.holdEdit = "1";
    const done = (newValue: string) => {
      input.value = newValue;
      open.textContent = newValue ? "Change key…" : "Set up key…";
      update();
    };
    const closed = () => {
      if (cell) delete cell.dataset.holdEdit;
      open.focus();
    };
    if (type === "symmetric-key") editSymmetricKey(input.value, done, closed);
    else editKeyPair(input.value, done, closed);
  });
  update();
  wrap.append(summary, " ", open, input);
  return { element: wrap, input };
}

function renderKeySummary(
  target: HTMLElement,
  type: KeyCellType,
  value: string,
): void {
  if (type === "symmetric-key") {
    const data = decodeSymmetricKey(value);
    const bits = data ? (fromBase64(data.key)?.length ?? 0) * 8 : 0;
    target.textContent = data
      ? `${bits}-bit key, id ${shortId(data.keyId)}`
      : "Damaged key";
  } else {
    const data = decodeKeyPair(value);
    target.textContent = data
      ? `${algorithmName(data.algorithm)}, ${shortId(data.fingerprint)}${data.certificate ? ", with certificate" : ""}`
      : "Damaged key";
  }
}

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function editSymmetricKey(
  value: string,
  done: (value: string) => void,
  closed: () => void,
): void {
  const current = value ? decodeSymmetricKey(value) : null;
  let key: Uint8Array | null = current ? fromBase64(current.key) : null;
  const { body, footer, error, close } = modal("Symmetric key", closed);
  const label = el("input");
  label.type = "text";
  label.name = "key-label";
  label.placeholder = "e.g. RM4A disk key";
  label.value = current?.label ?? "";
  const size = select<string>(
    [
      ["32", "256 bits"],
      ["64", "512 bits (RM4A disk key)"],
      ["16", "128 bits"],
    ],
    "64",
  );
  size.name = "key-size";
  const status = el("p", "pm-device-status");
  status.setAttribute("name", "key-status");
  const showStatus = () => {
    status.textContent = key
      ? `${key.length * 8}-bit key, id ${hex(wasm().symmetric_key_id(key))}`
      : "No key yet.";
  };
  const generate = button("Generate");
  generate.name = "generate-key";
  generate.addEventListener("click", () => {
    if (key && !confirm("Replace the key? The old one stays in the history."))
      return;
    key = crypto.getRandomValues(new Uint8Array(Number(size.value)));
    showStatus();
  });
  const importText = el("textarea");
  importText.name = "key-import";
  importText.rows = 2;
  importText.placeholder = "Or paste a key (hex or base64)";
  const importBtn = button("Use pasted key");
  importBtn.name = "import-key";
  importBtn.addEventListener("click", () => {
    error.textContent = "";
    const text = importText.value.trim();
    const bytes = /^[0-9a-fA-F\s:]+$/.test(text)
      ? fromHex(text)
      : fromBase64(text);
    if (bytes == null || bytes.length === 0 || bytes.length > 128) {
      error.textContent =
        "That isn't a key of 1 to 128 bytes in hex or base64.";
      return;
    }
    key = bytes;
    importText.value = "";
    showStatus();
  });
  showStatus();
  body.append(
    field("What it's for", label),
    field("Size", size),
    el("div", "pm-device-actions"),
    importText,
    el("div", "pm-device-actions"),
    status,
  );
  body.children[2].append(generate);
  body.children[4].append(importBtn);
  const save = button("Done", "primary");
  save.name = "save-key";
  save.addEventListener("click", () => {
    if (key == null) {
      error.textContent = "Generate or paste a key first.";
      return;
    }
    const unchanged =
      current != null &&
      current.key === toBase64Url(key) &&
      (current.label ?? "") === label.value.trim();
    done(unchanged ? value : symmetricKeyValue(key, label.value.trim()));
    close();
  });
  footer.prepend(save);
}

function editKeyPair(
  value: string,
  done: (value: string) => void,
  closed: () => void,
): void {
  const current = value ? decodeKeyPair(value) : null;
  let info: KeyPairInfo | null = current;
  let certificate = current?.certificate;
  const { body, footer, error, close } = modal("Key pair", closed);
  const label = el("input");
  label.type = "text";
  label.name = "key-label";
  label.placeholder = "e.g. RM4A Secure Boot db";
  label.value = current?.label ?? "";
  const algorithm = select<string>(KEY_ALGORITHMS, "rsa-2048");
  algorithm.name = "key-algorithm";
  const status = el("p", "pm-device-status");
  status.setAttribute("name", "key-status");
  const certStatus = el("p", "pm-device-status");
  certStatus.setAttribute("name", "cert-status");
  const show = () => {
    status.textContent = info
      ? `${algorithmName(info.algorithm)} key, public key SHA-256 ${info.fingerprint}${info.postQuantum ? " (post-quantum)" : ""}`
      : "No key yet.";
    const cert = certificate ? parseCertificate(certificate) : null;
    certStatus.textContent = cert
      ? `Certificate ${cert.subject}, valid until ${cert.notAfter}`
      : "No certificate.";
    certSection.hidden = info == null;
  };
  const busy = async (button: HTMLButtonElement, task: () => Promise<void>) => {
    error.textContent = "";
    button.disabled = true;
    try {
      await task();
    } catch (e) {
      error.textContent = errorText(e);
    } finally {
      button.disabled = false;
      show();
    }
  };
  const replaceOk = () =>
    info == null ||
    confirm("Replace the key? The old one stays in the history.");
  const generate = button("Generate", "primary");
  generate.name = "generate-key";
  generate.addEventListener("click", () => {
    if (!replaceOk()) return;
    void busy(generate, async () => {
      status.textContent = "Generating…";
      // let the status show before a slow key generation
      await new Promise((r) => setTimeout(r, 20));
      info = await generateKeyPair(algorithm.value);
      certificate = undefined;
    });
  });
  const importBtn = button("Import private key…");
  importBtn.name = "import-key";
  importBtn.addEventListener("click", () => {
    if (!replaceOk()) return;
    void busy(importBtn, async () => {
      const file = await pickFile(".pem,.key,.der,.p8");
      if (file == null) return;
      info = JSON.parse(wasm().keypair_import(file)) as KeyPairInfo;
      certificate = undefined;
    });
  });

  const certSection = el("div");
  const cn = el("input");
  cn.type = "text";
  cn.name = "cert-cn";
  cn.placeholder = "Common name, e.g. RM4A db";
  const days = el("input");
  days.type = "number";
  days.name = "cert-days";
  days.min = "1";
  days.max = "36500";
  days.value = "3650";
  const selfSign = button("Create self-signed certificate");
  selfSign.name = "self-sign";
  selfSign.addEventListener("click", () => {
    void busy(selfSign, async () => {
      if (info == null) return;
      const name = cn.value.trim() || label.value.trim();
      if (!name) throw new Error("Give the certificate a common name.");
      const der = wasm().certificate_self_signed(
        fromBase64Url(info.privateKey),
        name,
        Number(days.value),
        Date.now(),
      );
      certificate = toBase64Url(new Uint8Array(der));
    });
  });
  const importCert = button("Import certificate…");
  importCert.name = "import-cert";
  importCert.addEventListener("click", () => {
    void busy(importCert, async () => {
      if (info == null) return;
      const file = await pickFile(".pem,.crt,.cer,.der");
      if (file == null) return;
      const cert = JSON.parse(wasm().certificate_parse(file)) as CertificateInfo;
      if (cert.publicKey !== info.publicKey)
        throw new Error("That certificate is for another key.");
      certificate = cert.der;
    });
  });
  const removeCert = button("Remove certificate");
  removeCert.addEventListener("click", () => {
    certificate = undefined;
    show();
  });
  certSection.append(
    el("p", "pm-section-label", "Certificate"),
    certStatus,
    field("Common name", cn),
    field("Valid for (days)", days),
    el("div", "pm-device-actions"),
  );
  (certSection.lastElementChild as HTMLElement).append(
    selfSign,
    importCert,
    removeCert,
  );

  const actions = el("div", "pm-device-actions");
  actions.append(generate, importBtn);
  body.append(
    field("What it's for", label),
    field("Algorithm", algorithm),
    actions,
    status,
    certSection,
  );
  show();
  const save = button("Done", "primary");
  save.name = "save-key";
  save.addEventListener("click", () => {
    if (info == null) {
      error.textContent = "Generate or import a key first.";
      return;
    }
    const unchanged =
      current != null &&
      current.privateKey === info.privateKey &&
      current.certificate === certificate &&
      (current.label ?? "") === label.value.trim();
    done(unchanged ? value : keyPairValue(info, label.value.trim(), certificate));
    close();
  });
  footer.prepend(save);
}

/** Every symmetric key in `tables`, by id (lower-case hex), with where it
 *  is. */
export function symmetricKeysIn(
  tables: {
    name: string;
    columns: { type: string; label: string; data: unknown[] }[];
  }[],
): Map<string, { key: Uint8Array; where: string; label?: string }> {
  const found = new Map<
    string,
    { key: Uint8Array; where: string; label?: string }
  >();
  for (const table of tables)
    for (const column of table.columns) {
      if (column.type !== "password") continue;
      column.data.forEach((cell, row) => {
        if (
          !isObject(cell) ||
          cell.type !== "symmetric-key" ||
          typeof cell.value !== "string"
        )
          return;
        const data = decodeSymmetricKey(cell.value);
        const key = data ? fromBase64(data.key) : null;
        if (data == null || key == null) return;
        // the id is computed again rather than trusted
        const id = hex(wasm().symmetric_key_id(key));
        if (!found.has(id))
          found.set(id, {
            key,
            where: `${table.name}, ${column.label}, row ${row + 1}`,
            label: data.label,
          });
      });
    }
  return found;
}
