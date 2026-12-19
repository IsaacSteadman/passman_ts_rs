// Boot key release: the machines whose disk keys this vault hands out at
// boot (RM4A, see docs/boot-release.md), and their requests.
//
// A machine is enrolled from what its enrollment tool prints (its TPM
// attestation key, its device key DK and its PCR values); this vault makes a
// release key VK for it, whose public half goes into the machine's signed
// boot image. Each boot, the machine asks the server; the request shows up
// here (and as a notification). It's checked again here, against the vault's
// copy of the machine, and if the owner approves, the disk keys (symmetric
// key cells) are encrypted to the machine's one-time key and signed with VK,
// so the server only passes on what it can't read or forge.

import {
  boot_check_policy,
  boot_check_request,
  boot_fingerprint,
  boot_make_response,
  boot_normalize_ak,
  boot_signing_public,
  boot_signing_secret,
} from "passman_crypto";
import { ApiError, accountRequest } from "./accountApi";
import type { Session } from "./contentArea";
import { button, download, el, field, modal } from "./dialog";
import { symmetricKeysIn } from "./keyCells";
import { valuesEqual } from "./merge";
import type {
  BootData,
  BootMachine,
  MachinePolicy,
  PassTableData,
  PcrSet,
} from "./PassTable";
import { fromBase64Url, toBase64Url } from "./passman_crypto_glue";
import {
  type DeviceSubscription,
  enableOnThisDevice,
  listDevices,
  pushAvailable,
  pushSupported,
  removeDevice,
  sendTest,
  thisDeviceIds,
} from "./pushNotifications";

export interface BootPanelDeps {
  getSession: () => Session | null;
  getBoot: () => BootData | null;
  /** Saves the machines in the vault; true once the server has them. */
  setBoot: (boot: BootData) => Promise<boolean>;
  /** The machines as last saved on the server. */
  getSavedBoot: () => BootData | null;
  getTables: () => PassTableData[] | null;
}

export interface BootPanelHandle {
  /** Starts showing requests (after unlocking). */
  show(): void;
  /** Forgets everything shown (on locking). */
  clear(): void;
}

/** The PCRs RM4A enforces from the start (see its key-release protocol);
 *  PCR 1 is reported but not enforced. */
const DEFAULT_ENFORCED = [0, 2, 4, 7, 11];
const MAX_PCR_SETS = 16;
const POLL_MS = 15_000;

type PcrStatus = {
  index: number;
  value: string;
  expected?: string | null;
  enforced: boolean;
  matches: boolean;
};

type Attestation = {
  machineId: string;
  matchedSet?: string | null;
  closestSet?: string | null;
  pcrs: PcrStatus[];
  clock: number;
  resetCount: number;
  restartCount: number;
  safe: boolean;
  firmwareVersion: string;
  keyIds: string[];
  dkFingerprint: string;
};

type ReleaseRequest = {
  machineId: string;
  nonce: string;
  ephemeralKey: string;
  checkInKey: string;
  quote: { attest: string; signature: string };
  pcrs: { bank: string; values: Record<string, string> };
  keyIds: string[];
  signature: string;
};

type RequestInfo = {
  machineId: string;
  nonce: string;
  receivedAt: number;
  ip: string | null;
  expiresInSecs: number;
  /** Seconds since the machine last checked in (it does about every
   *  minute while it waits; a request it stops checking in for goes). */
  checkedInSecsAgo: number;
  /** When this boot first asked (Unix ms). */
  bootStarted: number;
  /** The machine asked before in this boot, went quiet and came back. */
  returning: boolean;
  status: "pending" | "approved" | "denied" | "expired";
  reason?: string;
  request: ReleaseRequest;
  attestation: Attestation;
};

type MachineInfo = {
  policy: MachinePolicy;
  createdAt: number;
  updatedAt: number;
};

type AuditEntry = {
  time: number;
  event: string;
  ip?: string;
  nonce?: string;
  detail?: string;
};

/** What a machine's enrollment tool prints (`boot::Enrollment`). */
type Enrollment = {
  v: number;
  machineId: string;
  akPublicKey: string;
  dkPublicKey: string;
  ekCertificates?: string[];
  pcrs: { bank: string; values: Record<string, string> };
};

function errorText(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value != null && typeof value === "object" && !Array.isArray(value);
}

function parseEnrollment(text: string): Enrollment {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    throw new Error("That isn't JSON.");
  }
  if (
    !isObject(data) ||
    data.v !== 1 ||
    typeof data.machineId !== "string" ||
    typeof data.akPublicKey !== "string" ||
    typeof data.dkPublicKey !== "string" ||
    !isObject(data.pcrs) ||
    data.pcrs.bank !== "sha256" ||
    !isObject(data.pcrs.values) ||
    (data.ekCertificates != null && !Array.isArray(data.ekCertificates))
  )
    throw new Error(
      "That isn't an enrollment (version 1, with machineId, akPublicKey, dkPublicKey and SHA-256 pcrs).",
    );
  return data as Enrollment;
}

/** PCR values from JSON: `{"0": "hex", …}`, or systemd-measure's
 *  `{"sha256": [{"pcr": 11, "hash": "hex"}, …]}` (or just the list). */
function parsePcrValues(text: string): Record<string, string> {
  const data: unknown = JSON.parse(text);
  const out: Record<string, string> = {};
  const list = isObject(data) && Array.isArray(data.sha256) ? data.sha256 : data;
  if (Array.isArray(list)) {
    for (const entry of list) {
      if (
        !isObject(entry) ||
        typeof entry.pcr !== "number" ||
        typeof entry.hash !== "string"
      )
        throw new Error("Each entry needs a pcr number and a hash.");
      out[String(entry.pcr)] = entry.hash.toLowerCase();
    }
  } else if (isObject(data)) {
    for (const [index, value] of Object.entries(data)) {
      if (typeof value !== "string")
        throw new Error(`PCR ${index}'s value isn't a string.`);
      out[index] = value.toLowerCase();
    }
  } else throw new Error("Expected a JSON object or list.");
  for (const [index, value] of Object.entries(out))
    if (!/^([0-9]|1[0-9]|2[0-3])$/.test(index) || !/^[0-9a-f]{64}$/.test(value))
      throw new Error(`PCR ${index} isn't a SHA-256 PCR value.`);
  return out;
}

/** `base`, or `base (2)`, `base (3)`… if a set already has that name. */
function uniqueSetName(sets: PcrSet[], base: string): string {
  const taken = new Set(sets.map((s) => s.name));
  let name = base;
  for (let n = 2; taken.has(name); n++) name = `${base} (${n})`;
  return name;
}

function fingerprintOf(publicKeyB64: string): string {
  try {
    return boot_fingerprint(fromBase64Url(publicKeyB64));
  } catch {
    return "(damaged key)";
  }
}

function short(text: string, n = 16): string {
  return text.length > n ? `${text.slice(0, n)}…` : text;
}

function timeText(millis: number): string {
  return new Date(millis).toLocaleString();
}

/** "45 min left", or "71 h 59 min left" (a request waits up to 72 hours). */
function timeLeftText(secs: number): string {
  const minutes = Math.ceil(secs / 60);
  if (minutes < 60) return `${minutes} min left`;
  const hours = Math.floor(minutes / 60);
  return minutes % 60 === 0
    ? `${hours} h left`
    : `${hours} h ${minutes % 60} min left`;
}

/** "just now", "40 s ago", "3 min ago". */
function agoText(secs: number): string {
  if (secs < 5) return "just now";
  if (secs < 60) return `${secs} s ago`;
  return `${Math.floor(secs / 60)} min ago`;
}

export function initBootPanel(
  root: HTMLElement,
  deps: BootPanelDeps,
): BootPanelHandle {
  const intro = el(
    "p",
    "pm-device-status",
    "Machines enrolled here ask this vault for their disk keys at every boot, and get them only once you approve. Keep disk keys as symmetric key cells in your tables; they never reach the server unencrypted.",
  );
  const requestsDiv = el("div", "pm-boot-requests");
  requestsDiv.setAttribute("name", "boot-requests");
  const machinesDiv = el("div", "pm-boot-machines");
  machinesDiv.setAttribute("name", "boot-machines");
  const actions = el("div", "pm-device-actions");
  const enrollButton = button("Enroll a machine…", "primary");
  enrollButton.name = "enroll-machine";
  const refreshButton = button("Check for requests");
  refreshButton.name = "refresh-requests";
  actions.append(enrollButton, refreshButton);
  const notifications = el("details", "pm-contacts");
  notifications.setAttribute("name", "boot-notifications");
  const status = el("p", "pm-chg-pass-status");
  status.setAttribute("name", "boot-status");
  status.setAttribute("role", "status");
  root.replaceChildren(
    intro,
    requestsDiv,
    machinesDiv,
    actions,
    notifications,
    status,
  );

  // which machines and request details are open, kept across refreshes
  const openMachines = new Set<string>();
  const openDetails = new Set<string>();
  const keepOpen = (details: HTMLDetailsElement, set: Set<string>, id: string) => {
    details.open = set.has(id);
    details.addEventListener("toggle", () => {
      if (details.open) set.add(id);
      else set.delete(id);
    });
  };

  let shown = false;
  let requests: RequestInfo[] = [];
  let serverMachines: Map<string, MachineInfo> | null = null;
  let timer: ReturnType<typeof setInterval> | null = null;
  // a newer refresh makes an older one's answer stale
  let refreshSeq = 0;

  const machines = (): BootMachine[] => deps.getBoot()?.machines ?? [];

  function setStatus(text: string): void {
    status.textContent = text;
  }

  /** Saves the machines in the vault. Machines are only registered on
   *  the server (and their release keys offered for boot images) once the
   *  vault with them is saved there, so a release key that isn't kept can't
   *  end up in a boot image. */
  async function saveMachines(list: BootMachine[]): Promise<boolean> {
    if (await deps.setBoot({ machines: list })) return true;
    setStatus(NOT_SAVED);
    return false;
  }

  const NOT_SAVED =
    "Not saved on the server yet (offline, or the vault changed elsewhere: see above), so the server wasn't updated. Try again once the vault is saved.";

  const savedMachine = (id: string): BootMachine | undefined =>
    deps.getSavedBoot()?.machines.find((m) => m.policy.machineId === id);

  async function register(policy: MachinePolicy): Promise<void> {
    const session = deps.getSession();
    if (session == null) return;
    await accountRequest(
      session,
      "PUT",
      `/boot/v1/machines/${encodeURIComponent(policy.machineId)}`,
      policy,
    );
  }

  async function refresh(): Promise<void> {
    const session = deps.getSession();
    if (session == null || !shown) return;
    const seq = ++refreshSeq;
    try {
      const [requestList, machineList] = await Promise.all([
        accountRequest(session, "GET", "/boot/v1/requests").then(
          (r) => r.json() as Promise<RequestInfo[]>,
        ),
        accountRequest(session, "GET", "/boot/v1/machines").then(
          (r) => r.json() as Promise<MachineInfo[]>,
        ),
      ]);
      if (seq !== refreshSeq || !shown) return;
      requests = requestList;
      serverMachines = new Map(machineList.map((m) => [m.policy.machineId, m]));
      render();
    } catch (e) {
      if (seq === refreshSeq)
        setStatus(`Couldn't check for boot requests: ${errorText(e)}`);
    }
  }

  function render(): void {
    renderRequests();
    renderMachines();
    root.hidden = false;
  }

  // ── Requests ───────────────────────────────────────────────────────────────

  function renderRequests(): void {
    requestsDiv.replaceChildren();
    if (requests.length === 0) return;
    requestsDiv.append(el("p", "pm-section-label", "Boot requests"));
    for (const info of requests) requestsDiv.append(requestCard(info));
  }

  function requestCard(info: RequestInfo): HTMLElement {
    const card = el("div", "pm-boot-request");
    card.dataset.nonce = info.nonce;
    card.dataset.status = info.status;
    const machine = machines().find(
      (m) => m.policy.machineId === info.machineId,
    );
    let local: Attestation | null = null;
    let localError: string | null = null;
    if (machine == null)
      localError =
        "This machine isn't enrolled in your vault, so the request can't be checked or answered here.";
    else
      try {
        local = JSON.parse(
          boot_check_request(
            JSON.stringify(machine.policy),
            JSON.stringify(info.request),
          ),
        ) as Attestation;
      } catch (e) {
        localError = `The request fails the checks against your vault: ${errorText(e)}`;
      }
    const attestation = local ?? info.attestation;
    const statusText = {
      pending: `waiting for you (${timeLeftText(info.expiresInSecs)})`,
      approved: "approved",
      denied: `denied${info.reason ? `: ${info.reason}` : ""}`,
      expired: "expired",
    }[info.status];
    const asked = [
      `Asked ${timeText(info.receivedAt)} from ${info.ip ?? "an unknown address"}.`,
    ];
    if (info.status === "pending")
      asked.push(`Online: checked in ${agoText(info.checkedInSecsAgo)}.`);
    if (info.returning)
      asked.push(
        `Back online: this boot first asked ${timeText(info.bootStarted)}.`,
      );
    const askedText = el("p", "pm-field-hint", asked.join(" "));
    askedText.setAttribute("name", "request-asked");
    card.append(el("h4", "", `${info.machineId}: ${statusText}`), askedText);
    if (localError) {
      const warning = el("p", "pm-modal-error", localError);
      warning.setAttribute("name", "check-error");
      card.append(warning);
    } else {
      const ok = el(
        "p",
        "pm-boot-ok",
        "Checked here against your vault: signed by the machine's device key, quoted by its TPM for this request.",
      );
      ok.setAttribute("name", "check-ok");
      card.append(ok);
    }
    const match = el(
      "p",
      attestation.matchedSet ? "pm-boot-ok" : "pm-modal-error",
      attestation.matchedSet
        ? `The enforced PCRs match the approved set "${attestation.matchedSet}".`
        : `The enforced PCRs match no approved set${attestation.closestSet ? ` (closest: "${attestation.closestSet}")` : ""}. Approve only if you changed the firmware or boot image.`,
    );
    match.setAttribute("name", "pcr-match");
    card.append(match);

    const table = el("table", "pm-boot-pcrs");
    const head = table.createTHead().insertRow();
    for (const h of ["PCR", "Value", "Expected", ""]) head.append(el("th", "", h));
    for (const pcr of attestation.pcrs) {
      const row = table.insertRow();
      row.insertCell().textContent = `${pcr.index}${pcr.enforced ? "" : " (reported)"}`;
      const value = row.insertCell();
      value.textContent = short(pcr.value, 20);
      value.title = pcr.value;
      const expected = row.insertCell();
      expected.textContent = pcr.expected ? short(pcr.expected, 20) : "—";
      if (pcr.expected) expected.title = pcr.expected;
      row.insertCell().textContent = pcr.matches
        ? "✓"
        : pcr.enforced
          ? "✗ differs"
          : "differs";
      if (!pcr.matches && pcr.enforced) row.className = "pm-boot-mismatch";
    }
    const details = el("details");
    keepOpen(details, openDetails, info.nonce);
    details.append(el("summary", "", "PCR values and TPM quote"), table);
    const vaultKeys = symmetricKeysIn(deps.getTables() ?? []);
    const keyLines = info.request.keyIds.map((id) => {
      const found = vaultKeys.get(id.toLowerCase());
      return found
        ? `${found.label ?? "Disk key"} (${short(id)}), in ${found.where}`
        : `${short(id)}: not in your vault`;
    });
    details.append(
      el(
        "p",
        "pm-field-hint",
        `TPM clock ${attestation.clock} ms, reset count ${attestation.resetCount}, restart count ${attestation.restartCount}, ${attestation.safe ? "clock safe" : "clock NOT safe"}, firmware ${attestation.firmwareVersion}.`,
      ),
      el(
        "p",
        "pm-field-hint",
        `Device key fingerprint ${attestation.dkFingerprint}.`,
      ),
      el("p", "pm-field-hint", "Intrusion state: not reported (RM4A iteration 2)."),
    );
    card.append(
      el("p", "pm-field-hint", `Disk keys asked for: ${keyLines.join("; ")}`),
      details,
    );

    if (info.status === "pending") {
      const missingKey = info.request.keyIds.some(
        (id) => !vaultKeys.has(id.toLowerCase()),
      );
      const row = el("div", "pm-device-actions");
      const approve = button("Approve", "primary");
      approve.name = "approve";
      approve.disabled = local == null || missingKey;
      approve.addEventListener("click", () =>
        void answer(info, local!, false, approve),
      );
      row.append(approve);
      if (local != null && !local.matchedSet) {
        const trust = button("Approve and trust these PCRs");
        trust.name = "approve-trust";
        trust.disabled = missingKey;
        trust.addEventListener("click", () =>
          void answer(info, local!, true, trust),
        );
        row.append(trust);
      }
      const deny = button("Deny", "danger");
      deny.name = "deny";
      deny.addEventListener("click", () => void denyRequest(info, deny));
      row.append(deny);
      card.append(row);
    }
    return card;
  }

  async function answer(
    info: RequestInfo,
    local: Attestation,
    trust: boolean,
    by: HTMLButtonElement,
  ): Promise<void> {
    const session = deps.getSession();
    const list = structuredClone(machines());
    const machine = list.find((m) => m.policy.machineId === info.machineId);
    if (session == null || machine == null) return;
    by.disabled = true;
    try {
      let trustNote = "";
      if (trust) {
        // every PCR quoted, so any of them can be enforced later
        const values: Record<string, string> = {};
        for (const pcr of local.pcrs) values[String(pcr.index)] = pcr.value;
        const set: PcrSet = {
          name: uniqueSetName(
            machine.policy.pcrSets,
            `approved ${new Date().toISOString().slice(0, 19).replace("T", " ")}`,
          ),
          values,
        };
        machine.policy.pcrSets = [...machine.policy.pcrSets, set].slice(
          -MAX_PCR_SETS,
        );
        machine.updated = new Date().toISOString();
        boot_check_policy(JSON.stringify(machine.policy));
        if (await saveMachines(list)) await register(machine.policy);
        else trustNote = " Its PCR values aren't trusted yet: " + NOT_SAVED;
      }
      const vaultKeys = symmetricKeysIn(deps.getTables() ?? []);
      const keys = info.request.keyIds.map((keyId) => {
        const found = vaultKeys.get(keyId.toLowerCase());
        if (found == null) throw new Error(`Disk key ${keyId} isn't in your vault.`);
        return { keyId, key: toBase64Url(found.key) };
      });
      const response: unknown = JSON.parse(
        boot_make_response(
          fromBase64Url(machine.vkSecret),
          JSON.stringify(info.request),
          JSON.stringify(keys),
        ),
      );
      await accountRequest(
        session,
        "POST",
        `/boot/v1/requests/${encodeURIComponent(info.nonce)}/approve`,
        response,
      );
      setStatus(`Approved the boot of ${info.machineId}.${trustNote}`);
    } catch (e) {
      setStatus(`Couldn't approve: ${errorText(e)}`);
    }
    await refresh();
  }

  async function denyRequest(
    info: RequestInfo,
    by: HTMLButtonElement,
  ): Promise<void> {
    const session = deps.getSession();
    if (session == null) return;
    const reason = prompt("Deny this boot? A reason for the machine's console (optional):", "");
    if (reason == null) return;
    by.disabled = true;
    try {
      await accountRequest(
        session,
        "POST",
        `/boot/v1/requests/${encodeURIComponent(info.nonce)}/deny`,
        { reason },
      );
      setStatus(`Denied the boot of ${info.machineId}.`);
    } catch (e) {
      setStatus(`Couldn't deny: ${errorText(e)}`);
    }
    await refresh();
  }

  // ── Machines ───────────────────────────────────────────────────────────────

  function renderMachines(): void {
    machinesDiv.replaceChildren();
    const list = machines();
    const vaultIds = new Set(list.map((m) => m.policy.machineId));
    if (list.length === 0 && (serverMachines?.size ?? 0) === 0) return;
    machinesDiv.append(el("p", "pm-section-label", "Machines"));
    for (const machine of list) machinesDiv.append(machineCard(machine));
    for (const [id] of serverMachines ?? []) {
      if (vaultIds.has(id)) continue;
      const orphan = el("div", "pm-boot-machine");
      orphan.dataset.machine = id;
      const remove = button("Remove from server", "danger");
      remove.addEventListener("click", () => void unregister(id));
      orphan.append(
        el(
          "p",
          "pm-field-hint",
          `${id} is registered on the server but isn't in this vault, so its requests can't be answered.`,
        ),
        remove,
      );
      machinesDiv.append(orphan);
    }
  }

  function machineCard(machine: BootMachine): HTMLElement {
    const { policy } = machine;
    const card = el("details", "pm-boot-machine");
    card.dataset.machine = policy.machineId;
    keepOpen(card, openMachines, policy.machineId);
    const server = serverMachines?.get(policy.machineId);
    const sync =
      serverMachines == null
        ? ""
        : server == null
          ? " — not registered on the server"
          : valuesEqual(server.policy, policy)
            ? ""
            : " — the server's copy is out of date";
    const saved = valuesEqual(savedMachine(policy.machineId), machine);
    const summary = el(
      "summary",
      "",
      `${policy.machineId}${saved ? sync : " — not saved on the server yet"}`,
    );
    card.append(summary);
    if (!saved)
      card.append(
        el(
          "p",
          "pm-modal-error",
          "This machine's settings aren't saved in your vault on the server yet. Its release key can't be downloaded, and the server isn't updated, until they are.",
        ),
      );
    const vaultKeys = symmetricKeysIn(deps.getTables() ?? []);
    card.append(
      el(
        "p",
        "pm-field-hint",
        `Device key (DK) fingerprint ${fingerprintOf(policy.dkPublicKey)}.`,
      ),
      el(
        "p",
        "pm-field-hint",
        `Release key (VK) fingerprint ${fingerprintOf(policy.vkPublicKey)}; its public key goes into the machine's signed boot image.`,
      ),
      el(
        "p",
        "pm-field-hint",
        `Disk keys: ${policy.keyIds
          .map((id) => {
            const found = vaultKeys.get(id.toLowerCase());
            return found
              ? `${found.label ?? "key"} (${short(id)}) in ${found.where}`
              : `${short(id)}, NOT in this vault`;
          })
          .join("; ")}.`,
      ),
      el(
        "p",
        "pm-field-hint",
        `Enforced PCRs: ${policy.enforcedPcrs.join(", ")}.`,
      ),
    );
    for (const set of policy.pcrSets) {
      const row = el("div", "pm-boot-pcr-set");
      const text = el(
        "span",
        "",
        `Approved PCR set "${set.name}": ${Object.keys(set.values).length} values`,
      );
      text.title = Object.entries(set.values)
        .map(([i, v]) => `PCR ${i}: ${v}`)
        .join("\n");
      const remove = button("Remove");
      remove.disabled = policy.pcrSets.length === 1;
      remove.addEventListener("click", () => {
        if (!confirm(`Stop trusting the PCR set "${set.name}"?`)) return;
        void updateMachine(policy.machineId, (p) => {
          p.pcrSets = p.pcrSets.filter((s) => s.name !== set.name);
        });
      });
      row.append(text, " ", remove);
      card.append(row);
    }
    const buttons = el("div", "pm-device-actions");
    const addSet = button("Add PCR set…");
    addSet.addEventListener("click", () => addPcrSet(machine));
    const enforced = button("Enforced PCRs…");
    enforced.addEventListener("click", () => {
      const text = prompt(
        "PCRs that must match an approved set (comma-separated):",
        policy.enforcedPcrs.join(", "),
      );
      if (text == null) return;
      const list = [
        ...new Set(
          text
            .split(/[\s,]+/)
            .filter(Boolean)
            .map(Number),
        ),
      ].sort((a, b) => a - b);
      if (
        list.length === 0 ||
        !list.every((i) => Number.isInteger(i) && i >= 0 && i < 24)
      ) {
        setStatus("PCRs are numbers from 0 to 23; at least one is needed.");
        return;
      }
      // sets without a value for a newly enforced PCR can't stay
      const lacking = policy.pcrSets.filter((s) =>
        list.some((i) => s.values[String(i)] == null),
      );
      if (lacking.length === policy.pcrSets.length) {
        setStatus(
          `No approved PCR set has values for all of PCRs ${list.join(", ")}. Add a set with them first (Add PCR set…).`,
        );
        return;
      }
      if (
        lacking.length > 0 &&
        !confirm(
          `These approved PCR sets have no value for a newly enforced PCR and will be removed: ${lacking.map((s) => s.name).join(", ")}. Continue?`,
        )
      )
        return;
      const drop = new Set(lacking.map((s) => s.name));
      void updateMachine(policy.machineId, (p) => {
        p.enforcedPcrs = list;
        p.pcrSets = p.pcrSets.filter((s) => !drop.has(s.name));
      });
    });
    const update = button("Update server");
    update.name = "update-server";
    update.disabled = !saved;
    update.addEventListener("click", async () => {
      try {
        await register(policy);
        setStatus(`The server has ${policy.machineId}'s current settings.`);
      } catch (e) {
        setStatus(`Couldn't update the server: ${errorText(e)}`);
      }
      await refresh();
    });
    const vk = button("Download VK public key");
    vk.name = "download-vk";
    vk.disabled = !saved;
    vk.addEventListener("click", () =>
      download(`${policy.machineId}-vk.pub`, fromBase64Url(policy.vkPublicKey)),
    );
    const audit = button("Audit log");
    audit.addEventListener("click", () => void showAudit(policy.machineId));
    const remove = button("Remove machine", "danger");
    remove.addEventListener("click", () => void removeMachine(policy.machineId));
    buttons.append(addSet, enforced, update, vk, audit, remove);
    card.append(buttons);
    return card;
  }

  async function updateMachine(
    id: string,
    change: (policy: MachinePolicy) => void,
  ): Promise<void> {
    const list = structuredClone(machines());
    const machine = list.find((m) => m.policy.machineId === id);
    if (machine == null) return;
    change(machine.policy);
    try {
      boot_check_policy(JSON.stringify(machine.policy));
    } catch (e) {
      setStatus(errorText(e));
      return;
    }
    machine.updated = new Date().toISOString();
    if (!(await saveMachines(list))) {
      await refresh();
      return;
    }
    try {
      await register(machine.policy);
    } catch (e) {
      setStatus(`Saved in the vault, but couldn't update the server: ${errorText(e)}`);
    }
    await refresh();
  }

  function addPcrSet(machine: BootMachine): void {
    const { body, footer, error, close } = modal(
      `Approve PCR values for ${machine.policy.machineId}`,
    );
    const name = el("input");
    name.type = "text";
    name.value = `set ${machine.policy.pcrSets.length + 1}`;
    const values = el("textarea");
    values.rows = 6;
    values.placeholder =
      '{"4": "hex…", "11": "hex…"} or systemd-measure JSON output';
    body.append(
      el(
        "p",
        "pm-device-status",
        "Values for the enforced PCRs, e.g. predicted with systemd-measure for a new boot image (values for other PCRs are kept too, so they can be enforced later). Enforced PCRs left out are taken from the most recent set.",
      ),
      field("Name", name),
      field("PCR values (JSON)", values),
    );
    const save = button("Approve", "primary");
    save.addEventListener("click", () => {
      try {
        const given = parsePcrValues(values.value);
        const last = machine.policy.pcrSets[machine.policy.pcrSets.length - 1];
        const merged: Record<string, string> = { ...given };
        for (const index of machine.policy.enforcedPcrs) {
          const value = given[String(index)] ?? last?.values[String(index)];
          if (value == null) throw new Error(`No value for PCR ${index}.`);
          merged[String(index)] = value;
        }
        const setName = name.value.trim();
        if (!setName) throw new Error("Give the set a name.");
        if (machine.policy.pcrSets.some((s) => s.name === setName))
          throw new Error("There's already a set with that name.");
        close();
        void updateMachine(machine.policy.machineId, (p) => {
          p.pcrSets = [...p.pcrSets, { name: setName, values: merged }].slice(
            -MAX_PCR_SETS,
          );
        });
      } catch (e) {
        error.textContent = errorText(e);
      }
    });
    footer.prepend(save);
  }

  async function showAudit(id: string): Promise<void> {
    const session = deps.getSession();
    if (session == null) return;
    const { body, error } = modal(`Audit log of ${id}`);
    try {
      const entries = (await (
        await accountRequest(
          session,
          "GET",
          `/boot/v1/machines/${encodeURIComponent(id)}/audit`,
        )
      ).json()) as AuditEntry[];
      const table = el("table", "pm-boot-pcrs");
      const head = table.createTHead().insertRow();
      for (const h of ["Time", "Event", "From", "Details"])
        head.append(el("th", "", h));
      for (const entry of [...entries].reverse()) {
        const row = table.insertRow();
        row.insertCell().textContent = timeText(entry.time);
        row.insertCell().textContent = entry.event;
        row.insertCell().textContent = entry.ip ?? "";
        row.insertCell().textContent = entry.detail ?? "";
      }
      body.append(table);
    } catch (e) {
      error.textContent = errorText(e);
    }
  }

  async function unregister(id: string): Promise<void> {
    const session = deps.getSession();
    if (session == null) return;
    try {
      await accountRequest(
        session,
        "DELETE",
        `/boot/v1/machines/${encodeURIComponent(id)}`,
      );
    } catch (e) {
      if (!(e instanceof ApiError && e.status === 404)) {
        setStatus(`Couldn't remove ${id} from the server: ${errorText(e)}`);
        return;
      }
    }
    setStatus(`Removed ${id} from the server.`);
    await refresh();
  }

  async function removeMachine(id: string): Promise<void> {
    if (
      !confirm(
        `Remove ${id}? It won't be able to get its disk keys from this vault any more, and its release key is deleted (the disk keys stay in your tables).`,
      )
    )
      return;
    if (await saveMachines(machines().filter((m) => m.policy.machineId !== id)))
      await unregister(id);
    else await refresh();
  }

  // ── Enrolling ──────────────────────────────────────────────────────────────

  function enroll(): void {
    const { body, footer, error, close } = modal("Enroll a machine");
    const input = el("textarea");
    input.name = "enrollment";
    input.rows = 8;
    input.placeholder = '{"v": 1, "machineId": "…", "akPublicKey": "…", …}';
    const keyList = el("div", "pm-boot-key-list");
    const vaultKeys = symmetricKeysIn(deps.getTables() ?? []);
    if (vaultKeys.size === 0)
      keyList.append(
        el(
          "p",
          "pm-modal-error",
          "There are no symmetric keys in your tables yet. Add one (a password cell of type Symmetric key, 512 bits for RM4A) first.",
        ),
      );
    for (const [id, found] of vaultKeys) {
      const label = el("label", "pm-check-row");
      const box = el("input");
      box.type = "checkbox";
      box.value = id;
      box.name = "disk-key";
      label.append(
        box,
        ` ${found.label ?? "Key"} (${short(id)}), in ${found.where}`,
      );
      keyList.append(label);
    }
    const setName = el("input");
    setName.type = "text";
    setName.value = "enrolled";
    body.append(
      el(
        "p",
        "pm-device-status",
        "Paste what the machine's enrollment tool printed (its TPM attestation key, device key and PCR values), and pick the disk keys it may ask for. A release key is made for it here; put its public key into the machine's boot image.",
      ),
      field("Enrollment", input),
      field("Disk keys", keyList),
      field("Name for its current PCR values", setName),
    );
    const submit = button("Enroll", "primary");
    submit.name = "submit-enrollment";
    submit.addEventListener("click", async () => {
      error.textContent = "";
      try {
        const enrollment = parseEnrollment(input.value);
        const keyIds = [
          ...keyList.querySelectorAll<HTMLInputElement>("input:checked"),
        ].map((b) => b.value);
        if (keyIds.length === 0) throw new Error("Pick at least one disk key.");
        const existing = machines().find(
          (m) => m.policy.machineId === enrollment.machineId,
        );
        if (
          existing &&
          !confirm(
            `${enrollment.machineId} is already enrolled. Replace its device key and PCR values (keeping its release key, so its boot image needn't change)?`,
          )
        )
          return;
        // checks the key parses (PEM or DER)
        boot_normalize_ak(enrollment.akPublicKey);
        const vkSecret = existing
          ? fromBase64Url(existing.vkSecret)
          : boot_signing_secret();
        const enforced = DEFAULT_ENFORCED.filter(
          (i) => enrollment.pcrs.values[String(i)] != null,
        );
        // every PCR reported, so any of them can be enforced later
        const values: Record<string, string> = {};
        for (const [i, value] of Object.entries(enrollment.pcrs.values)) {
          if (typeof value !== "string")
            throw new Error(`PCR ${i}'s value isn't a string.`);
          values[i] = value.toLowerCase();
        }
        const policy: MachinePolicy = {
          machineId: enrollment.machineId,
          akPublicKey: enrollment.akPublicKey,
          dkPublicKey: enrollment.dkPublicKey,
          vkPublicKey: toBase64Url(boot_signing_public(vkSecret)),
          enforcedPcrs: enforced,
          pcrSets: [{ name: setName.value.trim() || "enrolled", values }],
          keyIds,
        };
        boot_check_policy(JSON.stringify(policy));
        const now = new Date().toISOString();
        const machine: BootMachine = {
          policy,
          vkSecret: toBase64Url(vkSecret),
          created: existing?.created ?? now,
          updated: now,
        };
        if (enrollment.ekCertificates?.length)
          machine.ekCertificates = enrollment.ekCertificates;
        submit.disabled = true;
        const saved = await saveMachines([
          ...machines().filter((m) => m.policy.machineId !== policy.machineId),
          machine,
        ]);
        if (!saved) {
          submit.disabled = false;
          await refresh();
          throw new Error(
            `${policy.machineId} isn't saved in your vault on the server yet, so it wasn't registered and its release key can't be used. Try again once the vault is saved (enrolling again keeps the same release key).`,
          );
        }
        try {
          await register(policy);
        } catch (e) {
          submit.disabled = false;
          throw new Error(
            `Saved in your vault, but the server refused it: ${errorText(e)}`,
          );
        }
        close();
        setStatus(
          `Enrolled ${policy.machineId}. Download its VK public key for the boot image (release key fingerprint ${fingerprintOf(policy.vkPublicKey)}).`,
        );
        await refresh();
      } catch (e) {
        error.textContent = errorText(e);
      }
    });
    footer.prepend(submit);
  }

  // ── Notifications ──────────────────────────────────────────────────────────

  async function renderNotifications(): Promise<void> {
    const session = deps.getSession();
    notifications.replaceChildren(
      el("summary", "", "Notifications of boot requests"),
    );
    if (session == null) return;
    const body = el("div");
    notifications.append(body);
    if (!pushSupported()) {
      body.append(
        el(
          "p",
          "pm-field-hint",
          "This app can't receive push notifications here (the Android app can't; installing the web app from the browser can). Requests show up above whenever Passman is open.",
        ),
      );
      return;
    }
    if (!(await pushAvailable())) {
      body.append(
        el("p", "pm-field-hint", "This server doesn't send push notifications."),
      );
      return;
    }
    const mine = new Set(await thisDeviceIds(session.username));
    let devices: DeviceSubscription[] = [];
    try {
      devices = await listDevices(session);
    } catch (e) {
      body.append(el("p", "pm-modal-error", errorText(e)));
    }
    const here = devices.find((d) => mine.has(d.id));
    body.append(
      el(
        "p",
        "pm-field-hint",
        "Notifications are end-to-end encrypted (Web Push, with a post-quantum key agreed with this server); the push service can't read them. Deny works from the notification; approving needs the vault unlocked.",
      ),
    );
    const toggle = button(
      here ? "Turn off on this device" : "Turn on for this device",
      here ? "ghost" : "primary",
    );
    toggle.name = "toggle-push";
    toggle.addEventListener("click", async () => {
      toggle.disabled = true;
      try {
        if (here) await removeDevice(session, here.id);
        else await enableOnThisDevice(session);
      } catch (e) {
        setStatus(errorText(e));
      }
      await renderNotifications();
      notifications.open = true;
    });
    body.append(toggle);
    for (const device of devices) {
      const row = el("div", "pm-boot-pcr-set");
      const test = button("Send test");
      test.addEventListener("click", () =>
        void sendTest(session, device.id)
          .then(() => setStatus(`Sent a test notification to ${device.label}.`))
          .catch((e: unknown) => setStatus(errorText(e))),
      );
      const remove = button("Remove");
      remove.addEventListener("click", async () => {
        try {
          await removeDevice(session, device.id);
        } catch (e) {
          setStatus(errorText(e));
        }
        await renderNotifications();
        notifications.open = true;
      });
      row.append(
        el(
          "span",
          "",
          `${device.label || "A device"}${mine.has(device.id) ? " (this device)" : ""}, via ${device.host}, since ${new Date(device.createdAt).toLocaleDateString()}`,
        ),
        " ",
        test,
        " ",
        remove,
      );
      body.append(row);
    }
  }

  enrollButton.addEventListener("click", enroll);
  refreshButton.addEventListener("click", () => void refresh());
  navigator.serviceWorker?.addEventListener("message", (event: MessageEvent) => {
    const data: unknown = event.data;
    if (isObject(data) && data.type === "boot-request" && shown) {
      void refresh().then(() => root.scrollIntoView({ behavior: "smooth" }));
    }
  });
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "visible" && shown) void refresh();
  });

  return {
    show(): void {
      shown = true;
      requests = [];
      serverMachines = null;
      setStatus("");
      render();
      void refresh().then(() => {
        if (location.hash === "#boot")
          root.scrollIntoView({ behavior: "smooth" });
      });
      void renderNotifications();
      timer = setInterval(() => {
        const any = machines().length > 0 || (serverMachines?.size ?? 0) > 0;
        if (any && document.visibilityState === "visible") void refresh();
      }, POLL_MS);
    },
    clear(): void {
      shown = false;
      refreshSeq++;
      if (timer != null) clearInterval(timer);
      timer = null;
      requests = [];
      serverMachines = null;
      openMachines.clear();
      openDetails.clear();
      requestsDiv.replaceChildren();
      machinesDiv.replaceChildren();
      notifications.replaceChildren();
      setStatus("");
    },
  };
}
