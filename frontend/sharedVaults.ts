import { classifyVault, readOnlyMessage } from "./vaultFormat";
// The Shared Vaults section: the user's sharing identity, the people they've
// verified, and the shared vaults they're in (see sharedVaultModel.ts for how
// those are checked, saved and kept on the device).

import type { Session } from "./contentArea";
import { listSharedVaults } from "./deviceStore";
import { canonicalUsername } from "./passman_crypto_glue";
import {
  type VaultRoot,
  type BootMachine,
  type HistoryEntry,
  type PassTableCallbacks,
  type PassTableData,
  type SharingContact,
  type SharingData,
  renderPassTable,
} from "./PassTable";
import { validateMachines, prepareForVault } from "./vaultTransfer";
import { renderHistoryList } from "./historyList";
import { historyKey, valuesEqual, withoutEntries } from "./merge";
import { infrastructureSettings } from "./infrastructure";
import {
  OfflineError,
  ServerError,
  SharedVault,
  SharingClient,
  formatSize,
} from "./sharedVaultModel";
import {
  DEFAULT_MIN_HISTORY,
  type Member,
  fingerprintOf,
  formatFingerprint,
  identityBundle,
  newIdentitySecret,
} from "./sharingCrypto";
import {
  closeVerificationDialogs,
  showMyCode,
  verifyUser,
} from "./verification";

export interface SharedVaultsPanelHandle {
  /** Advance checkpoints only for verified, accepted vaults. */
  checkpointAccepted(): void;
  snapshots(): { name: string; vault: VaultRoot }[];
  destinations(): { id: string; name: string }[];
  share(id: string, selection: VaultRoot): Promise<void>;
  show(): void;
  /** Forgets the keys and decrypted vaults (on locking). */
  clear(): void;
  /** Whether a change to a shared vault would be lost by locking now. */
  hasUnsavedChanges(): boolean;
}

export interface SharedVaultsDeps {
  getSession: () => Session | null;
  getSharing: () => SharingData | null;
  /** Saves the sharing identity and contacts in the user's own vault; true
   *  once the server has them. */
  setSharing: (sharing: SharingData) => Promise<boolean>;
  /** The account's id on this device if it's remembered. */
  cacheAccount: () => string | null;
  /** Adds tables to the user's own vault. */
  copyMachine: (machine: BootMachine) => Promise<boolean>;
  copyToOwnVault: (tables: PassTableData[]) => Promise<void>;
}

function el<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  className = "",
  text?: string,
): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (className) e.className = className;
  if (text != null) e.textContent = text;
  return e;
}

function button(
  label: string,
  className = "pm-btn pm-btn-ghost",
): HTMLButtonElement {
  const b = el("button", className, label);
  b.type = "button";
  return b;
}

function checkbox(label: string, checked: boolean): HTMLLabelElement {
  const wrap = el("label", "pm-member-perm");
  const input = el("input");
  input.type = "checkbox";
  input.checked = checked;
  wrap.append(input, document.createTextNode(label));
  return wrap;
}

function errorMessage(e: unknown): string {
  return e instanceof Error ? e.message : String(e);
}

const plusIcon = `<svg xmlns="http://www.w3.org/2000/svg" fill="none" viewBox="0 0 24 24" stroke-width="1.5" stroke="currentColor" aria-hidden="true"><path stroke-linecap="round" stroke-linejoin="round" d="M12 4.5v15m7.5-7.5h-15"/></svg>`;

export function initSharedVaultsPanel(
  deps: SharedVaultsDeps,
): SharedVaultsPanelHandle {
  const panel = document.querySelector("#shared-vaults") as HTMLElement;
  const field = <T extends Element>(selector: string) =>
    panel.querySelector(selector) as T;
  const intro = field<HTMLElement>("[name='shared-intro']");
  const setupButton = field<HTMLButtonElement>("button[name='setup-sharing']");
  const identityDiv = field<HTMLElement>("[name='sharing-identity']");
  const fingerprintLine = field<HTMLElement>("[name='sharing-fingerprint']");
  const showCodeButton = field<HTMLButtonElement>(
    "button[name='show-my-code']",
  );
  const verifyForm = field<HTMLFormElement>("form[name='verify-someone']");
  const verifyName = field<HTMLInputElement>("input[name='verify-username']");
  const contactsDetails = field<HTMLDetailsElement>("details[name='contacts']");
  const list = field<HTMLElement>("[name='shared-list']");
  const createForm = field<HTMLFormElement>("form[name='create-shared']");
  const createName = field<HTMLInputElement>("input[name='shared-name']");
  const status = field<HTMLElement>("[name='shared-status']");

  const client = new SharingClient({
    session: deps.getSession,
    sharing: deps.getSharing,
    cacheAccount: deps.cacheAccount,
  });
  const cards = new Map<string, VaultCard>();
  const enrollment = el("form", "pm-device-subsection");
  enrollment.method = "dialog";
  enrollment.hidden = true;
  const secret = el("input");
  secret.type = "password";
  secret.autocomplete = "off";
  secret.required = true;
  secret.placeholder = "One-time enrollment secret";
  const enroll = button("Enroll infrastructure");
  enroll.type = "submit";
  enrollment.append(
    el(
      "p",
      "pm-field-hint",
      "Create this deployment’s infrastructure vault. Use the secret from passman-deploy enroll-infrastructure.",
    ),
    secret,
    enroll,
  );
  panel.prepend(enrollment);
  let poll: number | undefined;
  async function checkEnrollment() {
    try {
      const response = await client.ok("GET", "/infrastructure/enrollment");
      const { pending } = await response.json();
      enrollment.hidden = !pending || !deps.getSession();
      if (enrollment.hidden) secret.value = "";
    } catch {
      enrollment.hidden = true;
    }
  }
  enrollment.onsubmit = async (event) => {
    event.preventDefault();
    const token = secret.value.trim();
    secret.value = "";
    enroll.disabled = true;
    try {
      const issue = await ensureIdentity();
      if (issue) throw new Error(issue);
      renderIdentity();
      const vault = await SharedVault.create(client, "Infrastructure", token);
      enrollment.hidden = true;
      if (!(await accept(vault)))
        throw new Error("Enrollment saved. Sign in again to accept the vault.");
      addCard(vault, true);
      await refresh();
    } catch (e) {
      status.textContent = errorMessage(e);
    } finally {
      enroll.disabled = false;
      void checkEnrollment();
    }
  };
  /** The user's own fingerprint, by identity secret. */
  let ownFingerprint: { secret: string; fingerprint: string } | null = null;

  function myFingerprint(): string | null {
    const sharing = deps.getSharing();
    if (sharing == null) return null;
    if (ownFingerprint?.secret !== sharing.identitySecret)
      ownFingerprint = {
        secret: sharing.identitySecret,
        fingerprint: fingerprintOf(identityBundle(sharing.identitySecret)),
      };
    return ownFingerprint.fingerprint;
  }

  function contacts(): Record<string, SharingContact> {
    return deps.getSharing()?.contacts ?? {};
  }

  // ── Identity ──────────────────────────────────────────────────────────────

  /** Creates the user's identity if needed and makes sure the server has
   *  it. Returns an error to show, or null. */
  async function ensureIdentity(): Promise<string | null> {
    let sharing = deps.getSharing();
    if (sharing == null) {
      const session = deps.getSession();
      if (session == null) return "Not logged in";
      if ((await client.identityOf(session.username)) != null)
        return "Sharing was set up in another session. Reload the page to use it here.";
      sharing = { identitySecret: newIdentitySecret(), contacts: {} };
      // kept in the vault before it's published, so the identity can't be
      // lost while others give it access to their vaults
      if (!(await deps.setSharing(sharing)))
        return "⚠ Couldn't save your sharing identity to your vault (see the status at the top). Try again once it's saved.";
    }
    try {
      await client.publishIdentity(sharing.identitySecret);
    } catch (e) {
      if (e instanceof ServerError && e.type === "E_IDENTITY_IN_USE")
        return "⚠ The server has a different sharing identity for you, which shared vaults use. Your vault's identity can't replace it.";
      throw e;
    }
    return null;
  }

  function renderIdentity(): void {
    const fingerprint = myFingerprint();
    setupButton.hidden = fingerprint != null;
    identityDiv.hidden = fingerprint == null;
    createForm.hidden = fingerprint == null;
    intro.textContent =
      fingerprint == null
        ? "Share tables with people you trust. Setting up sharing creates your sharing identity: post-quantum keys kept in your vault, whose public half others use to give you access."
        : "Vaults you share with other people. Only members can read them, and before adding someone you verify their identity in person or on a call.";
    fingerprintLine.textContent =
      fingerprint == null
        ? ""
        : `Your identity's fingerprint: ${formatFingerprint(fingerprint)}`;
    renderContacts();
  }

  function renderContacts(): void {
    const entries = Object.entries(contacts()).sort(([a], [b]) =>
      a.localeCompare(b),
    );
    const summary = el(
      "summary",
      "",
      `People you've verified (${entries.length})`,
    );
    const ul = el("ul", "pm-member-list");
    for (const [name, contact] of entries) {
      const li = el("li");
      li.dataset.username = name;
      li.append(
        el("span", "pm-member-name", name),
        el(
          "span",
          "pm-shared-meta",
          `${contact.method === "qr" ? "QR code" : "safety number"}, ${new Date(contact.verifiedAt).toLocaleDateString()}`,
        ),
      );
      if (client.needsIdentityUpdate(contact.fingerprint))
        li.append(
          el("span", "pm-unverified", "Update Passman to use this identity."),
        );
      const forget = button("Forget");
      forget.addEventListener("click", async () => {
        const sharing = deps.getSharing();
        if (sharing == null) return;
        const rest = { ...sharing.contacts };
        delete rest[name];
        await deps.setSharing({ ...sharing, contacts: rest });
        renderContacts();
        for (const card of cards.values()) card.render();
      });
      li.append(forget);
      ul.append(li);
    }
    if (entries.length === 0)
      ul.append(
        el(
          "li",
          "pm-empty-note",
          "Nobody yet. Verify someone to be able to add them to a vault.",
        ),
      );
    contactsDetails.replaceChildren(summary, ul);
  }

  setupButton.addEventListener("click", async () => {
    setupButton.disabled = true;
    status.textContent = "Setting up sharing…";
    try {
      status.textContent = (await ensureIdentity()) ?? "";
      renderIdentity();
      if (deps.getSharing()) await refresh();
    } catch (e) {
      status.textContent = `⚠ Couldn't set up sharing: ${errorMessage(e)}`;
    } finally {
      setupButton.disabled = false;
    }
  });

  showCodeButton.addEventListener("click", () => {
    const session = deps.getSession();
    const fingerprint = myFingerprint();
    if (session && fingerprint) showMyCode(session.username, fingerprint);
  });

  verifyForm.addEventListener("submit", (event) => {
    event.preventDefault();
    void startVerifying(canonicalUsername(verifyName.value.trim()));
  });

  /** Looks `name` up and opens the dialog for verifying them. */
  async function startVerifying(name: string): Promise<void> {
    const session = deps.getSession();
    const fingerprint = myFingerprint();
    if (!name || session == null || fingerprint == null) return;
    if (name === session.username) {
      status.textContent = "That's you.";
      return;
    }
    status.textContent = "Looking them up…";
    let identity: Awaited<ReturnType<SharingClient["identityOf"]>>;
    try {
      identity = await client.identityOf(name);
    } catch (e) {
      status.textContent = `⚠ Couldn't look up ${name}: ${errorMessage(e)}`;
      return;
    }
    if (identity == null) {
      status.textContent = `No user named ${name} has set up sharing.`;
      return;
    }
    status.textContent = "";
    verifyName.value = "";
    verifyUser({
      me: { username: session.username, fingerprint },
      target: { username: name, fingerprint: identity.fingerprint },
      onVerified: async (contact) => {
        const sharing = deps.getSharing();
        if (sharing == null) return;
        await deps.setSharing({
          ...sharing,
          contacts: {
            ...sharing.contacts,
            [name]: { ...sharing.contacts[name], ...contact },
          },
        });
        renderContacts();
        for (const card of cards.values()) card.render();
      },
    });
  }

  // ── Vaults ────────────────────────────────────────────────────────────────

  function addCard(vault: SharedVault, open = false): VaultCard {
    const card = new VaultCard(vault);
    cards.set(vault.id, card);
    list.append(card.details);
    card.details.open = open;
    renderEmpty();
    return card;
  }

  function removeCard(id: string): void {
    cards.get(id)?.details.remove();
    cards.delete(id);
    renderEmpty();
  }

  function renderEmpty(): void {
    list.querySelector(":scope > .pm-empty-note")?.remove();
    if (cards.size === 0 && deps.getSharing())
      list.append(
        el(
          "p",
          "pm-empty-note",
          "No shared vaults yet. Create one, or ask someone to verify you and add you to theirs.",
        ),
      );
  }

  /** Shows the vaults kept on this device, before reaching the server. */
  const blocked = new Set<string>();
  async function loadCached(): Promise<void> {
    const account = deps.cacheAccount();
    if (account == null) return;
    for (const cached of await listSharedVaults(account).catch(() => [])) {
      if (cards.has(cached.vaultId)) continue;
      try {
        addCard(SharedVault.fromCache(client, cached));
      } catch (e) {
        if (cached.pending !== null) blocked.add(cached.vaultId);
        status.textContent = `⚠ Couldn't open a shared vault kept on this device: ${errorMessage(e)}`;
      }
    }
  }

  let refreshing: Promise<void> | null = null;

  /** Brings every vault up to date with the server. */
  function refresh(): Promise<void> {
    refreshing ??= (async () => {
      try {
        const infos = await client.listVaults();
        const listed = new Set(infos.map((info) => info.id));
        for (const info of infos) {
          if (blocked.has(info.id)) continue;
          const card = cards.get(info.id);
          if (card) void card.vault.sync(info);
          else {
            try {
              const vault = await SharedVault.download(client, info);
              addCard(vault);
              // e.g. to remove members who left
              void vault.sync(info);
            } catch (e) {
              status.textContent = `⚠ Couldn't open a shared vault: ${errorMessage(e)}`;
            }
          }
        }
        for (const [id, card] of cards)
          if (!listed.has(id)) card.vault.markRemoved();
        if (status.textContent?.startsWith("Offline")) status.textContent = "";
      } catch (e) {
        status.textContent =
          e instanceof OfflineError
            ? "Offline — shared vaults kept on this device can still be opened"
            : `⚠ Couldn't load shared vaults: ${errorMessage(e)}`;
      } finally {
        refreshing = null;
        renderEmpty();
      }
    })();
    return refreshing;
  }

  window.addEventListener("online", () => {
    if (deps.getSharing() && deps.getSession()) void refresh();
  });

  createForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    const name = createName.value.trim();
    if (!name) {
      status.textContent = "Enter a name for the shared vault.";
      return;
    }
    const submit = createForm.querySelector("button") as HTMLButtonElement;
    submit.disabled = true;
    try {
      status.textContent = "Creating…";
      const problem = await ensureIdentity();
      if (problem) {
        status.textContent = problem;
        return;
      }
      const vault = await SharedVault.create(client, name);
      createName.value = "";
      status.textContent = "";
      await accept(vault);
      addCard(vault, true);
      await refresh();
    } catch (e) {
      status.textContent = `⚠ Couldn't create the shared vault: ${errorMessage(e)}`;
    } finally {
      submit.disabled = false;
    }
  });

  /** Records in the user's own vault that they accepted `vault` (so it's
   *  used from now on); false if that couldn't be saved. */
  async function accept(vault: SharedVault): Promise<boolean> {
    const sharing = deps.getSharing();
    if (sharing == null || !vault.verifiedInviter()) return false;
    const previous = sharing.accepted?.[vault.id];
    const seq = previous?.seq;
    if (seq != null && seq > vault.latest.body.seq) return false;
    const saved = await deps.setSharing({
      ...sharing,
      accepted: {
        ...sharing.accepted,
        [vault.id]: { ...previous, ...vault.checkpoint() },
      },
    });
    vault.refreshPending();
    return saved;
  }

  // ── One vault ─────────────────────────────────────────────────────────────

  class VaultCard {
    readonly details = el("details", "pm-chg-pass-details pm-shared-vault");
    private readonly summaryName = el("span", "pm-shared-name");
    private readonly summaryMeta = el("span", "pm-shared-meta");
    private readonly statusLine = el("p", "pm-chg-pass-status");
    private readonly noticeDiv = el("div");
    private readonly tablesDiv = el("div", "pm-shared-tables");
    private readonly historyDetails = el("details", "pm-history-details");
    private readonly membersDiv = el("div", "pm-device-subsection");
    private readonly infra = el("div");
    private lastInfra?: object;
    private readonly settingsDiv = el("div", "pm-device-subsection");
    private readonly actionsDiv = el("div", "pm-device-actions");
    /** What the tables were last drawn from, so they're only redrawn (which
     *  would end an edit in progress) when that changes. */
    private drawn: { data: object; readOnly: boolean } | null = null;
    /** Member list changes not applied yet. */
    private draft: Member[] | null = null;

    constructor(readonly vault: SharedVault) {
      const summary = el("summary");
      summary.append(this.summaryName, this.summaryMeta);
      const body = el("div", "pm-chg-pass-body");
      this.historyDetails.append(el("summary", "", "History"));
      this.historyDetails.addEventListener("toggle", () => {
        if (this.historyDetails.open) void this.showHistory();
      });
      body.append(
        this.statusLine,
        this.noticeDiv,
        this.infra,
        this.tablesDiv,
        this.historyDetails,
        this.settingsDiv,
        this.membersDiv,
        this.actionsDiv,
      );
      this.details.append(summary, body);
      vault.onChange = () => this.render();
      this.render();
    }

    render(): void {
      const { vault } = this;
      if (vault.removed && vault.stranded == null) {
        removeCard(vault.id);
        return;
      }
      this.details.classList.toggle("pm-invitation", vault.pending);
      if (vault.pending && !vault.disconnected && !vault.needsUpdate) {
        this.renderInvitation();
        return;
      }
      const config = vault.data.infrastructure;
      const view = config && {
        config,
        write: vault.canWrite(),
        manage: vault.canManage(),
      };
      if (!valuesEqual(view, this.lastInfra) || vault.removed) {
        this.lastInfra = view;
        this.infra.replaceChildren();
        if (config && !vault.removed)
          this.infra.append(infrastructureSettings(vault, config));
      }
      this.historyDetails.hidden = false;
      this.settingsDiv.hidden = false;
      this.noticeDiv.querySelector(".pm-invitation-intro")?.remove();
      const me = vault.me;
      const members = vault.latest.body.members;
      this.summaryName.textContent = vault.data.name;
      const parts = [
        vault.removed
          ? "No longer a member"
          : vault.canWrite()
            ? "Can edit"
            : "Read only",
      ];
      if (me?.manage && !vault.removed) parts.push("Manages members");
      parts.push(
        `${members.length} ${members.length === 1 ? "member" : "members"}`,
      );
      if (vault.hasUnsavedChanges()) parts.push("unsaved changes");
      this.summaryMeta.textContent = parts.join(" · ");

      const { info } = vault;
      const usage =
        info == null
          ? ""
          : `Uses ${formatSize(vault.planStorage().usage)} of ${formatSize(info.maxDataSize)}.`;
      const readOnlyNote =
        classifyVault(vault.data) === "read-only"
          ? " " + readOnlyMessage
          : info?.writable === false
            ? " The server no longer allows changes to this vault."
            : "";
      const status =
        vault.status && !/[.…]$/.test(vault.status)
          ? `${vault.status}.`
          : vault.status;
      this.statusLine.textContent =
        [status, usage].filter(Boolean).join(" ") + readOnlyNote;

      this.renderNotices();
      const readOnly = !vault.canWrite() || vault.removed;
      if (this.drawn?.data !== vault.data || this.drawn.readOnly !== readOnly) {
        this.renderTables(readOnly);
        this.drawn = { data: vault.data, readOnly };
      }
      this.renderMembers();
      this.renderSettings();
      this.renderActions();
    }

    /** An invitation: who added the user, the members and whether they're
     *  verified, and Accept (only once the inviter is verified) or Decline.
     *  Its contents aren't shown or used until it's accepted. */
    private renderInvitation(): void {
      const { vault } = this;
      const inviter = vault.inviter();
      this.summaryName.textContent = vault.data.name;
      this.summaryMeta.textContent = `Invitation${inviter ? ` from ${inviter.username}` : ""}`;
      this.statusLine.textContent =
        vault.status ||
        (deps.getSharing()?.accepted?.[vault.id] != null
          ? "⚠ Membership continuity could not be verified. Check the signer and members before accepting again."
          : "");
      this.noticeDiv.replaceChildren();
      this.tablesDiv.replaceChildren();
      this.drawn = null;
      this.infra.replaceChildren();
      this.lastInfra = undefined;
      this.historyDetails.hidden = true;
      this.settingsDiv.hidden = true;
      this.renderMembers();

      const verified = vault.verifiedInviter();
      const intro = el(
        "p",
        "pm-device-status pm-invitation-intro",
        inviter
          ? `${inviter.username} added you to this shared vault. Its tables aren't shown or used until you accept.`
          : "You were added to this shared vault.",
      );
      const acceptButton = button("Accept", "pm-btn pm-btn-primary");
      acceptButton.name = "accept-invitation";
      acceptButton.disabled = !verified;
      acceptButton.addEventListener("click", async () => {
        if (
          deps.getSharing()?.accepted?.[vault.id] != null &&
          !window.confirm(
            "Accept this vault again despite the break in membership history?",
          )
        )
          return;
        acceptButton.disabled = true;
        if (await accept(vault)) {
          vault.persist();
          if (vault.info) void vault.sync(vault.info);
        } else
          vault.status =
            "⚠ Couldn't save that you accepted it to your vault; try again.";
        this.render();
      });
      const decline = button("Decline");
      decline.name = "decline-invitation";
      decline.addEventListener("click", async () => {
        if (!window.confirm(`Decline "${vault.data.name}"?`)) return;
        try {
          await vault.leave();
          removeCard(vault.id);
        } catch (e) {
          vault.status = `⚠ Couldn't decline: ${errorMessage(e)}`;
          this.render();
        }
      });
      this.actionsDiv.replaceChildren(acceptButton, decline);
      if (!verified && inviter) {
        const note = el(
          "p",
          "pm-conflict pm-unverified-managers",
          contacts()[inviter.username] != null
            ? `⚠ ${inviter.username} added you with an identity other than the one you verified. Verify them again before accepting: it could be someone else (even the server) posing as them.`
            : `To accept, first verify ${inviter.username}'s identity (in person or on a call), so you know it's really them.`,
        );
        const verify = button(`Verify ${inviter.username}`);
        verify.addEventListener(
          "click",
          () => void startVerifying(inviter.username),
        );
        this.actionsDiv.append(note, verify);
      }
      this.noticeDiv.append(intro);
    }

    /** The vault's settings, for those who can edit it. */
    private renderSettings(): void {
      const { vault } = this;
      this.settingsDiv.replaceChildren();
      if (!vault.canWrite() || vault.removed) return;
      const form = el("form", "pm-inline-form");
      const label = el(
        "label",
        "pm-field-hint",
        "When making room, keep at least ",
      );
      const input = el("input");
      input.type = "number";
      input.name = "min-history";
      input.min = "0";
      input.max = "100";
      input.value = String(vault.data.minHistory ?? DEFAULT_MIN_HISTORY);
      input.setAttribute("aria-label", "Minimum history entries kept");
      label.append(input, document.createTextNode(" history entries"));
      form.append(label);
      input.addEventListener("change", () => {
        const n = Math.round(Number(input.value));
        if (!Number.isFinite(n) || n < 0 || n > 100) {
          input.value = String(vault.data.minHistory ?? DEFAULT_MIN_HISTORY);
          return;
        }
        vault.data.minHistory = n;
        void vault.save();
      });
      form.addEventListener("submit", (event) => event.preventDefault());
      this.settingsDiv.append(form);
    }

    private renderNotices(): void {
      const { vault } = this;
      if (vault.conflicts.length > 0) {
        const notice = el("div", "pm-conflict");
        notice.setAttribute("role", "alert");
        const ul = el("ul");
        for (const c of vault.conflicts.splice(0).slice(0, 10))
          ul.append(el("li", "", c));
        const ok = button("OK");
        ok.addEventListener("click", () => notice.remove());
        notice.append(
          el(
            "p",
            "",
            "Someone else changed some of the same items at the same time; their version was kept for:",
          ),
          ul,
          ok,
        );
        this.noticeDiv.append(notice);
      }
      // anyone with a user's public identity can add them to a vault (even
      // the server, with an identity of its own), so say when a vault is run
      // by someone this user hasn't verified
      this.noticeDiv.querySelector(".pm-unverified-managers")?.remove();
      const unverified = vault.latest.body.members.filter(
        (m) => m.manage && !this.verification(m).ok,
      );
      if (unverified.length > 0) {
        const names = unverified.map((m) => m.username).join(", ");
        this.noticeDiv.append(
          el(
            "p",
            "pm-conflict pm-unverified-managers",
            `⚠ This vault is managed by ${names}, whose identity you haven't verified. Verify them before trusting it with new passwords: otherwise it could be someone else (even the server) posing as them.`,
          ),
        );
      }
      this.noticeDiv.querySelector(".pm-storage")?.remove();
      const plan = vault.planStorage();
      if (vault.canWrite() && plan.max != null) {
        let text: string | null = null;
        if (plan.over > 0)
          text = `⚠ This vault is ${formatSize(plan.over)} over its ${formatSize(plan.max)} limit, even keeping only the newest ${vault.data.minHistory ?? DEFAULT_MIN_HISTORY} history entries, so changes can't be saved. Remove something, or keep less history.`;
        else if (plan.droppedArchives.length > 0 || plan.trimmedEntries > 0) {
          const parts = [];
          if (plan.droppedArchives.length > 0)
            parts.push(
              `the history from before ${vault.epochDate(plan.droppedArchives[plan.droppedArchives.length - 1] + 1)}`,
            );
          if (plan.trimmedEntries > 0)
            parts.push(
              `the ${plan.trimmedEntries} oldest history ${plan.trimmedEntries === 1 ? "entry" : "entries"}`,
            );
          text = `⚠ This vault is near its ${formatSize(plan.max)} limit: saving deletes ${parts.join(" and ")} to make room.`;
        } else if (plan.usage > plan.max * 0.8)
          text = `This vault uses ${formatSize(plan.usage)} of its ${formatSize(plan.max)}; when it's full, the oldest history is deleted to make room.`;
        if (text != null)
          this.noticeDiv.append(
            el(
              "p",
              `pm-conflict pm-storage${plan.over > 0 ? "" : " pm-storage-note"}`,
              text,
            ),
          );
      }
      this.noticeDiv.querySelector(".pm-stranded")?.remove();
      if (vault.stranded) {
        const box = el("div", "pm-conflict pm-stranded");
        box.setAttribute("role", "alert");
        const copy = button("Copy them to my vault", "pm-btn pm-btn-primary");
        copy.addEventListener("click", async () => {
          if (vault.stranded == null) return;
          await deps.copyToOwnVault(vault.stranded.tables);
          vault.discardStranded();
        });
        const discard = button("Discard them");
        discard.addEventListener("click", () => {
          if (
            window.confirm(
              "Discard the changes that couldn't be saved to this shared vault?",
            )
          )
            vault.discardStranded();
        });
        box.append(
          el(
            "p",
            "",
            vault.removed
              ? "You're no longer a member of this vault, so your unsaved changes to it can't be saved. You can keep a copy of its tables (with your changes) in your own vault."
              : "You can no longer change this vault, so your unsaved changes to it can't be saved. You can keep a copy of its tables (with your changes) in your own vault.",
          ),
          copy,
          discard,
        );
        this.noticeDiv.append(box);
      }
    }

    redrawContents() {
      this.renderTables(!this.vault.canWrite());
    }
    private renderTables(readOnly: boolean): void {
      const { vault } = this;
      const data = vault.data;
      this.tablesDiv.replaceChildren();
      const callbacks: PassTableCallbacks = {
        onFetchBeforeEdit: () => Promise.resolve(),
        onAction: (entry) => vault.record(entry),
        readOnly,
      };
      const renderTable = (table: PassTableData, before: Node | null) => {
        const div = el("div");
        renderPassTable(table, div, callbacks, () => {
          const idx = data.tables.indexOf(table);
          if (idx < 0) return;
          const tableSnapshot = structuredClone(table);
          div.remove();
          data.tables.splice(idx, 1);
          void callbacks.onAction({
            kind: "table-delete",
            timestamp: new Date().toISOString(),
            tableId: table.id,
            tableIndex: idx,
            tableSnapshot,
          });
        });
        this.tablesDiv.insertBefore(div, before);
      };
      data.tables.forEach((table) => renderTable(table, null));
      if (data.tables.length === 0 && readOnly)
        this.tablesDiv.append(el("p", "pm-empty-note", "No tables yet."));
      for (const machine of data.boot?.machines ?? []) {
        const id = machine.policy.machineId;
        const row = el("div", "pm-device-actions");
        const copy = el(
          "button",
          "pm-btn pm-btn-ghost",
          "Copy enrollment " + id + " to my vault",
        );
        copy.type = "button";
        copy.onclick = async () => {
          if (
            !confirm(
              "Copy " +
                id +
                " and its private release key? Verify the policy independently before registering. The server owner does not change.",
            )
          )
            return;
          try {
            validateMachines([machine]);
            const saved = await deps.copyMachine(machine);
            alert(
              saved
                ? "Copied. Review Boot Key Release after signing in again."
                : "Not saved on the server yet.",
            );
          } catch (e) {
            alert(String(e));
          }
        };
        row.append(copy);
        if (!readOnly) {
          const remove = el(
            "button",
            "pm-btn pm-btn-ghost",
            "Remove enrollment",
          );
          remove.type = "button";
          remove.onclick = () => {
            if (
              !confirm(
                "Remove " +
                  id +
                  "? Existing copies still work. Rotate the release key to revoke access.",
              )
            )
              return;
            data.boot = {
              ...data.boot,
              machines: data.boot?.machines.filter((m) => m !== machine) ?? [],
            };
            this.renderTables(false);
            void vault.save();
          };
          row.append(remove);
        }
        this.tablesDiv.append(row);
      }
      if (readOnly) return;
      const addButton = el("button", "pm-add-btn");
      addButton.type = "button";
      addButton.innerHTML = `${plusIcon}Add Table`;
      addButton.addEventListener("click", () => {
        const table: PassTableData = {
          id: crypto.randomUUID(),
          rowIds: [],
          name: "New Table",
          columns: [],
        };
        data.tables.push(table);
        renderTable(table, addButton);
        void callbacks.onAction({
          kind: "table-add",
          timestamp: new Date().toISOString(),
          tableId: table.id,
          tableName: table.name,
        });
      });
      this.tablesDiv.append(addButton);
    }

    private async showHistory(): Promise<void> {
      const listDiv = el("div", "pm-history-list");
      this.historyDetails.replaceChildren(
        el("summary", "", "History"),
        listDiv,
      );
      listDiv.append(el("p", "pm-empty-note", "Loading…"));
      let entries: HistoryEntry[];
      try {
        entries = await this.vault.fullHistory();
      } catch (e) {
        listDiv.replaceChildren(
          el(
            "p",
            "pm-empty-note",
            `Couldn't load the history: ${errorMessage(e)}`,
          ),
        );
        return;
      }
      this.drawHistory(listDiv, entries);
    }

    /** `entries`: the archived history then the current epoch's. Only the
     *  current epoch's can be deleted. */
    private drawHistory(listDiv: HTMLElement, entries: HistoryEntry[]): void {
      const { vault } = this;
      const current = new Set(vault.data.history.map(historyKey));
      const editable = vault.canWrite() && !vault.removed;
      const archived = entries.some((e) => !current.has(historyKey(e)));
      renderHistoryList(listDiv, {
        entries,
        onDelete: editable
          ? async (picked) => {
              const saved = vault.deleteHistory(picked);
              this.drawHistory(listDiv, withoutEntries(entries, picked));
              await saved;
            }
          : undefined,
        canDelete: (entry) => current.has(historyKey(entry)),
        hint: [
          "Shows changes made while you've been a member.",
          editable && archived
            ? "Changes from before the members last changed can't be deleted."
            : "",
        ]
          .filter(Boolean)
          .join(" "),
      });
    }

    /** How this user knows a member's identity. */
    private verification(member: Member): { text: string; ok: boolean } {
      if (client.needsIdentityUpdate(member.fingerprint))
        return { text: "Update Passman to use this identity.", ok: false };
      const session = deps.getSession();
      if (member.username === session?.username)
        return { text: "you", ok: true };
      const contact = contacts()[member.username];
      if (contact == null) return { text: "not verified by you", ok: false };
      if (contact.fingerprint !== member.fingerprint)
        return { text: "⚠ not the identity you verified", ok: false };
      return { text: "✓ verified by you", ok: true };
    }

    private renderMembers(): void {
      const { vault } = this;
      const canManage = vault.canManage() && !vault.removed && !vault.pending;
      const current = vault.latest.body.members;
      if (vault.needsUpdate) this.draft = null;
      const members = this.draft ?? current;
      const leaving = new Set(vault.leaving);
      const session = deps.getSession();
      this.membersDiv.replaceChildren(el("p", "pm-device-status", "Members"));
      const ul = el("ul", "pm-member-list");
      for (const member of members) {
        const li = el("li");
        li.dataset.username = member.username;
        const { text, ok } = this.verification(member);
        const nameSpan = el("span", "pm-member-name", member.username);
        const badge = el(
          "span",
          ok ? "pm-shared-meta" : "pm-shared-meta pm-unverified",
          text,
        );
        li.append(nameSpan, badge);
        if (leaving.has(member.username))
          li.append(el("span", "pm-shared-meta", "leaving"));
        if (!current.some((m) => m.username === member.username))
          li.append(el("span", "pm-shared-meta pm-member-new", "to be added"));
        if (canManage) {
          const write = checkbox("can edit", member.write);
          const manage = checkbox("manages members", member.manage);
          const update = () =>
            this.updateDraft(member.username, {
              write: write.querySelector("input")!.checked,
              manage: manage.querySelector("input")!.checked,
            });
          write.querySelector("input")!.addEventListener("change", update);
          manage.querySelector("input")!.addEventListener("change", update);
          li.append(write, manage);
          if (member.username !== session?.username) {
            const remove = button("Remove");
            remove.addEventListener("click", () =>
              this.setDraft(members.filter((m) => m !== member)),
            );
            li.append(remove);
          }
        } else
          li.append(
            el(
              "span",
              "pm-shared-meta",
              [
                member.write ? "can edit" : "read only",
                member.manage ? "manages members" : "",
              ]
                .filter(Boolean)
                .join(", "),
            ),
          );
        ul.append(li);
      }
      this.membersDiv.append(ul);
      if (!canManage) return;

      // adding: only people this user has verified
      const candidates = Object.entries(contacts()).filter(
        ([name]) => !members.some((m) => m.username === name),
      );
      const addForm = el("form", "pm-inline-form pm-add-member");
      if (candidates.length === 0)
        addForm.append(
          el(
            "p",
            "pm-field-hint",
            Object.keys(contacts()).length === 0
              ? "To add someone, verify them first (under Shared Vaults above)."
              : "Everyone you've verified is a member. To add someone else, verify them first (under Shared Vaults above).",
          ),
        );
      else {
        const select = el("select");
        select.name = "add-member";
        select.setAttribute("aria-label", "Person to add");
        for (const [name] of candidates) select.add(new Option(name, name));
        const write = checkbox("can edit", true);
        const manage = checkbox("manages members", false);
        const add = el("button", "pm-btn pm-btn-ghost", "Add");
        add.type = "submit";
        addForm.append(select, write, manage, add);
        addForm.addEventListener("submit", async (event) => {
          event.preventDefault();
          const name = select.value;
          const contact = contacts()[name];
          if (contact == null) return;
          try {
            await client.bundleByFingerprint(contact.fingerprint);
          } catch (e) {
            this.statusLine.textContent = `${name}: ${errorMessage(e)}`;
            renderContacts();
            return;
          }
          if (
            !addForm.isConnected ||
            !vault.canManage() ||
            select.value !== name ||
            contacts()[name]?.fingerprint !== contact.fingerprint
          )
            return;
          this.setDraft([
            ...members,
            {
              username: select.value,
              fingerprint: contact.fingerprint,
              write: write.querySelector("input")!.checked,
              manage: manage.querySelector("input")!.checked,
            },
          ]);
        });
      }
      this.membersDiv.append(addForm);

      if (this.draft != null) {
        const apply = button("Apply member changes", "pm-btn pm-btn-primary");
        apply.name = "apply-members";
        const cancel = button("Cancel");
        cancel.addEventListener("click", () => this.setDraft(null));
        apply.addEventListener("click", () => this.applyDraft());
        const row = el("div", "pm-device-actions");
        row.append(apply, cancel);
        this.membersDiv.append(
          el(
            "p",
            "pm-field-hint",
            "Applying gives the vault a new key that only these members get, so anyone removed can't read anything saved afterwards (and anyone added can't read what was saved before).",
          ),
          row,
        );
      }
    }

    private setDraft(members: Member[] | null): void {
      const current = this.vault.latest.body.members;
      this.draft =
        members != null && JSON.stringify(members) !== JSON.stringify(current)
          ? members
          : null;
      this.renderMembers();
    }

    private updateDraft(
      username: string,
      perms: Pick<Member, "write" | "manage">,
    ): void {
      const members = this.draft ?? this.vault.latest.body.members;
      this.setDraft(
        members.map((m) => (m.username === username ? { ...m, ...perms } : m)),
      );
    }

    private async applyDraft(): Promise<void> {
      const draft = this.draft;
      if (draft == null) return;
      if (!draft.some((m) => m.manage)) {
        this.vault.status = "⚠ Someone must still manage members.";
        this.render();
        return;
      }
      const infra = this.vault.data.infrastructure;
      if (infra && draft.some((m) => m.manage && !m.write)) {
        this.vault.status =
          "Infrastructure managers also need edit permission.";
        this.render();
        return;
      }
      const plan = this.vault.planMemberChange();
      const lost = [];
      if (infra?.changes.length) lost.push("configuration history");
      if (plan.droppedRecords > 0)
        lost.push(
          `its oldest member list change (it keeps the last ${this.vault.info?.maxRecords})`,
        );
      if (plan.droppedEpochs.length > 0)
        lost.push(
          `the history from before ${this.vault.epochDate(plan.droppedEpochs[plan.droppedEpochs.length - 1] + 1)}`,
        );
      if (
        lost.length > 0 &&
        !window.confirm(
          `Changing the members of "${this.vault.data.name}" deletes ${lost.join(" and ")}. Continue?`,
        )
      )
        return;
      this.draft = null;
      await this.vault.changeMembers(draft);
    }

    private renderActions(): void {
      const { vault } = this;
      this.actionsDiv.replaceChildren();
      if (vault.removed || vault.needsUpdate) return;
      if (vault.disconnected) {
        this.draft = null;
        const review = button("Review missing history");
        review.addEventListener("click", async () => {
          if (!vault.info) return;
          review.disabled = true;
          try {
            const candidate = await SharedVault.download(
              client,
              vault.info,
              true,
            );
            const signer = candidate.inviter();
            if (
              !signer ||
              candidate.latest.body.seq <= vault.latest.body.seq ||
              candidate.synced.body.version < vault.synced.body.version
            )
              throw new Error("Invalid replacement history");
            if (!candidate.verifiedInviter())
              throw new Error(
                `Verify ${signer.username}'s identity before accepting again.`,
              );
            const names = candidate.latest.body.members
              .map((m) => m.username)
              .join(", ");
            if (
              !window.confirm(
                `History is missing. The server may have been tampered with. Accept "${candidate.data.name}" again based on a record signed by ${signer.username}? Members: ${names}. Your offline edits will be merged and shared with these members.`,
              )
            )
              return;
            if (!(await accept(candidate)))
              throw new Error("Could not save acceptance");
            vault.reconnect(candidate);
            void vault.sync(vault.info);
          } catch (e) {
            vault.status = `⚠ Saving blocked. ${errorMessage(e)}`;
            this.render();
          } finally {
            review.disabled = false;
          }
        });
        this.actionsDiv.append(review);
        return;
      }
      const leave = button("Leave");
      leave.addEventListener("click", async () => {
        if (
          !window.confirm(
            `Leave "${vault.data.name}"? You'll need to be added again to open it.`,
          )
        )
          return;
        try {
          await vault.leave();
          removeCard(vault.id);
        } catch (e) {
          vault.status = `⚠ Couldn't leave: ${errorMessage(e)}`;
          this.render();
        }
      });
      this.actionsDiv.append(leave);
      if (vault.canManage() && !vault.data.infrastructure) {
        const del = button(
          "Delete shared vault",
          "pm-btn pm-btn-ghost pm-danger-text",
        );
        del.addEventListener("click", async () => {
          if (
            !window.confirm(
              `Delete "${vault.data.name}" and all its tables for everyone in it? This can't be undone.`,
            )
          )
            return;
          try {
            await vault.deleteVault();
            removeCard(vault.id);
          } catch (e) {
            vault.status = `⚠ Couldn't delete: ${errorMessage(e)}`;
            this.render();
          }
        });
        this.actionsDiv.append(del);
      }
    }
  }

  function active() {
    return Array.from(cards.values()).filter(
      ({ vault }) => !vault.removed && !vault.pending && vault.isAccepted(),
    );
  }
  return {
    checkpointAccepted() {
      const accepted = deps.getSharing()?.accepted;
      if (!accepted) return;
      for (const { vault } of active())
        accepted[vault.id] = { ...accepted[vault.id], ...vault.checkpoint() };
    },
    snapshots: () =>
      active().map(({ vault }) => ({
        name: vault.data.name,
        vault: vault.data,
      })),
    destinations: () =>
      active()
        .filter(({ vault }) => vault.canWrite())
        .map(({ vault }) => ({ id: vault.id, name: vault.data.name })),
    async share(id, selection) {
      const card = active().find((c) => c.vault.id === id);
      if (!card || !card.vault.canWrite())
        throw new Error("Shared vault unavailable or read-only.");
      const { vault } = card;
      const machines = [
        ...(vault.data.boot?.machines ?? []),
        ...structuredClone(selection.boot?.machines ?? []),
      ];
      validateMachines(machines);
      const added = prepareForVault(
        selection.tables,
        vault.data.tables.map((t) => t.name),
      );
      if (machines.length) vault.data.boot = { ...vault.data.boot, machines };
      vault.data.tables.push(...added);
      for (const t of added)
        vault.data.history.push({
          kind: "table-add",
          timestamp: new Date().toISOString(),
          tableId: t.id,
          tableName: t.name,
        });
      vault.data.history = vault.data.history.slice(-100);
      card.redrawContents();
      await vault.save();
    },
    show(): void {
      window.clearInterval(poll);
      void checkEnrollment();
      poll = window.setInterval(() => void checkEnrollment(), 60000);
      renderIdentity();
      if (deps.getSharing() == null) {
        renderEmpty();
        return;
      }
      void (async () => {
        await loadCached();
        renderEmpty();
        try {
          const problem = await ensureIdentity();
          if (problem) status.textContent = problem;
        } catch (e) {
          if (!(e instanceof OfflineError))
            status.textContent = `⚠ ${errorMessage(e)}`;
        }
        await refresh();
      })();
    },

    clear(): void {
      window.clearInterval(poll);
      enrollment.hidden = true;
      secret.value = "";
      client.reset();
      blocked.clear();
      cards.clear();
      ownFingerprint = null;
      list.replaceChildren();
      contactsDetails.replaceChildren();
      status.textContent = "";
      intro.textContent = "";
      fingerprintLine.textContent = "";
      createName.value = "";
      verifyName.value = "";
      closeVerificationDialogs();
    },

    hasUnsavedChanges(): boolean {
      for (const { vault } of cards.values())
        if (
          (deps.cacheAccount() == null || vault.cacheUnavailable) &&
          vault.hasUnsavedChanges()
        )
          return true;
      return false;
    },
  };
}
