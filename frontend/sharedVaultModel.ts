import { checkRecord } from "./deviceFormat";
import {
  Failure,
  ServerError,
  describeError as serverError,
  messages,
} from "./failure";
import {
  currentFormat,
  classifyVault,
  checkVault,
  forWrite,
} from "./vaultFormat";
// Shared vaults without the UI: downloading and checking member list records
// and versions, saving with conflict checks, starting a new epoch (with a new
// key) when a manager changes the member list, and keeping vaults on the
// device so they work offline. See sharingCrypto.ts for the cryptography.

import type { Session } from "./contentArea";
import {
  type CachedSharedVault,
  deleteSharedVault,
  putSharedVault,
  sharedVaultCacheId,
} from "./deviceStore";
import { credentialHeaders, describeError } from "./loginArea";
import { mergeVaults, valuesEqual, withoutEntries } from "./merge";
import type { HistoryEntry, SharingContact, SharingData } from "./PassTable";
import {
  encryptBlob,
  decryptBlob,
  fromBase64Url,
  toBase64Url,
} from "./passman_crypto_glue";
import * as sc from "./sharingCrypto";
import { serverFetch, serverUrl } from "./serverOrigin";

export interface SharingEnv {
  session(): Session | null;
  sharing(): SharingData | null;
  /** The account's id on this device when it's remembered (its shared
   *  vaults are then kept here too), else null. */
  cacheAccount(): string | null;
}

/** The server couldn't be reached. */
export class OfflineError extends Failure {
  constructor() {
    super("offline");
  }
}

export { ServerError };

/** Something downloaded failed its checks, so it isn't used: the server (or
 *  whoever controls it) changed or forged it. */
export class TamperError extends Failure {
  constructor(detail: string) {
    super("invalid", messages.invalid + " " + detail);
  }
}
class RecordGap extends TamperError {}

/** A shared vault as listed by the server. */
export interface ServerVaultInfo {
  id: string;
  /** The latest record's seq, and the oldest one the server keeps. */
  seq: number;
  firstSeq: number;
  etag: string;
  /** Past epochs' history, with the size of its ciphertext. */
  archives: { epoch: number; size: number }[];
  /** Members leaving, with their (or a manager's) signed statement. */
  leaving: { username: string; statement: string }[];
  /** What counts toward `maxDataSize`: the current version's encrypted
   *  tables and history, and the archives'. */
  usage: number;
  maxDataSize: number;
  maxMembers: number;
  /** How many member list records the server keeps; older ones go, with
   *  their epochs' history. */
  maxRecords: number;
  writable: boolean;
}

/** What saving some contents does to fit the vault's size limit. */
export interface StoragePlan {
  /** The size it would use, and the limit. */
  usage: number;
  max: number | null;
  /** Past epochs whose history the server drops to make room (oldest
   *  first). */
  droppedArchives: number[];
  /** How many of the oldest history entries are removed. */
  trimmedEntries: number;
  /** By how much it's too large even so (0 if it fits). */
  over: number;
}

/** "N KB" for people to read. */
export function formatSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / 1024 / 1024).toFixed(1)} MB`;
}

/** Requests to the sharing routes as the unlocked user, and the identity
 *  bundles they need, checked against their fingerprints. */
export class SharingClient {
  private generation = 0;
  private bundles = new Map<string, Uint8Array>();
  private newerIdentities = new Set<string>();

  needsIdentityUpdate(fingerprint: string): boolean {
    return this.newerIdentities.has(fingerprint);
  }

  private rememberBundle(fingerprint: string, bytes: Uint8Array): void {
    try {
      sc.checkBundle(bytes);
    } catch (e) {
      if (e instanceof Failure && e.kind === "update")
        this.newerIdentities.add(fingerprint);
      throw e;
    }
    this.bundles.set(fingerprint, bytes);
  }

  constructor(readonly env: SharingEnv) {}

  /** Forgets everything when the session ends; requests still in flight
   *  then fail. */
  reset(): void {
    this.generation++;
    this.bundles.clear();
    this.newerIdentities.clear();
  }

  username(): string {
    const session = this.env.session();
    if (session == null) throw new OfflineError();
    return session.username;
  }

  identitySecret(): string {
    const sharing = this.env.sharing();
    if (sharing == null) throw new Error("sharing isn't set up");
    return sharing.identitySecret;
  }

  async request(
    method: string,
    path: string,
    init: {
      query?: Record<string, string>;
      json?: unknown;
      body?: Uint8Array<ArrayBuffer>;
      headers?: Record<string, string>;
    } = {},
  ): Promise<Response> {
    const session = this.env.session();
    if (session == null) throw new OfflineError();
    const started = this.generation;
    const url = serverUrl(path);
    url.searchParams.set("username", session.username);
    if (session.serverNs != null)
      url.searchParams.set("server_ns", session.serverNs);
    for (const [k, v] of Object.entries(init.query ?? {}))
      url.searchParams.set(k, v);
    const headers: Record<string, string> = {
      ...credentialHeaders(
        session.authKeyB64,
        session.serverPass,
        session.suite,
      ),
      ...init.headers,
    };
    let body: BodyInit | undefined;
    if (init.json !== undefined) {
      headers["Content-Type"] = "application/json";
      body = JSON.stringify(init.json);
    } else if (init.body !== undefined) {
      headers["Content-Type"] = "application/octet-stream";
      body = init.body;
    }
    let response: Response;
    try {
      response = await serverFetch(url, {
        method,
        headers,
        body,
        cache: "no-store",
      });
    } catch {
      throw new OfflineError();
    }
    if (started !== this.generation) throw new OfflineError();
    if (response.status === 409) {
      const error = await describeError(response.clone(), session.suite);
      if (error.type === "kdf-mismatch") throw error;
    }
    return response;
  }

  /** Like `request`, but throws a `ServerError` unless it succeeded. */
  async ok(...args: Parameters<SharingClient["request"]>): Promise<Response> {
    const response = await this.request(...args);
    if (!response.ok) throw await serverError(response);
    return response;
  }

  /** The identity with this fingerprint (any ever published). */
  async bundleByFingerprint(fingerprint: string): Promise<Uint8Array> {
    const cached = this.bundles.get(fingerprint);
    if (cached) return cached;
    const response = await this.ok("GET", "/identity", {
      query: { fingerprint: sc.fingerprintHex(fingerprint) },
    });
    const { bundle } = (await response.json()) as { bundle: string };
    const bytes = fromBase64Url(bundle);
    if (sc.fingerprintOf(bytes) !== fingerprint)
      throw new TamperError("the server sent the wrong identity");
    this.rememberBundle(fingerprint, bytes);
    return bytes;
  }

  async signerBundle(fingerprint: string): Promise<Uint8Array> {
    try {
      return await this.bundleByFingerprint(fingerprint);
    } catch (e) {
      if (
        e instanceof Failure &&
        e.kind === "update" &&
        !(e instanceof ServerError)
      )
        throw new sc.SharedUpdate();
      throw e;
    }
  }

  /** A user's current identity, or null if they haven't set up sharing. */
  async identityOf(
    username: string,
  ): Promise<{ bundle: Uint8Array; fingerprint: string } | null> {
    const response = await this.request("GET", "/identity", {
      query: { user: username },
    });
    if (response.status === 404) return null;
    if (!response.ok) throw await serverError(response);
    const { bundle } = (await response.json()) as { bundle: string };
    const bytes = fromBase64Url(bundle);
    const fingerprint = sc.fingerprintOf(bytes);
    this.rememberBundle(fingerprint, bytes);
    return { bundle: bytes, fingerprint };
  }

  async publishIdentity(identitySecret: string): Promise<void> {
    await this.ok("PUT", "/identity", {
      json: { bundle: toBase64Url(sc.identityBundle(identitySecret)) },
    });
  }

  async listVaults(): Promise<ServerVaultInfo[]> {
    const response = await this.ok("GET", "/shared-vaults");
    return ((await response.json()) as { vaults: ServerVaultInfo[] }).vaults;
  }
}

interface Synced {
  wire: Uint8Array;
  body: sc.VersionBody;
  content: sc.SharedContent;
  tablesJson: string;
}

const HISTORY_LIMIT = 100;

export class SharedVault {
  /** The member list records, from the first, all checked. */
  records: sc.VerifiedRecord[];
  /** The version last downloaded or saved, and this session's contents. */
  synced: Synced;
  data: sc.SharedContent;
  info: ServerVaultInfo | null = null;
  /** For the UI: what's happening, and conflicts resolved in favour of
   *  someone else's changes since it was last shown. */
  status = "";
  conflicts: string[] = [];
  /** Unsaved changes that can no longer be saved, since this user can't
   *  change the vault anymore (or was removed from it). */
  stranded: sc.SharedContent | null = null;
  /** No longer a member (removed, left, or the vault was deleted). */
  removed = false;
  /** An invitation the user hasn't accepted: the vault is shown as one, and
   *  isn't saved to, changed or kept on the device. */
  pending = false;
  needsUpdate = false;
  // The local chain remains authoritative until explicit re-acceptance.
  disconnected = false;
  /** Members leaving whose signed statement checked out. */
  leaving: string[] = [];
  onChange: () => void = () => {};
  private cached = false;
  cacheUnavailable = false;
  private queue: Promise<void> = Promise.resolve();

  private constructor(
    readonly client: SharingClient,
    readonly id: string,
    records: sc.VerifiedRecord[],
    synced: Synced,
    data: sc.SharedContent,
  ) {
    this.records = records;
    this.synced = synced;
    this.data = data;
  }

  get latest(): sc.VerifiedRecord {
    return this.records[this.records.length - 1];
  }

  get me(): sc.Member | undefined {
    const username = this.client.username();
    return this.latest.body.members.find((m) => m.username === username);
  }

  canWrite(): boolean {
    return (
      classifyVault(this.data) === "writable" &&
      !this.pending &&
      !this.needsUpdate &&
      !this.disconnected &&
      (this.me?.write ?? false) &&
      this.info?.writable !== false
    );
  }

  canManage(): boolean {
    return (
      classifyVault(this.data) === "writable" &&
      !this.pending &&
      !this.needsUpdate &&
      !this.disconnected &&
      (this.me?.manage ?? false) &&
      this.info?.writable !== false
    );
  }

  /** The managers other than this user whose identity isn't the one the
   *  user verified: anyone with a user's public identity can add them to a
   *  vault, so the UI says when it's run by someone unverified. */
  unverifiedManagers(contacts: Record<string, SharingContact>): string[] {
    const username = this.client.username();
    return this.latest.body.members
      .filter(
        (m) =>
          m.manage &&
          m.username !== username &&
          contacts[m.username]?.fingerprint !== m.fingerprint,
      )
      .map((m) => m.username);
  }

  hasUnsavedChanges(): boolean {
    return !valuesEqual(this.data, this.synced.content);
  }

  /** The keys of an epoch this user was a member in. */
  private keysFor(epoch: number): sc.EpochKeys {
    const record = this.records.find((r) => r.body.seq === epoch);
    if (record == null) throw new Error(`no record of epoch ${epoch}`);
    return sc.epochKeysFor(
      this.client.identitySecret(),
      record.body,
      this.client.username(),
    );
  }

  // ── Creating and loading ──────────────────────────────────────────────────

  /** Creates a vault with this user as its only member. */
  static async create(
    client: SharingClient,
    name: string,
    enrollment?: string,
  ): Promise<SharedVault> {
    const secret = client.identitySecret();
    const username = client.username();
    const own = sc.identityBundle(secret);
    const me: sc.Member = {
      username,
      fingerprint: sc.fingerprintOf(own),
      write: true,
      manage: true,
    };
    if (
      enrollment !== undefined &&
      !/^[0-9a-f]{32}\.[0-9a-f]{64}$/.test(enrollment)
    )
      throw new Error("Invalid enrollment secret");
    const id = enrollment?.split(".")[0] ?? sc.newVaultId();
    const { wire: recordWire, keys } = sc.newRecord(
      secret,
      null,
      id,
      username,
      [me],
      new Map([[username, own]]),
    );
    const content: sc.SharedContent = {
      ...currentFormat,
      name,
      tables: [],
      history: [],
    };
    if (enrollment) {
      const { signer } = await (
        await client.ok("GET", "/infrastructure/enrollment")
      ).json();
      if (!signer) throw new Error("Enrollment expired or already used.");
      content.infrastructure = {
        keyring: { signer, pending: sc.newIdentitySecret(), secrets: [] },
        service: {
          recipient: "",
          intervalHours: 6,
          cloud: "commercial",
          tenant: "",
          drive: "",
          folder: "",
          writerId: "",
          writerSecret: "",
        },
        recovery: { readerId: "", readerSecret: "" },
        changes: [],
      };
    }
    const versionWire = sc.sealVersion(
      secret,
      { vaultId: id, epoch: 0, version: 1, author: username, rekey: false },
      keys,
      content,
    );
    await client.ok("POST", "/shared-vaults", {
      headers: enrollment
        ? { "X-Passman-Enrollment": enrollment.split(".")[1] }
        : undefined,
      body: sc.encodeFrames([recordWire, versionWire]),
    });
    const vault = new SharedVault(
      client,
      id,
      [sc.verifyRecord(null, recordWire, own)],
      {
        wire: versionWire,
        body: sc.unverifiedVersionBody(versionWire),
        content,
        tablesJson: sc.tablesPlaintext(content),
      },
      structuredClone(content),
    );
    vault.persist();
    return vault;
  }

  /** Downloads a vault and checks its whole member list from the start. */
  static async download(
    client: SharingClient,
    info: ServerVaultInfo,
    reviewOnly = false,
  ): Promise<SharedVault> {
    const records = await SharedVault.fetchRecords(client, info.id, []);
    const keys = sc.epochKeysFor(
      client.identitySecret(),
      records[records.length - 1].body,
      client.username(),
    );
    const synced = await SharedVault.fetchVersion(
      client,
      info.id,
      records,
      keys,
      null,
    );
    const vault = new SharedVault(
      client,
      info.id,
      records,
      synced,
      structuredClone(synced.content),
    );
    vault.info = info;
    vault.refreshPending();
    if (!reviewOnly) vault.persist();
    return vault;
  }

  /** A vault kept on this device (checked when it was stored). */
  static fromCache(
    client: SharingClient,
    cached: CachedSharedVault,
  ): SharedVault {
    checkRecord(cached);
    checkVault(cached, true);
    const records = cached.records.map((wire) => {
      const body = sc.unverifiedRecordBody(wire);
      if (body.v !== 1) throw new sc.SharedUpdate();
      return { wire, body };
    });
    const keysFor = (epoch: number) => {
      const record = records.find((r) => r.body.seq === epoch);
      if (record == null) throw new Error(`no record of epoch ${epoch}`);
      return sc.epochKeysFor(
        client.identitySecret(),
        record.body,
        client.username(),
      );
    };
    const wire =
      cached.sealedEpoch == null
        ? cached.synced
        : decryptBlob(keysFor(cached.sealedEpoch).tables, cached.synced);
    const syncedEpoch = sc.unverifiedVersionBody(wire).epoch;
    const synced = {
      wire,
      ...sc.decryptVersion(wire, keysFor(syncedEpoch)),
    };
    if (cached.pending) checkVault(synced.content, true);
    const data = cached.pending
      ? sc.decryptPending(keysFor(cached.pending.epoch), cached.pending.blob)
      : structuredClone(synced.content);
    const vault = new SharedVault(
      client,
      cached.vaultId,
      records,
      synced,
      data,
    );
    vault.cached = true;
    vault.needsUpdate = cached.needsUpdate ?? false;
    if (vault.needsUpdate) vault.status = new sc.SharedUpdate().message;
    vault.disconnected = cached.disconnected ?? false;
    if (vault.disconnected)
      vault.status =
        "⚠ Missing member lists. Saving and rotation are blocked until you verify and accept again.";
    vault.refreshPending();
    return vault;
  }

  // ── Downloading ───────────────────────────────────────────────────────────

  /** Downloads the records after `known` and checks each follows the one
   *  before, signed by a manager of it. The server keeps only a vault's
   *  latest records. Only a separate download may start at an anchor. */
  private static async fetchRecords(
    client: SharingClient,
    id: string,
    known: sc.VerifiedRecord[],
  ): Promise<sc.VerifiedRecord[]> {
    const last = known[known.length - 1];
    const wanted = last ? last.body.seq + 1 : 0;
    const response = await client.ok("GET", `/shared-vaults/${id}/records`, {
      query: { from: String(wanted) },
    });
    const { from, records } = (await response.json()) as {
      from: number;
      records: string[];
    };
    if (last && from > wanted)
      throw new RecordGap(
        "missing member lists (possibly pruned). Saving and rotation are blocked until you verify and accept again",
      );
    if (!Number.isSafeInteger(from) || from < wanted)
      throw new RecordGap("the server sent member lists out of order");
    const all = [...known];
    for (const [index, encoded] of records.entries()) {
      const wire = fromBase64Url(encoded);
      const { seq, vaultId } = sc.unverifiedRecordBody(wire);
      if (vaultId !== id)
        throw new TamperError("the member list belongs to another vault");
      if (seq !== from + index)
        throw new RecordGap("member list sequence does not match the response");
      const prev = all[all.length - 1] ?? null;
      const fingerprint = sc.recordSignerFingerprint(prev, wire);
      if (fingerprint == null)
        throw new RecordGap(
          "a change to the member list wasn't made by a member",
        );
      const bundle = await client.signerBundle(fingerprint);
      try {
        all.push(
          prev == null && seq > 0
            ? sc.verifyAnchorRecord(wire, bundle)
            : sc.verifyRecord(prev, wire, bundle),
        );
      } catch (e) {
        if (e instanceof sc.SharedUpdate) throw e;
        throw new RecordGap(`a change to the member list is invalid: ${e}`);
      }
    }
    if (all.length === 0 || all[0].body.vaultId !== id)
      throw new TamperError("the member list belongs to another vault");
    return all;
  }

  /** Downloads the current version and checks it was saved by someone
   *  allowed to. `previous` is the version this device has, if any. */
  private static async fetchVersion(
    client: SharingClient,
    id: string,
    records: sc.VerifiedRecord[],
    keys: sc.EpochKeys,
    previous: Synced | null,
  ): Promise<Synced> {
    const response = await client.ok("GET", `/shared-vaults/${id}/version`);
    const wire = new Uint8Array(await response.arrayBuffer());
    const claimed = sc.unverifiedVersionBody(wire);
    const record = records[records.length - 1];
    if (previous && claimed.version < previous.body.version)
      throw new TamperError("the server sent an older version of the vault");
    if (claimed.epoch !== record.body.seq)
      throw new TamperError("the vault doesn't match its member list");
    const author = record.body.members.find(
      (m) => m.username === claimed.author,
    );
    if (author == null)
      throw new TamperError(
        "the vault was saved by someone who isn't a member",
      );
    const bundle = await client.signerBundle(author.fingerprint);
    let body: sc.VersionBody;
    try {
      body = sc.verifyVersion(record, wire, bundle);
    } catch (e) {
      if (e instanceof sc.SharedUpdate) throw e;
      throw new TamperError(`the vault is invalid: ${e}`);
    }
    const opened = { wire, ...sc.decryptVersion(wire, keys) };
    // a manager who can't write may only re-encrypt the tables when changing
    // the member list; this device can check that if it has the version before
    if (
      body.rekey &&
      !author.write &&
      previous?.body.version === body.version - 1 &&
      !valuesEqual(
        JSON.parse(opened.tablesJson),
        JSON.parse(previous.tablesJson),
      )
    )
      throw new TamperError(
        `${author.username} changed the tables while only allowed to re-encrypt them`,
      );
    return opened;
  }

  /** Merges `latest` (the server's version) into this session's changes. */
  private adopt(latest: Synced): void {
    if (!this.hasUnsavedChanges()) {
      this.synced = latest;
      this.data = structuredClone(latest.content);
      return;
    }
    checkVault(latest.content, true);
    const { merged, conflicts } = mergeVaults(
      this.synced.content,
      this.data,
      latest.content,
    );
    this.synced = latest;
    this.data = merged;
    this.conflicts.push(...conflicts);
  }

  private async pullRecords(minimum = this.latest.body.seq): Promise<void> {
    const before = this.latest.body.seq;
    let records: sc.VerifiedRecord[];
    try {
      records = await SharedVault.fetchRecords(
        this.client,
        this.id,
        this.records,
      );
    } catch (e) {
      if (e instanceof Failure) throw e;
      throw new RecordGap(`invalid member lists: ${e}`);
    }
    if (records[records.length - 1].body.seq < minimum)
      throw new RecordGap("missing member lists");
    this.records = records;
    if (this.latest.body.seq !== before && this.me == null) this.removed = true;
    this.refreshPending();
  }

  private async pullVersion(): Promise<void> {
    const next = await SharedVault.fetchVersion(
      this.client,
      this.id,
      this.records,
      this.keysFor(this.latest.body.seq),
      this.synced,
    );
    if (this.needsUpdate && next.body.version <= this.synced.body.version)
      throw new sc.SharedUpdate();
    this.adopt(next);
  }

  private enqueue(task: () => Promise<void>, refresh = false): Promise<void> {
    this.queue = this.queue
      .then(() => (this.needsUpdate && !refresh ? undefined : task()))
      .catch((e) => this.fail(e));
    return this.queue;
  }

  private fail(e: unknown): void {
    if (this.needsUpdate || e instanceof sc.SharedUpdate) {
      this.needsUpdate = true;
      this.status = new sc.SharedUpdate().message;
      this.persist();
      this.onChange();
      return;
    }
    if (e instanceof RecordGap) {
      if (!this.pending || this.cached) {
        this.disconnected = true;
        this.persist();
      }
      this.pending = true;
    }
    if (e instanceof OfflineError)
      this.status = this.hasUnsavedChanges()
        ? !this.cacheUnavailable && this.client.env.cacheAccount()
          ? "Offline — changes are kept on this device and saved when you're back online"
          : "Offline — changes aren't saved yet; keep this page open until you're back online"
        : "Offline";
    else if (e instanceof ServerError && e.status === 404) this.lose();
    else if (e instanceof TamperError)
      this.status = `⚠ Not updated: ${e.message}. This could mean the server was tampered with.`;
    else this.status = `⚠ ${e instanceof Error ? e.message : String(e)}`;
    this.onChange();
  }

  /** The server no longer lists the vault for this user. */
  markRemoved(): void {
    if (this.needsUpdate || this.removed || this.disconnected) return;
    this.lose();
    this.onChange();
  }

  /** No longer a member: keeps unsaved changes so they can be copied. */
  private lose(): void {
    this.removed = true;
    if (this.hasUnsavedChanges()) this.stranded = this.data;
    else void this.forget();
  }

  /** Brings this device's copy up to date with the server (whose list entry
   *  is `info`), then saves this session's changes, and removes members who
   *  left if this user manages the vault. */
  sync(info: ServerVaultInfo): Promise<void> {
    return this.enqueue(async () => {
      this.info = info;
      if (
        this.needsUpdate &&
        info.seq <= this.latest.body.seq &&
        info.etag === sc.versionEtag(this.synced.body)
      )
        return;
      if (this.disconnected) return this.onChange();
      if (info.seq < this.latest.body.seq)
        throw new RecordGap("the server sent an older member list");
      if (info.seq > this.latest.body.seq) await this.pullRecords(info.seq);
      if (this.removed) return this.lose();
      this.refreshPending();
      if (this.needsUpdate || info.etag !== sc.versionEtag(this.synced.body))
        await this.pullVersion();
      this.needsUpdate = false;
      this.status = "";
      this.leaving = await this.checkLeaving(info);
      this.persist();
      if (this.pending) return this.onChange();
      if (this.hasUnsavedChanges()) await this.saveNow();
      if (this.canManage() && this.leaving.length > 0)
        await this.rotateNow(
          this.latest.body.members.filter(
            (m) => !this.leaving.includes(m.username),
          ),
        );
      this.onChange();
    }, true);
  }

  /** The members the server says are leaving whose statement (by them or a
   *  manager, in the current epoch) checks out. The server alone can't make
   *  managers' browsers remove anyone. */
  private async checkLeaving(info: ServerVaultInfo): Promise<string[]> {
    const valid: string[] = [];
    for (const { username, statement } of info.leaving) {
      try {
        const wire = fromBase64Url(statement);
        const claimed = sc.unverifiedLeaveBody(wire);
        const author = this.latest.body.members.find(
          (m) => m.username === claimed.author,
        );
        if (author == null) throw new Error("not by a member");
        const body = sc.verifyLeave(
          this.latest,
          wire,
          await this.client.bundleByFingerprint(author.fingerprint),
        );
        if (body.member !== username) throw new Error("about someone else");
        valid.push(username);
      } catch (e) {
        if (e instanceof OfflineError) throw e;
        this.status = `⚠ Ignored the server's word that ${username} is leaving: ${e instanceof Error ? e.message : e}`;
      }
    }
    return valid;
  }

  // ── Saving ────────────────────────────────────────────────────────────────

  /** Records a change made in the tables and saves it. */
  record(entry: HistoryEntry): Promise<void> {
    if (this.needsUpdate) throw new sc.SharedUpdate();
    checkVault(this.data, true);
    this.data.history.push(entry);
    if (this.data.history.length > HISTORY_LIMIT)
      this.data.history.splice(0, this.data.history.length - HISTORY_LIMIT);
    return this.save();
  }

  /** Removes entries from the current epoch's history and saves (past
   *  epochs' archived history can't be changed). */
  deleteHistory(entries: HistoryEntry[]): Promise<void> {
    if (this.needsUpdate) throw new sc.SharedUpdate();
    checkVault(this.data, true);
    this.data.history = withoutEntries(this.data.history, entries);
    return this.save();
  }

  save(): Promise<void> {
    if (this.needsUpdate) throw new sc.SharedUpdate();
    checkVault(this.data, true);
    this.persist();
    return this.enqueue(async () => {
      await this.saveNow();
      this.onChange();
    });
  }

  /** What saving `content` does to fit the vault's size limit: the server
   *  drops the oldest archived history first, then the oldest entries of the
   *  current history go, down to the vault's minimum. */
  planStorage(content: sc.SharedContent = this.data): StoragePlan {
    const max = this.info?.maxDataSize ?? null;
    const archives = [...(this.info?.archives ?? [])].sort(
      (a, b) => a.epoch - b.epoch,
    );
    let archived = archives.reduce((n, a) => n + a.size, 0);
    let usage = sc.contentLen(content) + archived;
    const plan: StoragePlan = {
      usage,
      max,
      droppedArchives: [],
      trimmedEntries: 0,
      over: 0,
    };
    if (max == null) return plan;
    for (const archive of archives) {
      if (usage <= max) break;
      plan.droppedArchives.push(archive.epoch);
      archived -= archive.size;
      usage -= archive.size;
    }
    const keep = Math.max(0, content.minHistory ?? sc.DEFAULT_MIN_HISTORY);
    let history = content.history;
    while (usage > max && history.length > keep) {
      history = history.slice(1);
      plan.trimmedEntries++;
      usage = sc.contentLen({ ...content, history }) + archived;
    }
    plan.usage = usage;
    plan.over = Math.max(0, usage - max);
    return plan;
  }

  /** When the epoch `epoch` started, for people to read ("now" for the one
   *  a member change is about to start). */
  epochDate(epoch: number): string {
    if (epoch > this.latest.body.seq) return "now";
    const record = this.records.find((r) => r.body.seq === epoch);
    return record
      ? new Date(record.body.time).toLocaleString()
      : "the oldest member list kept";
  }

  private async saveNow(): Promise<void> {
    // a save refused because someone else saved first (or the member list
    // changed) is retried after merging their changes
    for (let attempt = 0; attempt < 4; attempt++) {
      if (this.pending || !this.isAccepted() || !this.hasUnsavedChanges())
        return;
      if (!this.canWrite()) {
        this.stranded = this.data;
        return;
      }
      const plan = this.planStorage();
      if (plan.over > 0) {
        this.status = `⚠ Not saved: the vault would be ${formatSize(plan.over)} over its ${formatSize(plan.max ?? 0)} limit, even keeping only the newest ${this.data.minHistory ?? sc.DEFAULT_MIN_HISTORY} history entries. Remove something (or keep less history) to save`;
        return;
      }
      if (plan.trimmedEntries > 0)
        this.data.history.splice(0, plan.trimmedEntries);
      const username = this.client.username();
      const content = structuredClone(forWrite(this.data));
      const wire = sc.sealVersion(
        this.client.identitySecret(),
        {
          vaultId: this.id,
          epoch: this.latest.body.seq,
          version: this.synced.body.version + 1,
          author: username,
          rekey: false,
        },
        this.keysFor(this.latest.body.seq),
        content,
      );
      this.status = "Saving…";
      this.onChange();
      const response = await this.client.request(
        "PUT",
        `/shared-vaults/${this.id}/version`,
        {
          body: wire as Uint8Array<ArrayBuffer>,
          headers: { "If-Match": sc.versionEtag(this.synced.body) },
        },
      );
      if (response.ok) {
        this.data.format = content.format;
        this.synced = {
          wire,
          body: sc.unverifiedVersionBody(wire),
          content,
          tablesJson: sc.tablesPlaintext(content),
        };
        if (this.info)
          this.info = {
            ...this.info,
            etag: sc.versionEtag(this.synced.body),
            archives: this.info.archives.filter(
              (a) => !plan.droppedArchives.includes(a.epoch),
            ),
            usage: plan.usage,
          };
        const notes = [];
        if (plan.droppedArchives.length > 0)
          notes.push(
            `deleted the history from before ${this.epochDate(plan.droppedArchives[plan.droppedArchives.length - 1] + 1)}`,
          );
        if (plan.trimmedEntries > 0)
          notes.push(
            `removed the ${plan.trimmedEntries} oldest history ${plan.trimmedEntries === 1 ? "entry" : "entries"}`,
          );
        this.status =
          notes.length > 0
            ? `Saved — ${notes.join(" and ")} to stay within the vault's size limit`
            : "Saved";
        this.persist();
        return;
      }
      const error = await serverError(response);
      if (error.status === 412) {
        await this.pullVersion();
        continue;
      }
      if (error.type === "E_EPOCH_CHANGED") {
        await this.pullRecords();
        if (this.removed) return this.lose();
        await this.pullVersion();
        continue;
      }
      throw error;
    }
    throw new Error("the vault keeps changing; try again");
  }

  /** Gives up unsaved changes that can't be saved (see `stranded`). */
  discardStranded(): void {
    this.stranded = null;
    this.data = structuredClone(this.synced.content);
    if (this.removed) void this.forget();
    else this.persist();
    this.onChange();
  }

  // ── Member list ───────────────────────────────────────────────────────────

  /** Replaces the member list (managers only), starting a new epoch: the
   *  vault is re-encrypted with a new key that only `members` get. */
  changeMembers(members: sc.Member[]): Promise<void> {
    return this.enqueue(async () => {
      await this.rotateNow(members);
      if (this.hasUnsavedChanges()) await this.saveNow();
      this.onChange();
    });
  }

  private async rotateNow(members: sc.Member[]): Promise<void> {
    for (let attempt = 0; attempt < 3; attempt++) {
      if (this.pending || !this.isAccepted() || !this.canManage()) return;
      const secret = this.client.identitySecret();
      const username = this.client.username();
      const bundles = new Map<string, Uint8Array>();
      for (const member of members) {
        try {
          bundles.set(
            member.username,
            await this.client.bundleByFingerprint(member.fingerprint),
          );
        } catch (e) {
          if (this.client.needsIdentityUpdate(member.fingerprint))
            throw new Failure(
              "update",
              `Update Passman to use ${member.username}'s identity.`,
            );
          throw e;
        }
      }
      const { wire: recordWire, keys } = sc.newRecord(
        secret,
        this.latest,
        this.id,
        username,
        members,
        bundles,
      );
      // the tables exactly as they are, re-encrypted; the new epoch starts
      // its own history
      const content: sc.SharedContent = {
        ...this.synced.content,
        infrastructure: this.synced.content.infrastructure
          ? { ...this.synced.content.infrastructure, changes: [] }
          : undefined,
        tables: this.synced.content.tables,
        boot: this.synced.content.boot,
        minHistory: this.synced.content.minHistory,
        history: [],
      };
      const versionWire = sc.sealVersion(
        secret,
        {
          vaultId: this.id,
          epoch: this.latest.body.seq + 1,
          version: this.synced.body.version + 1,
          author: username,
          rekey: true,
        },
        keys,
        content,
      );
      this.status = "Updating members…";
      this.onChange();
      const response = await this.client.request(
        "POST",
        `/shared-vaults/${this.id}/records`,
        {
          body: sc.encodeFrames([recordWire, versionWire]),
          headers: { "If-Match": sc.versionEtag(this.synced.body) },
        },
      );
      if (response.status === 412) {
        // someone saved first: start from their version
        await this.pullRecords();
        await this.pullVersion();
        continue;
      }
      if (!response.ok) throw await serverError(response);
      // Retain the local proof back to our checkpoint even if the server
      // prunes it. Server retention is independent of the device cache.
      this.records = [
        ...this.records,
        sc.verifyRecord(this.latest, recordWire, sc.identityBundle(secret)),
      ];
      this.adopt({
        wire: versionWire,
        body: sc.unverifiedVersionBody(versionWire),
        content,
        tablesJson: sc.tablesPlaintext(content),
      });
      if (this.info)
        this.info = {
          ...this.info,
          seq: this.latest.body.seq,
          firstSeq: Math.max(
            this.info.firstSeq,
            this.latest.body.seq + 1 - this.info.maxRecords,
          ),
          etag: sc.versionEtag(this.synced.body),
          leaving: [],
        };
      this.leaving = [];
      this.status = "Members updated";
      this.persist();
      return;
    }
    throw new Error("the vault keeps changing; try again");
  }

  /** What changing the member list drops: the oldest records beyond the
   *  vault's limit (with their epochs' history), and archived history that
   *  no longer fits once this epoch's history is archived too. */
  planMemberChange(): { droppedRecords: number; droppedEpochs: number[] } {
    const info = this.info;
    if (info == null) return { droppedRecords: 0, droppedEpochs: [] };
    const seqs = this.records
      .map((r) => r.body.seq)
      .filter((seq) => seq >= info.firstSeq);
    const droppedRecords = Math.max(0, seqs.length + 1 - info.maxRecords);
    const dropped = new Set(seqs.slice(0, droppedRecords));
    const archives = [
      ...info.archives.filter((a) => !dropped.has(a.epoch)),
      {
        epoch: this.latest.body.seq,
        size: sc.ciphertextLen(JSON.stringify(this.synced.content.history)),
      },
    ].sort((a, b) => a.epoch - b.epoch);
    let usage =
      sc.contentLen({ ...this.synced.content, history: [] }) +
      archives.reduce((n, a) => n + a.size, 0);
    for (const archive of archives) {
      if (usage <= info.maxDataSize) break;
      dropped.add(archive.epoch);
      usage -= archive.size;
    }
    return {
      droppedRecords,
      // the epochs whose (archived) history is lost
      droppedEpochs: [...dropped]
        .filter(
          (e) =>
            info.archives.some((a) => a.epoch === e) ||
            e === this.latest.body.seq,
        )
        .sort((a, b) => a - b),
    };
  }

  /** The record that made this user a member this time (the first of an
   *  unbroken run of records listing them), and whether that's certain: the
   *  run may go back past the oldest record kept. */
  private joined(): {
    record: sc.VerifiedRecord;
    index: number;
  } | null {
    const username = this.client.username();
    const fingerprint = this.me?.fingerprint;
    let index = -1;
    for (let i = this.records.length - 1; i >= 0; i--) {
      if (
        !this.records[i].body.members.some(
          (m) => m.username === username && m.fingerprint === fingerprint,
        )
      )
        break;
      index = i;
    }
    if (index < 0) return null;
    const record = this.records[index];
    return { record, index };
  }

  /** Who added this user, with the identity they signed it with. */
  inviter(): { username: string; fingerprint: string } | null {
    const joined = this.joined();
    if (joined == null) return null;
    const prev = this.records[joined.index - 1] ?? null;
    const fingerprint = sc.recordSignerFingerprint(prev, joined.record.wire);
    return fingerprint == null
      ? null
      : { username: joined.record.body.author, fingerprint };
  }

  /** Whether the user accepted this vault since they were (last) added
   *  (as recorded in their own vault). */
  isAccepted(): boolean {
    const at = this.client.env.sharing()?.accepted?.[this.id];
    const joined = this.joined();
    if (this.disconnected || at == null || joined == null) return false;
    const seq = at.seq;
    if (seq < joined.record.body.seq || seq > this.latest.body.seq)
      return false;
    const record = this.records.find((r) => r.body.seq === seq);
    return record != null && sc.recordHash(record.wire) === at.hash;
  }

  checkpoint() {
    return { seq: this.latest.body.seq, hash: sc.recordHash(this.latest.wire) };
  }

  verifiedInviter(): boolean {
    const signer = this.inviter();
    if (!signer) return false;
    const expected =
      signer.username === this.client.username()
        ? sc.fingerprintOf(sc.identityBundle(this.client.identitySecret()))
        : this.client.env.sharing()?.contacts[signer.username]?.fingerprint;
    return expected === signer.fingerprint;
  }

  /** Only called after the user reviewed the separate download and saved
   *  its checkpoint. Merge offline edits against the original baseline. */
  reconnect(candidate: SharedVault): void {
    if (
      !this.disconnected ||
      candidate.id !== this.id ||
      !candidate.isAccepted() ||
      !candidate.verifiedInviter() ||
      candidate.latest.body.seq <= this.latest.body.seq
    )
      throw new TamperError("cannot verify replacement member lists");
    this.adopt(candidate.synced);
    this.records = candidate.records;
    this.disconnected = false;
    this.refreshPending();
    this.status = "";
    this.persist();
    this.onChange();
  }

  /** Updates `pending` from the user's accepted vaults. */
  refreshPending(): void {
    this.pending = !this.isAccepted();
  }

  /** Signs and sends a statement that `member` (this user, or one this
   *  manager is removing) is leaving: they can no longer open it, and a
   *  manager's browser removes them with a new key. */
  async sendLeave(member: string): Promise<void> {
    if (this.needsUpdate) throw new sc.SharedUpdate();
    const statement = sc.signLeave(
      this.client.identitySecret(),
      this.latest,
      member,
      this.client.username(),
    );
    await this.client.ok("POST", `/shared-vaults/${this.id}/leave`, {
      body: statement,
    });
  }

  /** Leaves the vault (or declines the invitation). */
  async leave(): Promise<void> {
    await this.sendLeave(this.client.username());
    this.removed = true;
    await this.forget();
  }

  async deleteVault(): Promise<void> {
    if (this.needsUpdate) throw new sc.SharedUpdate();
    await this.client.ok("DELETE", `/shared-vaults/${this.id}`);
    this.removed = true;
    await this.forget();
  }

  // ── History ───────────────────────────────────────────────────────────────

  /** History of the past epochs this user was a member in (oldest first),
   *  then the current one's. */
  async fullHistory(): Promise<HistoryEntry[]> {
    const username = this.client.username();
    const past: HistoryEntry[] = [];
    for (const record of this.records.slice(0, -1)) {
      const epoch = record.body.seq;
      const member = record.body.members.find((m) => m.username === username);
      if (member == null) continue;
      const response = await this.client.request(
        "GET",
        `/shared-vaults/${this.id}/archive/${epoch}`,
      );
      // dropped by the server to make room
      if (response.status === 404) continue;
      if (!response.ok) throw await serverError(response);
      const wire = new Uint8Array(await response.arrayBuffer());
      const claimed = sc.unverifiedArchiveBody(wire);
      const author = record.body.members.find(
        (m) => m.username === claimed.author,
      );
      if (author == null)
        throw new TamperError("history saved by a non-member");
      past.push(
        ...sc.openArchive(
          record,
          wire,
          await this.client.bundleByFingerprint(author.fingerprint),
          this.keysFor(epoch),
        ),
      );
    }
    return [...past, ...this.data.history];
  }

  // ── This device ───────────────────────────────────────────────────────────

  /** Keeps the vault on the device if the account is remembered. */
  persist(): void {
    const account = this.client.env.cacheAccount();
    if (account == null || this.removed || (this.pending && !this.disconnected))
      return;
    const epoch = this.latest.body.seq;
    void putSharedVault({
      id: sharedVaultCacheId(account, this.id),
      account,
      vaultId: this.id,
      needsUpdate: this.needsUpdate,
      disconnected: this.disconnected,
      records: this.records.map((r) => r.wire),
      sealedEpoch:
        this.synced.body.v === 2 ? this.synced.body.epoch : undefined,
      synced:
        this.synced.body.v === 2
          ? encryptBlob(
              this.keysFor(this.synced.body.epoch).tables,
              this.synced.wire,
            )
          : this.synced.wire,
      pending: this.hasUnsavedChanges()
        ? { epoch, blob: sc.encryptPending(this.keysFor(epoch), this.data) }
        : null,
    }).catch((e) => {
      this.cacheUnavailable = true;
      this.status = `⚠ Couldn't keep this vault on the device: ${e}`;
      this.onChange();
    });
  }

  async forget(): Promise<void> {
    const account = this.client.env.cacheAccount();
    if (account != null)
      await deleteSharedVault(sharedVaultCacheId(account, this.id));
  }
}
