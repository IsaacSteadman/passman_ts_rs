import { test, expect } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { describeError } from "../frontend/failure";

const file = (name: string) =>
  readFileSync(join(__dirname, "fixtures/v1", name));
async function init() {
  const wasm = await import("passman_crypto");
  wasm.initSync({
    module: readFileSync(
      join(__dirname, "../passman_crypto/pkg/passman_crypto_bg.wasm"),
    ),
  });
  const glue: typeof import("../frontend/passman_crypto_glue") = require("../frontend/passman_crypto_glue");
  await glue.initWasm();
  return wasm;
}

test("frozen account, backups, recovery and standalone vault", async () => {
  await init();
  const {
    deriveUserKeys,
    decodeVault,
  }: typeof import("../frontend/loginArea") = require("../frontend/loginArea");
  const {
    readImportFile,
  }: typeof import("../frontend/vaultTransfer") = require("../frontend/vaultTransfer");
  const { username, password, hash, vault } = JSON.parse(
    file("account.json").toString(),
  ) as { username: string; password: string; hash: string; vault: unknown };
  const keys = await deriveUserKeys(username, password, 1);
  expect(
    createHash("sha512")
      .update("passman auth key hash v2\0")
      .update(Buffer.from(keys.authKeyB64, "base64url"))
      .digest("base64url"),
  ).toBe(hash);
  expect(decodeVault(keys.encryptionKey, file("personal.pmbl"))).toEqual(vault);
  for (const name of ["password", "account", "offline", "recovery"]) {
    const source = await readImportFile(
      new File([file(name + ".passman")], name + ".passman"),
    );
    if (source.kind !== "backup") throw new Error("expected a backup");
    const snapshot = source.unlock(password, username);
    expect(snapshot.vault).toEqual(vault);
    expect(snapshot.origin).toBe(
      name === "offline" ? "standalone" : "online-backup",
    );
    if (name === "recovery") expect(snapshot.shared?.[0].name).toBe("Infra");
  }
});

test("frozen sharing, future signatures and read-only cache", async () => {
  const wasm = await init();
  const sc: typeof import("../frontend/sharingCrypto") = require("../frontend/sharingCrypto");
  const {
    SharingClient,
    SharedVault,
  }: typeof import("../frontend/sharedVaultModel") = require("../frontend/sharedVaultModel");
  const a = file("alice.bundle"),
    b = file("bob.bundle");
  const first = sc.verifyRecord(null, file("record0"), a);
  const record = sc.verifyRecord(first, file("record1"), a);
  const keys = sc.epochKeysFor(
    file("bob.secret").toString("base64url"),
    record.body,
    "bob",
  );
  for (const v of [1, 2]) {
    const wire = file("version" + v);
    expect(sc.verifyVersion(record, wire, b).v).toBe(v);
    const { content } = sc.decryptVersion(wire, keys);
    expect(content.tables[0].name).toBe("Golden");
    expect(Boolean(content.infrastructure)).toBe(v === 2);
  }
  expect(sc.verifyLeave(record, file("leave"), b).member).toBe("bob");
  const futureBundle = b.slice().map((x, i) => (i === 0 ? 2 : x));
  expect(sc.fingerprintOf(futureBundle)).not.toBe(sc.fingerprintOf(b));
  expect(() => sc.checkBundle(futureBundle)).toThrow(
    expect.objectContaining({ kind: "update" }),
  );
  const futureMember = {
    ...record.body.members[1],
    fingerprint: sc.fingerprintOf(futureBundle),
  };
  expect(() =>
    sc.newRecord(
      file("alice.secret").toString("base64url"),
      record,
      record.body.vaultId,
      "alice",
      [record.body.members[0], futureMember],
      new Map([
        ["alice", a],
        ["bob", futureBundle],
      ]),
    ),
  ).toThrow(expect.objectContaining({ kind: "update" }));
  const next = wasm.record_sign(
    file("alice.secret"),
    JSON.stringify({
      ...record.body,
      v: 2,
      seq: 2,
      prev: sc.recordHash(record.wire),
    }),
  );
  const wire = file("version2");
  const [, , tables, history] = sc.decodeFrames(wire, 4);
  const future = wasm.version_sign(
    file("bob.secret"),
    JSON.stringify({ ...sc.unverifiedVersionBody(wire), v: 3, version: 4 }),
    tables,
    history,
  );
  for (const [data, verify] of [
    [next, (x: Uint8Array) => sc.verifyRecord(record, x, a)],
    [future, (x: Uint8Array) => sc.verifyVersion(record, x, b)],
  ] as const) {
    expect(() => verify(data)).toThrow(
      expect.objectContaining({ kind: "update" }),
    );
    const broken = data.slice();
    broken[new DataView(broken.buffer).getUint32(0, true) + 8] ^= 1;
    expect(() => verify(broken)).toThrow(
      expect.objectContaining({ kind: "invalid" }),
    );
  }
  expect(() => sc.verifyAnchorRecord(next, a)).toThrow(
    expect.objectContaining({ kind: "update" }),
  );
  expect(() => sc.recordSignerFingerprint(null, next)).toThrow(
    expect.objectContaining({ kind: "update" }),
  );
  const id = record.body.vaultId;
  const client = new SharingClient({
    session: () => ({
      username: "alice",
      serverNs: null,
      serverPass: "",
      suite: 1,
      authKeyB64: "",
    }),
    sharing: () => ({
      contacts: {},
      identitySecret: file("alice.secret").toString("base64url"),
      accepted: { [id]: { seq: 1, hash: sc.recordHash(record.wire) } },
    }),
    cacheAccount: () => null,
  });
  client.request = async () =>
    Response.json({ bundle: Buffer.from(futureBundle).toString("base64url") });
  await expect(client.identityOf("bob")).rejects.toMatchObject({
    kind: "update",
  });
  expect(client.needsIdentityUpdate(futureMember.fingerprint)).toBe(true);
  client.bundleByFingerprint = async (fp) =>
    fp === sc.fingerprintOf(a) ? a : b;
  client.ok = async (method, path) => {
    expect(method).toBe("GET");
    return path.endsWith("/records")
      ? Response.json({
          from: 2,
          records: [Buffer.from(next).toString("base64url")],
        })
      : new Response(future.slice());
  };
  const open = () =>
    SharedVault.fromCache(client, {
      format: 1,
      readVersion: 1,
      writeVersion: 1,
      id,
      account: "test",
      vaultId: id,
      records: [first.wire, record.wire],
      synced: wire,
      pending: null,
    });
  const other = open();
  for (const seq of [1, 2]) {
    const vault = open(),
      before = structuredClone(vault.data);
    expect(vault.canManage()).toBe(true);
    await vault.sync({
      seq,
      id,
      firstSeq: 0,
      etag: "future",
      archives: [],
      leaving: [],
      usage: 0,
      maxDataSize: 100000,
      maxMembers: 10,
      maxRecords: 10,
      writable: true,
    });
    expect(vault.status).toContain("Update Passman to use this shared vault");
    expect(vault.disconnected).toBe(false);
    expect(vault.canManage()).toBe(false);
    expect(vault.canWrite()).toBe(false);
    expect(() => vault.save()).toThrow(/Update Passman/);
    await expect(vault.leave()).rejects.toThrow(/Update Passman/);
    vault.markRemoved();
    expect(vault.removed).toBe(false);
    expect(vault.data).toEqual(before);
    expect(other.canWrite()).toBe(true);
  }
  const error = await describeError(
    Response.json({ type: "server-update-required" }, { status: 400 }),
  );
  expect(error.kind).toBe("server");
  expect(error.message).toBe(
    "The server needs an update before this change can be saved.",
  );
});
