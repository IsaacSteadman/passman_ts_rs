import { test, expect, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { classifyVault, checkVault } from "../frontend/vaultFormat";
import { mergeVaults } from "../frontend/merge";
import { appSite, saveLogin, loginsIn, webSite } from "../frontend/logins";
import type { VaultRoot } from "../frontend/PassTable";

const password = "correct horse battery staple";
const next = "different mountain ocean sunset 593!";
const v1 = {
  format: 1,
  readVersion: 1,
  writeVersion: 1,
  revision: 1,
  tables: [],
  history: [],
};
const future = {
  ...v1,
  format: 2,
  extra: "root",
  tables: [
    {
      id: "t",
      name: "Future",
      extra: "table",
      rowIds: ["r"],
      rowData: { r: { extra: 42 } },
      columns: [
        {
          id: "site",
          type: "link",
          label: "Site",
          extra: "column",
          data: [{ url: "https://example.com", extra: "link" }],
        },
        { id: "user", type: "textarea", label: "Username", data: ["alice"] },
        {
          id: "pw",
          type: "password",
          label: "Password",
          data: [{ type: "password", value: "secret", extra: "cell" }],
        },
      ],
    },
  ],
  boot: { machines: [], extra: "boot" },
  history: [
    {
      kind: "future",
      tableId: "t",
      timestamp: "2026-01-01T00:00:00Z",
      extra: "event",
    },
  ],
};
const fixture = (): VaultRoot => JSON.parse(JSON.stringify(future));

test("merge extensions independently at each object level in either direction", () => {
  const base = fixture();
  base.sharing = {
    identitySecret: "same",
    contacts: { alice: { method: "qr", verifiedAt: "now", fingerprint: "id" } },
  };
  const annotated = structuredClone(base);
  const levels = (v: VaultRoot) => [
    v,
    v.tables[0],
    v.tables[0].columns[2],
    v.tables[0].columns[2].data[0],
    v.history[0],
    v.boot!,
    v.sharing!,
    v.sharing!.contacts.alice,
  ];
  levels(annotated).forEach((item) =>
    Object.assign(item, { addition: { deep: 1 } }),
  );
  const edited = structuredClone(base);
  edited.tables[0].name = "Renamed";
  edited.sharing!.contacts.alice.verifiedAt = "later";
  for (const [a, b] of [
    [edited, annotated],
    [annotated, edited],
  ]) {
    const { merged, conflicts } = mergeVaults(base, a, b);
    expect(conflicts).toEqual([]);
    expect(merged.tables[0].name).toBe("Renamed");
    for (const item of levels(merged))
      expect(item).toMatchObject({ addition: { deep: 1 } });
  }
  levels(edited).forEach((item) => Object.assign(item, { addition: 2 }));
  const { merged, conflicts } = mergeVaults(base, annotated, edited);
  expect(conflicts).toHaveLength(levels(base).length);
  for (const item of levels(merged))
    expect(item).toMatchObject({ addition: 2 });
});

test("extension and Android login edits preserve existing cell metadata and skip opaque tables", () => {
  const vault = fixture();
  const login = {
    site: webSite(new URL("https://example.com")),
    username: "alice",
    password: "changed",
  };
  for (const client of ["extension", "android"]) {
    checkVault(vault, true);
    expect(saveLogin(vault, { ...login, password: client }, "t").updated).toBe(
      true,
    );
    expect(vault.tables[0].columns[2].data[0]).toEqual({
      type: "password",
      value: client,
      extra: "cell",
    });
  }
  Object.assign(vault.tables[0].columns[2].data[0], { type: "future" });
  expect(loginsIn(vault.tables, { kind: "own" })).toEqual([]);
  expect(() => saveLogin(vault, login, "t")).toThrow(/Read-only/);
});

test("invalid version bounds never grant access", () => {
  for (const data of [
    {},
    { ...v1, readVersion: 0 },
    { ...v1, writeVersion: 2 },
    { ...future, readVersion: 2 },
    { ...future, format: 2.5 },
  ])
    expect(classifyVault(data)).toBe("invalid");
  expect(classifyVault(future)).toBe("writable");
});

async function open(page: Page, data: unknown, remember = false) {
  const pkg = join(__dirname, "..", "passman_crypto", "pkg");
  const wasm: typeof import("passman_crypto") = await import(
    join(pkg, "passman_crypto.js")
  );
  wasm.initSync({ module: readFileSync(join(pkg, "passman_crypto_bg.wasm")) });
  const username = "compat" + Date.now() + Math.floor(Math.random() * 10000);
  const keys = (pass: string) => wasm.account_keys(username, pass, 1);
  const initial = keys(password);
  const headers = (key: Uint8Array) => ({
    "Passman-Kdf": "1",
    "Passman-New-Kdf": "1",
    "Passman-Auth-Key": Buffer.from(key.slice(0, 64)).toString("base64url"),
    "Passman-Server-Pass": "test",
  });
  const url = "/pass-table?username=" + username;
  const seal = (value: unknown, key = initial) => {
    return Buffer.from(
      wasm.xchacha20_encrypt(
        key.slice(64, 96),
        Buffer.from(JSON.stringify(value)),
      ),
    );
  };
  const res = await page.request.post(url, {
    headers: headers(initial),
    data: seal(data),
  });
  expect(res.ok()).toBeTruthy();
  const login = async (pass = password) => {
    await page.goto("/?server_pass=test");
    await page.waitForLoadState("networkidle");
    await page.fill("#login-username", username);
    await page.fill("#login-password", pass);
    if (remember) await page.check("#login input[name=remember]");
    await page.click("#login input[name=submit]");
  };
  await login();
  return {
    username,
    seal,
    reset: async () => {
      const key = keys(next);
      const auth = headers(key);
      const current = await page.request.get(url, { headers: auth });
      const cleared = await page.request.put(url, {
        headers: { ...auth, "If-Match": current.headers().etag },
        data: seal(v1, key),
      });
      expect(cleared.ok()).toBeTruthy();
      await login(next);
    },
    read: async (pass?: string) => {
      const key = pass ? keys(pass) : initial;
      const blob = await (
        await page.request.get(url, { headers: headers(key) })
      ).body();
      return JSON.parse(
        new TextDecoder().decode(
          wasm.xchacha20_decrypt(key.slice(64, 96), blob),
        ),
      );
    },
  };
}

async function save(page: Page, selector: string) {
  const done = page.waitForResponse(
    (r) =>
      r.url().includes("/pass-table?") &&
      r.request().method() === "PUT" &&
      r.ok(),
  );
  await page.click(selector);
  await done;
}

test("future metadata survives a save, sharing setup, password change and full backup restore", async ({
  page,
}) => {
  const account = await open(page, future);
  await page.click("details[name=history] summary");
  await expect(page.locator(".pm-history-desc")).toContainText(
    /a change from a newer version/i,
  );
  await save(page, "button[name=save]");
  expect(await account.read()).toMatchObject({
    ...future,
    format: 1,
    revision: 2,
  });
  await save(page, "button[name=setup-sharing]");
  const shared = await account.read();
  expect(shared).toMatchObject({
    ...future,
    format: 1,
    revision: 3,
    sharing: { contacts: {} },
  });
  await page.click("details[name=change-password] summary");
  await page.fill("#chg-current-pass", password);
  await page.fill("#chg-new-pass", next);
  await page.fill("#chg-confirm-pass", next);
  await page.click("input[name=submit-chg-pass]");
  await expect(page.locator("span[name=chg-pass-status]")).toHaveText(
    "Password changed successfully.",
  );
  const changed = await account.read(next);
  expect(changed).toEqual({ ...shared, revision: 4 });
  await page.click("details[name=import-export] summary");
  await page.fill("[name=backup-pass]", password);
  await page.fill("[name=backup-pass-confirm]", password);
  const download = page.waitForEvent("download");
  await page.click("[name=download-backup]");
  const file = await (await download).path();
  await account.reset();
  await page.click("details[name=import-export] summary");
  await page.setInputFiles("[name=import-file]", file);
  await page.fill("[name=import-pass]", password);
  await page.click("[name=unlock-import]");
  await page.check("[name=restore]");
  page.once("dialog", (d) => d.accept());
  await save(page, "[name=confirm-import]");
  expect(await account.read(next)).toEqual({ ...changed, revision: 5 });
});

test("read-only and unreadable vaults cannot be saved", async ({ page }) => {
  const ro = { ...future, writeVersion: 2 };
  expect(() => checkVault(ro, true)).toThrow(/Update Passman/);
  const account = await open(page, ro);
  await expect(page.locator("[name=data]")).toContainText("Read-only vault");
  await expect(page.locator(".pm-card-name")).toHaveText("Future");
  await expect(page.locator("[name=data] .pm-add-btn")).toHaveCount(0);
  await expect(page.locator("button[name=save]")).toBeDisabled();
  await expect(page.locator("[name=submit-chg-pass]")).toBeDisabled();
  await page.click("button[name=setup-sharing]");
  expect(await account.read()).toEqual(ro);
  await open(page, { ...ro, readVersion: 2 });
  await expect(page.locator("#error-panel")).toContainText("Update Passman");
  await expect(page.locator("#content")).toBeHidden();
  await expect(page.locator(".pm-card-name")).toHaveCount(0);
});

test("unknown column and password kinds stay intact when another table changes", async ({
  page,
}) => {
  const a = structuredClone(future.tables[0]),
    b = structuredClone(a);
  a.columns[0].type = "new-column";
  b.id = "other";
  Object.assign(b.columns[2].data[0], { type: "new-secret" });
  const account = await open(page, { ...future, tables: [a, b] });
  await expect(page.getByText(/Read-only table/)).toHaveCount(2);
  await expect(page.locator(".pm-card .pm-add-btn")).toHaveCount(0);
  await save(page, "button:has-text('Add Table')");
  expect((await account.read()).tables.slice(0, 2)).toEqual([a, b]);
});

test("newer unsynced changes stay encrypted on device and block unlock", async ({
  page,
}) => {
  const account = await open(page, v1, true);
  await expect(page.locator("#content")).toBeVisible();
  await page.click("button[name=logout]");
  const pending = Array.from(account.seal({ ...future, writeVersion: 2 }));
  const cached = (replace?: number[]) =>
    page.evaluate(
      (bytes) =>
        new Promise<number[]>((resolve, reject) => {
          const open = indexedDB.open("passman");
          open.onsuccess = () => {
            const tx = open.result.transaction("vaults", "readwrite");
            const store = tx.objectStore("vaults");
            const get = store.getAll();
            get.onsuccess = () => {
              const record = get.result[0];
              if (bytes)
                store.put({ ...record, pendingBlob: new Uint8Array(bytes) });
              tx.oncomplete = () =>
                resolve(Array.from(record.pendingBlob ?? []));
            };
            tx.onabort = () => reject(tx.error);
          };
        }),
      replace,
    );
  await cached(pending);
  await page.click(`.pm-account:has-text('${account.username}')`);
  await page.fill("#unlock-password", password);
  await page.click("#remembered input[name=unlock]");
  await expect(page.getByText(/Update Passman/)).toBeVisible();
  expect(await cached()).toEqual(pending);
  await expect(page.locator("#content")).toBeHidden();
});

test("shared content and device drafts obey the same gates as personal saves", async () => {
  const wasm = await import("passman_crypto");
  wasm.initSync({
    module: readFileSync(
      join(__dirname, "../passman_crypto/pkg/passman_crypto_bg.wasm"),
    ),
  });
  // Load the ESM wasm package first, before Playwright loads the TS wrappers.
  const glue: typeof import("../frontend/passman_crypto_glue") = require("../frontend/passman_crypto_glue");
  const shared: typeof import("../frontend/sharingCrypto") = require("../frontend/sharingCrypto");
  const {
    sealVault,
    decodeVault,
  }: typeof import("../frontend/loginArea") = require("../frontend/loginArea");
  await glue.initWasm();
  const keys = {
    tables: crypto.getRandomValues(new Uint8Array(32)),
    history: crypto.getRandomValues(new Uint8Array(32)),
  };
  const transfer: typeof import("../frontend/vaultTransfer") = require("../frontend/vaultTransfer");
  const account = {
    ...fixture(),
    sharing: {
      identitySecret: shared.newIdentitySecret(),
      extra: "sharing",
      contacts: {
        alice: {
          fingerprint: "a",
          method: "qr" as const,
          verifiedAt: "today",
          extra: "contact",
        },
      },
    },
  };
  const backup = transfer.encryptBackup(
    { vault: account },
    password,
    "password",
  );
  const source = await transfer.readImportFile(
    new File([backup], "copy.passman"),
  );
  if (source.kind !== "backup") throw new Error("Expected a backup");
  expect(source.unlock(password).vault).toEqual({ ...account, format: 1 });
  const outer = JSON.parse(backup) as {
    salt: string;
    data: string;
    kdf: number;
  };
  const readBackup = (value: unknown) =>
    transfer.readImportFile(new File([JSON.stringify(value)], "copy.passman"));
  expect(outer.kdf).toBe(1);
  await expect(readBackup({ ...outer, kdf: 2 })).rejects.toMatchObject({
    kind: "update",
    message: expect.stringContaining("newer version of Passman"),
  });
  const salt = Buffer.from(outer.salt, "base64");
  for (const suite of [2, 1.5, 4294967297]) {
    expect(() => wasm.account_keys("alice", "pw", suite)).toThrow();
    expect(() => wasm.derive_key("pw", salt, suite)).toThrow();
  }
  const key = glue.deriveKey(password, salt, outer.kdf);
  const original = Buffer.from(outer.data, "base64");
  const inner = JSON.parse(
    new TextDecoder().decode(glue.decryptBlob(key, original)),
  ) as Record<string, unknown>;
  expect(inner.kdf).toBe(1);
  const altered = glue.encryptBlob(
    key,
    Buffer.from(JSON.stringify({ ...inner, kdf: 2 })),
  );
  const mismatch = await readBackup({
    ...outer,
    data: Buffer.from(altered).toString("base64"),
  });
  if (mismatch.kind !== "backup") throw new Error("Expected backup");
  expect(() => mismatch.unlock(password)).toThrow(/Invalid backup/);
  original[4] = 2;
  expect(() => glue.decryptBlob(key, original)).toThrow(/Update Passman/);
  original[0] ^= 1;
  expect(() => glue.decryptBlob(key, original)).toThrow(/damaged/);
  const plain = await transfer.readImportFile(
    new File([transfer.exportTables(account.tables)], "tables.json"),
  );
  if (plain.kind !== "tables") throw new Error("Expected an export");
  const imported = transfer.prepareForVault(plain.tables, []);
  expect(imported[0]).toMatchObject({
    extra: "table",
    rowData: { r: { extra: 42 } },
  });
  expect(imported[0].columns[0]).toMatchObject({
    extra: "column",
    data: future.tables[0].columns[0].data,
  });
  const app = appSite(
    { packageName: "org.example", certHash: "cert" },
    "Example",
  );
  const draft = structuredClone(account);
  saveLogin(draft, { site: app, username: "alice", password: "android" }, "t");
  const { blob: updated } = sealVault(keys.tables, draft, account);
  const received = decodeVault(keys.tables, updated);
  expect(received).toEqual({ ...draft, format: 1, revision: 2 });
  expect(received.sharing).toEqual(account.sharing);
  expect(received.tables[0].columns[2].data[0]).toEqual(
    future.tables[0].columns[2].data[0],
  );
  const encode = (value: unknown) =>
    new TextEncoder().encode(JSON.stringify(value));
  for (const versions of [
    { writeVersion: 1, readVersion: 1 },
    { writeVersion: 2, readVersion: 1 },
    { writeVersion: 2, readVersion: 2 },
  ]) {
    const content = { ...fixture(), ...versions, name: "Shared" };
    const blob = glue.encryptBlob(keys.tables, encode(content));
    const wire = shared.encodeFrames([
      encode({ v: 1 }),
      new Uint8Array(),
      blob,
      glue.encryptBlob(keys.history, encode(content.history)),
    ]);
    if (versions.readVersion === 2) {
      expect(() => shared.decryptVersion(wire, keys)).toThrow(/Update Passman/);
      expect(() => decodeVault(keys.tables, blob)).toThrow(/Update Passman/);
    } else {
      expect(shared.decryptVersion(wire, keys).content).toEqual(content);
      expect(decodeVault(keys.tables, blob)).toEqual(content);
    }
    if (versions.writeVersion === 2) {
      expect(() =>
        saveLogin(
          content,
          { site: app, username: "alice", password: "blocked" },
          "t",
        ),
      ).toThrow(/Update Passman/);
      expect(() =>
        shared.sealVersion(
          account.sharing.identitySecret,
          {
            vaultId: "future",
            epoch: 0,
            author: "alice",
            version: 1,
            rekey: false,
          },
          keys,
          content,
        ),
      ).toThrow(/Update Passman/);
      expect(() => shared.decryptPending(keys, blob)).toThrow(/Update Passman/);
      expect(() => shared.encryptPending(keys, content)).toThrow(
        /Update Passman/,
      );
      expect(() => sealVault(keys.tables, content, content)).toThrow(
        /Update Passman/,
      );
      expect(() => sealVault(keys.tables, v1, content)).toThrow(
        /Update Passman/,
      );
    } else {
      const saved = shared.decryptPending(
        keys,
        shared.encryptPending(keys, content),
      );
      expect(saved).toEqual({ ...content, format: 1 });
      expect(JSON.parse(shared.tablesPlaintext(saved))).toMatchObject({
        extra: "root",
        tables: future.tables,
      });
    }
  }
});

test("a newer device database stays intact and allows online use", async ({
  page,
}) => {
  await page.goto("/");
  await page.evaluate(
    () =>
      new Promise<void>((resolve, reject) => {
        const request = indexedDB.open("passman", 4);
        request.onupgradeneeded = () =>
          request.result.createObjectStore("future");
        request.onsuccess = () => {
          request.result.close();
          resolve();
        };
        request.onerror = () => reject(request.error);
      }),
  );
  await open(page, v1, true);
  await expect(page.locator("#device-update")).toContainText(
    "saved by a newer Passman",
  );
  await expect(page.locator("#content")).toBeVisible();
  expect(
    await page.evaluate(
      async () =>
        (await indexedDB.databases()).find((d) => d.name === "passman")
          ?.version,
    ),
  ).toBe(4);
});

for (const pending of [false, true]) {
  test(`newer cache is kept and ${pending ? "blocks pending edits" : "allows online unlock"}`, async ({
    page,
  }) => {
    const account = await open(page, v1, true);
    await expect(page.locator("#content")).toBeVisible();
    await page.click("button[name=logout]");
    const cache = (write: boolean) =>
      page.evaluate(
        ({ write, pending }) =>
          new Promise<number[]>((resolve, reject) => {
            const request = indexedDB.open("passman");
            request.onsuccess = () => {
              const db = request.result;
              const tx = db.transaction("vaults", "readwrite");
              const store = tx.objectStore("vaults");
              const read = store.getAll();
              read.onsuccess = () => {
                const record = read.result[0];
                if (write)
                  store.put({
                    ...record,
                    format: 2,
                    readVersion: 2,
                    writeVersion: 2,
                    syncedBlob: new Uint8Array([42]),
                    pendingBlob: pending ? new Uint8Array([99]) : null,
                  });
                tx.oncomplete = () =>
                  resolve([
                    record.format,
                    ...record.syncedBlob,
                    ...(record.pendingBlob ?? []),
                  ]);
              };
              tx.onabort = () => reject(tx.error);
              db.close();
            };
          }),
        { write, pending },
      );
    await cache(true);
    await page.click(`.pm-account:has-text('${account.username}')`);
    await page.fill("#unlock-password", password);
    await page.click("#remembered input[name=unlock]");
    if (pending) {
      await expect(page.getByText(/Update Passman/)).toBeVisible();
      await expect(page.locator("#content")).toBeHidden();
    } else {
      await expect(page.locator("#content")).toBeVisible();
      await save(page, "button:has-text('Add Table')");
    }
    expect(await cache(false)).toEqual(pending ? [2, 42, 99] : [2, 42]);
  });
}

for (const kind of ["web", "android"]) {
  test(`${kind} identifies itself and offers an update on 426`, async ({
    page,
  }) => {
    let header: string | null = null;
    const body = { type: "update-required", minimum: "2.0.0", future: 42 };
    if (kind === "android") {
      await page.addInitScript((body) => {
        const bridge = new EventTarget();
        Object.assign(globalThis, {
          passmanNative: Object.assign(bridge, {
            postMessage(message: string) {
              const { method, params, id } = JSON.parse(message);
              if (method === "fetch")
                document.body.dataset.client =
                  new Headers(params.headers).get("Passman-Client") ?? "";
              const result =
                method === "config"
                  ? { server: location.origin }
                  : method === "fetch"
                    ? {
                        status: 426,
                        statusText: "Upgrade Required",
                        headers: [],
                        body: btoa(JSON.stringify(body)),
                      }
                    : false;
              bridge.dispatchEvent(
                new MessageEvent("message", {
                  data: JSON.stringify({ id, result }),
                }),
              );
            },
          }),
        });
      }, body);
    } else
      await page.route("**/pass-table?*", async (route) => {
        header = await route.request().headerValue("Passman-Client");
        await route.fulfill({ status: 426, json: body });
      });
    await page.goto("/?server_pass=test");
    await page.waitForLoadState("networkidle");
    await page.fill("#login-username", "abcd");
    await page.fill("#login-password", "1234");
    await page.click("#login input[name=submit]");
    const banner = page.locator("#passman-update");
    await expect(banner).toContainText("Update Passman");
    await expect(banner.getByText("Reload")).toHaveCount(
      kind === "web" ? 1 : 0,
    );
    if (kind === "android")
      header = await page.locator("body").getAttribute("data-client");
    expect(header).toBe(kind + "/" + require("../package.json").version);
    await expect(page.locator("#error-panel")).not.toContainText("Wrong");
  });
}

test("server error classification tolerates additional response fields", async () => {
  const { describeError } = await import("../frontend/failure");
  for (const [status, type, kind] of [
    [400, "E_AUTH", "credentials"],
    [400, "E_SERVER_NS", "credentials"],
    [426, "E_AUTH", "update"],
    [500, "E_USER_HEADER", "server"],
  ] as const) {
    const error = await describeError(
      Response.json({ type, extra: { v: 2 } }, { status }),
    );
    expect(error.kind).toBe(kind);
  }
  for (const [value, kind] of [
    [{ ...v1, format: 0 }, "damaged"],
    [{ ...v1, format: 2, readVersion: 2, writeVersion: 2 }, "update"],
  ] as const) {
    expect(() => checkVault(value)).toThrow(expect.objectContaining({ kind }));
  }
});

import { chooseSuite, weaker } from "../frontend/kdf";
test("suite selection honors pins, the minimum and the last request", () => {
  const supported = new Set([1, 2]);
  const select = (reported: unknown, pinned = 0, minimum = 1, sent?: number) =>
    chooseSuite({ reported, pinned, minimum, sent, supported });
  expect(select(1)).toBe(1);
  expect(select(1, 0, 1, 2)).toBe(1);
  expect(select(2, 1, 2, 1)).toBe(2);
  expect(select(2, 2)).toBe(2);
  expect(() => select(1, 2)).toThrow(weaker);
  expect(() => select(1, 0, 2)).toThrow(weaker);
  expect(() => select(3)).toThrow(/Update Passman/);
  for (const id of [1, 2, "1", null, 1.5])
    expect(() => select(id, 0, 1, Number(id))).toThrow(/Verification failed/);
});

for (const reported of [1, 99]) {
  test(`KDF mismatch ${reported} never sends a second auth key`, async ({
    page,
  }) => {
    await page.goto("/?server_pass=test");
    await page.waitForLoadState("networkidle");
    let sent = 0;
    await page.route("**/pass-table?**", async (route) => {
      if (route.request().headers()["passman-auth-key"]) sent++;
      if (reported === 1) {
        // A different tab upgraded the pin while this login was in flight.
        await page.evaluate(
          () =>
            new Promise<void>((resolve, reject) => {
              const open = indexedDB.open("passman");
              open.onsuccess = () => {
                const tx = open.result.transaction("accounts", "readwrite");
                tx.objectStore("accounts").put({
                  format: 1,
                  id: JSON.stringify(["", "abcd"]),
                  username: "abcd",
                  serverNs: null,
                  serverPass: "test",
                  suite: 2,
                  lastUsed: Date.now(),
                });
                tx.oncomplete = () => resolve();
                tx.onabort = () => reject(tx.error);
              };
            }),
        );
      }
      await route.fulfill({
        status: 409,
        json: { type: "kdf-mismatch", suite: reported },
      });
    });
    await page.fill("#login-username", "abcd");
    await page.fill("#login-password", "1234");
    await page.click("#login input[name=submit]");
    await expect(page.locator("#error-panel")).toContainText(
      reported === 1 ? weaker : "Update Passman",
    );
    expect(sent).toBe(1);
    if (reported === 1) {
      await page.fill("#login-password", "1234");
      await page.click("#login input[name=submit]");
      await expect(page.locator("#error-panel")).toContainText(
        "Update Passman",
      );
      expect(sent).toBe(1);
    }
  });
}
