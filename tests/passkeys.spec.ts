import { currentFormat } from "../frontend/vaultFormat";
import { test, expect } from "@playwright/test";
import { createHash } from "node:crypto";
import {
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import {
  ML_DSA_44,
  ML_DSA_65,
  algorithmSupported,
  assertPasskey,
  createPasskey,
  decodePasskey,
  encodePasskey,
  fromBase64Url,
  keyAlgorithm,
  passkeyAlgorithm,
  rpIdAllowedFor,
  toBase64Url,
  type Passkey,
} from "../frontend/passkeys";
import { setWasm } from "../frontend/wasm";
import {
  loginTables,
  loginsIn,
  passkeyPlacement,
  saveLogin,
  savePasskey,
  webSite,
} from "../frontend/logins";
import type { VaultRoot } from "../frontend/PassTable";

// Pure logic: these tests don't use the browser or the server. What Passman
// makes is checked with SimpleWebAuthn, as a site would.

const ORIGIN = "https://example.com";

function clientData(type: string, challenge: Uint8Array) {
  const json = JSON.stringify({
    type,
    challenge: toBase64Url(challenge),
    origin: ORIGIN,
    crossOrigin: false,
  });
  return {
    json: toBase64Url(new TextEncoder().encode(json)),
    hash: new Uint8Array(createHash("sha256").update(json).digest()),
  };
}

const challenge = () => crypto.getRandomValues(new Uint8Array(32));

// ML-DSA passkeys are made and used with the app's WebAssembly, loaded here
// as the web app does.
async function loadWasm() {
  const pkg = join(__dirname, "..", "passman_crypto", "pkg");
  const wasm: typeof import("passman_crypto") & {
    initSync(options: { module: BufferSource }): unknown;
  } = await import(join(pkg, "passman_crypto.js"));
  wasm.initSync({ module: readFileSync(join(pkg, "passman_crypto_bg.wasm")) });
  setWasm(wasm);
}

async function register(
  user = "alice",
  userId = "dXNlci0x",
  algorithms?: number[],
) {
  const c = challenge();
  const data = clientData("webauthn.create", c);
  const { passkey, registration } = await createPasskey({
    rpId: "example.com",
    user: { id: userId, name: user, displayName: user.toUpperCase() },
    clientDataHash: data.hash,
    algorithms,
  });
  const verification = await verifyRegistrationResponse({
    response: {
      id: registration.credentialId,
      rawId: registration.credentialId,
      type: "public-key",
      clientExtensionResults: {},
      response: {
        clientDataJSON: data.json,
        attestationObject: registration.attestationObject,
        authenticatorData: registration.authenticatorData,
        publicKey: registration.publicKey,
        publicKeyAlgorithm: registration.publicKeyAlgorithm,
      },
    },
    expectedChallenge: toBase64Url(c),
    expectedOrigin: ORIGIN,
    expectedRPID: "example.com",
    requireUserVerification: true,
    ...(algorithms ? { supportedAlgorithmIDs: algorithms } : {}),
  });
  return { passkey, registration, verification };
}

test.describe("passkeys", () => {
  test("registers a passkey a site accepts", async () => {
    const { passkey, verification } = await register();
    expect(verification.verified).toBe(true);
    const info = verification.registrationInfo!;
    expect(info.fmt).toBe("none");
    expect(info.credential.id).toBe(passkey.credentialId);
    expect(info.credentialDeviceType).toBe("multiDevice");
    expect(info.credentialBackedUp).toBe(true);
    expect(info.userVerified).toBe(true);
    expect(passkey).toMatchObject({
      rpId: "example.com",
      username: "alice",
      userDisplayName: "ALICE",
      userHandle: "dXNlci0x",
    });
  });

  async function signIn(
    passkey: Passkey,
    verification: Awaited<ReturnType<typeof register>>["verification"],
  ) {
    const c = challenge();
    const data = clientData("webauthn.get", c);
    const assertion = await assertPasskey(passkey, data.hash);
    expect(assertion.userHandle).toBe("dXNlci0x");
    return verifyAuthenticationResponse({
      response: {
        id: assertion.credentialId,
        rawId: assertion.credentialId,
        type: "public-key",
        clientExtensionResults: {},
        response: {
          clientDataJSON: data.json,
          authenticatorData: assertion.authenticatorData,
          signature: assertion.signature,
          userHandle: assertion.userHandle,
        },
      },
      expectedChallenge: toBase64Url(c),
      expectedOrigin: ORIGIN,
      expectedRPID: "example.com",
      credential: {
        id: verification.registrationInfo!.credential.id,
        publicKey: verification.registrationInfo!.credential.publicKey,
        counter: 0,
      },
      requireUserVerification: true,
    });
  }

  test("makes an ML-DSA passkey for a site that prefers one", async () => {
    await loadWasm();
    const { passkey, registration, verification } = await register(
      "alice",
      "dXNlci0x",
      [ML_DSA_65, -7],
    );
    expect(verification.verified).toBe(true);
    expect(registration.publicKeyAlgorithm).toBe(ML_DSA_65);
    expect(keyAlgorithm(fromBase64Url(passkey.key))).toBe(ML_DSA_65);
    const stored = decodePasskey(encodePasskey(passkey))!;
    expect((await signIn(stored, verification)).verified).toBe(true);
    // a site that lists ES256 first gets ES256
    expect(passkeyAlgorithm([-7, ML_DSA_65])).toBe(-7);
    expect(passkeyAlgorithm([ML_DSA_44])).toBe(ML_DSA_44);
    expect(passkeyAlgorithm([])).toBe(-7);
    expect(() => passkeyAlgorithm([999])).toThrow(/supported passkey/);
  });

  test("signs in, also after the vault was saved and read back", async () => {
    const { passkey, verification } = await register();
    const stored = decodePasskey(encodePasskey(passkey))!;
    for (let i = 0; i < 2; i++) {
      const c = challenge();
      const data = clientData("webauthn.get", c);
      const assertion = await assertPasskey(stored, data.hash);
      expect(assertion.userHandle).toBe("dXNlci0x");
      const result = await verifyAuthenticationResponse({
        response: {
          id: assertion.credentialId,
          rawId: assertion.credentialId,
          type: "public-key",
          clientExtensionResults: {},
          response: {
            clientDataJSON: data.json,
            authenticatorData: assertion.authenticatorData,
            signature: assertion.signature,
            userHandle: assertion.userHandle,
          },
        },
        expectedChallenge: toBase64Url(c),
        expectedOrigin: ORIGIN,
        expectedRPID: "example.com",
        credential: {
          id: verification.registrationInfo!.credential.id,
          publicKey: verification.registrationInfo!.credential.publicKey,
          counter: 0,
        },
        requireUserVerification: true,
      });
      expect(result.verified).toBe(true);
    }
  });

  test("a signature for other client data doesn't verify", async () => {
    const { passkey, verification } = await register();
    const c = challenge();
    const signed = clientData("webauthn.get", c);
    const sent = clientData("webauthn.get", challenge());
    const assertion = await assertPasskey(passkey, signed.hash);
    await expect(
      verifyAuthenticationResponse({
        response: {
          id: assertion.credentialId,
          rawId: assertion.credentialId,
          type: "public-key",
          clientExtensionResults: {},
          response: {
            clientDataJSON: sent.json,
            authenticatorData: assertion.authenticatorData,
            signature: assertion.signature,
          },
        },
        expectedChallenge: () => true,
        expectedOrigin: ORIGIN,
        expectedRPID: "example.com",
        credential: {
          id: verification.registrationInfo!.credential.id,
          publicKey: verification.registrationInfo!.credential.publicKey,
          counter: 0,
        },
      }).then((r) => r.verified),
    ).resolves.toBe(false);
  });

  test("only valid passkeys are read from the vault", async () => {
    const { passkey } = await register();
    expect(decodePasskey(encodePasskey(passkey))).toEqual(passkey);
    const damaged = (changes: Partial<Record<keyof Passkey, unknown>>) =>
      decodePasskey(JSON.stringify({ ...passkey, ...changes }));
    expect(damaged({ rpId: "Example.com" })).toBeNull();
    expect(damaged({ rpId: "" })).toBeNull();
    expect(damaged({ credentialId: "not base64!" })).toBeNull();
    expect(damaged({ userHandle: "A".repeat(100) })).toBeNull();
    expect(damaged({ key: 5 })).toBeNull();
    expect(decodePasskey("hunter2")).toBeNull();
    expect(decodePasskey("[]")).toBeNull();
  });

  test("a page may only use passkeys of its own domain", () => {
    expect(rpIdAllowedFor("example.com", "https://example.com")).toBe(true);
    expect(rpIdAllowedFor("example.com", "https://login.example.com")).toBe(
      true,
    );
    expect(rpIdAllowedFor("login.example.com", "https://example.com")).toBe(
      false,
    );
    expect(rpIdAllowedFor("example.com", "https://evilexample.com")).toBe(
      false,
    );
    expect(rpIdAllowedFor("example.com", "http://example.com")).toBe(false);
    expect(rpIdAllowedFor("localhost", "http://localhost:3000")).toBe(true);
    expect(rpIdAllowedFor("example.com", "android:apk-key-hash:abc")).toBe(
      false,
    );
  });

  test("only ES256, ML-DSA (or the defaults) are accepted", () => {
    expect(algorithmSupported([])).toBe(true);
    expect(algorithmSupported([-8, -7, -257])).toBe(true);
    expect(algorithmSupported([-49])).toBe(true);
    expect(algorithmSupported([-257])).toBe(false);
  });
});

test.describe("passkeys in the vault", () => {
  function vault(): VaultRoot {
    return {
      ...currentFormat, tables: [
        {
          id: "t1",
          name: "Logins",
          rowIds: ["r1", "r2"],
          columns: [
            {
              id: "site",
              label: "Site",
              type: "link",
              data: [
                { url: "https://example.com" },
                { url: "https://other.org" },
              ],
            },
            {
              id: "user",
              label: "Username",
              type: "textarea",
              data: ["alice", "alice"],
            },
            {
              id: "pw",
              label: "Password",
              type: "password",
              data: [
                { type: "password", value: "pa" },
                { type: "password", value: "pb" },
              ],
            },
          ],
        },
      ],
      history: [],
    };
  }

  test("goes in the login for the site, next to its password", async () => {
    const data = vault();
    const { passkey } = await register();
    expect(passkeyPlacement(data, passkey)).toMatchObject({
      kind: "add",
      login: { rowId: "r1" },
    });
    const { placement, entries } = savePasskey(data, passkey, "t1");
    expect(placement).toBe("add");
    expect(entries.map((e) => e.kind)).toEqual(["col-add", "cell-edit"]);
    const table = data.tables[0];
    expect(table.rowIds).toHaveLength(2);
    const column = table.columns.find((c) => c.label === "Passkey")!;
    expect(column.data[1]).toEqual({ type: "password", value: "" });

    const [login] = loginsIn(data.tables, { kind: "own" });
    // a passkey is never taken for the login's password
    expect(login.password).toBe("pa");
    expect(login.passkeys).toEqual([passkey]);
    expect(data.history).toEqual(entries);
  });

  test("replaces the passkey for the same account, as WebAuthn does", async () => {
    const data = vault();
    const first = (await register()).passkey;
    savePasskey(data, first, "t1");
    const second = (await register()).passkey;
    expect(passkeyPlacement(data, second).kind).toBe("replace");
    const { entries } = savePasskey(data, second, "t1");
    expect(entries).toHaveLength(1);
    expect(entries[0]).toMatchObject({
      kind: "cell-edit",
      previousValue: { type: "passkey", value: encodePasskey(first) },
      newValue: { type: "passkey", value: encodePasskey(second) },
    });
    const logins = loginsIn(data.tables, { kind: "own" });
    expect(logins[0].passkeys).toEqual([second]);
  });

  test("another account's passkey gets its own row", async () => {
    const data = vault();
    savePasskey(data, (await register()).passkey, "t1");
    const bob = (await register("bob", "dXNlci0y")).passkey;
    expect(passkeyPlacement(data, bob).kind).toBe("new");
    expect(savePasskey(data, bob, "t1").placement).toBe("new");
    const table = data.tables[0];
    expect(table.rowIds).toHaveLength(3);
    const row = table.columns.map((c) => c.data[2]);
    expect(row).toEqual([
      { url: "https://example.com" },
      "bob",
      { type: "password", value: "" },
      { type: "passkey", value: encodePasskey(bob) },
    ]);
  });

  test("a new table holds the site, username and passkey", async () => {
    const data: VaultRoot = { ...currentFormat, tables: [], history: [] };
    expect(loginTables(data)).toEqual([]);
    const { passkey } = await register();
    savePasskey(data, passkey, "new");
    expect(data.tables.map((t) => t.name)).toEqual(["Logins"]);
    expect(data.tables[0].columns.map((c) => c.label)).toEqual([
      "Site",
      "Username",
      "Passkey",
    ]);
    // it takes logins too, which get a password column
    expect(loginTables(data)).toHaveLength(1);
    saveLogin(
      data,
      {
        site: webSite(new URL("https://example.com")),
        username: "carol",
        password: "secret",
      },
      data.tables[0].id,
    );
    expect(data.tables[0].columns.map((c) => c.label)).toEqual([
      "Site",
      "Username",
      "Passkey",
      "Password",
    ]);
    const logins = loginsIn(data.tables, { kind: "own" });
    expect(
      logins.map((l) => [l.username, l.password, l.passkeys.length]),
    ).toEqual([
      ["alice", "", 1],
      ["carol", "secret", 0],
    ]);
  });
});
