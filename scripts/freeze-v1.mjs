// One-time capture. Run from the repository root after npm run build:wasm.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import * as w from "../passman_crypto/pkg/passman_crypto.js";
w.initSync({
  module: readFileSync("passman_crypto/pkg/passman_crypto_bg.wasm"),
});
const dir = "tests/fixtures/v1/";
const json = JSON.stringify,
  bytes = (x) => Buffer.from(json(x)),
  url = (x) => Buffer.from(x).toString("base64url");
const files = new Map();
const username = "plinth",
  password = "plinth sorrel quaver tundra";
const keys = w.account_keys(username, password, 1);
const hash = createHash("sha512")
  .update("passman auth key hash v2\0")
  .update(keys.slice(0, 64))
  .digest();
const vault = {
  format: 1,
  readVersion: 1,
  writeVersion: 1,
  tables: [{ id: "t1", name: "Golden", columns: [], rowIds: [] }],
  history: [],
  revision: 1,
};
const blob = w.xchacha20_encrypt(keys.slice(64, 96), bytes(vault));
files.set(
  "account.json",
  bytes({ username, password, hash: url(hash), vault }),
);
files.set("personal.pmbl", blob);
files.set("server_data/.format", "1\n");
files.set(
  "server_data/" + username,
  Buffer.concat([Buffer.from([3, 0, 0, 0, 1, 0, 0, 0]), hash, blob]),
);
const vaultId = "ab".repeat(16),
  time = 1700000000000;
const people = ["alice", "bob"].map((username) => {
  const secret = w.identity_generate(),
    bundle = w.identity_bundle(secret);
  files.set(username + ".secret", secret);
  files.set(username + ".bundle", bundle);
  return { username, secret, bundle };
});
const [a, b] = people;
const infrastructure = {
  keyring: { signer: url(a.bundle), secrets: [url(b.secret)] },
  changes: [],
  recovery: { readerId: "", readerSecret: "" },
  service: {
    recipient: "",
    intervalHours: 24,
    cloud: "commercial",
    tenant: "",
    drive: "",
    folder: "",
    writerId: "",
    writerSecret: "",
  },
};
for (const name of ["password", "account", "offline", "recovery"]) {
  const mode = name === "account" ? "account" : "password",
    salt = randomBytes(64);
  const key = w.derive_key(
    mode === "account"
      ? json(["passman-backup-account-v1", username, password])
      : password,
    salt,
    1,
  );
  const header = { version: 1, mode, kdf: 1 };
  const shared =
    name === "recovery"
      ? [{ name: "Infra", vault: { ...vault, name: "Infra", infrastructure } }]
      : undefined;
  const data = w.xchacha20_encrypt(
    key.slice(0, 32),
    bytes({
      format: "passman-snapshot",
      ...header,
      vault,
      shared,
      origin: name === "offline" ? "standalone" : "online-backup",
    }),
  );
  files.set(
    name + ".passman",
    bytes({
      format: "passman-backup",
      ...header,
      salt: salt.toString("base64"),
      data: Buffer.from(data).toString("base64"),
    }),
  );
}
let prev = null,
  epoch;
for (const seq of [0, 1]) {
  epoch = w.epoch_secret_generate();
  const keys = {},
    members = people.slice(0, seq + 1).map(({ username, bundle }) => {
      keys[username] = url(
        w.wrap_key(bundle, epoch, w.epoch_key_context(vaultId, seq, username)),
      );
      return {
        username,
        fingerprint: url(w.identity_fingerprint(bundle)),
        write: true,
        manage: username === "alice",
      };
    });
  const wire = w.record_sign(
    a.secret,
    json({ v: 1, vaultId, seq, prev, author: a.username, time, members, keys }),
  );
  files.set("record" + seq, wire);
  prev = w.record_hash(wire);
}
function frame(x) {
  const len = Buffer.alloc(4);
  len.writeUInt32LE(x.length);
  return Buffer.concat([len, x]);
}
for (const v of [1, 2]) {
  const content = {
    ...vault,
    name: "Infra",
    history: undefined,
    infrastructure:
      v === 2 ? { ...infrastructure, service: undefined } : undefined,
  };
  const encrypted = w.xchacha20_encrypt(
    w.epoch_subkey(epoch, "tables"),
    bytes(content),
  );
  const tables =
    v === 1
      ? encrypted
      : Buffer.concat([frame(bytes(infrastructure.service)), frame(encrypted)]);
  const history = w.xchacha20_encrypt(
    w.epoch_subkey(epoch, "history"),
    bytes([]),
  );
  files.set(
    "version" + v,
    w.version_sign(
      b.secret,
      json({
        v,
        vaultId,
        epoch: 1,
        version: v + 1,
        author: b.username,
        time,
        tablesHash: w.content_hash(tables),
        historyHash: w.content_hash(history),
        rekey: false,
      }),
      tables,
      history,
    ),
  );
}
files.set(
  "leave",
  w.leave_sign(
    b.secret,
    json({
      v: 1,
      vaultId,
      seq: 1,
      member: b.username,
      author: b.username,
      time,
    }),
  ),
);
files.set(
  "README.md",
  "These files are frozen and contain only fake test credentials. Later releases add new folders and must keep opening these.\n",
);
mkdirSync("tests/fixtures", { recursive: true });
mkdirSync(dir);
mkdirSync(dir + "server_data");
for (const [name, data] of files)
  writeFileSync(dir + name, data, { flag: "wx" });
