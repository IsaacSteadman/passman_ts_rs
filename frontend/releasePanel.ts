import { release_sign, release_verify } from "passman_crypto";
import { el, button } from "./dialog";
import {
  identityBundle,
  fingerprintOf,
  newIdentitySecret,
} from "./sharingCrypto";
import { fromBase64Url, toBase64Url } from "./passman_crypto_glue";
import type { Snapshot } from "./vaultTransfer";
import { nativeBridge } from "./nativeApp";
import { saveLocal } from "./localFile";

export function releasePanel(snapshot: Snapshot, changed: () => void) {
  const box = el("details");
  box.append(
    el("summary", "", "Release signing · Ed25519 + ML-DSA-65"),
    el(
      "p",
      "",
      "A compromised web server could steal your unlocked key. Prefer an independently verified client. Keep a separate encrypted copy of your key.",
    ),
  );
  const trust = el("input");
  trust.type = "checkbox";
  const web = !nativeBridge() && /^https?:$/.test(location.protocol);
  if (web) {
    const label = el("label");
    label.append(trust, "I trust this web client with my release key.");
    box.append(label);
  }
  const controls = el("div"),
    result = el("p");
  box.append(controls, result);
  function action(
    text: string,
    fn: () => Promise<void>,
    allowed = () => !web || trust.checked,
  ) {
    const b = button(text);
    let busy = false;
    const refresh = () => {
      b.disabled = busy || !allowed();
    };
    trust.addEventListener("change", refresh);
    refresh();
    controls.append(b);
    b.onclick = async () => {
      if (busy || !allowed()) return;
      busy = true;
      refresh();
      result.textContent = "";
      try {
        await fn();
      } catch (e) {
        result.textContent = String(e);
      } finally {
        busy = false;
        refresh();
      }
    };
    return refresh;
  }
  function picker(label: string) {
    const input = el("input");
    input.type = "file";
    const l = el("label", "", label);
    l.append(input);
    controls.append(l);
    return async () => {
      const file = input.files?.[0];
      if (!file || !file.size || file.size > 4 * 1024 * 1024)
        throw new Error("Choose a nonempty file under 4 MiB.");
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (!box.isConnected || input.files?.[0] !== file)
        throw new Error("Selection changed.");
      return bytes;
    };
  }
  function render() {
    controls.replaceChildren();
    const seed = snapshot.releaseSeed;
    if (!seed) {
      const set = (value: string) => {
        identityBundle(value);
        snapshot.releaseSeed = value;
        changed();
        controls.replaceChildren();
        result.textContent =
          "Save and reopen the encrypted vault to export or sign with this key.";
      };
      action("Generate release signing key", async () =>
        set(newIdentitySecret()),
      );
      const read = picker("Existing owner.seed");
      action("Import signing key", async () => {
        const raw = await read();
        if (raw.length !== 32) throw new Error("Expected a 32-byte seed.");
        set(toBase64Url(raw));
        raw.fill(0);
      });
      const publicFile = picker("Trusted owner.pub");
      const manifest = picker("MANIFEST.json");
      const signature = picker("MANIFEST.sig");
      action(
        "Verify manifest signature",
        async () => {
          const key = await publicFile();
          release_verify(key, await manifest(), await signature());
          result.textContent =
            "Valid owner signature for " +
            fingerprintOf(key) +
            ". Verify the complete directory before installing.";
        },
        () => true,
      );
      return;
    }
    const pub = new Uint8Array(identityBundle(seed));
    controls.append(el("p", "", "Owner fingerprint " + fingerprintOf(pub)));
    action("Export owner.pub", () => saveLocal("owner.pub", pub));
    action("Export plaintext owner.seed", async () => {
      if (
        confirm(
          "Anyone with this unencrypted seed can sign releases. Export only to protected offline storage?",
        )
      )
        await saveLocal("owner.seed", fromBase64Url(seed));
    });
    controls.append(
      el(
        "p",
        "",
        "Prepare MANIFEST.json with passman-release prepare on a trusted build machine. Compare the entire SHA-512 digest independently. Signing approves the listed hashes without checking the files here.",
      ),
    );
    const manifest = picker("MANIFEST.json");
    const description = el("pre");
    controls.append(description);
    let inspected: Uint8Array | undefined;
    action(
      "Inspect manifest",
      async () => {
        inspected = undefined;
        refreshSign();
        const bytes = await manifest();
        const digest = Array.from(
          new Uint8Array(await crypto.subtle.digest("SHA-512", bytes)),
          (b) => b.toString(16).padStart(2, "0"),
        ).join("");
        const files = JSON.parse(new TextDecoder().decode(bytes));
        description.textContent =
          "SHA-512 " + digest + "\n" + JSON.stringify(files, null, 2);
        inspected = bytes;
        refreshSign();
      },
      () => true,
    );
    const refreshSign = action(
      "Sign inspected manifest",
      async () => {
        const bytes = await manifest();
        if (
          !inspected ||
          bytes.length !== inspected.length ||
          !bytes.every((b, i) => b === inspected?.[i])
        )
          throw new Error("Inspect this manifest first.");
        if (
          !confirm("Approve these hashes for deployment with your owner key?")
        )
          return;
        const secret = fromBase64Url(seed);
        try {
          const signature = release_sign(secret, bytes);
          release_verify(pub, bytes, signature);
          await saveLocal("MANIFEST.sig", new Uint8Array(signature));
        } finally {
          secret.fill(0);
        }
      },
      () => !!inspected && (!web || trust.checked),
    );
    const signature = picker("MANIFEST.sig");
    action(
      "Verify manifest signature",
      async () => {
        release_verify(pub, await manifest(), await signature());
        result.textContent =
          "Valid owner signature. Verify the complete directory with passman-release verify before installing.";
      },
      () => true,
    );
  }
  render();
  return box;
}
