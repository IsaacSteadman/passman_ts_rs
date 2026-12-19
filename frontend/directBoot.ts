import { boot_check_request, boot_make_response } from "passman_crypto";
import type { BootMachine, PassTableData } from "./PassTable";
import { symmetricKeysIn } from "./keyCells";
import { callNative } from "./nativeApp";
import { fromBase64Url, toBase64Url } from "./passman_crypto_glue";

function address(input: string) {
  const text = input
    .trim()
    .replace(/^\[|\]$/g, "")
    .split("%")[0];
  if (!/^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$/i.test(text)) return text;
  const bytes = text.split(/[:-]/).map((x) => parseInt(x, 16));
  bytes[0] ^= 2;
  bytes.splice(3, 0, 255, 254);
  return (
    "fe80::" +
    [0, 2, 4, 6]
      .map((i) => ((bytes[i] << 8) | bytes[i + 1]).toString(16))
      .join(":")
  );
}

export function directBoot(
  machine: BootMachine,
  tables: PassTableData[],
  created?: string,
) {
  const details = document.createElement("details");
  const title = document.createElement("summary");
  title.textContent =
    "Connect for offline approval · " + machine.policy.machineId;
  const hint = document.createElement("p");
  hint.textContent =
    "TCP port 49372. Use a fe80:: address or Ethernet MAC (EUI-64). Use IPv4 or ULA only for a relay. Keep the phone awake while approving.";
  const input = document.createElement("input");
  input.placeholder = "MAC or local IP address";
  const interfaces = document.createElement("select");
  interfaces.setAttribute("aria-label", "Network interface");
  const connect = document.createElement("button");
  connect.type = "button";
  connect.textContent = "Connect to machine";
  const status = document.createElement("p");
  const actions = document.createElement("div");
  details.append(title, hint, input, interfaces, connect, status, actions);
  let active = "";
  let timer: number | undefined;
  function end() {
    const nonce = active;
    active = "";
    if (nonce) void callNative("bootClose", { nonce }).catch(() => {});
    window.clearTimeout(timer);
    actions.replaceChildren();
    connect.disabled = false;
  }
  details.ontoggle = async () => {
    if (!details.open) {
      end();
      return;
    }
    try {
      const names = await callNative<string[]>("bootInterfaces");
      interfaces.replaceChildren(...names.map((n) => new Option(n, n)));
      if (!names.length) throw new Error("Connect a network interface first.");
    } catch (e) {
      status.textContent = String(e);
    }
  };
  // Leaving the offline view invalidates even a pending transport call.
  const observer = new MutationObserver(() => {
    if (!details.isConnected) {
      observer.disconnect();
      end();
    }
  });
  observer.observe(document.getElementById("offline-backup")!, {
    childList: true,
    subtree: true,
  });
  connect.onclick = async () => {
    if (!input.value.trim() || !interfaces.value) return;
    end();
    const nonce = toBase64Url(crypto.getRandomValues(new Uint8Array(32)));
    active = nonce;
    const started = performance.now();
    connect.disabled = true;
    const target = address(input.value);
    status.textContent = "Checking " + target + " on " + interfaces.value + "…";
    timer = window.setTimeout(() => {
      end();
      status.textContent = "Attempt expired. Connect again.";
    }, 120000);
    try {
      const wire = await callNative<string>("bootBegin", {
        address: target,
        iface: interfaces.value,
        nonce,
      });
      if (active !== nonce || !details.isConnected) return;
      const request = JSON.parse(wire);
      if (
        request.nonce !== nonce ||
        request.machineId !== machine.policy.machineId
      )
        throw new Error("Unexpected machine or stale challenge.");
      const checked = JSON.parse(
        boot_check_request(JSON.stringify(machine.policy), wire),
      );
      if (!checked.matchedSet)
        throw new Error("Offline release requires matching approved PCRs.");
      const keys = symmetricKeysIn(tables);
      const ids: string[] = request.keyIds;
      if (ids.some((id) => !keys.has(id.toLowerCase())))
        throw new Error(
          "A requested disk key is missing from this vault copy.",
        );
      status.textContent =
        "Verified " +
        request.machineId +
        " at " +
        target +
        " · device " +
        checked.dkFingerprint +
        " · PCR set " +
        checked.matchedSet +
        " · firmware " +
        checked.firmwareVersion +
        " · TPM clock " +
        checked.clock +
        " ms" +
        (checked.safe ? "" : " (clock marked unsafe after shutdown)") +
        " · key IDs " +
        ids.join(", ") +
        ".";
      const label = document.createElement("label");
      const acknowledge = document.createElement("input");
      acknowledge.type = "checkbox";
      label.append(
        acknowledge,
        " This copy (" +
          (created ? new Date(created).toLocaleString() : "unknown date") +
          ") may predate revocations. I have verified this machine and still authorize it.",
      );
      const approve = document.createElement("button");
      approve.type = "button";
      approve.disabled = true;
      approve.textContent = "Release disk keys for this boot";
      acknowledge.onchange = () => (approve.disabled = !acknowledge.checked);
      const cancel = document.createElement("button");
      cancel.type = "button";
      cancel.textContent = "Cancel";
      cancel.onclick = () => {
        end();
        status.textContent = "Cancelled.";
      };
      actions.append(label, approve, cancel);
      approve.onclick = async () => {
        if (
          !acknowledge.checked ||
          !details.isConnected ||
          active !== nonce ||
          performance.now() - started >= 120000
        )
          return;
        actions.replaceChildren();
        try {
          const material = ids.map((keyId) => ({
            keyId,
            key: toBase64Url(keys.get(keyId.toLowerCase())!.key),
          }));
          const response = boot_make_response(
            fromBase64Url(machine.vkSecret),
            wire,
            JSON.stringify(material),
          );
          await callNative("bootAnswer", { nonce, response });
          if (active === nonce)
            status.textContent =
              "The machine acknowledged the encrypted answer. Verify startup on its console.";
        } catch (e) {
          if (active === nonce)
            status.textContent =
              "Delivery uncertain. Check the machine. " + String(e);
        } finally {
          if (active === nonce) end();
        }
      };
    } catch (e) {
      if (active === nonce) {
        end();
        status.textContent = String(e);
      }
    }
  };
  return details;
}
