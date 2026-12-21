import { newestSuite, chooseSuite } from "./kdf";
import { describeError, messages } from "./failure";
import { currentFormat } from "./vaultFormat";
import { passwordProblem } from "./passwordStrength";
import { initOfflineBackup } from "./offlineBackup";
import { initOneDriveGuide } from "./oneDriveGuide";
import {
  canonicalUsername,
  deriveAccountKeys,
  toBase64Url,
  initWasm,
} from "./passman_crypto_glue";
import {
  initLoginArea,
  credentialHeaders,
  deriveUserKeys,
  readServerAccessParams,
  sealVault,
  type LoginResult,
} from "./loginArea";
import { initContentArea } from "./contentArea";
import { initLockScreen } from "./lockScreen";
import { initPassgenPanel } from "./passgenPanel";
import { initImportExportPanel } from "./importExportPanel";
import { initSharedVaultsPanel } from "./sharedVaults";
import { initBootPanel } from "./bootRelease";
import { closeDialogs } from "./dialog";
import { accountId, suitePin, getAccount } from "./deviceStore";
import { prepareForVault } from "./vaultTransfer";
import { initTheme } from "./theme";
import { serverFetch, serverUrl } from "./serverOrigin";
import { callNative, nativeBridge, startNativeApp } from "./nativeApp";

initTheme();

/** Inside the Android app, which ships the app itself (see nativeApp.ts). */
const inNativeApp = nativeBridge() != null;

if (!inNativeApp && "serviceWorker" in navigator) {
  // keeps a copy of the app so it starts offline (see sw.ts)
  navigator.serviceWorker
    .register(new URL("sw.ts", import.meta.url), { type: "module" })
    .catch((e) => console.warn("Service worker registration failed", e));
}

/** Shows the Android app's server, which it lets the user change. */
async function showNativeServer(): Promise<boolean> {
  const { server, pinnedKey } = await startNativeApp();
  if (!server) return false;
  const box = document.querySelector(".pm-native-server") as HTMLElement;
  box.hidden = false;
  box.querySelector("[name=native-server]")!.textContent = server;
  box.querySelector("[name=native-pin]")!.textContent = pinnedKey
    ? `Only its certificate key ${pinnedKey} is trusted.`
    : "Any certificate trusted by Android is accepted.";
  box
    .querySelector("button[name=change-server]")!
    .addEventListener("click", () => void callNative("changeServer"));
  return true;
}

document.addEventListener("DOMContentLoaded", async () => {
  for (const link of document.querySelectorAll<HTMLElement>("[data-show]"))
    link.addEventListener("click", (event) => {
      event.preventDefault();
      const login = link.dataset.show === "login";
      document.getElementById("login")!.style.display = login ? "" : "none";
      document.getElementById("register")!.style.display = login ? "none" : "";
    });
  const serverPassInput = document.getElementById(
    "server-pass-inp",
  ) as HTMLInputElement;
  document
    .querySelector("input[name=show-server-pass]")!
    .addEventListener("change", (event) => {
      serverPassInput.type = (event.target as HTMLInputElement).checked
        ? "text"
        : "password";
    });
  if (inNativeApp && !(await showNativeServer())) {
    await initWasm();
    const open = document.getElementById("open-offline")!;
    const dialog = document.getElementById("offline-backup")!;
    document.querySelector(".pm-auth-card")!.replaceChildren(open, dialog);
    initOfflineBackup();
    open.click();
    return;
  }

  // Prefill server access params from URL query params if present
  const urlParams = new URLSearchParams(window.location.search);
  const urlServerPass = urlParams.get("server_pass");
  const urlServerNs = urlParams.get("server_ns");
  const serverAccessForm = document.querySelector(
    "form#server-access",
  ) as HTMLFormElement | null;
  if (urlServerPass != null) {
    const inp = serverAccessForm?.querySelector(
      "input[name='server_pass']",
    ) as HTMLInputElement | null;
    if (inp) inp.value = urlServerPass;
  }
  if (urlServerNs != null) {
    const inp = serverAccessForm?.querySelector(
      "input[name='server_ns']",
    ) as HTMLInputElement | null;
    if (inp) inp.value = urlServerNs;
  }

  await initWasm();
  initOfflineBackup();
  initOneDriveGuide();

  const loginDiv = document.querySelector("div#login") as HTMLDivElement;
  const registerDiv = document.querySelector("div#register") as HTMLDivElement;
  const contentDiv = document.querySelector("div#content") as HTMLDivElement;
  const errorPanel =
    (document.querySelector("p#error-panel") as HTMLElement | null) ??
    document.createElement("p");

  // The auth wrap wraps the entire pre-login card; hide it as a unit on login.
  const authWrap = document.querySelector(
    ".pm-auth-wrap",
  ) as HTMLElement | null;

  const contentHandle = initContentArea(
    contentDiv,
    (lockedAccountId) => {
      // onLock — restore the auth card and ensure the Login tab is active
      passgenHandle.clear();
      importExportHandle.clear();
      sharedVaultsHandle.clear();
      bootHandle.clear();
      closeDialogs();
      contentDiv.style.display = "none";
      loginDiv.style.display = "";
      if (authWrap) authWrap.style.display = "";
      void lockScreen.refresh(lockedAccountId);
    },
    () => sharedVaultsHandle.hasUnsavedChanges(),
    () => sharedVaultsHandle.checkpointAccepted(),
  );

  const passgenHandle = initPassgenPanel(
    () => contentHandle.getCurrentData()?.tables ?? null,
    (entries) => contentHandle.recordChanges(entries),
  );
  const importExportHandle = initImportExportPanel(
    () => contentHandle.getCurrentData(),
    () => {
      const session = contentHandle.getSession();
      return session
        ? { username: session.username, serverNs: session.serverNs }
        : undefined;
    },
    (password) => {
      const session = contentHandle.getSession();
      return (
        !!session &&
        toBase64Url(
          deriveAccountKeys(
            session.username,
            password,
            chooseSuite({ reported: session.suite }),
          ).authKey,
        ) === session.authKeyB64
      );
    },
    () => sharedVaultsHandle.snapshots(),
    (id, selection) => sharedVaultsHandle.share(id, selection),
    () => sharedVaultsHandle.destinations(),
    (entries) => contentHandle.recordChanges(entries),
    (task) => contentHandle.suspendAutoLock(task),
  );
  const sharedVaultsHandle = initSharedVaultsPanel({
    getSession: () => contentHandle.getSession(),
    getSharing: () => contentHandle.getSharing(),
    setSharing: (sharing) => contentHandle.setSharing(sharing),
    cacheAccount: () => {
      const session = contentHandle.getSession();
      return session && contentHandle.isRemembered()
        ? accountId(session.username, session.serverNs)
        : null;
    },
    copyMachine: async (machine) => {
      const machines = contentHandle.getBoot()?.machines ?? [];
      if (machines.some((m) => m.policy.machineId === machine.policy.machineId))
        throw new Error("Machine already exists in your vault.");
      return contentHandle.setBoot({ machines: [...machines, machine] });
    },
    copyToOwnVault: async (tables) => {
      const current = contentHandle.getCurrentData()?.tables;
      if (current == null) return;
      const added = prepareForVault(
        tables,
        current.map((table) => table.name),
      );
      current.push(...added);
      const timestamp = new Date().toISOString();
      await contentHandle.recordChanges(
        added.map((table) => ({
          kind: "table-add" as const,
          timestamp,
          tableId: table.id,
          tableName: table.name,
        })),
      );
    },
  });

  const bootHandle = initBootPanel(
    document.getElementById("boot-release") as HTMLElement,
    {
      getSession: () => contentHandle.getSession(),
      getBoot: () => contentHandle.getBoot(),
      setBoot: (boot) => contentHandle.setBoot(boot),
      getSavedBoot: () => contentHandle.getSavedBoot(),
      getTables: () => contentHandle.getCurrentData()?.tables ?? null,
    },
  );

  const onLogin = (result: LoginResult) => {
    errorPanel.textContent = "";
    if (authWrap) authWrap.style.display = "none";
    contentHandle.show(result);
    sharedVaultsHandle.show();
    bootHandle.show();
  };
  initLoginArea(errorPanel, onLogin);
  const lockScreen = initLockScreen(errorPanel, onLogin);

  // --- Register form ---
  const registerForm = registerDiv.querySelector("form")!;
  const regUsernameInput = registerForm.querySelector(
    "input[name='username']",
  ) as HTMLInputElement;
  const regPasswordInput = registerForm.querySelector(
    "input[name='new_pass']",
  ) as HTMLInputElement;
  const regConfirmInput = registerForm.querySelector(
    "input[name='confirm_new_pass']",
  ) as HTMLInputElement;
  const regShowCheckbox = registerForm.querySelector(
    "input[name='show-new-pass']",
  ) as HTMLInputElement;
  const regSubmitButton = registerForm.querySelector(
    "input[name='submit']",
  ) as HTMLInputElement;

  regShowCheckbox.addEventListener("change", () => {
    const type = regShowCheckbox.checked ? "text" : "password";
    regPasswordInput.type = type;
    regConfirmInput.type = type;
  });

  regSubmitButton.addEventListener("click", async (event) => {
    event.preventDefault();
    errorPanel.textContent = "";

    const username = canonicalUsername(regUsernameInput.value);
    const password = regPasswordInput.value;
    const confirm = regConfirmInput.value;

    if (password !== confirm) {
      errorPanel.textContent = "Passwords do not match.";
      return;
    }
    if (!password) {
      errorPanel.textContent = "Password cannot be empty.";
      return;
    }
    const problem = await passwordProblem("Master password", password, [
      username,
    ]);
    if (problem) {
      errorPanel.textContent = problem;
      return;
    }

    const { serverPass, serverNs } = readServerAccessParams();

    let authKeyB64: string;
    let encryptionKey: Uint8Array;
    try {
      ({ authKeyB64, encryptionKey } = await deriveUserKeys(
        username,
        password,
        newestSuite,
        Math.max(
          (await getAccount(accountId(username, serverNs)))?.suite ?? 0,
          await suitePin(serverUrl("/").origin, username),
        ),
      ));
    } catch (e) {
      errorPanel.textContent = `Key derivation failed: ${e}`;
      return;
    }

    const { blob } = sealVault(
      encryptionKey,
      { ...currentFormat, tables: [], history: [] },
      null,
    );

    const url = serverUrl("/pass-table");
    url.searchParams.set("username", username);
    if (serverNs != null) url.searchParams.set("server_ns", serverNs);

    let response: Response;
    try {
      response = await serverFetch(url, {
        method: "POST",
        headers: {
          ...credentialHeaders(authKeyB64, serverPass, newestSuite),
          "Content-Type": "application/octet-stream",
          "Content-Length": String(blob.byteLength),
        },
        body: blob,
      });
    } catch (e) {
      errorPanel.textContent = messages.offline;
      return;
    }

    if (!response.ok) {
      errorPanel.textContent = (await describeError(response)).message;
      return;
    }

    try {
      await suitePin(serverUrl("/").origin, username, newestSuite);
    } catch (e) {
      errorPanel.textContent = `Account created, but this device couldn't save the protection level. ${e}`;
      return;
    }
    regPasswordInput.value = "";
    regConfirmInput.value = "";
    // Switch back to login with a success hint
    errorPanel.textContent = "Account created — please log in.";
    registerDiv.style.display = "none";
    loginDiv.style.display = "";
  });
});
