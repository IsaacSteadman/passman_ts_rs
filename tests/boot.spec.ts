import {once} from "node:events";
import {Socket} from "node:net";
import { test, expect, type Page, type Response } from "@playwright/test";
import { execFile, spawn } from "node:child_process";
import { mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import { promisify } from "node:util";

/** Keys in the vault and boot key release, with a simulated machine
 *  (examples/boot_sim.rs: build it with
 *  `cargo build --release --example boot_sim`). */
const START = "/?server_pass=test";
const PASSWORD = "correct horse battery staple";
const SIM = path.resolve("target/release/examples/boot_sim");
const SERVER = "http://localhost:8080";

const run = promisify(execFile);

function uniqueUsername(): string {
  return `b${Date.now()}${Math.floor(Math.random() * 1e6)}`;
}

async function registerAndLogin(page: Page, username: string): Promise<void> {
  await page.goto(START);
  await page.waitForLoadState("networkidle");
  await page.click("#login .pm-auth-tab:has-text('Register')");
  await page.fill("#register input[name='username']", username);
  await page.fill("#register input[name='new_pass']", PASSWORD);
  await page.fill("#register input[name='confirm_new_pass']", PASSWORD);
  await page.click("#register input[name='submit']");
  await expect(page.locator("#error-panel")).toContainText("Account created");
  await page.goto(START);
  await page.waitForLoadState("networkidle");
  await page.fill("#login-username", username);
  await page.fill("#login-password", PASSWORD);
  await page.click("#login input[name='submit']");
  await expect(page.locator("#content")).toBeVisible();
}

async function saved(page: Page, action: () => Promise<void>): Promise<void> {
  const ok = page.waitForResponse(
    (r: Response) =>
      r.url().includes("/pass-table?") &&
      r.request().method() === "PUT" &&
      r.status() === 200,
  );
  await action();
  await ok;
}

/** A table with a password column "Keys" and one row; its cell. */
async function keyTable(page: Page) {
  await saved(page, () => page.click("button:has-text('Add Table')"));
  await saved(page, async () => {
    await page.click(".pm-card-header button:has-text('Add Column')");
    await page.fill(".pm-modal input[type='text']", "Keys");
    await page.locator(".pm-modal select").selectOption("password");
    await page.click(".pm-modal button:has-text('Add Column')");
  });
  await saved(page, () =>
    page.click(".pm-card-header button:has-text('Add Row')"),
  );
  return page.locator("td.pm-td-data").first();
}

/** Ends editing a cell by clicking elsewhere, which saves it. */
async function leaveCell(page: Page): Promise<void> {
  await saved(page, () => page.locator(".pm-section-label").first().click());
}

/** A simulated boot, running until the owner answers. */
function boot(args: string[]): Promise<{ code: number; out: unknown }> {
  return new Promise((resolve, reject) => {
    const child = spawn(SIM, ["boot", ...args, "--server", SERVER]);
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => (stdout += d.toString()));
    child.stderr.on("data", (d: Buffer) => (stderr += d.toString()));
    child.on("error", reject);
    child.on("close", (code) => {
      try {
        resolve({ code: code ?? -1, out: JSON.parse(stdout) });
      } catch {
        reject(new Error(`boot_sim: ${stdout}\n${stderr}`));
      }
    });
  });
}

/** Waits until the request from the simulated machine shows (checking for
 *  requests now and then, as the panel would by itself). */
async function pendingRequest(page: Page) {
  const card = page.locator(".pm-boot-request[data-status='pending']");
  await expect(async () => {
    await page.click("button[name='refresh-requests']");
    await expect(card).toHaveCount(1, { timeout: 1000 });
  }).toPass({ timeout: 30_000 });
  return card;
}

test.describe("Boot key release", () => {
  test.setTimeout(180_000);

  test("a machine gets its disk key only when approved here", async ({
    page,
  }) => {
    const dir = await mkdtemp(path.join(tmpdir(), "passman-boot-"));
    const state = path.join(dir, "machine.json");
    const machineId = `m-${Date.now()}`;
    page.on(
      "dialog",
      (dialog) =>
        void dialog.accept(
          dialog.message().startsWith("PCRs that must match")
            ? "0, 1, 2, 4, 7, 11"
            : "not this time",
        ),
    );
    const owner=uniqueUsername();
    await registerAndLogin(page, owner);

    // a 512-bit disk key in a table
    const cell = await keyTable(page);
    await cell.focus();
    await cell.press("Enter");
    await cell.locator("select").selectOption("symmetric-key");
    await cell.locator("button[name='setup-key']").click();
    const dialog = page.locator(".pm-modal");
    await dialog.locator("input[name='key-label']").fill("Disk key");
    await dialog.locator("select[name='key-size']").selectOption("64");
    await dialog.locator("button[name='generate-key']").click();
    await expect(dialog.locator("[name='key-status']")).toContainText(
      "512-bit key, id",
    );
    await dialog.locator("button[name='save-key']").click();
    await leaveCell(page);
    await expect(cell).toContainText("Disk key · 512-bit key · id");
    // the key itself is only shown on asking
    await cell.locator("button[name='export-key']").click();
    await expect(page.locator(".pm-modal code[name='key-hex']")).not.toContainText(
      /[0-9a-f]{16}/,
    );
    await page.click(".pm-modal button:has-text('Show')");
    const diskKey = (await page
      .locator(".pm-modal code[name='key-hex']")
      .textContent())!;
    expect(diskKey).toMatch(/^[0-9a-f]{128}$/);
    await page.click(".pm-modal button[name='close']");

    // enroll the machine
    const { stdout: enrollment } = await run(SIM, [
      "enroll",
      "--state",
      state,
      "--id",
      machineId,
    ]);
    await page.click("button[name='enroll-machine']");
    await page.fill(".pm-modal textarea[name='enrollment']", enrollment);
    const box = page.locator(".pm-modal input[name='disk-key']");
    const keyId = (await box.getAttribute("value"))!;
    await box.check();
    const registered = page.waitForResponse(
      (r) =>
        r.url().includes(`/boot/v1/machines/${machineId}`) &&
        r.request().method() === "PUT",
    );
    await saved(page, () =>
      page.click(".pm-modal button[name='submit-enrollment']"),
    );
    expect((await registered).status()).toBe(204);
    const machine = page.locator(`.pm-boot-machine[data-machine='${machineId}']`);
    await expect(machine).toBeVisible();
    await machine.locator("summary").click();
    await expect(machine).toContainText("Disk key");
    await expect(machine).not.toContainText("not registered");
    const download = page.waitForEvent("download");
    await machine.locator("button[name='download-vk']").click();
    const vk = path.join(dir, "vk.pub");
    await (await download).saveAs(vk);
    const sim = ["--state", state, "--vk", vk, "--key-id", keyId];

    // a normal boot, approved
    let booting = boot(sim);
    let card = await pendingRequest(page);
    await expect(card.locator("[name='check-ok']")).toBeVisible();
    await expect(card.locator("[name='pcr-match']")).toContainText(
      'match the approved set "enrolled"',
    );
    await card.locator("button[name='approve']").click();
    let result = await booting;
    expect(result.code).toBe(0);
    expect(result.out).toEqual({
      status: "approved",
      keys: [{ keyId, key: diskKey }],
    });

    // a new boot image: the PCRs differ, and approving can trust them
    booting = boot([...sim, "--change-pcr", "4"]);
    card = await pendingRequest(page);
    await expect(card.locator("[name='pcr-match']")).toContainText(
      "match no approved set",
    );
    await expect(card.locator("button[name='approve']")).toBeEnabled();
    await card.locator("button[name='approve-trust']").click();
    result = await booting;
    expect(result.code).toBe(0);
    await expect(machine).toContainText('Approved PCR set "approved');
    // and the next boot with them matches
    booting = boot([...sim, "--change-pcr", "4"]);
    card = await pendingRequest(page);
    await expect(card.locator("[name='pcr-match']")).toContainText(
      'match the approved set "approved',
    );

    // denied
    await card.locator("button[name='deny']").click();
    result = await booting;
    expect(result.code).toBe(2);
    expect(result.out).toEqual({ status: "denied", reason: "not this time" });

    // PCR 1 was only reported, but the sets kept its value, so it can be
    // enforced now, and boots still match
    await machine.locator("button:has-text('Enforced PCRs')").click();
    await expect(machine).toContainText("Enforced PCRs: 0, 1, 2, 4, 7, 11.");
    await expect(machine.locator("summary")).toHaveText(machineId);
    booting = boot([...sim, "--change-pcr", "4"]);
    card = await pendingRequest(page);
    await expect(card.locator("[name='pcr-match']")).toContainText(
      'match the approved set "approved',
    );
    await card.locator("button[name='approve']").click();
    expect((await booting).code).toBe(0);

    // all of it is in the audit log
    await machine.locator("button:has-text('Audit log')").click();
    const audit = page.locator(".pm-modal table");
    for (const event of ["registered", "request", "approved", "delivered", "updated", "denied"])
      await expect(audit).toContainText(event);
    // A portable enrollment must retain the VK already pinned by the UKI.
    await page.click(".pm-modal button[name='close']");
    await page.click("#shared-vaults button[name='setup-sharing']");
    await page.fill("#shared-vaults input[name='shared-name']", "Infrastructure");
    await page.click("#shared-vaults button:has-text('Create shared vault')");
    await expect(page.locator(".pm-shared-name")).toHaveText("Infrastructure");
    await page.click("details[name='import-export'] summary");
    const panel = page.locator("details[name='import-export']");
    await panel.locator("input[name=machine]").check();
    await expect(panel.locator("input[name=table]")).not.toBeChecked();
    await panel.locator("select").selectOption({ label: "Infrastructure" });
    await panel.getByText("Copy selection to shared vault").click();
    await expect(panel.locator("[name=backup-status]")).toContainText(
      "Copied selection",
    );
    await panel.locator("input[name=backup-pass]").fill(PASSWORD);
    await panel.locator("input[name=backup-pass-confirm]").fill(PASSWORD);
    const transfer = page.waitForEvent("download");
    await panel.locator("[name=download-selection]").click();
    const file = path.join(dir, "transfer.passman");
    await (await transfer).saveAs(file);
    await panel.locator("input[name=backup-pass]").fill(PASSWORD);
    await panel.locator("input[name=backup-pass-confirm]").fill(PASSWORD);
    const full = page.waitForEvent("download");
    await panel.locator("[name=download-backup]").click();
    const backup = path.join(dir, "full.passman");
    await (await full).saveAs(backup);
    await panel.locator("[name=import-file]").setInputFiles(backup);
    await panel.locator("[name=import-pass]").fill(PASSWORD);
    await panel.locator("[name=unlock-import]").click();
    await expect(panel.locator("[name=restore]")).toBeVisible();
    await expect(panel.locator("[name=import-preview]")).toContainText("1 table");
    await expect(panel.locator("[name=shared-copy]")).toHaveCount(1);
    await expect(panel.locator("[name=enrollment]")).toHaveValue(machineId);
    await page.goto(START);
    await page.waitForLoadState("networkidle");
    await page.fill("#login-username", owner);
    await page.fill("#login-password", PASSWORD);
    await page.click("#login input[name='submit']");
    await expect(page.locator(".pm-shared-tables")).toContainText(machineId);
    await registerAndLogin(page, uniqueUsername());
    await page.click("details[name='import-export'] summary");
    await panel.locator("[name=import-file]").setInputFiles(file);
    await panel.locator("[name=import-pass]").fill(PASSWORD);
    await panel.locator("[name=unlock-import]").click();
    await expect(panel.locator("[name=import-preview]")).toContainText(
      "0 tables",
    );
    await panel.locator("[name=enrollment]").check();
    await saved(page, () => panel.locator("[name=confirm-import]").click());
    await page.click("button[name=refresh-requests]");
    await machine.locator("summary").click();
    await expect(machine).toContainText("NOT in this vault");
    const restored = page.waitForEvent("download");
    await machine.locator("[name=download-vk]").click();
    expect(await readFile(await (await restored).path())).toEqual(
      await readFile(vk),
    );
    // Same portable backup, no server session. Substitute only the Android
    // transport, using the real Rust listener, WASM and approval UI.
    const offline = await page.context().newPage();
    await offline.goto(START);
    await offline.waitForLoadState("networkidle");
    const child = spawn(SIM, ["boot", ...sim, "--listen", "127.0.0.1:0"]);
    let received = "";
    child.stdout.on("data", (b: Buffer) => received += b.toString());
    const closed = once(child, "close");
    const [listening] = await once(child.stderr,"data");
    const port = Number(listening.toString().trim().split(":").at(-1));
    const stream = new Socket();
    try {
      await offline.exposeFunction("localTransport",async (method:string, params: Record<string,string>)=>{
        if(method==="bootInterfaces")return ["eth0"];
        if(method==="bootBegin"){
          expect(params.address).toBe("fe80::211:22ff:fe33:4455");
          stream.connect(port,"127.0.0.1");
          await once(stream,"connect");
          stream.write(Buffer.concat([Buffer.from("PMB1"),Buffer.from(params.nonce,"base64url")]));
          let data=Buffer.alloc(0);
          do { const [part]=await once(stream,"data");data=Buffer.concat([data,part]); }
          while(data.length<4 || data.length<4+data.readUInt32BE());
          return data.subarray(4).toString();
        }
        if(method==="bootAnswer"){
          const body=Buffer.from(params.response);
          const length=Buffer.alloc(4);length.writeUInt32BE(body.length);
          stream.write(Buffer.concat([length,body]));
          const [ack]=await once(stream,"data");
          expect(ack.toString()).toBe("OK");
        }
        return null;
      });
      await offline.evaluate(()=>{
        const bridge=new EventTarget();
        Object.assign(globalThis,{passmanNative:Object.assign(bridge,{
          async postMessage(raw:string){
            const {id,method,params}=JSON.parse(raw);
            const transport=(globalThis as unknown as {localTransport:(m:string,p:unknown)=>Promise<unknown>}).localTransport;
            const result=await transport(method,params);
            bridge.dispatchEvent(new MessageEvent("message",{data:JSON.stringify({id,result})}));
          },
        })});
      });
      await offline.context().setOffline(true);
      await offline.click("#open-offline");
      const dialog=offline.locator("#offline-backup");
      await dialog.locator("input[type=file]").setInputFiles(backup);
      await dialog.locator("[name=offline-pass]").fill(PASSWORD);
      await dialog.getByText("Unlock offline").click();
      const direct=dialog.locator("details").filter({hasText:"Connect for offline approval"}).first();
      await direct.locator("summary").click();
      await direct.getByPlaceholder("MAC or local IP address").fill("00:11:22:33:44:55");
      await expect(direct.locator("select")).toHaveValue("eth0");
      await direct.getByText("Connect to machine").click();
      await expect(direct).toContainText("Verified "+machineId);
      const release=direct.getByText("Release disk keys for this boot");
      await expect(release).toBeDisabled();
      await direct.locator("input[type=checkbox]").check();
      await release.click();
      await expect(direct).toContainText("acknowledged");
      await closed;
      expect(JSON.parse(received)).toEqual({status:"approved",keys:[{keyId,key:diskKey}]});
    } finally {
      stream.destroy();child.kill();await offline.context().setOffline(false);await offline.close();
    }
  });

  test("a key pair signs files and exports its certificate", async ({
    page,
  }) => {
    const dir = await mkdtemp(path.join(tmpdir(), "passman-keys-"));
    await registerAndLogin(page, uniqueUsername());
    const cell = await keyTable(page);
    await cell.focus();
    await cell.press("Enter");
    await cell.locator("select").selectOption("key-pair");
    await cell.locator("button[name='setup-key']").click();
    const dialog = page.locator(".pm-modal");
    await dialog.locator("input[name='key-label']").fill("RM4A db");
    await dialog.locator("select[name='key-algorithm']").selectOption("rsa-2048");
    await dialog.locator("button[name='generate-key']").click();
    await expect(dialog.locator("[name='key-status']")).toContainText(
      "RSA 2048 key, public key SHA-256",
    );
    await dialog.locator("input[name='cert-cn']").fill("RM4A test db");
    await dialog.locator("button[name='self-sign']").click();
    await expect(dialog.locator("[name='cert-status']")).toContainText(
      "CN=RM4A test db",
    );
    await dialog.locator("button[name='save-key']").click();
    await leaveCell(page);
    await expect(cell).toContainText("RM4A db · RSA 2048");

    // sign a file (CMS, as UEFI variable updates use)
    const file = path.join(dir, "PK.esl");
    await writeFile(file, "a signature list to sign");
    await cell.locator("button[name='sign-file']").click();
    const chooser = page.waitForEvent("filechooser");
    const download = page.waitForEvent("download");
    await page.click(".pm-modal button[name='choose-file']");
    await (await chooser).setFiles(file);
    const signature = path.join(dir, "PK.p7s");
    await (await download).saveAs(signature);
    await page.click(".pm-modal button[name='close']");
    await cell.locator("button[name='export-key']").click();
    const certDownload = page.waitForEvent("download");
    await page.click(".pm-modal button:has-text('Certificate (PEM)')");
    const cert = path.join(dir, "db.crt");
    await (await certDownload).saveAs(cert);
    expect(await readFile(cert, "utf8")).toContain("BEGIN CERTIFICATE");
    const { stderr } = await run("openssl", [
      "cms",
      "-verify",
      "-binary",
      "-inform",
      "DER",
      "-in",
      signature,
      "-content",
      file,
      "-CAfile",
      cert,
      "-purpose",
      "any",
      "-out",
      "/dev/null",
    ]);
    expect(stderr).toContain("Verification successful");
  });
});
