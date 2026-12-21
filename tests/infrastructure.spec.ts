import { test, expect } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { mkdtemp, writeFile, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

test("infrastructure enrollment, signed service settings and encrypted recovery data", async ({
  page,
}) => {
  const dir = await mkdtemp(join(tmpdir(), "passman-infra-"));
  await writeFile(
    join(dir, "config.json"),
    JSON.stringify({ ServerAccessPassword: "test" }),
  );
  await writeFile(join(dir, "policies.json"), "{}");
  const port = String(20000 + Math.floor(Math.random() * 20000));
  const server = spawn("target/debug/passman_ts_rs", [], {
    env: {
      ...process.env,
      PORT: port,
      PASSMAN_DATA_DIR: dir,
      PASSMAN_DIST_DIR: join(process.cwd(), "dist"),
    },
  });
  try {
    const url = "http://127.0.0.1:" + port + "/?server_pass=test";
    await expect
      .poll(async () =>
        fetch(url).then(
          (r) => r.status,
          () => 0,
        ),
      )
      .toBe(200);
    // Exercise the real provisioning code with only host paths, ownership
    // and the system-wide deployment lock replaced for the test.
    function issue() {
      return execFileSync(
        "python3",
        [
          "-c",
          `
import contextlib, runpy, sys
from pathlib import Path
from types import SimpleNamespace
issue = runpy.run_path("deploy/passman-deploy")["cmd_enroll_infrastructure"]
issue.__globals__.update(Lock=contextlib.nullcontext,
    load_config=lambda: {"staging": {"user": None}},
    live_data=lambda *_: Path(sys.argv[1]))
issue(SimpleNamespace(env="staging"))
`,
          dir,
        ],
        { encoding: "utf8", stdio: "pipe" },
      ).trim();
    }
    const user = "operator";
    const pass = "correct horse battery staple";
    async function login() {
      await page.goto(url);
      await page.waitForLoadState("networkidle");
      await page.fill("#login-username", user);
      await page.fill("#login-password", pass);
      await page.click("#login input[name=submit]");
      await expect(page.locator("#content")).toBeVisible();
    }
    await page.goto(url);
    await page.waitForLoadState("networkidle");
    await page.click("#login a[data-show=register]");
    await page.fill("#register input[name=username]", user);
    for (const name of ["new_pass", "confirm_new_pass"])
      await page.fill("#register input[name=" + name + "]", pass);
    await page.click("#register input[name=submit]");
    await expect(page.locator("#error-panel")).toContainText("Account created");
    const [id, secret] = issue().split(".");
    expect(() => issue()).toThrow(/already outstanding/);
    await login();
    const enroll = page.getByRole("button", { name: "Enroll infrastructure" });
    const box = page.getByPlaceholder("One-time enrollment secret");
    await box.fill(id + "." + "f".repeat(64));
    await enroll.click();
    await expect(page.locator("[name=shared-status]")).toContainText("refused");
    const creation = page.waitForRequest(
      (r) => r.method() === "POST" && r.url().includes("/shared-vaults?"),
    );
    await box.fill(id + "." + secret);
    await enroll.click();
    const cards = page.locator(".pm-shared-vault");
    await expect(cards).toHaveCount(1);
    expect(() => issue()).toThrow(/already enrolled/);
    const replay = await page.request.fetch(await creation);
    expect(replay.status()).toBe(403);
    await expect(enroll).toBeHidden();
    await expect(cards.locator("[name=writerSecret]")).toBeVisible();
    await cards.locator("[name=writerSecret]").fill("writer-test");
    await cards.locator("[name=readerSecret]").fill("reader-test");
    const saved = page.waitForResponse(
      (r) => r.url().includes("/version?") && r.request().method() === "PUT",
    );
    await page.getByText("Save infrastructure settings").click();
    expect((await saved).ok()).toBe(true);
    const wire = await readFile(
      join(dir, "server_data/.shared/vaults", id, "current"),
    );
    expect(wire.includes("writer-test")).toBe(true);
    expect(wire.includes("reader-test")).toBe(false);
    await login();
    await cards.locator(":scope > summary").click();
    await expect(enroll).toBeHidden();
    await expect(cards.locator("[name=readerSecret]")).toHaveValue(
      "reader-test",
    );
    await expect(cards.locator("[name=writerSecret]")).toHaveValue(
      "writer-test",
    );
    await page.locator("details[name=import-export] > summary").click();
    await page.uncheck("[name=backup-history]");
    await page.fill("#backup-pass", "offline lagoon tinsel marrow");
    await page.fill("#backup-pass-confirm", "offline lagoon tinsel marrow");
    const download = page.waitForEvent("download");
    await page.click("[name=download-backup]");
    const rescue = await readFile(await (await download).path());
    const file = {
      name: "recovery.passman",
      mimeType: "application/octet-stream",
      buffer: rescue,
    };
    await cards
      .getByLabel("Recovery copy", { exact: true })
      .setInputFiles(file);
    await cards.getByPlaceholder("Recovery copy password").fill("offline lagoon tinsel marrow");
    const activated = page.waitForResponse(
      (r) => r.url().includes("/version?") && r.request().method() === "PUT",
    );
    await cards.getByText("Verify copy and activate key").click();
    expect((await activated).ok()).toBe(true);
    await expect(cards).toContainText("Active backup recipient");
    const makeArchive = () =>
      execFileSync(
        "python3",
        [
          "-c",
          `
import runpy,sys,os
from pathlib import Path
p=Path(sys.argv[1])
tool=runpy.run_path("deploy/passman-deploy")["archive_data"]
(p/"staging").mkdir(exist_ok=True)
(p/"release/bin").mkdir(parents=True, exist_ok=True)
if not (p/"release/bin/passman_ts_rs").exists(): (p/"release/bin/passman_ts_rs").symlink_to(Path("target/debug/passman_ts_rs").resolve())
tool.__globals__.update(BACKUPS=p,live_link=lambda env:p,live=lambda *_:("test","live"))
print(tool("staging",{"keepBackups":15},p))
`,
          dir,
        ],
        { encoding: "utf8" },
      ).trim();
    const archive = makeArchive();
    expect(archive).toMatch(/\.pmbackup$/);
    const personal = join(dir, "private.passman");
    await writeFile(personal, rescue);
    const desktop = execFileSync(
      "target/debug/passman_ts_rs",
      ["--recover", personal, archive],
      { input: JSON.stringify(["", "offline lagoon tinsel marrow"]) },
    );
    async function saveChange(label: string) {
      const saved = page.waitForResponse(
        (r) => r.url().includes("/version?") && r.request().method() === "PUT",
      );
      await cards.getByText(label, { exact: true }).click();
      expect((await saved).ok()).toBe(true);
    }
    await cards
      .getByLabel("Recovery copy", { exact: true })
      .setInputFiles(file);
    await cards.getByPlaceholder("Recovery copy password").fill("offline lagoon tinsel marrow");
    await saveChange("Verify recovery copy");
    await saveChange("Prepare new backup key pair");
    await expect(cards).toContainText("Verify copy and activate key");
    await page.check("[name=backup-mode][value=account]");
    await page.fill("#backup-pass", pass);
    const second = page.waitForEvent("download");
    await page.click("[name=download-backup]");
    const rotated = join(dir, "rotated.passman");
    await (await second).saveAs(rotated);
    await cards
      .getByLabel("Recovery copy", { exact: true })
      .setInputFiles(rotated);
    await cards.getByPlaceholder("Original username").fill(user);
    await cards.getByPlaceholder("Recovery copy password").fill(pass);
    await saveChange("Verify copy and activate key");
    const newer = makeArchive();
    expect(() =>
      execFileSync(
        "target/debug/passman_ts_rs",
        ["--recover", personal, newer],
        { input: JSON.stringify(["", "offline lagoon tinsel marrow"]), stdio: "pipe" },
      ),
    ).toThrow();
    const recover = (path: string) =>
      execFileSync("target/debug/passman_ts_rs", ["--recover", rotated, path], {
        input: JSON.stringify([user, pass]),
      });
    expect(recover(archive)).toEqual(desktop);
    expect(recover(newer).length).toBeGreaterThan(0);
    const encrypted = await readFile(archive);
    expect(encrypted.includes("writer-test")).toBe(false);
    await page.goto(url);
    await page.waitForLoadState("networkidle");
    await page.context().setOffline(true);
    await page.click("#open-offline");
    const offline = page.locator("#offline-backup");
    await offline.locator("input[type=file]").setInputFiles(file);
    await offline.locator("input[accept='.pmbackup']").setInputFiles(archive);
    await offline.locator("[name=offline-pass]").fill("offline lagoon tinsel marrow");
    await offline.getByText("Unlock offline").click();
    const restored = page.waitForEvent("download");
    await offline
      .getByText("Verify and download unencrypted deployment archive")
      .click();
    const path = await (await restored).path();
    expect(await readFile(path)).toEqual(desktop);
    const data = execFileSync("tar", [
      "--zstd",
      "-xOf",
      path,
      "server_data/.shared/vaults/" + id + "/current",
    ]);
    expect(data.includes("writer-test")).toBe(true);
    expect(data.includes("reader-test")).toBe(false);
  } finally {
    server.kill();
    await rm(dir, { recursive: true, force: true });
  }
});
