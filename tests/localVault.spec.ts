import { test, expect } from "@playwright/test";
import { execFileSync } from "node:child_process";
import { mkdtemp, mkdir, writeFile, rm, readFile } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";

test("offline device vault, file roundtrip and owner signature interoperate with the CLI", async ({
  page,
}) => {
  const dir = await mkdtemp(join(tmpdir(), "owner-test-"));
  try {
    const bundle = join(dir, "release"),
      pub = join(dir, "owner.pub"),
      manifest = join(bundle, "MANIFEST.json");
    await mkdir(join(bundle, "bin"), { recursive: true });
    await mkdir(join(bundle, "dist"));
    for (const path of ["RELEASE", "bin/passman_ts_rs", "dist/index.html"])
      await writeFile(join(bundle, path), "commit=abcdef1");
    const cli = "target/debug/passman-release";
    execFileSync(cli, ["prepare", bundle, manifest]);
    await page.goto("/");
    await page.waitForLoadState("networkidle");
    await page.context().setOffline(true);
    await page.click("#open-offline");
    const box = page.locator("#offline-backup");
    await box
      .getByPlaceholder("New offline password")
      .fill("offline quartz meadow lantern");
    await box
      .getByPlaceholder("Confirm offline password")
      .fill("offline quartz meadow lantern");
    await box.getByText("Create offline vault").click();
    await box.getByText("Add Table").click();
    await box.locator(".pm-card-name").fill("My secrets");
    await box.getByText("Add Column", { exact: true }).click();
    await box.getByPlaceholder("e.g. Username").fill("Username");
    await box
      .locator("#pm-modal")
      .getByText("Add Column", { exact: true })
      .last()
      .click();
    await box.getByText("Add Row").click();
    await box.getByText(/Release signing ·/).click();
    await expect(box.getByText("Generate release signing key")).toBeDisabled();
    await box.getByLabel(/I trust this web client/).check();
    await box.getByText("Generate release signing key").click();
    const save = async (text: string, path: string) => {
      const event = page.waitForEvent("download");
      await box.getByText(text, { exact: true }).click();
      await (await event).saveAs(path);
    };
    await expect(box.getByText("Export owner.pub")).toHaveCount(0);
    await box.getByPlaceholder("Device vault name").fill("Test");
    await box.getByText("Save on device").click();
    await expect(box).toContainText("Encrypted copy saved");
    const path = join(dir, "vault.passman");
    await save("Save encrypted file", path);
    expect(await readFile(path, "utf8")).not.toContain("My secrets");
    await box.getByText("Close backup").click();
    await page.click("#open-offline");
    await box.getByText("Open device vault · Test").click();
    await box
      .locator("[name=offline-pass]")
      .fill("offline quartz meadow lantern");
    await box.getByText("Unlock offline").click();
    await expect(box.locator(".pm-card-name")).toHaveText("My secrets");
    await box.getByText(/Release signing ·/).click();
    await box.getByLabel(/I trust this web client/).check();
    await save("Export owner.pub", pub);
    await box.getByLabel("MANIFEST.json").setInputFiles(manifest);
    await box.getByText("Inspect manifest").click();
    page.once("dialog", (d) => d.accept());
    await save("Sign inspected manifest", join(bundle, "MANIFEST.sig"));
    execFileSync(cli, ["verify", pub, bundle]);
    await box
      .getByLabel("MANIFEST.sig")
      .setInputFiles(join(bundle, "MANIFEST.sig"));
    await box.getByText("Verify manifest signature").click();
    await expect(box).toContainText("Valid owner signature");
    await expect(box.locator("tbody tr")).toHaveCount(1);
    const wrong = await readFile(join(bundle, "MANIFEST.sig"));
    wrong[0] ^= 1;
    await box.getByLabel("MANIFEST.sig").setInputFiles({
      name: "bad.sig",
      mimeType: "application/octet-stream",
      buffer: wrong,
    });
    await box.getByText("Verify manifest signature").click();
    await expect(box).toContainText("bad Ed25519 signature");
    await box.getByText("Close backup").click();
    await page.click("#open-offline");
    await box.locator("input[type=file]").setInputFiles(path);
    await box
      .locator("[name=offline-pass]")
      .fill("offline quartz meadow lantern");
    await box.getByText("Unlock offline").click();
    await expect(box.locator(".pm-card-name")).toHaveText("My secrets");
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});

test("a stale device copy cannot overwrite a newer encrypted save", async ({
  page,
  context,
}) => {
  const other = await context.newPage();
  for (const current of [page, other]) {
    await current.goto("/");
    await current.waitForLoadState("networkidle");
    await current.click("#open-offline");
    const dialog = current.locator("#offline-backup");
    if (current === page) {
      await dialog
        .getByPlaceholder("New offline password")
        .fill("local cobalt fennel harbor");
      await dialog
        .getByPlaceholder("Confirm offline password")
        .fill("local cobalt fennel harbor");
      await dialog.getByText("Create offline vault").click();
      await dialog.getByPlaceholder("Device vault name").fill("Independent");
      await dialog.getByText("Save on device").click();
      await expect(dialog).toContainText("Encrypted copy saved");
    } else {
      await dialog.getByText("Open device vault · Independent").click();
      await dialog
        .locator("[name=offline-pass]")
        .fill("local cobalt fennel harbor");
      await dialog.getByText("Unlock offline").click();
      await expect(dialog.getByText("Save on device")).toBeVisible();
    }
  }
  for (const current of [page, other]) {
    const dialog = current.locator("#offline-backup");
    await dialog.getByText("Add Table").click();
    await dialog.getByText("Save on device").click();
    await expect(dialog).toContainText(
      current === page ? "Encrypted copy saved" : "Device copy changed",
    );
  }
});

test("a weak offline password is refused", async ({ page }) => {
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await page.click("#open-offline");
  const box = page.locator("#offline-backup");
  await box.getByPlaceholder("New offline password").fill("temp-test");
  await box.getByPlaceholder("Confirm offline password").fill("temp-test");
  await box.getByText("Create offline vault").click();
  await expect(box).toContainText("Offline password too weak");
  await expect(box).toContainText("minimum 4/4");
  await expect(box.getByText("Add Table")).toHaveCount(0);
});

test("repeated Escape keeps edits and auto-lock preserves an encrypted draft", async ({
  page,
}) => {
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await page.click("#open-offline");
  const box = page.locator("#offline-backup");
  await box
    .getByPlaceholder("New offline password")
    .fill("temporary walnut glacier piano");
  await box
    .getByPlaceholder("Confirm offline password")
    .fill("temporary walnut glacier piano");
  await box.getByText("Create offline vault").click();
  await box.getByText("Add Table").click();
  for (let i = 0; i < 2; i++) {
    page.once("dialog", (d) => d.dismiss());
    await page.keyboard.press("Escape");
    await expect(box).toBeVisible();
  }
  await box.locator(".pm-card-name").fill("Uncommitted");
  await page.evaluate(() =>
    window.dispatchEvent(new PageTransitionEvent("pagehide")),
  );
  await expect(box).toBeHidden();
  await page.click("#open-offline");
  await box.getByText(/Open device vault · Unsaved/).click();
  await box
    .locator("[name=offline-pass]")
    .fill("temporary walnut glacier piano");
  await box.getByText("Unlock offline").click();
  await expect(box.locator(".pm-card-name")).toHaveText("Uncommitted");
});

test("a blocked device store leaves an encrypted draft download", async ({
  page,
}) => {
  await page.addInitScript(() => {
    Object.defineProperty(window, "indexedDB", {
      get() {
        throw new Error("Unavailable");
      },
    });
  });
  await page.goto("/");
  await page.waitForLoadState("networkidle");
  await page.click("#open-offline");
  const box = page.locator("#offline-backup");
  await box
    .getByPlaceholder("New offline password")
    .fill("temporary walnut glacier piano");
  await box
    .getByPlaceholder("Confirm offline password")
    .fill("temporary walnut glacier piano");
  await box.getByText("Create offline vault").click();
  await box.getByText("Add Table").click();
  await box.locator(".pm-card-name").fill("Draft table");
  await page.evaluate(() =>
    window.dispatchEvent(new PageTransitionEvent("pagehide")),
  );
  await page.click("#open-offline");
  const download = page.waitForEvent("download");
  await box.getByText("Download unsaved encrypted draft").click();
  const path = await (await download).path();
  expect(await readFile(path, "utf8")).not.toContain("Draft table");
  await box.locator("input[type=file]").setInputFiles(path);
  await box
    .locator("[name=offline-pass]")
    .fill("temporary walnut glacier piano");
  await box.getByText("Unlock offline").click();
  await expect(box.locator(".pm-card-name")).toHaveText("Draft table");
});
