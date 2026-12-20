import { test, expect } from "@playwright/test";
import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, cp, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";

test("verified browser loads signed assets and refuses changed code", async ({
  page,
}) => {
  const dir = await mkdtemp(join(tmpdir(), "passman-release-"));
  const binary = resolve("target/debug/passman-release");
  const bundle = join(dir, "bundle");
  const key = join(dir, "owner.seed"),
    pub = join(dir, "owner.pub");
  try {
    await cp("dist", join(bundle, "dist"), { recursive: true });
    await writeFile(join(bundle, "RELEASE"), "commit=1234567");
    execFileSync(binary, ["keygen", key, pub]);
    execFileSync(binary, ["sign", key, bundle]);
    const child = spawn("python3", [
      "-I",
      "scripts/verified-client.py",
      binary,
      pub,
      bundle,
    ]);
    try {
      const [msg] = await Promise.race([
        once(child.stdout, "data"),
        once(child, "exit").then(() => {
          throw new Error("verified client failed");
        }),
      ]);
      const url = String(msg).match(/http:\/\/127\.0\.0\.1:\d+\//)![0];
      await page.goto(url);
      await page.click("#open-offline");
      await expect(page.locator("#offline-backup")).toBeVisible();
      await writeFile(join(bundle, "dist", "index.html"), "tampered");
      await page.reload();
      await expect(page.locator("#open-offline")).toBeVisible();
      expect(() =>
        execFileSync(binary, ["verify", pub, bundle], { stdio: "pipe" }),
      ).toThrow();
      expect(() =>
        execFileSync(
          "python3",
          ["-I", "scripts/verified-client.py", binary, pub, bundle],
          { stdio: "pipe", timeout: 5000 },
        ),
      ).toThrow(/failed/);
    } finally {
      child.kill();
    }
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
});
