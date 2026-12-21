import { test, expect, type Page } from "@playwright/test";

/**
 * ?server_pass=test auto-fills the Server Password field via main.ts URL param
 * handling (ServerAccessPassword in config.json is "test").
 */
const START = "/?server_pass=test";

/** Log in with the known test user and wait for the content area to appear. */
async function login(page: Page): Promise<void> {
  await page.goto(START);
  // Wait for WASM binary to finish loading before interacting
  await page.waitForLoadState("networkidle");
  await page.fill("#login-username", "abcd");
  await page.fill("#login-password", "1234");
  await page.click("#login input[name='submit']");
  // Argon2 key derivation + network round-trip can take several seconds
  await expect(page.locator("#content")).toBeVisible({ timeout: 30_000 });
}

test.describe("Auth card", () => {
  test("visible on page load, content hidden", async ({ page }) => {
    await page.goto(START);
    await expect(page.locator(".pm-auth-card")).toBeVisible();
    await expect(page.locator("#login")).toBeVisible();
    await expect(page.locator("#content")).not.toBeVisible();
  });

  test("Register tab switches view, Login tab switches back", async ({
    page,
  }) => {
    await page.goto(START);
    // Scope clicks to the visible parent div to avoid ambiguous matches
    await page.click("#login .pm-auth-tab:has-text('Register')");
    await expect(page.locator("#register")).toBeVisible();
    await expect(page.locator("#login")).not.toBeVisible();
    await page.click("#register .pm-auth-tab:has-text('Login')");
    await expect(page.locator("#login")).toBeVisible();
    await expect(page.locator("#register")).not.toBeVisible();
  });

  test("eye icon toggles password field type", async ({ page }) => {
    await page.goto(START);
    const pass = page.locator("#login-password");
    await expect(pass).toHaveAttribute("type", "password");
    // Click the show-toggle label inside #login
    await page.locator("#login .pm-show-toggle").click();
    await expect(pass).toHaveAttribute("type", "text");
    await page.locator("#login .pm-show-toggle").click();
    await expect(pass).toHaveAttribute("type", "password");
  });
});

test.describe("Login flow", () => {
  test("valid credentials hide auth wrap and show content", async ({
    page,
  }) => {
    await login(page);
    await expect(page.locator(".pm-auth-wrap")).not.toBeVisible();
    await expect(page.locator(".pm-app-bar")).toBeVisible();
  });

  test("app bar contains brand, Save, and Logout after login", async ({
    page,
  }) => {
    await login(page);
    await expect(page.locator(".pm-app-bar-brand")).toContainText("Passman");
    await expect(page.locator("button[name='save']")).toBeVisible();
    await expect(page.locator("button[name='logout']")).toBeVisible();
  });

  test("data area is attached after login", async ({ page }) => {
    await login(page);
    await expect(page.locator("div[name='data']")).toBeAttached();
  });

  test("password generator section visible after login", async ({ page }) => {
    await login(page);
    await expect(
      page.locator(".pm-section-label", { hasText: "Password Generator" }),
    ).toBeVisible();
    await expect(page.locator("#passgen-panel")).toBeVisible();
  });

  test("change password section is present and expandable", async ({
    page,
  }) => {
    await login(page);
    const details = page.locator("details[name='change-password']");
    await expect(details).toBeAttached();
    // Open the collapsible
    await details.locator("summary").click();
    await expect(page.locator("#chg-current-pass")).toBeVisible();
  });
});

test.describe("Logout flow", () => {
  test("logout restores auth card on Login tab", async ({ page }) => {
    await login(page);
    await page.click("button[name='logout']");
    await expect(page.locator(".pm-auth-wrap")).toBeVisible();
    await expect(page.locator("#login")).toBeVisible();
    await expect(page.locator("#register")).not.toBeVisible();
    await expect(page.locator("#content")).not.toBeVisible();
  });

  test("can log in again after logging out", async ({ page }) => {
    await login(page);
    await page.click("button[name='logout']");
    await expect(page.locator(".pm-auth-wrap")).toBeVisible();
    // Second login
    await login(page);
    await expect(page.locator(".pm-app-bar")).toBeVisible();
  });
});

test("weak master passwords are rejected on registration and change", async ({ page }) => {
  await page.goto(START);
  await page.waitForLoadState("networkidle");
  await page.click("#login .pm-auth-tab:has-text('Register')");
  await page.fill("#register input[name=username]", "weak-test");
  await page.fill("#register input[name=new_pass]", "password");
  await page.fill("#register input[name=confirm_new_pass]", "password");
  await page.click("#register input[name=submit]");
  await expect(page.locator("#error-panel")).toContainText("minimum 4/4");

  await login(page);
  await page.click("details[name='change-password'] summary");
  await page.fill("#chg-current-pass", "1234");
  await page.fill("#chg-new-pass", "password");
  await page.fill("#chg-confirm-pass", "password");
  await page.click("input[name='submit-chg-pass']");
  await expect(page.locator("span[name='chg-pass-status']")).toContainText("minimum 4/4");
});

test("names and passwords typed in another Unicode form still log in", async ({
  page,
}) => {
  // Registered with composed letters, logged in with decomposed and
  // full-width ones: NFKC makes them the same account and the same keys.
  const suffix = String(Date.now()).slice(-6);
  const name = (e: string) => `Jos${e}${suffix}`;
  const password = (e: string, space: string) =>
    `cr${e}me br${e}l${e}e${space}walnut harbor quince`;
  await page.goto(START);
  await page.waitForLoadState("networkidle");
  await page.click("#login .pm-auth-tab:has-text('Register')");
  await page.fill("#register input[name=username]", name("\u00e9"));
  await page.fill("#register input[name=new_pass]", password("\u00e8", " "));
  await page.fill(
    "#register input[name=confirm_new_pass]",
    password("\u00e8", " "),
  );
  await page.click("#register input[name=submit]");
  await expect(page.locator("#error-panel")).toContainText("Account created");

  await page.goto(START);
  await page.waitForLoadState("networkidle");
  await page.fill("#login-username", name("e\u0301"));
  await page.fill("#login-password", password("e\u0300", "\u00a0"));
  await page.click("#login input[name='submit']");
  await expect(page.locator("#content")).toBeVisible({ timeout: 30_000 });

  // The server only accepts the normalized spelling.
  const response = await page.request.get(
    `/pass-table?username=${encodeURIComponent("\uff2a\uff4f\uff53\u00e9")}`,
    {
      headers: {
        "Passman-Server-Pass": "test",
        "Passman-Kdf": "1",
        "Passman-Auth-Key": "A".repeat(86),
      },
    },
  );
  expect(response.status()).toBe(400);
  expect(await response.text()).toContain("NFKC");
});
