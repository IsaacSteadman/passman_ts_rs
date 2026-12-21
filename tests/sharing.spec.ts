import { mergeVaults } from "../frontend/merge";
import { test, expect, type Browser, type Page } from "@playwright/test";

/**
 * End-to-end tests of shared vaults: verifying each other (QR codes and
 * safety numbers), sharing, permissions, member changes (which start a new
 * epoch with a new key), leaving, and working offline. Each test registers
 * its own users.
 */
const START = "/?server_pass=test";
const PASSWORD = "correct horse battery staple";

function uniqueUsername(): string {
  return `s${Date.now()}${Math.floor(Math.random() * 1e6)}`;
}

async function register(page: Page, username: string): Promise<void> {
  await page.goto(START);
  await page.waitForLoadState("networkidle");
  await page.click("#login .pm-auth-tab:has-text('Register')");
  await page.fill("#register input[name='username']", username);
  await page.fill("#register input[name='new_pass']", PASSWORD);
  await page.fill("#register input[name='confirm_new_pass']", PASSWORD);
  await page.click("#register input[name='submit']");
  await expect(page.locator("#error-panel")).toContainText("Account created");
}

async function login(
  page: Page,
  username: string,
  { remember = false } = {},
): Promise<void> {
  await page.goto(START);
  await page.waitForLoadState("networkidle");
  await page.fill("#login-username", username);
  await page.fill("#login-password", PASSWORD);
  if (remember) await page.check("#login input[name='remember']");
  await page.click("#login input[name='submit']");
  await expect(page.locator("#content")).toBeVisible();
}

/** Registers and logs in a new user with sharing set up. */
async function sharingUser(
  browser: Browser,
  { remember = false } = {},
): Promise<{ page: Page; name: string }> {
  const name = uniqueUsername();
  const page = await (await browser.newContext()).newPage();
  await register(page, name);
  await login(page, name, { remember });
  const published = page.waitForResponse(
    (r) => r.url().includes("/identity?") && r.request().method() === "PUT",
  );
  await page.click("#shared-vaults button[name='setup-sharing']");
  await published;
  await expect(
    page.locator("#shared-vaults [name='sharing-fingerprint']"),
  ).toContainText("fingerprint:");
  return { page, name };
}

const modal = (page: Page) => page.locator(".pm-verify-modal");

async function openVerify(page: Page, name: string): Promise<void> {
  await page.fill("#shared-vaults input[name='verify-username']", name);
  await page.click("#shared-vaults button:has-text('Verify someone')");
  await expect(modal(page)).toBeVisible();
}

/** `scanner` verifies `shower` by scanning (a photo of) their QR code. */
async function verifyByQr(
  scanner: Page,
  shower: { page: Page; name: string },
): Promise<void> {
  await shower.page.click("#shared-vaults button[name='show-my-code']");
  const png = await modal(shower.page).locator(".pm-qr").screenshot();
  await modal(shower.page).locator("button:has-text('Close')").click();

  await openVerify(scanner, shower.name);
  await modal(scanner)
    .locator("input[name='qr-photo']")
    .setInputFiles({ name: "code.png", mimeType: "image/png", buffer: png });
  await expect(modal(scanner).locator(".pm-verify-result")).toContainText(
    `${shower.name} is verified`,
  );
  await modal(scanner).locator("button:has-text('Close')").click();
}

/** The safety number `page` shows for verifying `name`. */
async function safetyNumber(page: Page, name: string): Promise<string> {
  await openVerify(page, name);
  return (await modal(page).locator(".pm-safety-number").textContent())!;
}

const vaultCard = (page: Page, name: string) =>
  page.locator("#shared-vaults .pm-shared-vault", {
    has: page.locator(".pm-shared-name", { hasText: name }),
  });

/** Runs `action` and waits for the shared vault save it triggers. */
async function savedShared(
  page: Page,
  action: () => Promise<void>,
  status = 200,
): Promise<void> {
  const done = page.waitForResponse(
    (r) =>
      /\/shared-vaults\/[0-9a-f]+\/version/.test(r.url()) &&
      r.request().method() === "PUT" &&
      r.status() === status,
  );
  await action();
  await done;
}

/** Applies the member changes made in `card`, starting a new epoch. */
async function applyMembers(page: Page, vault: string): Promise<void> {
  const done = page.waitForResponse(
    (r) =>
      /\/shared-vaults\/[0-9a-f]+\/records/.test(r.url()) &&
      r.request().method() === "POST" &&
      r.status() === 200,
  );
  await vaultCard(page, vault).locator("button[name='apply-members']").click();
  await done;
}

async function renameTable(
  page: Page,
  vault: string,
  index: number,
  name: string,
) {
  const nameEl = vaultCard(page, vault).locator(".pm-card-name").nth(index);
  await nameEl.fill(name);
  await nameEl.press("Enter");
}

async function createVault(page: Page, name: string): Promise<void> {
  await page.fill("#shared-vaults input[name='shared-name']", name);
  await page.click("#shared-vaults button:has-text('Create shared vault')");
  await expect(vaultCard(page, name)).toHaveAttribute("open", "");
}

const member = (page: Page, vault: string, name: string) =>
  vaultCard(page, vault).locator(`.pm-member-list li[data-username='${name}']`);

/** Accepts the invitation to `vault` (the inviter must be verified). */
async function acceptInvitation(page: Page, vault: string): Promise<void> {
  const card = vaultCard(page, vault);
  await expect(card.locator(":scope > summary .pm-shared-meta")).toContainText(
    "Invitation from",
  );
  await card.locator(":scope > summary").click();
  // recorded in the user's own vault
  const saved = page.waitForResponse(
    (r) =>
      r.url().includes("/pass-table?") &&
      r.request().method() === "PUT" &&
      r.status() === 200,
  );
  await card.locator("button[name='accept-invitation']").click();
  await saved;
}

test.describe("Shared vaults", () => {
  test("verified members share a vault, with permissions and new keys on member changes", async ({
    browser,
  }) => {
    const alice = await sharingUser(browser);
    const bob = await sharingUser(browser);

    // alice verifies bob in person (QR); bob verifies alice on a call
    await verifyByQr(alice.page, bob);
    const bobSees = await safetyNumber(bob.page, alice.name);
    const aliceSees = await safetyNumber(alice.page, bob.name);
    expect(bobSees).toMatch(/^(\d{5} ){11}\d{5}$/);
    expect(aliceSees).toBe(bobSees);
    await modal(alice.page).locator("button:has-text('Close')").click();
    await modal(bob.page).locator("button:has-text('It matches')").click();
    await expect(modal(bob.page).locator(".pm-verify-result")).toContainText(
      "is verified",
    );
    await modal(bob.page).locator("button:has-text('Close')").click();

    // alice creates a vault with a table, then adds bob
    await createVault(alice.page, "Family");
    const card = vaultCard(alice.page, "Family");
    await savedShared(alice.page, () =>
      card.locator("button:has-text('Add Table')").click(),
    );
    await savedShared(alice.page, () =>
      renameTable(alice.page, "Family", 0, "Wifi"),
    );
    // the personal vault is separate
    await expect(
      alice.page.locator("div[name='data'] .pm-card-name"),
    ).toHaveCount(0);
    await card.locator("select[name='add-member']").selectOption(bob.name);
    await card.locator(".pm-add-member button:has-text('Add')").click();
    await applyMembers(alice.page, "Family");
    await expect(member(alice.page, "Family", bob.name)).toContainText(
      "✓ verified by you",
    );

    // bob sees it after logging in again, as an invitation from alice
    // (whom he verified), and once he accepts it he can edit it
    await login(bob.page, bob.name);
    const bobCard = vaultCard(bob.page, "Family");
    await expect(bobCard.locator(".pm-card-name")).toHaveCount(0);
    await acceptInvitation(bob.page, "Family");
    await expect(
      bobCard.locator(":scope > summary .pm-shared-meta"),
    ).toContainText("Can edit · 2 members");
    await expect(bobCard.locator(".pm-card-name")).toHaveText(["Wifi"]);
    await expect(member(bob.page, "Family", alice.name)).toContainText(
      "✓ verified by you",
    );
    await expect(bobCard.locator(".pm-unverified-managers")).toHaveCount(0);
    await savedShared(bob.page, () =>
      bobCard.locator("button:has-text('Add Table')").click(),
    );
    await savedShared(bob.page, () =>
      renameTable(bob.page, "Family", 1, "From Bob"),
    );

    // bob only sees the history from when he joined
    await bobCard.locator(".pm-history-details summary").click();
    await expect(bobCard.locator(".pm-history-list")).toContainText(
      'Renamed table "New Table" → "From Bob"',
    );
    await expect(bobCard.locator(".pm-history-list")).not.toContainText(
      '"New Table" → "Wifi"',
    );
    await card.locator(".pm-history-details summary").click();
    await expect(card.locator(".pm-history-list")).toContainText(
      '"New Table" → "Wifi"',
    );
    // history from before the members changed can't be deleted
    await expect(card.locator(".pm-history-list")).toContainText(
      "can't be deleted",
    );
    await expect(card.locator(".pm-history-list input")).toHaveCount(0);

    // bob deletes an entry from this epoch's history
    const bobHistory = bobCard.locator(".pm-history-list");
    await bobHistory
      .locator(".pm-history-entry", { hasText: "Added table" })
      .locator("input")
      .check();
    bob.page.once("dialog", (d) => d.accept());
    await savedShared(bob.page, () =>
      bobHistory.locator("button[name='history-delete']").click(),
    );
    await expect(bobHistory).not.toContainText("Added table");
    await expect(bobHistory).toContainText('"New Table" → "From Bob"');

    // alice's stale session merges bob's change when she saves
    await savedShared(
      alice.page,
      () => renameTable(alice.page, "Family", 0, "Home Wifi"),
      412,
    );
    await expect(card.locator(".pm-card-name")).toHaveText([
      "Home Wifi",
      "From Bob",
    ]);

    // alice makes bob read-only
    await member(alice.page, "Family", bob.name)
      .locator("label:has-text('can edit') input")
      .uncheck();
    await applyMembers(alice.page, "Family");
    await login(bob.page, bob.name);
    await expect(
      bobCard.locator(":scope > summary .pm-shared-meta"),
    ).toContainText("Read only");
    await bobCard.locator(":scope > summary").click();
    await expect(bobCard.locator(".pm-card-name")).toHaveText([
      "Home Wifi",
      "From Bob",
    ]);
    await expect(bobCard.locator("button:has-text('Add Table')")).toHaveCount(
      0,
    );
    await expect(bobCard.locator(".pm-add-member")).toHaveCount(0);

    // and then removes him
    await member(alice.page, "Family", bob.name)
      .locator("button:has-text('Remove')")
      .click();
    await applyMembers(alice.page, "Family");
    await login(bob.page, bob.name);
    await expect(
      bob.page.locator("#shared-vaults .pm-empty-note"),
    ).toContainText("No shared vaults yet");
  });

  test("only verified people can be added, and members who leave are removed by a manager", async ({
    browser,
  }) => {
    const alice = await sharingUser(browser);
    const carol = await sharingUser(browser);
    await createVault(alice.page, "Work");
    const card = vaultCard(alice.page, "Work");
    await expect(card.locator(".pm-add-member")).toContainText(
      "verify them first",
    );

    await safetyNumber(alice.page, carol.name);
    await modal(alice.page).locator("button:has-text('It matches')").click();
    await modal(alice.page).locator("button:has-text('Close')").click();
    await card.locator("select[name='add-member']").selectOption(carol.name);
    await card.locator(".pm-add-member button:has-text('Add')").click();
    await applyMembers(alice.page, "Work");

    // carol gets an invitation she can't accept until she verifies alice;
    // she declines it instead
    await login(carol.page, carol.name);
    const carolCard = vaultCard(carol.page, "Work");
    await carolCard.locator(":scope > summary").click();
    await expect(carolCard.locator(".pm-unverified-managers")).toContainText(
      `first verify ${alice.name}'s identity`,
    );
    await expect(
      carolCard.locator("button[name='accept-invitation']"),
    ).toBeDisabled();
    carol.page.once("dialog", (dialog) => dialog.accept());
    const declined = carol.page.waitForResponse(
      (r) => /\/leave/.test(r.url()) && r.request().method() === "POST",
    );
    await carolCard.locator("button[name='decline-invitation']").click();
    expect((await declined).status()).toBe(200);
    await expect(carolCard).toHaveCount(0);

    // alice's browser removes her (with a new key) when it next loads
    const removed = alice.page.waitForResponse(
      (r) => /\/records/.test(r.url()) && r.request().method() === "POST",
    );
    await login(alice.page, alice.name);
    expect((await removed).status()).toBe(200);
    await vaultCard(alice.page, "Work").locator(":scope > summary").click();
    await expect(member(alice.page, "Work", carol.name)).toHaveCount(0);

    // deleting the vault
    alice.page.once("dialog", (dialog) => dialog.accept());
    await vaultCard(alice.page, "Work")
      .locator("button:has-text('Delete shared vault')")
      .click();
    await expect(vaultCard(alice.page, "Work")).toHaveCount(0);
  });

  test("a remembered account's shared vaults can be edited offline", async ({
    browser,
  }) => {
    const alice = await sharingUser(browser, { remember: true });
    const page = alice.page;
    await page.evaluate(() => navigator.serviceWorker.ready);
    await page.waitForFunction(
      () => navigator.serviceWorker.controller != null,
    );
    await createVault(page, "Trip");
    await savedShared(page, () =>
      vaultCard(page, "Trip").locator("button:has-text('Add Table')").click(),
    );
    await page.click("button[name='logout']");

    const unlock = async () => {
      await page.click(`.pm-account:has-text('${alice.name}')`);
      await page.fill("#unlock-password", PASSWORD);
      await page.click("#remembered input[name='unlock']");
    };
    // offline: the vault is opened from the device and can be changed
    await page.context().setOffline(true);
    await page.reload();
    await unlock();
    const card = vaultCard(page, "Trip");
    await card.locator(":scope > summary").click();
    await renameTable(page, "Trip", 0, "Edited Offline");
    await expect(card.locator(".pm-chg-pass-status").first()).toContainText(
      "Offline — changes are kept on this device",
    );

    // the change survives closing the app
    await page.reload();
    await unlock();
    await vaultCard(page, "Trip").locator(":scope > summary").click();
    await expect(vaultCard(page, "Trip").locator(".pm-card-name")).toHaveText([
      "Edited Offline",
    ]);

    // back online: it's saved
    await savedShared(page, () => page.context().setOffline(false));
    const other = await (await browser.newContext()).newPage();
    await login(other, alice.name);
    await vaultCard(other, "Trip").locator(":scope > summary").click();
    await expect(vaultCard(other, "Trip").locator(".pm-card-name")).toHaveText([
      "Edited Offline",
    ]);
  });
});

test("a gap blocks manager rotation and preserves offline edits until verified re-acceptance", async ({
  browser,
}) => {
  test.setTimeout(120_000);
  const alice = await sharingUser(browser, { remember: true });
  const bob = await sharingUser(browser);
  const { page } = alice;
  await verifyByQr(page, bob);
  await createVault(page, "Trip");
  const card = vaultCard(page, "Trip");
  await savedShared(page, () =>
    card.locator("button:has-text('Add Table')").click(),
  );
  await page.context().setOffline(true);
  await renameTable(page, "Trip", 0, "Offline change");
  await expect(card).toContainText("Offline — changes are kept");

  // A second device creates two epochs and Bob signs a leave in the last.
  const other = await browser.newPage();
  await login(other, alice.name);
  const remote = vaultCard(other, "Trip");
  await remote.locator(":scope > summary").click();
  await remote.locator("select[name='add-member']").selectOption(bob.name);
  await remote.locator(".pm-add-member button:has-text('Add')").click();
  await applyMembers(other, "Trip");
  await member(other, "Trip", bob.name)
    .locator("label:has-text('can edit') input")
    .uncheck();
  await applyMembers(other, "Trip");
  await login(bob.page, bob.name);
  const invitation = vaultCard(bob.page, "Trip");
  await invitation.locator(":scope > summary").click();
  bob.page.once("dialog", (dialog) => dialog.accept());
  await invitation.locator("button[name=decline-invitation]").click();
  await expect(invitation).toHaveCount(0);

  // Simulate bounded retention. Even a valid signed leave must not trigger
  // rotation when the server substitutes a standalone anchor for the chain.
  const writes: string[] = [];
  async function prune(target: Page) {
    await target.route(/\/shared-vaults\/[0-9a-f]+\/records/, async (route) => {
      if (route.request().method() !== "GET") return route.continue();
      const response = await route.fetch();
      const { records } = await response.json();
      await route.fulfill({
        response,
        json: { from: 2, records: records.slice(-1) },
      });
    });
    target.on("request", (request) => {
      if (
        /\/shared-vaults\/.*\/(version|records)/.test(request.url()) &&
        request.method() !== "GET"
      )
        writes.push(request.method());
    });
  }
  await prune(page);
  await page.context().setOffline(false);
  await expect(card).toContainText("missing member lists");
  await expect(card.locator(".pm-card-name")).toHaveText(["Offline change"]);
  await expect(card.locator("button:has-text('Add Table')")).toHaveCount(0);

  // A fresh device has only the encrypted personal-vault checkpoint.
  const fresh = await browser.newPage();
  await prune(fresh);
  await login(fresh, alice.name);
  const pending = vaultCard(fresh, "Trip");
  await expect(pending).toContainText("Invitation from");
  await expect(pending.locator(".pm-card-name")).toHaveCount(0);
  // Restarting the remembered device must not clear the review requirement.
  await page.reload();
  await page.click(`.pm-account:has-text('${alice.name}')`);
  await page.fill("#unlock-password", PASSWORD);
  await page.click("#remembered input[name='unlock']");
  await card.locator(":scope > summary").click();
  await expect(card.locator(".pm-card-name")).toHaveText(["Offline change"]);
  page.once("dialog", (dialog) => dialog.dismiss());
  const review = card.getByText("Review missing history");
  await review.click();
  await expect(review).toBeEnabled();
  await expect(card).toContainText("Saving and rotation are blocked");
  expect(writes).toEqual([]);

  page.once("dialog", (dialog) => dialog.accept());
  await savedShared(page, () => review.click());
  await expect(card.locator(".pm-card-name")).toHaveText(["Offline change"]);
  await expect(member(page, "Trip", bob.name)).toHaveCount(0);
});

// Supply an older or conflicting personal-vault entry before encryption.
async function changeAcceptance(page: Page, legacy: boolean) {
  await page.evaluate((numeric) => {
    const encode = TextEncoder.prototype.encode;
    TextEncoder.prototype.encode = function (input) {
      if (input?.startsWith("{") && input.includes('"accepted"')) {
        const data = JSON.parse(input);
        if (data.sharing?.accepted) {
          for (const id of Object.keys(data.sharing.accepted))
            if (numeric) data.sharing.accepted[id] = data.sharing.accepted[id].seq;
            else data.sharing.accepted[id].hash = "conflicting";
          input = JSON.stringify(data);
        }
      }
      return encode.call(this, input);
    };
  }, legacy);
}

test("a matching sequence with a different hash is an invitation", async ({
  browser,
}) => {
  const { page, name } = await sharingUser(browser);
  await changeAcceptance(page, false);
  await createVault(page, "Fork");
  const reader = await browser.newPage();
  await login(reader, name);
  await expect(vaultCard(reader, "Fork")).toContainText("Invitation from");
});

test("legacy numeric acceptance opens and upgrades on the next personal save", async ({
  browser,
}) => {
  const { page, name } = await sharingUser(browser);
  await changeAcceptance(page, true);
  await createVault(page, "Legacy");

  const reader = await browser.newPage();
  await reader.addInitScript(() => {
    const parse = JSON.parse;
    JSON.parse = (input, reviver) => {
      const data = parse(input, reviver);
      if (data?.sharing?.accepted)
        document.documentElement.dataset.acceptance = JSON.stringify(
          Object.values(data.sharing.accepted)[0],
        );
      return data;
    };
  });
  await login(reader, name);
  await expect(vaultCard(reader, "Legacy")).toContainText("Can edit");
  await expect(reader.locator("html")).toHaveAttribute("data-acceptance", "0");
  const saved = reader.waitForResponse(
    (r) =>
      r.url().includes("/pass-table?") &&
      r.request().method() === "PUT" &&
      r.ok(),
  );
  await reader.click("button:has-text('Add Table')");
  await saved;
  await login(reader, name);
  await expect(reader.locator("html")).toHaveAttribute(
    "data-acceptance",
    /"seq":0,"hash":"[^"]+"/,
  );
});

test("merging personal vaults keeps the newest hash checkpoint", () => {
  const latest = { seq: 4, hash: "latest" };
  const personal = (accepted: number | typeof latest) => ({
    tables: [],
    history: [],
    sharing: {
      identitySecret: "same",
      contacts: {},
      accepted: { trip: accepted },
    },
  });
  for (const older of [6, { seq: 2, hash: "older" }]) {
    for (const [local, remote] of [[older, latest], [latest, older]]) {
      const { merged } = mergeVaults(
        personal(0),
        personal(local),
        personal(remote),
      );
      expect(merged.sharing?.accepted?.trip).toEqual(latest);
    }
  }
});
