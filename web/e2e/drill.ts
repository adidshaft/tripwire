/**
 * Runs the whole drill on the page, the way a visitor would, against testnet:
 *
 *   npm run e2e                 both alarms, against a build served locally
 *   npm run e2e -- <url>        the same against a deployed page
 *
 * It drives the installed Google Chrome with a VIRTUAL authenticator, so WebAuthn
 * is real but no finger is needed. SHOTS=<dir> saves a screenshot of each step.
 */
import { mkdirSync, readFileSync } from "node:fs";
import { type Page, chromium } from "playwright-core";
import { preview } from "vite";

const shots = process.env.SHOTS;
if (shots) mkdirSync(shots, { recursive: true });

const givenUrl = process.argv[2];
const server = givenUrl ? undefined : await preview({ preview: { port: 0 } });
const url = givenUrl ?? server!.resolvedUrls!.local[0];
const browser = await chromium.launch({ channel: "chrome" });

async function drill(alarm: "canary" | "lock") {
  const context = await browser.newContext({ acceptDownloads: true, viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const problems: string[] = [];
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("console", (message) => message.type() === "error" && problems.push(message.text()));

  const devtools = await context.newCDPSession(page);
  await devtools.send("WebAuthn.enable");
  await devtools.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasResidentKey: true,
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });

  let shot = 0;
  const snap = async (name: string) => {
    if (shots) await page.screenshot({ path: `${shots}/${alarm}-${++shot}-${name}.png`, fullPage: true });
  };
  const click = (name: string) => page.getByRole("button", { name, exact: true }).click();
  const step = async (title: string) => {
    await waitOrFail(page, page.getByRole("heading", { name: title }).and(page.locator('[aria-current="step"]')));
    console.log(`${alarm}: reached "${title}"`);
    await snap(title.toLowerCase().replaceAll(/\W+/g, "-"));
  };
  const loadRecoveryFile = (file: string) => page.locator('input[type="file"]').setInputFiles(file);

  await page.goto(url);
  await step("Make a wallet with your passkey");
  await click("Make my wallet");

  await step("Save the cold key");
  await click("Make the cold key");
  const [download] = await Promise.all([page.waitForEvent("download"), click("Download recovery file")]);
  const recoveryFile = await download.path();
  const { seed } = JSON.parse(readFileSync(recoveryFile, "utf8"));
  await snap("cold-key");
  await click("I have it saved, continue");

  // A reload must not lose the wallet, and must have forgotten the cold key.
  await page.reload();
  await step("Arm the wallet");
  await loadRecoveryFile(recoveryFile);
  await click("Arm the wallet");

  await step("Pay with the passkey, then go over the limit");
  await click("Pay 60 XLM");
  await waitOrFail(page, page.getByRole("button", { name: "Pay 60 XLM more" }).and(page.locator(":enabled")));
  await click("Optional: try to remove the limit");
  await waitOrFail(page, page.getByText("(error 3002)"));
  await waitOrFail(page, page.getByRole("button", { name: "Pay 60 XLM more" }).and(page.locator(":enabled")));
  await click("Pay 60 XLM more");

  await step("Set off the alarm");
  await waitOrFail(page, page.getByText("(error 4208)"));
  if (alarm === "lock") {
    await page.getByRole("radio", { name: "Lock it by hand" }).check();
    await loadRecoveryFile(recoveryFile);
    await click("Lock the passkey out");
  } else {
    await click("Trip the drill canary");
  }

  await step("Try the passkey again");
  await click("Pay 10 XLM");
  await step("Get the money out with the cold key");
  await waitOrFail(page, page.getByText(alarm === "lock" ? "(error 4206)" : "(error 4205)"));
  if (alarm === "canary") await loadRecoveryFile(recoveryFile);
  await click("Move everything to safety");
  await waitOrFail(page, page.getByText("Drill complete"));
  await waitOrFail(page, page.getByText("950 XLM", { exact: true })); // 10 to open the account, 940 moved

  await click("Re-derive the key in this browser");
  await waitOrFail(page, page.getByText("They match."));
  await snap("finished");

  const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
  if (stored.includes(seed)) problems.push("the cold key was left in browser storage");
  if (problems.length) throw new Error(`${alarm}: ${problems.join("\n")}`);
  const links = await page.locator(".txs a").evaluateAll((all) => all.map((a) => (a as HTMLAnchorElement).href));
  await context.close();
  return links;
}

/** Waits for `target`, but stops at once when the page shows an error. */
async function waitOrFail(page: Page, target: ReturnType<Page["locator"]>) {
  const failed = page.locator(".error[role=alert]");
  await target.or(failed).first().waitFor({ timeout: 90_000 });
  if (await failed.isVisible()) throw new Error(`the page shows: ${await failed.textContent()}`);
}

try {
  const started = Date.now();
  const runs = await Promise.all([drill("canary"), drill("lock")]);
  console.log(runs.flat().join("\n"));
  console.log(`\nboth drills passed on ${url} in ${Math.round((Date.now() - started) / 1000)}s`);
} finally {
  await browser.close();
  await server?.close();
}
