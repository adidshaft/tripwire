/**
 * Runs the whole page the way a visitor would, the scanner and then the drill:
 *
 *   npm run e2e                 all of it, against a build served locally
 *   npm run e2e -- <url>        the same against a page that is already running
 *   npm run e2e -- --scan       only the scanner
 *   npm run e2e -- --save       also records the run in deployments/browser-drill.json
 *
 * It drives the installed Google Chrome with a VIRTUAL authenticator, so WebAuthn
 * is real but no finger is needed. SHOTS=<dir> saves a screenshot of each step.
 */
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { type Page, chromium } from "playwright-core";
import { preview } from "vite";
import { checkScanner } from "./scan.js";

const shots = process.env.SHOTS;
if (shots) mkdirSync(shots, { recursive: true });

const givenUrl = process.argv.slice(2).find((arg) => arg.startsWith("http"));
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
  const { authenticatorId } = await devtools.send("WebAuthn.addVirtualAuthenticator", {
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
  if (alarm === "canary") {
    // Refuse the prompt once. The page must say so and stay usable while the
    // test money it already asked for arrives.
    await devtools.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: false });
    await click("Make my wallet");
    await page.getByText("The passkey prompt was closed").waitFor();
    await page.getByText("Drill canary deployed").waitFor({ timeout: 60_000 });
    if (!(await page.getByRole("button", { name: "Make my wallet" }).isEnabled())) {
      throw new Error("the page is stuck after a cancelled passkey prompt");
    }
    problems.length = 0; // The page logs the cancelled prompt.
    await devtools.send("WebAuthn.setUserVerified", { authenticatorId, isUserVerified: true });
  }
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
  await click("Move everything out");
  await waitOrFail(page, page.getByText("Drill complete"));
  await waitOrFail(page, page.locator(".money").getByText("940 XLM", { exact: true }));

  await click("Re-derive the key in this browser");
  await waitOrFail(page, page.getByText("They match."));
  await snap("finished");

  const stored = await page.evaluate(() => JSON.stringify([{ ...localStorage }, { ...sessionStorage }]));
  if (stored.includes(seed)) problems.push("the cold key was left in browser storage");
  if (problems.length) throw new Error(`${alarm}: ${problems.join("\n")}`);
  const steps = await page.locator(".txs li").evaluateAll((rows) =>
    rows.map((row) => ({
      name: row.querySelector(".label")!.textContent,
      outcome: row.querySelector(".outcome")!.textContent,
      tx: row.querySelector("a")!.href,
    })),
  );
  await context.close();
  return steps;
}

/** Waits for `target`, but stops at once when the page shows an error. */
async function waitOrFail(page: Page, target: ReturnType<Page["locator"]>) {
  const failed = page.locator(".error[role=alert]");
  await target.or(failed).first().waitFor({ timeout: 90_000 });
  if (await failed.isVisible()) throw new Error(`the page shows: ${await failed.textContent()}`);
}

try {
  const started = Date.now();
  const scanned = await checkScanner(browser, url, shots);
  console.log(`\nscanner right on all ${scanned} addresses\n`);
  if (process.argv.includes("--scan")) process.exit();
  const [canary, lock] = await Promise.all([drill("canary"), drill("lock")]);
  for (const { name, outcome, tx } of [...canary, ...lock]) console.log(`${name}: ${outcome}\n     ${tx}`);
  if (process.argv.includes("--save")) {
    const run = { ranAt: new Date().toISOString(), passkey: "Chrome virtual authenticator", canary, lock };
    writeFileSync(new URL("../../deployments/browser-drill.json", import.meta.url), `${JSON.stringify(run, null, 2)}\n`);
  }
  console.log(`\nboth drills passed on ${url} in ${Math.round((Date.now() - started) / 1000)}s`);
} finally {
  await browser.close();
  await server?.close();
}
