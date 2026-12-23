/**
 * Runs the scanner page over the addresses in deployments/scan-examples.json,
 * whose answers are known, and over input that is not an address. Also checks
 * that the page never asks a server to do anything but read.
 */
import { readFileSync } from "node:fs";
import type { Browser } from "playwright-core";

const READ_ONLY = new Set(["getLedgerEntries", "getLatestLedger", "simulateTransaction"]);
/** The example secret key from Stellar's docs. It must not leave the page. */
const SECRET = "SCZANGBA5YHTNYVVV4C3U252E2B6P6F5T3U6MM63WBSBZATAQI3EBTQ4";

const NOT_ADDRESSES: [input: string, says: string][] = [
  ["hello", "not a Stellar address"],
  ["GDUKMGUGDZQK6YHYA5Z6AY2G4XDSZPSZ3SW5UN3ARVMO6QSRDWP5YLEY", "has a typo"],
  ["MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVAAAAAAAAAAAAAJLK", "muxed address"],
  [SECRET, "secret key"],
  [`my key: ${SECRET.slice(0, -1)}A`, "secret key"],
];

/** Links that are broken, or that carry something they should not. */
const BAD_LINKS: [hash: string, says: string][] = [
  ["#scan/mainnet/%", "not a Stellar address"],
  [`#scan/${SECRET}`, "secret key"],
  [`#scan/mainnet/key:${SECRET}`, "secret key"],
];

export async function checkScanner(browser: Browser, url: string, shots?: string) {
  const examples: { name: string; address: string; network: string; expect: string; says?: string }[] = JSON.parse(
    readFileSync(new URL("../../deployments/scan-examples.json", import.meta.url), "utf8"),
  );
  const context = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await context.newPage();
  const problems: string[] = [];
  const requests: string[] = [];
  page.on("pageerror", (error) => problems.push(error.message));
  page.on("request", (request) => {
    const body = request.postData() ?? "";
    requests.push(request.url() + body);
    if (request.method() === "GET") return;
    const { method } = JSON.parse(body || "{}");
    if (!READ_ONLY.has(method)) problems.push(`the scanner called ${method ?? request.url()}`);
  });

  await page.goto(new URL("#scan", url).href);
  const field = page.getByLabel("Address, starting with G or C");
  for (const [input, says] of NOT_ADDRESSES) {
    await field.fill(input);
    await page.getByRole("button", { name: "Check it" }).click();
    await page.getByRole("alert").getByText(says).waitFor({ timeout: 5_000 });
    console.log(`scan: refused ${says}`);
  }
  for (const [hash, says] of BAD_LINKS) {
    await page.goto("about:blank");
    await page.goto(new URL(hash, url).href);
    await page.getByRole("alert").getByText(says).waitFor({ timeout: 5_000 });
    if ((await page.evaluate(() => location.href + document.querySelector("input")!.value)).includes(SECRET)) {
      problems.push(`a secret key stayed on the page after opening ${says}`);
    }
  }
  if (page.url().includes(SECRET) || page.url().includes(SECRET) || requests.some((request) => request.includes(SECRET))) {
    problems.push("a pasted secret key was kept or sent");
  }

  for (const [i, { name, address, network, expect, says }] of examples.entries()) {
    if (i % 2) {
      await field.fill(address);
      await page.getByRole("radio", { name: new RegExp(network, "i") }).check();
      await page.getByRole("button", { name: "Check it" }).click();
    } else {
      await page.goto(new URL(`#scan/${network}/${address}`, url).href); // a shared link
    }
    const sign = page.locator(".sign").filter({ hasText: address }).filter({ hasText: `, ${network}` });
    await sign.waitFor({ timeout: 60_000 }).catch(() => undefined); // then the check below shows what is there
    const text = await page.locator(".result, .error").first().innerText();
    const right = (await page.locator(`.sign.${expect}`).count()) === 1 && (!says || text.includes(says));
    if (!right) problems.push(`${name}: expected ${expect}, the page shows: ${text.slice(0, 300)}`);
    if (!page.url().endsWith(`#scan/${network}/${address}`)) problems.push(`${name}: the address bar does not hold the scan`);
    console.log(`scan: ${right ? "right" : "WRONG"}, ${name}`);
    if (shots) await page.screenshot({ path: `${shots}/scan-${String(i + 1).padStart(2, "0")}.png`, fullPage: true });
  }

  // From an exposed wallet to the drill.
  await page.goto(new URL(`#scan/testnet/${examples[0].address}`, url).href);
  await page.getByRole("link", { name: "Make a Tripwire wallet" }).click();
  await page.getByRole("button", { name: "Make my wallet" }).waitFor();
  if (problems.length) throw new Error(`scanner: ${problems.join("\n")}`);
  await context.close();
  return examples.length;
}
