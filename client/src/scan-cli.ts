/** npm run scan -- <address> [mainnet]   prints what the scanner page shows. Read-only. */
import { parseAddress, scan } from "./scan.js";

const [input = "", network = "testnet"] = process.argv.slice(2);
const parsed = parseAddress(input);
if ("problem" in parsed) {
  console.error(parsed.problem);
  process.exit(1);
}
if (network !== "testnet" && network !== "mainnet") {
  console.error("The network is testnet or mainnet.");
  process.exit(1);
}
const report = await scan(parsed.address, network);
console.log(`${report.what} on ${network}\n\n${report.headline}. ${report.reason}\n`);
for (const { text } of report.facts) console.log(`- ${text}`);
if (report.tripwire) console.log("\ntripwire:", report.tripwire);
const keys = [...(report.keys ?? []), ...(report.rules ?? []).flatMap((rule) => rule.keys)];
for (const { kind, type, id, detail } of keys) console.log(`${kind}: ${type} ${id}${detail ? ` (${detail})` : ""}`);
for (const { name, amount, usd } of report.holdings ?? []) {
  console.log(`${amount} ${name}${usd === undefined ? "" : `, about $${usd.toFixed(2)}`}`);
}
for (const note of report.notes) console.log(`note: ${note}`);
