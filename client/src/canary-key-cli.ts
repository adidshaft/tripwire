/** `npm run canary-key` derives the canary key, `npm run check-canary` compares it with the live contract. */
import { bytesToHex } from "@noble/hashes/utils.js";
import { PHRASE, checkCanary, deriveCanaryKey } from "./canary-key.js";

if (process.argv.includes("--check")) {
  const { contractId, label, tripped, bounty, checks } = await checkCanary();
  console.log({ contractId, label, tripped, bountyXlm: Number(bounty) / 1e7, ...checks });
  if (!Object.values(checks).every(Boolean)) process.exit(1);
} else {
  const { counter, publicKey, skipped } = deriveCanaryKey();
  skipped.forEach((x, i) => console.log(`counter ${i}: ${x} is not on the curve`));
  console.log(`phrase:     ${PHRASE}\ncounter:    ${counter}\npublic key: ${bytesToHex(publicKey)}`);
}
