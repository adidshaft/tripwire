/** The parts of the fire drill that the script and the web page share. */
import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { Contract, type Keypair, nativeToScVal } from "@stellar/stellar-sdk";
import { p256PublicKey, signP256 } from "./keys.js";
import { XLM, address, bytes, deploy, deployments, nativeToken, networkId, struct, symbol } from "./stellar.js";

/** NOT A SECRET. The drill canary's private key is public on purpose. */
const DRILL_KEY = sha256(utf8ToBytes("Tripwire drill canary: this key is public on purpose"));

/** Lets anyone tell a drill canary from a real one. */
export const DRILL_PUBLIC_KEY = p256PublicKey(DRILL_KEY);

/** What the armed passkey may spend in a day. */
export const LIMIT = 100n * XLM;

/** Contract errors the drill expects. 3002 is the account's, the rest are the policy's. */
export const REFUSED = {
  rule: 3002, // the passkey's rule does not cover the call
  tripped: 4205,
  locked: 4206,
  overLimit: 4208,
} as const;

export const payment = (from: string, to: string, amount: bigint) => [
  address(from),
  address(to),
  nativeToScVal(amount, { type: "i128" }),
];

/** A payment from an ordinary account. */
export const pay = (from: string, to: string, amount: bigint) =>
  new Contract(nativeToken).call("transfer", ...payment(from, to, amount));

/** A canary that anyone can trip. Each drill needs its own, since it only trips once. */
export const deployDrillCanary = (payer: Keypair) =>
  deploy(payer, deployments.canary.wasmHash, [
    address(nativeToken),
    bytes(DRILL_PUBLIC_KEY),
    nativeToScVal("DRILL, the key is public"),
  ]);

/** Claims the bounty with the published key. It stands in for a forged signature. */
export function claimDrillCanary(canary: string, claimant: string) {
  const message = struct({
    canary: address(canary),
    claimant: address(claimant),
    domain: symbol("trip_v1"),
    network: bytes(networkId),
  }).toXdr();
  return new Contract(canary).call("claim", address(claimant), bytes(signP256(message, DRILL_KEY)));
}
