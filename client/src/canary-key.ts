/**
 * The real canary's public key: a secp256r1 point nobody has the private key of.
 *
 *   npm run canary-key      derive it and print each step
 *   npm run check-canary    derive it and compare with the deployed contract
 *
 * x = sha256(PHRASE || counter), with the counter a 4-byte big-endian integer
 * starting at 0, taking the first x that is on the curve, and the even y.
 * Finding the private key of a point picked this way means solving the discrete
 * logarithm problem, which is exactly what the canary is there to detect.
 */
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex, concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { deployments, nativeToken, read, server } from "./stellar.js";

export const PHRASE = "Tripwire canary v1. Nobody knows the private key of this point.";

export function deriveCanaryKey(phrase = PHRASE) {
  const skipped: string[] = [];
  for (let counter = 0; ; counter++) {
    const counterBytes = new Uint8Array(4);
    new DataView(counterBytes.buffer).setUint32(0, counter);
    const x = sha256(concatBytes(utf8ToBytes(phrase), counterBytes));
    try {
      // 02 is SEC1 for "even y". Throws if x is not on the curve.
      const point = p256.Point.fromBytes(concatBytes(Uint8Array.of(2), x));
      return { counter, publicKey: point.toBytes(false), skipped };
    } catch {
      skipped.push(bytesToHex(x)); // not on the curve
    }
  }
}

/** Reads the deployed canary and compares it with a fresh derivation. */
export async function checkCanary() {
  const { contractId, wasmHash } = deployments.canary;
  const { publicKey } = deriveCanaryKey();
  const [onChainKey, token, label, tripped, bounty, wasm] = await Promise.all([
    read(contractId, "public_key"),
    read(contractId, "token"),
    read(contractId, "label"),
    read(contractId, "is_tripped"),
    read(contractId, "bounty"),
    server.getContractWasmByContractId(contractId),
  ]);
  return {
    contractId,
    label: label as string,
    tripped: tripped as boolean,
    bounty: BigInt(bounty),
    derivedKey: bytesToHex(publicKey),
    onChainKey: bytesToHex(onChainKey),
    checks: {
      "public key matches the phrase": bytesToHex(onChainKey) === bytesToHex(publicKey),
      "bounty is native XLM": token === nativeToken,
      "wasm hash matches deployments/testnet.json": bytesToHex(sha256(wasm)) === wasmHash,
    },
  };
}
