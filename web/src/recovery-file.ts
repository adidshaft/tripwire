/** The cold key as a file: a 32-byte seed that the whole ML-DSA-65 key grows from. */
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { type AccountSigner, mlDsaSigner } from "../../client/src/account.js";
import { deployments } from "../../client/src/stellar.js";

export interface ColdKey {
  seed: Uint8Array;
  signer: AccountSigner;
}

export const coldKeyFrom = (seed: Uint8Array): ColdKey => ({
  seed,
  signer: mlDsaSigner(deployments.mldsa_verifier.contractId, seed),
});

export const newColdKey = () => coldKeyFrom(crypto.getRandomValues(new Uint8Array(32)));

/** What identifies the key on-chain: the hash of its public key. */
export const keyIdOf = (key: ColdKey) => bytesToHex(key.signer.keyData);

export const writeRecoveryFile = (key: ColdKey, wallet: string) =>
  JSON.stringify(
    {
      what: "Tripwire recovery key (ML-DSA-65). Whoever has this file owns the wallet.",
      network: "stellar testnet",
      wallet,
      seed: bytesToHex(key.seed),
      publicKeySha256: keyIdOf(key),
    },
    null,
    2,
  );

/** Reads a recovery file, or just its seed. Throws if it is not the key `keyId`. */
export function readRecoveryFile(text: string, keyId: string): ColdKey {
  let seed = text.trim();
  if (seed.startsWith("{")) {
    try {
      seed = String(JSON.parse(seed).seed);
    } catch {
      throw new Error("That file is cut off or was edited. Paste or choose the whole recovery file.");
    }
  }
  if (!/^[0-9a-f]{64}$/i.test(seed)) {
    throw new Error("That is not a recovery file. Look for tripwire-recovery-….json in your downloads.");
  }
  const key = coldKeyFrom(hexToBytes(seed));
  if (keyIdOf(key) !== keyId) {
    throw new Error("That recovery file belongs to a different wallet.");
  }
  return key;
}
