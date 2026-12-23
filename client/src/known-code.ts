/**
 * Contract code the scanner can interpret, by wasm hash. A hash pins the exact
 * code, so this holds on any network and for anyone's deployment.
 *
 * The OpenZeppelin hashes are from Smart Account Kit's deployment records:
 * https://github.com/stellar/smart-account-kit/tree/main/docs
 */
import { deployments } from "./stellar.js";

export type CodeKind =
  | "account"
  | "passkey verifier"
  | "ed25519 verifier"
  | "ml-dsa verifier"
  | "threshold policy"
  | "weighted policy"
  | "spending limit policy"
  | "tripwire policy"
  | "canary";

const known: Record<CodeKind, string[]> = {
  account: [
    "c514d35ea67eaea9bfc1fb3327854c0c06111bc1ddebd4fe217c504c1004b9e1", // v0.8.0
    "203e2970d9fed24fb5fca2e0aeebb3c1e4648b76dd6601567178e6474c9fec6f", // v0.7.3
    "1b5f4534a76322da2ad7c745f6900857a6802b0ca79850c35a03561df997785a", // 1e513890
  ],
  "passkey verifier": [
    "c373c9df31dc98831684786806399a0d5ca1095ebc392387fab2f54df998ba60",
    "e63a030d0f1a1481e36059a4837c433083b33e704c1f9625b7314795b6d72b76",
  ],
  "ed25519 verifier": [
    "0421953fa905fe42b684b3c4c19964e6551c64a5a32675c7c3c8c655380681f3",
    "60e8798db610bdaf3370d39ebda56ee1dc2c15ce1c3a9e28b528bfa24a06b477",
  ],
  "threshold policy": [
    "f72a11de6e2d5d2495d98fe61e04cd13544e64156a5a3be83ef8c2e403d14a94",
    "9c73d4810201c8becec8bedb88bad888ae7b53eb6a0dadb120ac2276527a37a8",
    "cb6c0bd9cd06abba05f924ff4157b41aa1dd3891803c7c93b3b158e20986e592",
  ],
  "weighted policy": [
    "79b4e299c39c9bfb7a64d03c896b510cee382770714ac9b2f00ee2c9df4c5d13",
    "13c8cfb9b94638e1cdaab2c825781a5554467d7643def2a5d51d98fd02ee499a",
    "7565d0a585254be47001281baef5bbc5d539ccbe1c813196b3c45995a6c15b74",
  ],
  "spending limit policy": [
    "9bc17db0a804d6c82231a268c43bac1413650ea92cac0022e0d0a3b66ddc8189",
    "2f3a00fd045e93f19d9cfc5b76c84954f6f8cf2ab4c2bdd5f075f5be7a2df027",
    "e41b563c4454f5a6742acfa6d44e1ece96d443bb5f40efddd6ed05180210219a",
  ],
  "ml-dsa verifier": [deployments.mldsa_verifier.wasmHash],
  "tripwire policy": [deployments.tripwire_policy.wasmHash],
  canary: [deployments.canary.wasmHash],
};

const byHash = new Map(Object.entries(known).flatMap(([kind, hashes]) => hashes.map((h) => [h, kind as CodeKind])));

export const kindOfCode = (wasmHash: string) => byHash.get(wasmHash);
