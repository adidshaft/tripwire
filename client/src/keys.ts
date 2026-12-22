import { p256 } from "@noble/curves/nist.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

/**
 * ML-DSA-65 options that match the Protocol 30 host function: the pure
 * (not pre-hashed) FIPS 204 variant with an empty context string. noble's
 * defaults already are exactly this, with hedged signing.
 */
export const signMlDsa = (message: Uint8Array, secretKey: Uint8Array) =>
  ml_dsa65.sign(message, secretKey);

/** `r || s` over sha256(message), low-s, as `secp256r1_verify` requires. */
export const signP256 = (message: Uint8Array, secretKey: Uint8Array) =>
  p256.sign(message, secretKey, { prehash: true, lowS: true, format: "compact" });

export const p256PublicKey = (secretKey: Uint8Array) => p256.getPublicKey(secretKey, false);

/** Copy of `bytes` with one bit flipped. */
export function flipBit(bytes: Uint8Array, index = 0): Uint8Array {
  const copy = Uint8Array.from(bytes);
  copy[index] ^= 1;
  return copy;
}
