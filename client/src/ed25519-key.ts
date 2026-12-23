import { ed25519 } from "@noble/curves/ed25519.js";

/**
 * Whether any signature can ever verify for this public key. Some accounts carry
 * "keys" that are only text, like LOBSTR's vault marker, and are not on the curve.
 * Stellar also refuses points of small order, such as the all-zero key.
 */
export function canSign(publicKey: Uint8Array): boolean {
  try {
    return !ed25519.Point.fromBytes(publicKey).isSmallOrder();
  } catch {
    return false;
  }
}
