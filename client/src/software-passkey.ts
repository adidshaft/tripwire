import { randomBytes } from "node:crypto";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, utf8ToBytes } from "@noble/hashes/utils.js";
import { type AccountSigner, externalSigner } from "./account.js";
import { p256PublicKey, signP256 } from "./keys.js";
import { bytes, struct } from "./stellar.js";

/**
 * STAND-IN for a real passkey: a secp256r1 key held in software that produces
 * the same WebAuthn data an authenticator would.
 */
export function softwarePasskey(verifier: string, secretKey = p256.utils.randomSecretKey()): AccountSigner {
  const credentialId = randomBytes(16);
  return {
    ...externalSigner(verifier, concatBytes(p256PublicKey(secretKey), credentialId)),
    sign(digest) {
      const clientData = utf8ToBytes(
        JSON.stringify({
          type: "webauthn.get",
          challenge: Buffer.from(digest).toString("base64url"),
          origin: "https://tripwire.example",
          crossOrigin: false,
        }),
      );
      // Relying party ID hash, flags (user present and verified), counter.
      const authenticatorData = concatBytes(sha256(utf8ToBytes("tripwire.example")), Uint8Array.of(0x05), new Uint8Array(4));
      const signature = signP256(concatBytes(authenticatorData, sha256(clientData)), secretKey);
      return struct({
        authenticator_data: bytes(authenticatorData),
        client_data: bytes(clientData),
        signature: bytes(signature),
      }).toXdr();
    },
  };
}
