/** Real passkeys. Smart Account Kit makes the wallet, the browser signs for it. */
import { p256 } from "@noble/curves/nist.js";
import { concatBytes } from "@noble/hashes/utils.js";
import {
  base64URLStringToBuffer,
  bufferToBase64URLString,
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";
import type { Keypair } from "@stellar/stellar-sdk";
import { MemoryStorage, SmartAccountKit } from "smart-account-kit";
import { type AccountSigner, externalSigner } from "../../client/src/account.js";
import { bytes, deployments, networkPassphrase, rpcUrl, struct } from "../../client/src/stellar.js";

const { accountWasmHash, webauthnVerifier } = deployments.openzeppelin;

const decode = (text: string) => new Uint8Array(base64URLStringToBuffer(text));
const encode = (data: Uint8Array) => bufferToBase64URLString(Uint8Array.from(data).buffer);

/**
 * Creates a passkey and deploys a wallet it controls, paid by `payer`. The passkey
 * prompt opens right away, because browsers only allow it shortly after a click.
 * `beforeDeploy` runs once the passkey exists, and can wait for the payer's funds.
 */
export async function createWallet(payer: Keypair, beforeDeploy: () => Promise<void>) {
  const kit = new SmartAccountKit({
    rpcUrl,
    networkPassphrase,
    accountWasmHash,
    webauthnVerifierAddress: webauthnVerifier,
    deployerSecret: payer.secret(),
    timeoutInSeconds: 90,
    storage: new MemoryStorage(),
    indexerUrl: false,
    webAuthn: {
      startAuthentication,
      async startRegistration(options) {
        const credential = await startRegistration(options);
        await beforeDeploy();
        return credential;
      },
    },
  });
  const wallet = await kit.createWallet("Tripwire fire drill", "Drill wallet", {
    autoSubmit: true,
    forceMethod: "rpc",
  });
  if (!wallet.submitResult?.success) {
    throw wallet.submitResult?.error ?? new Error("The wallet could not be deployed.");
  }
  return {
    account: wallet.contractId,
    credentialId: wallet.credentialId,
    publicKey: wallet.publicKey,
    txHash: wallet.submitResult.hash,
  };
}

/**
 * Signs as the wallet's passkey. The kit's own signing is not used because it
 * simulates first, and the drill also sends calls that are meant to be refused.
 */
export function passkeySigner(publicKey: Uint8Array, credentialId: string): AccountSigner {
  return {
    ...externalSigner(webauthnVerifier, concatBytes(publicKey, decode(credentialId))),
    async sign(digest) {
      const { response } = await startAuthentication({
        optionsJSON: {
          challenge: encode(digest),
          userVerification: "required",
          allowCredentials: [{ id: credentialId, type: "public-key" }],
        },
      });
      return struct({
        authenticator_data: bytes(decode(response.authenticatorData)),
        client_data: bytes(decode(response.clientDataJSON)),
        signature: bytes(compactLowS(decode(response.signature))),
      }).toXdr();
    },
  };
}

/** Authenticators sign in DER with any s. Stellar takes `r || s` with a low s. */
function compactLowS(der: Uint8Array): Uint8Array {
  const { r, s } = p256.Signature.fromBytes(der, "der");
  const order = p256.Point.Fn.ORDER;
  return new p256.Signature(r, s > order / 2n ? order - s : s).toBytes("compact");
}
