/**
 * Signs calls for an OpenZeppelin smart account (stellar-accounts 0.8.0) with a
 * passkey or an ML-DSA-65 key. Runs in Node and in the browser.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { concatBytes, randomBytes } from "@noble/hashes/utils.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { Address, Contract, Operation, buildAuthorizationEntryPreimage, xdr } from "@stellar/stellar-sdk";
import { signMlDsa } from "./keys.js";
import { type Resources, address, bytes, networkId, networkPassphrase, server, struct, symbol, u32, vec } from "./stellar.js";

/** A key registered in the account, and how it signs the account's digest. */
export interface AccountSigner {
  /** The contract's `Signer::External(verifier, key data)`. */
  scVal: xdr.ScVal;
  verifier: string;
  keyData: Uint8Array;
  sign(digest: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

export const externalSigner = (verifier: string, keyData: Uint8Array) => ({
  scVal: vec([symbol("External"), address(verifier), bytes(keyData)]),
  verifier,
  keyData,
});

/** The registered key is the hash, so each signature carries the full public key. */
export function mlDsaSigner(verifier: string, seed: Uint8Array = randomBytes(32)): AccountSigner {
  const { publicKey, secretKey } = ml_dsa65.keygen(seed);
  return {
    ...externalSigner(verifier, sha256(publicKey)),
    sign: (digest) => concatBytes(publicKey, signMlDsa(digest, secretKey)),
  };
}

export interface AccountCall {
  account: string;
  signer: AccountSigner;
  /** The context rule to authorize the call under. */
  rule: number;
  contract: string;
  fn: string;
  args: xdr.ScVal[];
  /** Reuse a nonce to make two versions of a call with the same footprint. */
  nonce?: bigint;
}

export const randomNonce = () => new DataView(randomBytes(8).buffer).getBigInt64(0);

/**
 * The resources of an earlier call, for a new one with another nonce. A call that
 * must fail cannot be simulated, so it goes on-chain with borrowed resources.
 */
export function withNonce(resources: Resources, nonce: bigint): Resources {
  const copy = xdr.SorobanTransactionData.fromXdr(resources.toXdr());
  const { readWrite } = copy.resources.footprint;
  readWrite.forEach((entry, i) => {
    if (entry.type !== "contractData" || entry.contractData.key.type !== "scvLedgerKeyNonce") return;
    const { contract, durability } = entry.contractData;
    const key = xdr.ScVal.scvLedgerKeyNonce(new xdr.ScNonceKey({ nonce }));
    readWrite[i] = xdr.LedgerKey.contractData(new xdr.LedgerKeyContractData({ contract, key, durability }));
  });
  return copy;
}

/** Builds the operation for `call`, authorized by the smart account. */
export async function signedCall(call: AccountCall): Promise<xdr.Operation> {
  // getLatestLedger would do, but its reply is about 500 KB.
  const { latestLedger } = await server.getHealth();
  const expiration = latestLedger + 720; // about an hour
  const invocation = new xdr.InvokeContractArgs({
    contractAddress: new Address(call.contract).toScAddress(),
    functionName: call.fn,
    args: call.args,
  });
  const entry = (nonce: bigint, signature: xdr.ScVal) =>
    new xdr.SorobanAuthorizationEntry({
      credentials: xdr.SorobanCredentials.sorobanCredentialsAddress(
        new xdr.SorobanAddressCredentials({
          address: new Address(call.account).toScAddress(),
          nonce,
          signatureExpirationLedger: expiration,
          signature,
        }),
      ),
      rootInvocation: new xdr.SorobanAuthorizedInvocation({
        function: xdr.SorobanAuthorizedFunction.sorobanAuthorizedFunctionTypeContractFn(invocation),
        subInvocations: [],
      }),
    });

  const nonce = call.nonce ?? randomNonce();
  const unsigned = entry(nonce, xdr.ScVal.scvVoid());
  const payload = sha256(buildAuthorizationEntryPreimage(unsigned, expiration, networkPassphrase).toXdr());
  const contextRuleIds = vec([u32(call.rule)]);
  // The account's AuthDigestPreimage: keys sign this, not the bare payload.
  const digest = sha256(
    struct({
      account: address(call.account),
      context_rule_ids: contextRuleIds,
      signature_payload: bytes(payload),
    }).toXdr(),
  );
  const signature = struct({
    context_rule_ids: contextRuleIds,
    signers: xdr.ScVal.scvMap([
      new xdr.ScMapEntry({ key: call.signer.scVal, val: bytes(await call.signer.sign(digest)) }),
    ]),
  });
  return Operation.invokeContractFunction({
    contract: call.contract,
    function: call.fn,
    args: call.args,
    auth: [entry(nonce, signature)],
  });
}

/**
 * Locks an account with a signature the policy checks itself. It uses no account
 * nonce, so someone holding the passkey cannot block it, and anyone can send it.
 */
export async function signedLock(policy: string, account: string, rule: number, mlDsa: AccountSigner) {
  const hash = sha256(
    struct({
      domain: symbol("lock_v1"),
      network: bytes(networkId),
      policy: address(policy),
      smart_account: address(account),
    }).toXdr(),
  );
  return new Contract(policy).call("lock_signed", address(account), u32(rule), bytes(await mlDsa.sign(hash)));
}
