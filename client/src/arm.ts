/**
 * Arms a smart account: turns a wallet whose passkey can do everything into one
 * whose passkey has a daily limit and whose ML-DSA key is root.
 *
 * Arm a NEW wallet and move funds in. In an old one, a token allowance the
 * passkey granted earlier would survive arming, and those cannot be listed.
 *
 * `npm run arm` makes a fresh wallet the way Smart Account Kit does and arms it.
 */
import { pathToFileURL } from "node:url";
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { Keypair, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { type AccountSigner, mlDsaSigner, signedCall, softwarePasskey } from "./account.js";
import {
  type Receipt,
  XLM,
  address,
  bytes,
  deploy,
  deployments,
  fundedKeypair,
  nativeToken,
  read,
  sendOk,
  server,
  struct,
  symbol,
  txUrl,
  u32,
  vec,
} from "./stellar.js";

export interface ArmParams {
  payer: Keypair;
  account: string;
  passkey: AccountSigner;
  mlDsa: AccountSigner;
  token: string;
  canary: string;
  dailyLimit: bigint;
}

export interface Armed {
  rootRule: number;
  dailyRule: number;
  steps: { name: string; receipt: Receipt }[];
}

/** The passkey's rule in a new Smart Account Kit wallet: any call, no limits. */
const ORIGINAL_RULE = 0;

/** A wallet as Smart Account Kit creates it: the passkey alone, on a Default rule. */
export const deployKitWallet = (payer: Keypair, passkey: AccountSigner) =>
  deploy(payer, deployments.openzeppelin.accountWasmHash, [vec([passkey.scVal]), xdr.ScVal.scvMap([])]);

export async function arm(p: ArmParams): Promise<Armed> {
  // A rule we do not know about could give the passkey a way around the policy.
  const count = await read(p.account, "get_context_rules_count");
  if (count !== 1) throw new Error(`expected a wallet with only its original rule, found ${count} rules`);

  const steps: Armed["steps"] = [];
  const admin = async (name: string, signer: AccountSigner, rule: number, fn: string, args: xdr.ScVal[]) => {
    const operation = await signedCall({ account: p.account, signer, rule, contract: p.account, fn, args });
    const receipt = await sendOk(p.payer, operation);
    steps.push({ name, receipt });
    return receipt.returnValue as { id: number };
  };
  const rule = (scope: xdr.ScVal[], name: string, signer: AccountSigner, policies: xdr.ScMapEntry[]) => [
    vec(scope),
    nativeToScVal(name),
    xdr.ScVal.scvVoid(), // never expires
    vec([signer.scVal]),
    xdr.ScVal.scvMap(policies),
  ];

  const root = await admin(
    "add ML-DSA root rule",
    p.passkey,
    ORIGINAL_RULE,
    "add_context_rule",
    rule([symbol("Default")], "ml-dsa root", p.mlDsa, []),
  );
  const daily = await admin(
    "add passkey daily rule",
    p.passkey,
    ORIGINAL_RULE,
    "add_context_rule",
    rule([symbol("CallContract"), address(p.token)], "passkey daily", p.passkey, [
      new xdr.ScMapEntry({
        key: address(deployments.tripwire_policy.contractId),
        val: struct({
          canary: address(p.canary),
          daily_limit: nativeToScVal(p.dailyLimit, { type: "i128" }),
          lock_key: bytes(p.mlDsa.keyData),
          lock_verifier: address(p.mlDsa.verifier),
        }),
      }),
    ]),
  );
  // Signed by the ML-DSA key, so a key that does not work cannot lock us out.
  await admin("remove original passkey rule", p.mlDsa, root.id, "remove_context_rule", [u32(ORIGINAL_RULE)]);

  const armed = { rootRule: root.id, dailyRule: daily.id, steps };
  await assertArmed(p, armed);
  return armed;
}

/** Reads the account back and checks that only the two intended rules are left. */
export async function assertArmed(p: ArmParams, { rootRule, dailyRule }: Armed) {
  const policy = deployments.tripwire_policy.contractId;
  const [count, root, daily, state, quantumOnly, wasm] = await Promise.all([
    read(p.account, "get_context_rules_count"),
    read(p.account, "get_context_rule", u32(rootRule)),
    read(p.account, "get_context_rule", u32(dailyRule)),
    read(policy, "get_state", address(p.account), u32(dailyRule)),
    read(policy, "is_quantum_only", address(p.account), u32(dailyRule)),
    server.getContractWasmByContractId(p.account),
  ]);
  const same = (signers: any[], { verifier, keyData }: AccountSigner) =>
    signers.length === 1 &&
    signers[0][0] === "External" &&
    signers[0][1] === verifier &&
    Buffer.from(signers[0][2]).equals(keyData);
  const checks: Record<string, boolean> = {
    "account runs the expected code": bytesToHex(sha256(wasm)) === deployments.openzeppelin.accountWasmHash,
    "exactly two rules": count === 2,
    "root rule covers everything": root.context_type[0] === "Default",
    "root rule has only the ML-DSA key": same(root.signers, p.mlDsa),
    "root rule has no policies": root.policies.length === 0,
    "daily rule covers only the token": daily.context_type[0] === "CallContract" && daily.context_type[1] === p.token,
    "daily rule has only the passkey": same(daily.signers, p.passkey),
    "daily rule has the tripwire policy": daily.policies[0] === policy,
    "policy watches the canary": state.canary === p.canary,
    "policy has the limit": state.daily_limit === p.dailyLimit,
    "policy has the ML-DSA lock key":
      state.lock_verifier === p.mlDsa.verifier && Buffer.from(state.lock_key).equals(p.mlDsa.keyData),
    "not locked or tripped yet": quantumOnly === false,
  };
  const failed = Object.keys(checks).filter((name) => !checks[name]);
  if (failed.length) throw new Error(`account is not armed: ${failed.join(", ")}`);
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const payer = await fundedKeypair();
  const passkey = softwarePasskey(deployments.openzeppelin.webauthnVerifier);
  const mlDsa = mlDsaSigner(deployments.mldsa_verifier.contractId);
  const { contractId: account } = await deployKitWallet(payer, passkey);
  console.log(`wallet ${account}`);
  const { steps } = await arm({
    payer,
    account,
    passkey,
    mlDsa,
    token: nativeToken,
    canary: deployments.canary.contractId,
    dailyLimit: 100n * XLM,
  });
  for (const { name, receipt } of steps) console.log(`${name}: ${txUrl(receipt.txHash)}`);
  console.log("armed: the passkey can only spend 100 XLM a day, the ML-DSA key is root");
}
