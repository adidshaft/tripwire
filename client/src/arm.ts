/**
 * Arms a smart account: turns a wallet whose passkey can do everything into one
 * whose passkey has a daily limit and whose ML-DSA key is root.
 *
 * Arm a NEW wallet and move funds in. In an old one, a token allowance the
 * passkey granted earlier would survive arming, and those cannot be listed.
 *
 * Used by the scripts here and by the web page.
 */
import { sha256 } from "@noble/hashes/sha2.js";
import { bytesToHex } from "@noble/hashes/utils.js";
import { type Keypair, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { type AccountSigner, signedCall } from "./account.js";
import {
  type Receipt,
  address,
  bytes,
  deploy,
  deployments,
  read,
  sendOk,
  server,
  struct,
  symbol,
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
  /** Rules an interrupted run already added, so that it can carry on. */
  progress?: ArmProgress;
  onStep?: (step: ArmStep) => void;
}

export interface ArmProgress {
  rootRule?: number;
  dailyRule?: number;
  originalRemoved?: boolean;
}

export interface ArmStep {
  name: string;
  receipt: Receipt;
}

export interface Armed {
  rootRule: number;
  dailyRule: number;
  steps: ArmStep[];
}

/** The passkey's rule in a new Smart Account Kit wallet: any call, no limits. */
const ORIGINAL_RULE = 0;

/** A wallet as Smart Account Kit creates it: the passkey alone, on a Default rule. */
export const deployKitWallet = (payer: Keypair, passkey: AccountSigner) =>
  deploy(payer, deployments.openzeppelin.accountWasmHash, [vec([passkey.scVal]), xdr.ScVal.scvMap([])]);

export async function arm(p: ArmParams): Promise<Armed> {
  // A rule we do not know about could give the passkey a way around the policy.
  const progress = p.progress ?? {};
  const added = [progress.rootRule, progress.dailyRule].filter((rule) => rule !== undefined).length;
  const expected = added + (progress.originalRemoved ? 0 : 1);
  const count = await read(p.account, "get_context_rules_count");
  if (count !== expected) throw new Error(`expected a wallet with ${expected} rule(s), found ${count}`);

  const steps: ArmStep[] = [];
  const admin = async (
    name: string,
    signer: AccountSigner,
    rule: number,
    fn: string,
    args: xdr.ScVal[],
    done: (returned: any) => void,
  ) => {
    const operation = await signedCall({ account: p.account, signer, rule, contract: p.account, fn, args });
    const receipt = await sendOk(p.payer, operation);
    done(receipt.returnValue);
    steps.push({ name, receipt });
    p.onStep?.({ name, receipt });
  };
  const rule = (scope: xdr.ScVal[], name: string, signer: AccountSigner, policies: xdr.ScMapEntry[]) => [
    vec(scope),
    nativeToScVal(name),
    xdr.ScVal.scvVoid(), // never expires
    vec([signer.scVal]),
    xdr.ScVal.scvMap(policies),
  ];

  if (progress.rootRule === undefined) {
    const args = rule([symbol("Default")], "ml-dsa root", p.mlDsa, []);
    await admin("add ML-DSA root rule", p.passkey, ORIGINAL_RULE, "add_context_rule", args, ({ id }) => {
      progress.rootRule = id;
    });
  }
  if (progress.dailyRule === undefined) {
    const policy = new xdr.ScMapEntry({
      key: address(deployments.tripwire_policy.contractId),
      val: struct({
        canary: address(p.canary),
        daily_limit: nativeToScVal(p.dailyLimit, { type: "i128" }),
        lock_key: bytes(p.mlDsa.keyData),
        lock_verifier: address(p.mlDsa.verifier),
      }),
    });
    const args = rule([symbol("CallContract"), address(p.token)], "passkey daily", p.passkey, [policy]);
    await admin("add passkey daily rule", p.passkey, ORIGINAL_RULE, "add_context_rule", args, ({ id }) => {
      progress.dailyRule = id;
    });
  }
  if (!progress.originalRemoved) {
    // Signed by the ML-DSA key, so a key that does not work cannot lock us out.
    const args = [u32(ORIGINAL_RULE)];
    await admin("remove original passkey rule", p.mlDsa, progress.rootRule!, "remove_context_rule", args, () => {
      progress.originalRemoved = true;
    });
  }

  const armed = { rootRule: progress.rootRule!, dailyRule: progress.dailyRule!, steps };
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
    bytesToHex(signers[0][2]) === bytesToHex(keyData);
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
      state.lock_verifier === p.mlDsa.verifier && bytesToHex(state.lock_key) === bytesToHex(p.mlDsa.keyData),
    "not locked or tripped yet": quantumOnly === false,
  };
  const failed = Object.keys(checks).filter((name) => !checks[name]);
  if (failed.length) throw new Error(`account is not armed: ${failed.join(", ")}`);
}
