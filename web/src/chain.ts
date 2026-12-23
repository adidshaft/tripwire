/** The wallet's live state, read from testnet and not from what the page thinks it did. */
import { address, deployments, nativeToken, read, u32 } from "../../client/src/stellar.js";
import type { Session } from "./session.js";

export interface WalletState {
  balance: bigint;
  /** Money in the new wallet, once there is one. */
  moved?: bigint;
  tripped: boolean;
  /** Whether the passkey's original full-access rule is gone. */
  armed: boolean;
  coldKeyIsOwner: boolean;
  locked: boolean;
  leftToday?: bigint;
}

export async function readWallet({ account, canary, newWallet, arming }: Session): Promise<WalletState | undefined> {
  if (!account || !canary) return undefined;
  const policy = deployments.tripwire_policy.contractId;
  const rule = arming.dailyRule === undefined ? undefined : u32(arming.dailyRule);
  const [balance, moved, tripped, rules, state, quantumOnly] = await Promise.all([
    read(nativeToken, "balance", address(account)),
    newWallet === undefined ? undefined : read(nativeToken, "balance", address(newWallet)),
    read(canary, "is_tripped"),
    read(account, "get_context_rules_count"),
    rule && read(policy, "get_state", address(account), rule),
    rule && read(policy, "is_quantum_only", address(account), rule),
  ]);
  const armed = Boolean(arming.originalRemoved) && rules === 2;
  const oldestHour = BigInt(Math.floor(Date.now() / 3_600_000) - 24);
  const spent = (state?.spends ?? [])
    .filter((spend: { hour: bigint }) => BigInt(spend.hour) >= oldestHour)
    .reduce((sum: bigint, spend: { amount: bigint }) => sum + BigInt(spend.amount), 0n);
  return {
    balance: BigInt(balance),
    moved: moved === undefined ? undefined : BigInt(moved),
    tripped,
    armed,
    coldKeyIsOwner: arming.rootRule !== undefined,
    locked: Boolean(quantumOnly) && !tripped,
    leftToday: state && BigInt(state.daily_limit) - spent,
  };
}
