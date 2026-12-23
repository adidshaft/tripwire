/**
 * What the page remembers about one drill. It is kept in this browser so that a
 * reload does not lose the wallet. The cold key is never part of it.
 */
import { Keypair } from "@stellar/stellar-sdk";
import type { ArmProgress } from "../../client/src/arm.js";

export type StepId = "wallet" | "key" | "arm" | "limit" | "alarm" | "refused" | "recover";
export type Alarm = "canary" | "lock";

export interface TxRecord {
  step: StepId;
  label: string;
  hash: string;
  /** The contract error, for a payment that was refused as intended. */
  refusedWith?: number;
}

export interface Session {
  /** Throwaway testnet accounts. `payer` pays every fee, `hunter` claims the canary. */
  payer: string;
  hunter: string;
  /** Where the daily payments go. */
  shop: string;
  funded?: boolean;
  canary?: string;
  passkey?: { credentialId: string; publicKey: string };
  account?: string;
  walletReady?: boolean;
  /** Identifies the cold key, to recognise its recovery file. Not a secret. */
  keyId?: string;
  keySaved?: boolean;
  arming: ArmProgress;
  armed?: boolean;
  /** Resources of the first payment, for the calls that must be refused later. */
  paymentResources?: string;
  limitTested?: boolean;
  alarm?: Alarm;
  refusedAfterAlarm?: boolean;
  /** The new wallet the money is moved to. Only the cold key can sign for it. */
  newWallet?: string;
  recovered?: boolean;
  txs: TxRecord[];
}

const STORAGE_KEY = "tripwire-drill-v2";

export const newSession = (): Session => ({
  payer: Keypair.random().secret(),
  hunter: Keypair.random().secret(),
  shop: Keypair.random().publicKey(),
  arming: {},
  txs: [],
});

export function loadSession(): Session {
  try {
    const stored = localStorage.getItem(STORAGE_KEY);
    if (stored) return JSON.parse(stored);
  } catch {
    // Storage is blocked or unreadable: the drill still works, a reload restarts it.
  }
  return newSession();
}

export function saveSession(session: Session) {
  try {
    localStorage.setItem(STORAGE_KEY, JSON.stringify(session));
  } catch {
    // Same as above.
  }
}

const doneWhen: Record<StepId, (session: Session) => boolean | undefined> = {
  wallet: (s) => s.walletReady,
  key: (s) => s.keySaved,
  arm: (s) => s.armed,
  limit: (s) => s.limitTested,
  alarm: (s) => s.alarm !== undefined,
  refused: (s) => s.refusedAfterAlarm,
  recover: (s) => s.recovered,
};

/** The first step that is not done, or undefined at the end. */
export const currentStep = (session: Session) =>
  (Object.keys(doneWhen) as StepId[]).find((step) => !doneWhen[step](session));
