/**
 * The quantum readiness scanner: who can move what an address holds, and
 * whether any of those keys could be forged by a quantum computer.
 *
 * It reports only what it read. When part of an address cannot be interpreted,
 * the result is "no verdict" and not a guess.
 */
import { bytesToHex } from "@noble/hashes/utils.js";
import { StrKey } from "@stellar/stellar-sdk";
import { ChainReader, type NetworkName } from "./chain-reader.js";
import { scanAccount } from "./scan-account.js";
import { scanContract } from "./scan-contract.js";

/**
 * exposed:   forged elliptic curve signatures are enough to act without a limit
 * partly:    they are enough for something, but a limit holds them back
 * protected: every way in needs a post-quantum key, or is shut for good
 * none:      nothing to judge, or something this scanner cannot read
 */
export type Verdict = "exposed" | "partly" | "protected" | "none";

/** "dead" keys can never sign, so there is nothing to forge. */
export type KeyKind = "classical" | "post-quantum" | "hash" | "dead" | "unknown";

export interface Key {
  kind: KeyKind;
  /** What it is, in words. */
  type: string;
  id: string;
  detail?: string;
}

export interface Fact {
  text: string;
  /** Where to check it. */
  href?: string;
}

/** One of a smart account's rules: which keys can do what. */
export interface Rule {
  id: number;
  name: string;
  covers: string;
  keys: Key[];
  policies: string[];
  /** What someone who can forge elliptic curve signatures could do with it. */
  forger: string;
  /**
   * What it leaves a forger. narrow: only deploying contracts. needs-pq: nothing
   * without a post-quantum key. dead: nothing, and nobody else can use it either.
   */
  outcome: "open" | "limited" | "narrow" | "needs-pq" | "dead" | "unknown";
}

export interface Holding {
  name: string;
  amount: string;
  issuer?: string;
  /** Rough value in US dollars, only where a real price was found. */
  usd?: number;
}

export interface TripwireState {
  /** It refuses everything, for good. */
  shut: boolean;
  mode: string;
  dailyLimit: string;
  leftToday: string;
  canary: string;
  canaryKind: string;
  tripped: boolean;
}

export interface Report {
  address: string;
  network: NetworkName;
  /** What the address is, for example "Stellar account". */
  what: string;
  verdict: Verdict;
  headline: string;
  reason: string;
  facts: Fact[];
  keys?: Key[];
  /** Whether this account issues an asset that somebody holds. */
  issuer?: boolean;
  rules?: Rule[];
  tripwire?: TripwireState;
  holdings?: Holding[];
  /** What the result leaves out. */
  notes: string[];
  explorer: string;
  /** A Stellar CLI command that reads a smart account's rule, since explorers do not show them. */
  readRule?: string;
}

export type Parsed = { address: string } | { problem: string; secret?: boolean };

/** A secret key, whole or mistyped, anywhere in some text. */
export const hasSecret = (text: string) => /(?<![A-Z0-9])S[A-Z2-7]{50,}/i.test(text);

export const SECRET_WARNING =
  "That looks like a secret key, not an address. It was not sent anywhere, and it is now cleared from this page. Never paste it into a website. The address starts with G.";

/** Checks what was typed, before any of it leaves the browser. */
export function parseAddress(input: string): Parsed {
  const text = input.trim();
  if (!text) return { problem: "Paste a Stellar address first. It starts with G or C and has 56 characters." };
  if (hasSecret(text)) return { problem: SECRET_WARNING, secret: true };
  if (StrKey.isValidEd25519PublicKey(text) || StrKey.isValidContract(text)) return { address: text };
  if (StrKey.isValidMed25519PublicKey(text)) {
    const account = StrKey.encodeEd25519PublicKey(StrKey.decodeMed25519PublicKey(text).slice(0, 32));
    return { problem: `That is a muxed address. It belongs to the account ${account}, so scan that one.` };
  }
  if (/^[GC][A-Z2-7]{55}$/.test(text)) {
    return { problem: "That address has a typo: its built-in checksum does not match. Copy it again." };
  }
  return { problem: "That is not a Stellar address. It should start with G or C and have 56 characters." };
}

export function scan(address: string, network: NetworkName): Promise<Report> {
  const chain = new ChainReader(network);
  return StrKey.isValidContract(address) ? scanContract(chain, address) : scanAccount(chain, address);
}

export const hex = (value: unknown) => (value instanceof Uint8Array ? bytesToHex(value) : undefined);
