/** Scans a classic Stellar account, a G address. */
import type { ChainReader } from "./chain-reader.js";
import { amountText, dollarPrice } from "./money.js";
import type { Fact, Holding, Key, KeyKind, Report } from "./scan.js";

const SIGNERS: Record<string, { type: string; kind: KeyKind }> = {
  ed25519_public_key: { type: "Ed25519 key", kind: "classical" },
  // Valid for one fixed payload, but whoever can forge for the key can sign that payload.
  ed25519_signed_payload: { type: "Ed25519 key, for one fixed payload", kind: "classical" },
  sha256_hash: { type: "Hash lock: opens with a secret and not a signature", kind: "hash" },
  preauth_tx: { type: "One transaction approved in advance", kind: "hash" },
};

export async function scanAccount(chain: ChainReader, address: string): Promise<Report> {
  const { horizon, explorer } = chain.config;
  const base = {
    address,
    network: chain.network,
    what: "Stellar account",
    explorer: `${explorer}/account/${address}`,
  };
  const publicKeyFact: Fact = {
    text: "Its public key is already visible. A G address is the public key, just written differently, so it cannot be hidden.",
  };
  const account = await chain.horizon(`accounts/${address}`);
  if (!account) {
    return {
      ...base,
      verdict: "none",
      headline: "Nothing here",
      reason: `There is no account at this address on ${chain.network}. It was never funded, or it was merged into another account.`,
      facts: [publicKeyFact],
      notes: ["If it is ever funded, it starts out controlled by its Ed25519 key, so it would be exposed."],
    };
  }

  const source = `${horizon}/accounts/${address}`;
  const signers: { key: string; type: string; weight: number }[] = account.signers;
  const active = signers.filter(({ weight }) => weight > 0);
  const { low_threshold: low, med_threshold: medium, high_threshold: high } = account.thresholds;
  const keys = active.map(({ key, type, weight }): Key => {
    const known = SIGNERS[type] ?? { type, kind: "unknown" as const };
    return { ...known, id: key, detail: `weight ${weight}${key === address ? ", the account's own key" : ""}` };
  });
  const weightOf = (...kinds: KeyKind[]) =>
    active.reduce((sum, { weight }, i) => sum + (kinds.includes(keys[i].kind) ? weight : 0), 0);
  const classical = weightOf("classical");
  const total = weightOf("classical", "hash", "unknown");
  // Even a threshold of 0 needs one valid signature.
  const toPay = Math.max(medium, 1);
  const toChangeKeys = Math.max(high, 1);

  const facts: Fact[] = [
    publicKeyFact,
    {
      text: active.length
        ? `${count(active.length, "key")} can sign: ${describe(keys)}. Together the Ed25519 ones weigh ${classical}.`
        : "No key can sign. Every key on the account has weight 0.",
      href: source,
    },
    { text: `Payments need weight ${toPay}, changing the keys needs ${toChangeKeys} (thresholds ${low}/${medium}/${high}).`, href: source },
  ];
  if (active.length && signers.some(({ key, weight }) => key === address && weight === 0)) {
    facts.push({ text: "The key in the address itself is switched off (weight 0). The other keys control the account.", href: source });
  }
  const [{ holdings, notes }, issued] = await Promise.all([
    holdingsOf(chain, account.balances),
    chain.horizon(`assets?asset_issuer=${address}&limit=200`),
  ]);
  const codes: string[] = issued?._embedded.records.filter(exists).map(({ asset_code }: any) => asset_code) ?? [];
  if (codes.length) {
    facts.push({
      text: `It issues ${codes.slice(0, 3).join(", ")}${codes.length > 3 ? ` and ${codes.length - 3} more` : ""}. Whoever controls it can create more of that, so more is at stake than its own balance.`,
      href: `${horizon}/assets?asset_issuer=${address}`,
    });
  }
  const report = { ...base, facts, keys, holdings, notes };

  if (total < Math.min(toPay, toChangeKeys)) {
    return {
      ...report,
      verdict: "none",
      headline: "Locked, no key can move it",
      reason:
        "The keys on this account do not have enough weight to pay out or to change its keys. There is no signature to forge, but the owner cannot move anything either.",
    };
  }
  if (classical >= Math.min(toPay, toChangeKeys)) {
    const several = active.length > 1;
    return {
      ...report,
      verdict: "exposed",
      headline: "Exposed",
      reason: several
        ? "Ed25519 keys alone can move everything here. Needing several of them does not help: a quantum computer that can forge one can forge the rest the same way."
        : "One Ed25519 key can move everything here. A quantum computer big enough to forge its signatures could empty the account.",
    };
  }
  if (keys.some(({ kind }) => kind === "unknown")) {
    return {
      ...report,
      verdict: "none",
      headline: "Can't tell",
      reason: "This account has a kind of signer the scanner does not know.",
    };
  }
  return {
    ...report,
    verdict: "partly",
    headline: "Partly protected",
    reason:
      "The Ed25519 keys are not enough on their own to pay out or change the keys. A hash lock or a transaction approved in advance has to come first. This is a weak kind of safety: it is gone once the hash lock's secret is used.",
  };
}

/** Anyone can open a trustline to an asset that was never issued, so only count what somebody holds. */
const exists = ({ balances, claimable_balances_amount, liquidity_pools_amount, contracts_amount }: any) =>
  [...Object.values(balances), claimable_balances_amount, liquidity_pools_amount, contracts_amount].some((n) => Number(n) > 0);

async function holdingsOf(chain: ChainReader, balances: any[]): Promise<{ holdings: Holding[]; notes: string[] }> {
  const price = await dollarPrice(chain);
  const holdings = balances.map((balance): Holding => {
    const amount = amountText(balance.balance);
    if (balance.asset_type === "liquidity_pool_shares") return { name: "liquidity pool shares", amount };
    const code = balance.asset_type === "native" ? "XLM" : balance.asset_code;
    return { name: code, amount, issuer: balance.asset_issuer, usd: price(code, balance.asset_issuer, balance.balance) };
  });
  // XLM comes last from Horizon. Put it first, then what has a value.
  holdings.sort((a, b) => Number(!b.issuer && b.name === "XLM") - Number(!a.issuer && a.name === "XLM") || (b.usd ?? -1) - (a.usd ?? -1));
  return {
    holdings,
    notes: ["Money held for this account elsewhere is not counted: claimable balances, open DeFi positions, and tokens that only exist as contracts."],
  };
}

const count = (n: number, noun: string) => `${n} ${noun}${n === 1 ? "" : "s"}`;

/** "2 × Ed25519 key, 1 × hash lock" */
function describe(keys: Key[]) {
  const types = new Map<string, number>();
  for (const { type } of keys) types.set(type, (types.get(type) ?? 0) + 1);
  return [...types].map(([type, n]) => `${n} × ${type}`).join(", ");
}
