/** Scans a contract, a C address. Only OpenZeppelin smart accounts get a verdict. */
import { bytesToHex } from "@noble/hashes/utils.js";
import { scValToNative, type xdr } from "@stellar/stellar-sdk";
import { type ChainReader, CallFailed, type Executable } from "./chain-reader.js";
import { DRILL_PUBLIC_KEY } from "./drill.js";
import { type CodeKind, kindOfCode } from "./known-code.js";
import { USDC_ISSUER, amountText, dollarPrice, fromUnits, usdcContract } from "./money.js";
import { type Fact, type Holding, type Key, type Report, type Rule, type TripwireState, hex } from "./scan.js";
import { address as addressArg, deployments, u32 } from "./stellar.js";

/** Rule IDs count up for good. A wallet with more than this many was not made by hand. */
const MAX_RULES = 200;
/** The CLI wants an account to simulate from. This is the zero key, which nobody can sign for. */
const ANY_ACCOUNT = "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF";
const SECONDS_PER_LEDGER = 5.5; // roughly

interface RawRule {
  id: number;
  name: string;
  context_type: [string, ...any[]];
  signers: any[];
  policies: string[];
  valid_until?: number | null;
}

interface Token {
  id: string;
  name: string;
  issuer?: string;
  decimals: number;
  balance: bigint;
}

type Base = Pick<Report, "address" | "network" | "explorer">;

export async function scanContract(chain: ChainReader, contract: string): Promise<Report> {
  const base: Base = { address: contract, network: chain.network, explorer: contractPage(chain, contract) };
  const instance = await chain.instance(contract);
  if (!instance) {
    return {
      ...base,
      what: "Contract address",
      verdict: "none",
      headline: "Nothing here",
      reason: `There is no contract at this address on ${chain.network}. It may be on the other network, or archived because nobody used it for months.`,
      facts: [],
      notes: [],
    };
  }
  const kind = codeKind(instance.executable);
  if (kind === "canary") return scanCanary(chain, base);
  if (kind !== "account") return cannotRead(base, instance.executable, kind);
  return scanSmartAccount(chain, base, instance.storage.get("NextId"));
}

const contractPage = (chain: ChainReader, contract: string) => `${chain.config.explorer}/contract/${contract}`;
const codeKind = (executable?: Executable) => (executable?.type === "wasm" ? kindOfCode(executable.hash) : undefined);
const short = (id: string) => `${id.slice(0, 5)}…${id.slice(-5)}`;

function cannotRead(base: Base, executable: Executable, kind?: CodeKind): Report {
  const why = kind
    ? `It is a ${kind}, a part that wallets use, and not a wallet.`
    : {
        token: "It is a Stellar asset's token contract and not a wallet.",
        reference: "Its code is borrowed from another contract whose owner can swap it, so whatever it says now could change.",
        wasm: "It runs code this scanner does not know. It may be another kind of wallet, a customised one, or not a wallet at all.",
      }[executable.type];
  return {
    ...base,
    what: kind ?? (executable.type === "token" ? "Token contract" : "Unknown contract"),
    verdict: "none",
    headline: "Can't read this contract",
    reason: `${why} The scanner only judges OpenZeppelin smart accounts with code it recognises.`,
    facts: executable.type === "wasm" ? [{ text: `Its code has the hash ${executable.hash}.`, href: base.explorer }] : [],
    notes: [],
  };
}

/** What the canary is, going by its key. */
async function canaryKind(chain: ChainReader, canary: string) {
  if (chain.network === "testnet" && canary === deployments.canary.contractId) {
    return "the real canary, whose key was made by hashing a sentence so that nobody has the private half";
  }
  return hex(await chain.read(canary, "public_key")) === hex(DRILL_PUBLIC_KEY)
    ? "a drill canary: its key is public and anyone can trip it, so it warns of nothing real"
    : "a canary with a key this scanner cannot vouch for: someone may simply have it";
}

async function scanCanary(chain: ChainReader, base: Base): Promise<Report> {
  const [kind, tripped, bounty, token] = await Promise.all([
    canaryKind(chain, base.address),
    chain.read(base.address, "is_tripped"),
    chain.read(base.address, "bounty"),
    chain.read(base.address, "token"),
  ]);
  const { name, decimals } = await describeToken(chain, token);
  return {
    ...base,
    what: "Tripwire canary",
    verdict: "none",
    headline: tripped ? "A canary, tripped" : "A canary, not tripped",
    reason: `This is not a wallet. It is a bounty that wallets watch, and this one is ${kind}. It is supposed to be breakable, so it gets no verdict.`,
    facts: [
      { text: `It runs the canary code from this project's repo (hash ${deployments.canary.wasmHash}).`, href: base.explorer },
      { text: tripped ? "It has been claimed. That is permanent." : "Nobody has claimed it.", href: base.explorer },
      { text: `It holds ${amountText(fromUnits(BigInt(bounty), decimals))} ${name}.`, href: base.explorer },
    ],
    notes: [],
  };
}

async function scanSmartAccount(chain: ChainReader, base: Base, nextId: unknown): Promise<Report> {
  const what = "OpenZeppelin smart account";
  if (typeof nextId !== "number" || nextId > MAX_RULES) {
    return {
      ...base,
      what,
      verdict: "none",
      headline: "Can't read this contract",
      reason: "It is a smart account, but the scanner could not list all of its rules. One it missed could change the answer.",
      facts: [],
      notes: [],
    };
  }
  const [ledger, raw] = await Promise.all([chain.ledger(), readRules(chain, base.address, nextId)]);
  const expired = raw.filter(({ valid_until }) => valid_until != null && valid_until < ledger);
  const active = raw.filter((rule) => !expired.includes(rule));
  const tokens = await readTokens(chain, base.address, active);
  const judged = await Promise.all(active.map((rule) => judgeRule(chain, base.address, rule, tokens)));
  const rules = judged.map(({ rule }) => rule);
  const tripwires = judged.flatMap(({ tripwire }) => tripwire ?? []);

  const price = await dollarPrice(chain);
  const holdings = tokens.map((token): Holding => {
    const amount = fromUnits(token.balance, token.decimals);
    return { name: token.name, issuer: token.issuer, amount: amountText(amount), usd: price(token.name, token.issuer, amount) };
  });

  const facts: Fact[] = [
    { text: "It runs OpenZeppelin's smart account code, recognised by its hash.", href: base.explorer },
    ...rules.map(({ id, name, covers, forger }) => ({ text: `Rule ${id} (“${name}”) covers ${covers}. ${forger}` })),
    ...judged.flatMap(({ facts }) => facts),
  ];
  if (expired.length) {
    facts.push({ text: `${expired.length} more rule(s) have expired and no longer count.`, href: base.explorer });
  }
  const notes = [
    "Token approvals (allowances) this wallet gave out earlier cannot be listed. Whoever holds one can still use it, whatever the verdict says.",
    `Only ${tokens.map(({ name }) => name).join(", ")} ${tokens.length === 1 ? "was" : "were"} looked up. There is no way to list every token a contract holds without an indexer.`,
  ];
  if (rules.some(({ keys }) => keys.some(({ kind }) => kind === "post-quantum"))) {
    notes.push("The post-quantum parts are this project's own contracts. They are not audited.");
    notes.push("Stellar's validators sign with Ed25519 too. No wallet can fix that.");
  }
  return {
    ...base,
    what: tripwires.length ? "Tripwire wallet, an OpenZeppelin smart account" : what,
    ...verdictOf(rules, tripwires.length > 0),
    facts,
    rules,
    tripwire: tripwires[0],
    holdings,
    notes,
    readRule: [
      `stellar contract invoke --rpc-url ${chain.config.rpc[0]}`,
      `--network-passphrase "${chain.config.passphrase}" --source-account ${ANY_ACCOUNT}`,
      `--send=no --id ${base.address} -- get_context_rule --context_rule_id ${rules[0]?.id ?? 0}`,
    ].join(" \\\n  "),
  };
}

function verdictOf(rules: Rule[], tripwire: boolean): Pick<Report, "verdict" | "headline" | "reason"> {
  const has = (outcome: Rule["outcome"]) => rules.some((rule) => rule.outcome === outcome);
  if (has("open")) {
    return {
      verdict: "exposed",
      headline: "Exposed",
      reason:
        "At least one rule lets elliptic curve keys act without a limit this scanner can see. A quantum computer that can forge those signatures could use it.",
    };
  }
  if (has("unknown") || !rules.length) {
    return {
      verdict: "none",
      headline: "Can't tell",
      reason: rules.length
        ? "Part of this wallet uses a key or a policy the scanner does not know, and that part decides the answer."
        : "This wallet has no active rules, so no key can use it at the moment.",
    };
  }
  if (has("limited")) {
    return {
      verdict: "partly",
      headline: "Partly protected",
      reason: tripwire
        ? "An elliptic curve key can still spend up to a limit, so a forger could too. Going past the limit, or changing the wallet, needs a post-quantum key."
        : "An elliptic curve key can still act within a limit, so a forger could too.",
    };
  }
  if (!rules.some(({ keys }) => keys.some(({ kind }) => kind === "post-quantum"))) {
    return {
      verdict: "none",
      headline: "Locked, no key can move it",
      reason: "Every rule is shut and there is no post-quantum key. A forger gets nothing, but neither does the owner.",
    };
  }
  return {
    verdict: "protected",
    headline: "Protected",
    reason: tripwire
      ? "The elliptic curve key is shut out for good. Only a post-quantum key can act for this wallet, so forged elliptic curve signatures get nothing."
      : "Every rule needs a post-quantum key. Forged elliptic curve signatures alone get nothing.",
  };
}

/** Every rule that exists. A failure other than "no such rule" stops the scan. */
async function readRules(chain: ChainReader, account: string, nextId: number): Promise<RawRule[]> {
  const rules: RawRule[] = [];
  for (let start = 0; start < nextId; start += 6) {
    const ids = Array.from({ length: Math.min(6, nextId - start) }, (_, i) => start + i);
    const batch = await Promise.all(
      ids.map((id) =>
        chain.read(account, "get_context_rule", u32(id)).catch((error) => {
          if (error instanceof CallFailed && /Error\(Contract, #3000\)/.test(error.message)) return undefined; // removed
          throw error;
        }),
      ),
    );
    rules.push(...batch.filter(Boolean));
  }
  return rules;
}

/** Balances of XLM, USDC, and any token a rule is about. */
async function readTokens(chain: ChainReader, account: string, rules: RawRule[]): Promise<Token[]> {
  const scoped = rules.flatMap(({ context_type: [type, target] }) => (type === "CallContract" ? [target as string] : []));
  const ids = [...new Set([chain.nativeToken, usdcContract(chain), ...scoped])].filter((id) => id !== undefined && id !== account);
  const tokens = await Promise.all(
    (ids as string[]).map(async (id): Promise<Token[]> => {
      try {
        const [token, balance] = await Promise.all([describeToken(chain, id), chain.read(id, "balance", addressArg(account))]);
        return typeof balance === "bigint" ? [{ id, ...token, balance }] : [];
      } catch (error) {
        if (error instanceof CallFailed) return []; // not a token
        throw error;
      }
    }),
  );
  return tokens.flat();
}

async function describeToken(chain: ChainReader, id: string) {
  if (id === chain.nativeToken) return { name: "XLM", decimals: 7 };
  if (id === usdcContract(chain)) return { name: "USDC", issuer: USDC_ISSUER, decimals: 7 };
  const [symbol, decimals] = await Promise.all([chain.read(id, "symbol"), chain.read(id, "decimals")]);
  // Anyone can name a token anything, so the contract is part of the name.
  return { name: `${String(symbol).slice(0, 12)} (${short(id)})`, decimals: Number(decimals) };
}

async function readSigner(chain: ChainReader, signer: any[]): Promise<Key> {
  const [type, address, keyData] = signer;
  if (type === "Delegated") {
    return String(address).startsWith("G")
      ? { kind: "classical", type: "Stellar account, signs with Ed25519", id: address }
      : { kind: "unknown", type: "Another contract", id: address };
  }
  const id = hex(keyData) ?? "";
  switch (codeKind((await chain.instance(address))?.executable)) {
    case "passkey verifier":
      // The key is followed by the passkey's credential ID.
      return { kind: "classical", type: "Passkey (secp256r1)", id: id.slice(0, 130) };
    case "ed25519 verifier":
      return { kind: "classical", type: "Ed25519 key", id };
    case "ml-dsa verifier":
      return { kind: "post-quantum", type: "ML-DSA-65 key, stored as its hash", id };
    default:
      return { kind: "unknown", type: `Key checked by an unknown contract, ${short(String(address))}`, id };
  }
}

/**
 * What a policy leaves a forger, who can sign for every classical key.
 *   shut:    nothing    needs-pq: nothing without a post-quantum key
 *   limited: up to a limit    open: this policy does not stop them
 */
interface Effect {
  effect: "shut" | "needs-pq" | "limited" | "open" | "unknown";
  policy: string;
  forger?: string;
  facts?: Fact[];
  tripwire?: TripwireState;
}

interface Judged {
  rule: Rule;
  facts: Fact[];
  tripwire?: TripwireState;
}

async function judgeRule(chain: ChainReader, account: string, raw: RawRule, tokens: Token[]): Promise<Judged> {
  const [scope, target] = raw.context_type;
  const keys = await Promise.all(raw.signers.map((signer) => readSigner(chain, signer)));
  const effects = await Promise.all(raw.policies.map((policy) => judgePolicy(chain, account, raw, keys, policy, tokens)));
  const token = tokens.find(({ id }) => id === target);
  const covers =
    scope === "Default"
      ? "every call"
      : scope !== "CallContract"
        ? "deploying a contract"
        : target === account
          ? "calls to the wallet itself, which include changing its rules"
          : token
            ? `calls to the ${token.name} token`
            : `calls to the contract ${short(String(target))}`;
  const done = (outcome: Rule["outcome"], forger: string): Judged => ({
    rule: { id: raw.id, name: raw.name, covers, keys, policies: effects.map(({ policy }) => policy), forger, outcome },
    facts: effects.flatMap(({ facts }) => facts ?? []),
    tripwire: effects.find(({ tripwire }) => tripwire)?.tripwire,
  });
  const of = (effect: Effect["effect"]) => effects.find((e) => e.effect === effect);
  const count = (kind: Key["kind"]) => keys.filter((key) => key.kind === kind).length;

  const shut = of("shut");
  if (shut) return done("shut", shut.forger!);
  if (!keys.length) {
    return of("unknown") ? done("unknown", "It has no keys, only a policy this scanner does not know.") : done("shut", "It has no keys, so nobody can use it.");
  }
  // Without policies every key on a rule has to sign.
  if (of("needs-pq") || (!effects.length && count("post-quantum"))) return done("shut", "It needs a post-quantum key.");
  const limited = of("limited");
  if (limited) return done("limited", limited.forger!);
  if (of("unknown")) return done("unknown", "It has a policy this scanner does not know, or could not read.");
  if (!effects.length && count("unknown")) return done("unknown", "It has a key this scanner does not know.");
  if (scope !== "Default" && scope !== "CallContract") {
    return done("limited", "Elliptic curve keys are enough to deploy contracts in the wallet's name, but not to move money with this rule.");
  }
  return done("open", "Elliptic curve keys are enough to use it, with no limit.");
}

async function judgePolicy(
  chain: ChainReader,
  account: string,
  raw: RawRule,
  keys: Key[],
  policy: string,
  tokens: Token[],
): Promise<Effect> {
  const kind = codeKind((await chain.instance(policy))?.executable);
  const where = [u32(raw.id), addressArg(account)];
  /** Whether forged signatures can reach `needed`, counting what each key is worth. */
  const reach = (needed: number, worth: number[]): Effect["effect"] => {
    const sum = (...kinds: Key["kind"][]) => keys.reduce((n, key, i) => n + (kinds.includes(key.kind) ? worth[i] : 0), 0);
    if (sum("classical") >= needed) return "open";
    return sum("classical", "unknown") >= needed ? "unknown" : "needs-pq";
  };
  const limitedOr = (): Effect["effect"] => {
    const any = reach(1, keys.map(() => 1));
    return any === "open" ? "limited" : any;
  };
  try {
    switch (kind) {
      case "tripwire policy":
        return await judgeTripwire(chain, account, raw, policy, limitedOr(), tokens);
      case "spending limit policy": {
        const { spending_limit, period_ledgers } = await chain.read(policy, "get_spending_limit_data", ...where);
        const token = tokens.find(({ id }) => id === raw.context_type[1]);
        const limit = amountOf(BigInt(spending_limit), token);
        const days = (period_ledgers * SECONDS_PER_LEDGER) / 86_400;
        const period = days >= 1 ? `${round(days)} day(s)` : `${round(days * 24)} hour(s)`;
        return {
          effect: limitedOr(),
          policy: `OpenZeppelin spending limit, ${limit} every ${period} or so`,
          forger: `A forger could spend up to ${limit} every ${period} or so.`,
          facts: drainFacts(BigInt(spending_limit), days, token),
        };
      }
      case "threshold policy": {
        const needed = await chain.read(policy, "get_threshold", ...where);
        return { effect: reach(needed, keys.map(() => 1)), policy: `OpenZeppelin threshold, ${needed} of ${keys.length} keys` };
      }
      case "weighted policy": {
        const rule = await chain.readRaw(account, "get_context_rule", u32(raw.id));
        const [needed, weights] = await Promise.all([
          chain.read(policy, "get_threshold", ...where),
          chain.readRaw(policy, "get_signer_weights", rule, addressArg(account)),
        ]);
        const worth = weightsInOrder(weights, rule);
        return worth
          ? { effect: reach(needed, worth), policy: `OpenZeppelin weighted threshold, ${needed} needed` }
          : { effect: "unknown", policy: "OpenZeppelin weighted threshold, weights not readable" };
      }
      default:
        return { effect: "unknown", policy: `Unknown policy ${short(policy)}` };
    }
  } catch (error) {
    if (error instanceof CallFailed) return { effect: "unknown", policy: `${kind} that could not be read` };
    throw error;
  }
}

async function judgeTripwire(
  chain: ChainReader,
  account: string,
  raw: RawRule,
  policy: string,
  whileArmed: Effect["effect"],
  tokens: Token[],
): Promise<Effect> {
  const where = [addressArg(account), u32(raw.id)];
  const state = await chain.read(policy, "get_state", ...where);
  const [canaryInstance, tripped, quantumOnly] = await Promise.all([
    chain.instance(state.canary),
    chain.read(state.canary, "is_tripped"),
    chain.read(policy, "is_quantum_only", ...where),
  ]);
  const knownCanary = codeKind(canaryInstance?.executable) === "canary";
  const kind = knownCanary ? await canaryKind(chain, state.canary) : "a contract this scanner does not know, in place of a canary";
  const token = tokens.find(({ id }) => id === state.token);
  const limit = amountOf(BigInt(state.daily_limit), token);
  const locked = quantumOnly && !tripped;
  // Only our canary's flag is known to be permanent. Another contract could take it back.
  const shut = locked || (tripped && knownCanary);

  const oldestHour = BigInt(Math.floor(Date.now() / 3_600_000) - 24);
  const spent = (state.spends as { hour: bigint; amount: bigint }[])
    .filter(({ hour }) => BigInt(hour) >= oldestHour)
    .reduce((sum, { amount }) => sum + BigInt(amount), 0n);
  const left = BigInt(state.daily_limit) - spent;

  const canaryFact: Fact = {
    text: `It watches ${kind}. ${tripped ? "It has tripped." : "It has not tripped."}`,
    href: contractPage(chain, state.canary),
  };
  const lockFact: Fact = { text: "It has been locked by hand. That is permanent.", href: contractPage(chain, policy) };
  return {
    effect: shut ? "shut" : whileArmed,
    policy: `Tripwire, ${limit} a day`,
    forger: shut
      ? `${locked ? "It is locked" : "Its canary tripped"}, so it refuses everything, for good.`
      : `A forger could spend up to ${limit} in 24 hours, until the canary trips or the owner locks it.`,
    facts: [canaryFact, ...(locked ? [lockFact] : []), ...(shut ? [] : drainFacts(BigInt(state.daily_limit), 1, token))],
    tripwire: {
      mode: shut ? (locked ? "Locked by hand" : "Quantum-only, canary tripped") : tripped ? "Refusing, but not for certain" : "Armed",
      dailyLimit: limit,
      leftToday: shut ? "Nothing, the key is shut out" : amountOf(left > 0n ? left : 0n, token),
      canary: state.canary,
      canaryKind: kind,
      tripped,
    },
  };
}

const round = (n: number) => Number(n.toFixed(1));

const amountOf = (amount: bigint, token?: Token) =>
  token ? `${amountText(fromUnits(amount, token.decimals))} ${token.name}` : `${amount} units of a token this scanner could not read`;

/** A limit only helps if it is small next to the balance. Says how small it is. */
function drainFacts(limit: bigint, periodInDays: number, token?: Token): Fact[] {
  if (!token || token.balance <= 0n || limit <= 0n) return [];
  const periods = Number((token.balance + limit - 1n) / limit);
  const time = periods === 1 ? "in one go" : `in about ${Math.max(1, Math.round(periods * periodInDays)).toLocaleString("en-US")} day(s)`;
  return [{ text: `At that limit, the ${amountOf(token.balance, token)} it holds now could all be gone ${time}, if nobody stops it.` }];
}

/** The weight of each signer, in the rule's order. */
function weightsInOrder(weights: xdr.ScVal, rule: xdr.ScVal): number[] | undefined {
  if (weights.type !== "scvMap" || rule.type !== "scvMap") return undefined;
  const signers = rule.map?.find(({ key }) => scValToNative(key) === "signers")?.val;
  if (signers?.type !== "scvVec") return undefined;
  const id = (value: xdr.ScVal) => bytesToHex(value.toXdr());
  const byKey = new Map(weights.map?.map(({ key, val }) => [id(key), Number(scValToNative(val))]));
  return signers.vec?.map((signer) => byKey.get(id(signer)) ?? 0);
}
