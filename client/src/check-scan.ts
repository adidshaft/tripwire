/**
 * Checks the scanner against real addresses whose answer is known.
 *
 *   npm run check-scan             scan the addresses in deployments/scan-examples.json
 *   npm run check-scan -- --new    first make new testnet wallets, and save those instead
 *
 * The wallets are set up on purpose to be easy to misjudge. Their keys are thrown
 * away, so they stay as they are. The mainnet ones belong to well-known companies.
 */
import { readFileSync, writeFileSync } from "node:fs";
import { type Keypair, nativeToScVal, xdr } from "@stellar/stellar-sdk";
import { type AccountSigner, externalSigner, mlDsaSigner, signedCall } from "./account.js";
import { arm, deployKitWallet } from "./arm.js";
import type { NetworkName } from "./chain-reader.js";
import { LIMIT, claimDrillCanary, deployDrillCanary, pay } from "./drill.js";
import { type Verdict, scan } from "./scan.js";
import { softwarePasskey } from "./software-passkey.js";
import { XLM, address, bytes, deploy, deployments, fundedKeypair, nativeToken, sendOk, struct, symbol, u32, vec } from "./stellar.js";

interface Example {
  name: string;
  address: string;
  network: NetworkName;
  expect: Verdict;
  /** Text the headline or the reason must contain. */
  says?: string;
}

const file = new URL("../../deployments/scan-examples.json", import.meta.url);

/** OpenZeppelin's policies on testnet, from Smart Account Kit's deployment records. */
const POLICIES = {
  threshold: "CAZ2WFUDXGX265LOEARFEOYYUL6F4BYWXZLGUAWZNJY3MRFPNLSZVS4S",
  weighted: "CDBYLFLUNPAYGE3AHZSMB4TFWECFCCHX6CJFMFO6HRPKK2W5PFU2LCKE",
  spendingLimit: "CC3CEYQAP6NPNFIYSWL5MVZRCPJZGWX4XO7WDEJOUVGO2FZX5OONYPA5",
};
const ED25519_VERIFIER = "CAAVTMCBXEIBPR64EAASKFXERVPYFZA2JYP5A3BG6PESWEFUJX5IHKN4";

const keys = () => ({
  passkey: softwarePasskey(deployments.openzeppelin.webauthnVerifier),
  mlDsa: mlDsaSigner(deployments.mldsa_verifier.contractId),
});

/** Maps must be sorted by key. */
const scMap = (entries: [xdr.ScVal, xdr.ScVal][]) =>
  xdr.ScVal.scvMap(
    entries
      .sort(([a], [b]) => Buffer.compare(Buffer.from(a.toXdr()), Buffer.from(b.toXdr())))
      .map(([key, val]) => new xdr.ScMapEntry({ key, val })),
  );

/** A wallet whose one rule covers everything. */
async function wallet(payer: Keypair, signers: xdr.ScVal[], policies: [string, xdr.ScVal][] = []) {
  const { contractId } = await deploy(payer, deployments.openzeppelin.accountWasmHash, [
    vec(signers),
    scMap(policies.map(([id, params]) => [address(id), params])),
  ]);
  return contractId;
}

async function addRule(payer: Keypair, account: string, by: AccountSigner, signer: AccountSigner, policy: string, params: xdr.ScVal) {
  const args = [
    vec([symbol("CallContract"), address(nativeToken)]),
    nativeToScVal("daily"),
    xdr.ScVal.scvVoid(),
    vec([signer.scVal]),
    scMap([[address(policy), params]]),
  ];
  await sendOk(payer, await signedCall({ account, signer: by, rule: 0, contract: account, fn: "add_context_rule", args }));
}

const writeExamples = (made: Example[]) => writeFileSync(file, `${JSON.stringify([...made, ...fixed], null, 2)}\n`);

type Recipe = [name: string, expect: Verdict, says: string | undefined, make: (payer: Keypair) => Promise<string>];

const tripwireParams = (canary: string, mlDsa: AccountSigner) =>
  struct({
    canary: address(canary),
    daily_limit: nativeToScVal(LIMIT, { type: "i128" }),
    lock_key: bytes(mlDsa.keyData),
    lock_verifier: address(mlDsa.verifier),
  });

async function armedWallet(payer: Keypair, canary: string, fund = 1_000n) {
  const { passkey, mlDsa } = keys();
  const { contractId: account } = await deployKitWallet(payer, passkey);
  await arm({ payer, account, passkey, mlDsa, token: nativeToken, canary, dailyLimit: LIMIT });
  await sendOk(payer, pay(payer.publicKey(), account, fund * XLM));
  return account;
}

const recipes: Recipe[] = [
  ["new smart account kit wallet, not armed", "exposed", undefined, async (payer) => {
    const { contractId } = await deployKitWallet(payer, keys().passkey);
    await sendOk(payer, pay(payer.publicKey(), contractId, 500n * XLM));
    return contractId;
  }],
  ["armed tripwire wallet, watching the real canary", "partly", "limit", (payer) =>
    armedWallet(payer, deployments.canary.contractId)],
  ["armed tripwire wallet, after its drill canary tripped", "protected", "shut out", async (payer) => {
    const { contractId: canary } = await deployDrillCanary(payer);
    const account = await armedWallet(payer, canary);
    await sendOk(payer, claimDrillCanary(canary, payer.publicKey()));
    return account;
  }],
  ["half armed: has the tripwire rule, but the passkey kept its full access", "exposed", undefined, async (payer) => {
    const { passkey, mlDsa } = keys();
    const { contractId } = await deployKitWallet(payer, passkey);
    await addRule(payer, contractId, passkey, passkey, deployments.tripwire_policy.contractId, tripwireParams(deployments.canary.contractId, mlDsa));
    return contractId;
  }],
  ["passkey and ML-DSA key, both must sign", "protected", undefined, (payer) => {
    const { passkey, mlDsa } = keys();
    return wallet(payer, [passkey.scVal, mlDsa.scVal]);
  }],
  ["passkey and ML-DSA key, either one is enough", "exposed", undefined, (payer) => {
    const { passkey, mlDsa } = keys();
    return wallet(payer, [passkey.scVal, mlDsa.scVal], [[POLICIES.threshold, struct({ threshold: u32(1) })]]);
  }],
  ["weighted: the ML-DSA key can act alone, the passkey cannot", "protected", undefined, (payer) => {
    const { passkey, mlDsa } = keys();
    const weights = scMap([[passkey.scVal, u32(1)], [mlDsa.scVal, u32(2)]]);
    return wallet(payer, [passkey.scVal, mlDsa.scVal], [[POLICIES.weighted, struct({ signer_weights: weights, threshold: u32(2) })]]);
  }],
  ["ML-DSA owner, passkey with openzeppelin's own spending limit", "partly", "limit", async (payer) => {
    const { passkey, mlDsa } = keys();
    const account = await wallet(payer, [mlDsa.scVal]);
    const limit = struct({ spending_limit: nativeToScVal(LIMIT, { type: "i128" }), period_ledgers: u32(17_280) });
    await addRule(payer, account, mlDsa, passkey, POLICIES.spendingLimit, limit);
    return account;
  }],
  ["three classical keys, two needed", "exposed", undefined, (payer) => {
    const ed25519 = externalSigner(ED25519_VERIFIER, payer.rawPublicKey());
    const delegated = vec([symbol("Delegated"), address(payer.publicKey())]);
    return wallet(payer, [keys().passkey.scVal, ed25519.scVal, delegated], [[POLICIES.threshold, struct({ threshold: u32(2) })]]);
  }],
  ["the only signer is another contract", "none", "does not know", (payer) =>
    wallet(payer, [vec([symbol("Delegated"), address(deployments.canary.contractId)])])],
];

const fixed: Example[] = [
  { name: "the real canary", address: deployments.canary.contractId, network: "testnet", expect: "none", says: "not a wallet" },
  { name: "the tripwire policy", address: deployments.tripwire_policy.contractId, network: "testnet", expect: "none", says: "Can't read this contract" },
  { name: "XLM's token contract", address: nativeToken, network: "testnet", expect: "none", says: "token contract" },
  { name: "the real canary's address, on the wrong network", address: deployments.canary.contractId, network: "mainnet", expect: "none", says: "Nothing here" },
  { name: "ordinary account, anchorusd's issuer", address: "GDUKMGUGDZQK6YHYA5Z6AY2G4XDSZPSZ3SW5UN3ARVMO6QSRDWP5YLEX", network: "mainnet", expect: "exposed", says: "One Ed25519 key is enough" },
  { name: "multisig account, circle's usdc issuer", address: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", network: "mainnet", expect: "exposed", says: "Needing several" },
  { name: "locked account, aqua's issuer", address: "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA", network: "mainnet", expect: "none", says: "Locked" },
  // Not on the curve, and a point of small order. Neither can be forged for.
  { name: "lobstr's vault marker, text dressed up as a key", address: "GA2T6GR7VXXXBETTERSAFETHANSORRYXXXPROTECTEDBYLOBSTRVAULT", network: "mainnet", expect: "none", says: "Locked" },
  { name: "the all-zero key", address: "GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF", network: "mainnet", expect: "none", says: "Locked" },
  // Testnet wallets a reviewer made to catch the scanner out. All of these once got a wrong or overconfident answer.
  { name: "both keys behind a tripped tripwire, so nobody can use it", address: "CDEDMDFGIXH66XNIEKGMGKGLRYU66PIJRCMQIQCUGAWEUAI3ELQZEBTX", network: "testnet", expect: "none", says: "Locked" },
  { name: "tripwire limit bigger than the balance", address: "CDTYKSX56TWYETDLCTKRBGWN4535ITFYMO2V7CNY6O666GSZQEXPFK4K", network: "testnet", expect: "partly", says: "limit is too high" },
  { name: "tripwire but no post-quantum owner", address: "CAABKCEX7CX4JW3JC7YPISQMCDX5EQMJ57M2PTZQUCEAEY7AKL6BAGMU", network: "testnet", expect: "partly", says: "no working owner key" },
  { name: "tripped, and the passkey can still deploy contracts", address: "CAKTQFN6QAHYZQKWY2IWRZ7CDNV7ZKMBPXXGDUCOQYOND6RCDGXA5IOF", network: "testnet", expect: "partly", says: "deploy contracts" },
  { name: "limit that refills every hour", address: "CD6WFLZWWZTT3EN5VJSITERFUJ5NSZRTSQ63B3MZUO4OKE62JFZKOAKR", network: "testnet", expect: "partly", says: "limit" },
  { name: "the only signer is an account nobody can sign for", address: "CCZKGNPBZVD7C7WLJKJCCKNU5K2BCPEHD4RAJJJ24JKHREDH2JPYRNWE", network: "testnet", expect: "none", says: "Locked" },
  { name: "account that opens with a hash lock", address: "GAZWD2LSOTPP5X222N6UVNGU66ICFPQ7WQXCZMHTSM4IL2MVXSO4BLJT", network: "testnet", expect: "none", says: "Opens without a signature" },
  { name: "passkey free to use one other contract", address: "CDFSUQNJOXXSOPVACM7VHQFMXMEPBFBBLJCCB2SRPZA52Q5XGZEOMM3Y", network: "testnet", expect: "exposed", says: "does not reach the wallet's own tokens" },
];

if (!process.argv.includes("--new")) {
  const saved: Example[] = JSON.parse(readFileSync(file, "utf8"));
  writeExamples(saved.filter(({ name }) => recipes.some(([recipe]) => recipe === name)));
} else {
  const made: Example[] = [];
  // A few at a time, to go easy on testnet.
  for (let i = 0; i < recipes.length; i += 4) {
    made.push(
      ...(await Promise.all(
        recipes.slice(i, i + 4).map(async ([name, expect, says, make]) => {
          const account = await make(await fundedKeypair());
          console.log(`made ${account}: ${name}`);
          return { name, address: account, network: "testnet" as const, expect, says };
        }),
      )),
    );
  }
  writeExamples(made);
}

const examples: Example[] = JSON.parse(readFileSync(file, "utf8"));
let wrong = 0;
for (const { name, address, network, expect, says } of examples) {
  const { verdict, headline, reason } = await scan(address, network);
  const ok = verdict === expect && (!says || `${headline}. ${reason}`.includes(says));
  if (!ok) wrong++;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}: ${headline}${ok ? "" : ` (${verdict}, expected ${expect}). ${reason}`}\n     ${address} ${network}`);
}
console.log(wrong ? `\n${wrong} wrong` : `\nall ${examples.length} right`);
process.exitCode = wrong ? 1 : 0;
