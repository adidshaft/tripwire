/**
 * The whole story on testnet, start to finish:
 *
 *   npm run fire-drill [-- --save]
 *
 * Wallet 1: a normal passkey wallet gets armed. The passkey pays within its
 * daily limit and fails above it. The drill canary is claimed with its published
 * key, which stands in for a forged signature. The passkey is dead, even for a
 * payment signed before the trip, and the ML-DSA key moves the funds to safety.
 *
 * Wallet 2: the same, but the owner locks it with the ML-DSA key instead.
 *
 * Everything is a real transaction, including the ones that must fail. Each run
 * makes its own wallets and drill canary, since a canary only trips once.
 * `--save` records the run in deployments/fire-drill.json.
 */
import { writeFileSync } from "node:fs";
import { Contract } from "@stellar/stellar-sdk";
import { type AccountSigner, mlDsaSigner, randomNonce, signedCall, signedLock } from "./account.js";
import { arm, deployKitWallet } from "./arm.js";
import { LIMIT, REFUSED, claimDrillCanary, deployDrillCanary, pay, payment } from "./drill.js";
import { softwarePasskey } from "./software-passkey.js";
import {
  type Receipt,
  XLM,
  address,
  deployments,
  fundedKeypair,
  nativeToken,
  read,
  send,
  sendOk,
  simulate,
  txUrl,
  u32,
} from "./stellar.js";

const deploymentsDir = new URL("../../deployments/", import.meta.url);

const started = Date.now();
const steps: Record<string, unknown>[] = [];
let failures = 0;

/** Records a step. `refusedWith` is the contract error it had to fail with. */
function report(name: string, receipt: Receipt, refusedWith?: number) {
  const ok = refusedWith ? !receipt.succeeded && receipt.contractErrors.includes(refusedWith) : receipt.succeeded;
  if (!ok) failures++;
  const outcome = receipt.succeeded ? "succeeded" : `refused, contract error ${receipt.contractErrors.join(", ") || "none"}`;
  console.log(`${ok ? "ok  " : "FAIL"} ${name}: ${outcome}\n     ${txUrl(receipt.txHash)}`);
  const { returnValue, ...rest } = receipt;
  steps.push({ name, ok, expected: refusedWith ? `refused with ${refusedWith}` : "succeeds", ...rest });
}

/** A funded, armed wallet and what its two keys can do with it. */
async function armedWallet(label: string, canary: string) {
  const [payer, safe] = await Promise.all([fundedKeypair(), fundedKeypair()]);
  const passkey = softwarePasskey(deployments.openzeppelin.webauthnVerifier);
  const mlDsa = mlDsaSigner(deployments.mldsa_verifier.contractId);
  const { contractId: account, receipt } = await deployKitWallet(payer, passkey);
  report(`${label}: created with the passkey as root`, receipt);
  await sendOk(payer, pay(payer.publicKey(), account, 1_000n * XLM));
  const { rootRule, dailyRule, steps } = await arm({
    payer,
    account,
    passkey,
    mlDsa,
    token: nativeToken,
    canary,
    dailyLimit: LIMIT,
  });
  for (const step of steps) report(`${label}: ${step.name}`, step.receipt);

  const transfer = (signer: AccountSigner, rule: number, amount: bigint, nonce?: bigint) =>
    signedCall({
      account,
      signer,
      rule,
      contract: nativeToken,
      fn: "transfer",
      args: payment(account, safe.publicKey(), amount),
      nonce,
    });
  const passkeyPays = (amount: bigint, nonce?: bigint) => transfer(passkey, dailyRule, amount, nonce);
  return {
    payer,
    account,
    passkey,
    mlDsa,
    dailyRule,
    passkeyPays,
    mlDsaPays: (amount: bigint) => transfer(mlDsa, rootRule, amount),
    /**
     * Resources of a small payment that is allowed now, for a call that is not.
     * They match only if both calls use the same nonce.
     */
    borrowResources: async (nonce: bigint) =>
      (await simulate(await passkeyPays(1n, nonce))).transactionData.build(),
  };
}

/** Wallet 1: limits, then a canary trip. */
async function canaryDrill() {
  const hunter = await fundedKeypair();
  const { contractId: canary, receipt } = await deployDrillCanary(hunter);
  report("drill canary: deployed", receipt);
  await sendOk(hunter, pay(hunter.publicKey(), canary, 50n * XLM));

  const wallet = await armedWallet("wallet 1", canary);
  const { payer, account, dailyRule, passkeyPays, borrowResources } = wallet;
  report("wallet 1: passkey pays 60 XLM", await sendOk(payer, await passkeyPays(60n * XLM)));

  const overNonce = randomNonce();
  report(
    "wallet 1: passkey pays another 60 XLM, over the limit",
    await send(payer, await passkeyPays(60n * XLM, overNonce), await borrowResources(overNonce)),
    REFUSED.overLimit,
  );

  const disarmNonce = randomNonce();
  const disarm = await signedCall({
    account,
    signer: wallet.passkey,
    rule: dailyRule,
    contract: account,
    fn: "remove_policy",
    args: [u32(dailyRule), u32(0)],
    nonce: disarmNonce,
  });
  report(
    "wallet 1: passkey tries to remove the policy",
    await send(payer, disarm, await borrowResources(disarmNonce)),
    REFUSED.rule,
  );

  // Signed and valid now, but only sent after the canary trips.
  const heldPayment = await passkeyPays(10n * XLM);
  const heldResources = (await simulate(heldPayment)).transactionData.build();

  const claim = claimDrillCanary(canary, hunter.publicKey());
  report("drill canary: claimed with its published key, standing in for a forged signature", await sendOk(hunter, claim));
  report("drill canary: bounty paid out", await sendOk(hunter, new Contract(canary).call("pay_out")));
  report(
    "wallet 1: passkey pays 10 XLM, signed before the trip",
    await send(payer, heldPayment, heldResources),
    REFUSED.tripped,
  );

  const balance = BigInt(await read(nativeToken, "balance", address(account)));
  report("wallet 1: ML-DSA key moves everything to safety", await sendOk(payer, await wallet.mlDsaPays(balance)));
  await finalState("wallet 1", account, dailyRule, 0n);
  return { account, canary };
}

/** Wallet 2: the owner gets worried and locks it, with no canary trip. */
async function lockDrill() {
  const wallet = await armedWallet("wallet 2", deployments.canary.contractId);
  const { payer, account, dailyRule, passkeyPays } = wallet;
  report("wallet 2: passkey pays 10 XLM", await sendOk(payer, await passkeyPays(10n * XLM)));
  const heldPayment = await passkeyPays(10n * XLM);
  const heldResources = (await simulate(heldPayment)).transactionData.build();

  const lock = await signedLock(deployments.tripwire_policy.contractId, account, dailyRule, wallet.mlDsa);
  report("wallet 2: ML-DSA key locks the passkey out", await sendOk(payer, lock));
  report("wallet 2: passkey pays 10 XLM, signed before the lock", await send(payer, heldPayment, heldResources), REFUSED.locked);
  report("wallet 2: ML-DSA key pays 500 XLM", await sendOk(payer, await wallet.mlDsaPays(500n * XLM)));
  await finalState("wallet 2", account, dailyRule, 490n * XLM);
  return account;
}

async function finalState(label: string, account: string, rule: number, expectedBalance: bigint) {
  const [quantumOnly, balance] = await Promise.all([
    read(deployments.tripwire_policy.contractId, "is_quantum_only", address(account), u32(rule)),
    read(nativeToken, "balance", address(account)),
  ]);
  const ok = quantumOnly === true && BigInt(balance) === expectedBalance;
  if (!ok) failures++;
  console.log(`${ok ? "ok  " : "FAIL"} ${label}: quantum-only is ${quantumOnly}, ${Number(balance) / 1e7} XLM left`);
}

console.log("two wallets run side by side, about a minute\n");
const [drill, lockedAccount] = await Promise.all([canaryDrill(), lockDrill()]);

if (process.argv.includes("--save")) {
  steps.sort((a, b) => String(a.name).split(":")[0].localeCompare(String(b.name).split(":")[0]));
  const run = {
    ranAt: new Date().toISOString(),
    wallet1: drill.account,
    drillCanary: drill.canary,
    wallet2: lockedAccount,
    steps,
  };
  writeFileSync(new URL("fire-drill.json", deploymentsDir), `${JSON.stringify(run, null, 2)}\n`);
}
console.log(`\n${failures ? `${failures} step(s) did NOT go as expected` : "fire drill passed"} in ${Math.round((Date.now() - started) / 1000)}s`);
process.exit(failures ? 1 : 0);
