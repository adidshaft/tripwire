/**
 * The whole story on testnet, start to finish:
 *
 *   npm run fire-drill [-- --save]
 *
 *  1. make a normal passkey wallet and arm it with Tripwire
 *  2. the passkey pays within its daily limit, and fails above it
 *  3. someone "breaks" secp256r1 and claims the drill canary
 *  4. the same passkey payment now fails, even one signed before the trip
 *  5. the ML-DSA key moves the funds to safety
 *
 * Everything is a real transaction, including the ones that must fail. Each run
 * makes its own wallet and drill canary, since a canary only trips once.
 * `--save` records the run in deployments/fire-drill.json.
 */
import { writeFileSync } from "node:fs";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import { Contract, nativeToScVal } from "@stellar/stellar-sdk";
import { type AccountCall, mlDsaSigner, randomNonce, signedCall, softwarePasskey } from "./account.js";
import { arm, deployKitWallet } from "./arm.js";
import { p256PublicKey, signP256 } from "./keys.js";
import {
  type Receipt,
  XLM,
  address,
  bytes,
  deploy,
  deployments,
  deploymentsDir,
  fundedKeypair,
  nativeToken,
  networkId,
  read,
  send,
  sendOk,
  simulate,
  struct,
  symbol,
  txUrl,
  u32,
} from "./stellar.js";

/** NOT A SECRET. The drill canary's private key is public on purpose. */
const DRILL_KEY = sha256(utf8ToBytes("Tripwire drill canary: this key is public on purpose"));

const LIMIT = 100n * XLM;
const OVER_DAILY_LIMIT = 4208;
const CANARY_TRIPPED = 4205;
const UNVALIDATED_CONTEXT = 3002;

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

const pay = (token: string, from: string, to: string, amount: bigint) =>
  new Contract(token).call("transfer", address(from), address(to), nativeToScVal(amount, { type: "i128" }));

console.log("setting up a passkey wallet and a drill canary...");
const [payer, hunter, safeKeypair] = await Promise.all([fundedKeypair(), fundedKeypair(), fundedKeypair()]);
const safe = safeKeypair.publicKey();
const passkey = softwarePasskey(deployments.openzeppelin.webauthnVerifier);
const mlDsa = mlDsaSigner(deployments.mldsa_verifier.contractId);

const [account, canary] = await Promise.all([
  (async () => {
    const wallet = await deployKitWallet(payer, passkey);
    report("create a passkey wallet", wallet.receipt);
    await sendOk(payer, pay(nativeToken, payer.publicKey(), wallet.contractId, 1_000n * XLM));
    return wallet.contractId;
  })(),
  (async () => {
    const drill = await deploy(hunter, deployments.canary.wasmHash, [
      address(nativeToken),
      bytes(p256PublicKey(DRILL_KEY)),
      nativeToScVal("DRILL, the key is public"),
    ]);
    report("deploy a drill canary", drill.receipt);
    await sendOk(hunter, pay(nativeToken, hunter.publicKey(), drill.contractId, 50n * XLM));
    return drill.contractId;
  })(),
]);
console.log(`\nwallet ${account}\ndrill canary ${canary}\n`);

const armed = await arm({ payer, account, passkey, mlDsa, token: nativeToken, canary, dailyLimit: LIMIT });
for (const { name, receipt } of armed.steps) report(name, receipt);

const passkeyPays = (amount: bigint, nonce = randomNonce()) =>
  signedCall({
    account,
    signer: passkey,
    rule: armed.dailyRule,
    contract: nativeToken,
    fn: "transfer",
    args: [address(account), address(safe), nativeToScVal(amount, { type: "i128" })],
    nonce,
  });
const mlDsaCalls = (call: Pick<AccountCall, "contract" | "fn" | "args">) =>
  signedCall({ account, signer: mlDsa, rule: armed.rootRule, ...call });
/** Resources of a small payment that is allowed now, for a call that is not. */
const borrowResources = async (nonce: bigint) =>
  (await simulate(await passkeyPays(1n, nonce))).transactionData.build();

report("passkey pays 60 XLM", await sendOk(payer, await passkeyPays(60n * XLM)));

const overNonce = randomNonce();
const overResources = await borrowResources(overNonce);
report("passkey pays another 60 XLM", await send(payer, await passkeyPays(60n * XLM, overNonce), overResources), OVER_DAILY_LIMIT);

const disarmNonce = randomNonce();
const disarmResources = await borrowResources(disarmNonce);
const disarm = await signedCall({
  account,
  signer: passkey,
  rule: armed.dailyRule,
  contract: account,
  fn: "remove_policy",
  args: [u32(armed.dailyRule), u32(0)],
  nonce: disarmNonce,
});
report("passkey tries to remove the policy", await send(payer, disarm, disarmResources), UNVALIDATED_CONTEXT);

// Signed and valid now, but only sent after the canary trips.
const heldPayment = await passkeyPays(10n * XLM);
const heldResources = (await simulate(heldPayment)).transactionData.build();

const claimHash = struct({
  canary: address(canary),
  claimant: address(hunter.publicKey()),
  domain: symbol("trip_v1"),
  network: bytes(networkId),
}).toXdr();
const claim = new Contract(canary).call("claim", address(hunter.publicKey()), bytes(signP256(claimHash, DRILL_KEY)));
report("drill canary is claimed", await sendOk(hunter, claim));

report("passkey pays 10 XLM, signed before the trip", await send(payer, heldPayment, heldResources), CANARY_TRIPPED);

const balance = BigInt(await read(nativeToken, "balance", address(account)));
const rescue = await mlDsaCalls({
  contract: nativeToken,
  fn: "transfer",
  args: [address(account), address(safe), nativeToScVal(balance, { type: "i128" })],
});
report("ML-DSA key moves everything to safety", await sendOk(payer, rescue));

const [quantumOnly, tripped, left] = await Promise.all([
  read(deployments.tripwire_policy.contractId, "is_quantum_only", address(account), u32(armed.dailyRule)),
  read(canary, "is_tripped"),
  read(nativeToken, "balance", address(account)),
]);
const finalStateOk = quantumOnly === true && tripped === true && BigInt(left) === 0n;
if (!finalStateOk) failures++;
console.log(`${finalStateOk ? "ok  " : "FAIL"} final state: quantum-only ${quantumOnly}, canary tripped ${tripped}, wallet balance ${left}`);

if (process.argv.includes("--save")) {
  const run = { ranAt: new Date().toISOString(), account, drillCanary: canary, steps };
  writeFileSync(new URL("fire-drill.json", deploymentsDir), `${JSON.stringify(run, null, 2)}\n`);
}
console.log(`\n${failures ? `${failures} step(s) did NOT go as expected` : "fire drill passed"} in ${Math.round((Date.now() - started) / 1000)}s`);
process.exit(failures ? 1 : 0);
