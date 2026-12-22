/**
 * Signs with ML-DSA-65 in JavaScript and verifies on Stellar testnet.
 *
 *   npm run spike [contract ID] [-- --save]
 *
 * Every case is a real transaction, including the ones that must fail. Needs no
 * local keys: each case pays from a throwaway account that friendbot funds.
 * `--save` records the results in deployments/spike-results.json.
 */
import { randomBytes } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import {
  Account,
  Contract,
  Keypair,
  Networks,
  TransactionBuilder,
  nativeToScVal,
  rpc,
  scValToNative,
} from "@stellar/stellar-sdk";
import { p256 } from "@noble/curves/nist.js";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { flipBit, p256PublicKey, signMlDsa, signP256 } from "./keys.js";

const TX_MAX_INSTRUCTIONS = 400_000_000;
const TX_MAX_SIZE_BYTES = 132_096;

const deploymentsDir = new URL("../../deployments/", import.meta.url);
const args = process.argv.slice(2);
const contractId: string =
  args.find((arg) => arg.startsWith("C")) ??
  JSON.parse(readFileSync(new URL("testnet.json", deploymentsDir), "utf8")).mldsa_spike.contractId;
const contract = new Contract(contractId);
const server = new rpc.Server("https://soroban-testnet.stellar.org");

interface Call {
  fn: string;
  args: Uint8Array[];
}

interface Case {
  name: string;
  call: Call;
  /**
   * Set when `call` must be rejected. Simulating a failing call yields no
   * resources to submit with, so it borrows those of this valid call.
   */
  rejectedUnlike?: Call;
}

interface Result {
  name: string;
  passed: boolean;
  outcome: string;
  txHash: string;
  declaredInstructions: number;
  usedInstructions: number | null;
  txSizeBytes: number;
  maxResourceFeeStroops: number;
  feeChargedStroops: number;
}

/** Decodes the topics and value of the diagnostic events the RPC returns. */
function diagnostics(response: { diagnosticEventsXdr?: { event: any }[] }) {
  return (response.diagnosticEventsXdr ?? []).map(({ event }) => ({
    topics: event.body.v0.topics.map(scValToNative) as unknown[],
    data: event.body.v0.data,
  }));
}

async function run({ name, call, rejectedUnlike }: Case): Promise<Result> {
  const source = Keypair.random();
  await server.fundAddress(source.publicKey());
  const sequence = (await server.getAccount(source.publicKey())).sequenceNumber();
  const build = ({ fn, args }: Call) =>
    new TransactionBuilder(new Account(source.publicKey(), sequence), {
      fee: "1000",
      networkPassphrase: Networks.TESTNET,
    })
      .addOperation(contract.call(fn, ...args.map((bytes) => nativeToScVal(bytes))))
      .setTimeout(120)
      .build();

  const simulation = await server.simulateTransaction(build(rejectedUnlike ?? call));
  if (!rpc.Api.isSimulationSuccess(simulation)) {
    throw new Error(`${name}: simulation failed: ${JSON.stringify(simulation)}`);
  }

  const tx = rpc.assembleTransaction(build(call), simulation).build();
  tx.sign(source);
  const sent = await server.sendTransaction(tx);
  if (sent.status !== "PENDING") throw new Error(`${name}: not accepted: ${sent.status}`);
  const response = await server.pollTransaction(sent.hash, { attempts: 40 });
  if (response.status === rpc.Api.GetTransactionStatus.NOT_FOUND) {
    throw new Error(`${name}: ${sent.hash} not found`);
  }

  const events = diagnostics(response);
  const cpu = events.find(({ topics }) => topics[1] === "cpu_insn");
  // A trap in the verification host function, as opposed to a failure for lack
  // of resources, shows up as a (crypto, invalid input) error event.
  const cryptoError = JSON.stringify(
    response.diagnosticEventsXdr?.map((event) => event.toJson?.() ?? event) ?? [],
  ).match(/"error":\{"crypto":"([a-z_]+)"\}/)?.[1];

  const succeeded = response.status === rpc.Api.GetTransactionStatus.SUCCESS;
  const resources = simulation.transactionData.build().resources;
  return {
    name,
    passed: rejectedUnlike ? !succeeded && cryptoError === "invalid_input" : succeeded,
    outcome: succeeded ? "verified" : `rejected (${cryptoError ? `crypto ${cryptoError}` : "OTHER ERROR"})`,
    txHash: sent.hash,
    declaredInstructions: resources.instructions,
    usedInstructions: cpu ? Number(scValToNative(cpu.data)) : null,
    txSizeBytes: Buffer.from(tx.toXDR(), "base64").length,
    maxResourceFeeStroops: Number(simulation.minResourceFee),
    feeChargedStroops: Number(response.resultXdr.feeCharged),
  };
}

// Fresh keys and a 32-byte message, the size a custom account signs.
const mldsa = ml_dsa65.keygen();
const p256Secret = p256.utils.randomSecretKey();
const message = Uint8Array.from(randomBytes(32));
const signature = signMlDsa(message, mldsa.secretKey);
const p256Args = [p256PublicKey(p256Secret), message, signP256(message, p256Secret)];

const verify = (msg: Uint8Array, sig: Uint8Array): Call => ({
  fn: "verify",
  args: [mldsa.publicKey, msg, sig],
});
const valid = verify(message, signature);
const context = new TextEncoder().encode("tripwire");

const cases: Case[] = [
  { name: "ML-DSA-65, hedged (default)", call: valid },
  {
    name: "ML-DSA-65, deterministic",
    call: verify(message, ml_dsa65.sign(message, mldsa.secretKey, { extraEntropy: false })),
  },
  { name: "tampered message", call: verify(flipBit(message), signature), rejectedUnlike: valid },
  { name: "tampered signature", call: verify(message, flipBit(signature)), rejectedUnlike: valid },
  {
    name: "signed with a context string",
    call: verify(message, ml_dsa65.sign(message, mldsa.secretKey, { context })),
    rejectedUnlike: valid,
  },
  { name: "secp256r1 alone", call: { fn: "verify_p256", args: p256Args } },
  {
    name: "ML-DSA-65 + secp256r1",
    call: {
      fn: "verify_both",
      args: [message, mldsa.publicKey, signature, p256Args[0], p256Args[2]],
    },
  },
];

console.log(`contract ${contractId}\nsubmitting ${cases.length} testnet transactions...\n`);
const results = await Promise.all(cases.map(run));

console.table(
  results.map((r) => ({
    case: r.name,
    ok: r.passed ? "PASS" : "FAIL",
    outcome: r.outcome,
    instructions: r.usedInstructions,
    declared: r.declaredInstructions,
    "tx bytes": r.txSizeBytes,
    "max resource fee": r.maxResourceFeeStroops,
    "fee charged": r.feeChargedStroops,
  })),
);
for (const r of results) console.log(`${r.name}: https://stellar.expert/explorer/testnet/tx/${r.txHash}`);

const both = results.at(-1)!;
const percent = (part: number, whole: number) => `${((100 * part) / whole).toFixed(2)}%`;
console.log(
  `\nML-DSA-65 + secp256r1 declares ${percent(both.declaredInstructions, TX_MAX_INSTRUCTIONS)} of the ` +
    `instruction limit and ${percent(both.txSizeBytes, TX_MAX_SIZE_BYTES)} of the size limit.`,
);

if (args.includes("--save")) {
  const file = new URL("spike-results.json", deploymentsDir);
  writeFileSync(file, `${JSON.stringify({ contractId, ranAt: new Date().toISOString(), results }, null, 2)}\n`);
}
if (!results.every((r) => r.passed)) {
  console.error("\nFAILED: at least one case did not behave as expected");
  process.exit(1);
}
