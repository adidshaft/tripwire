/** Small helpers for sending testnet transactions and reading the results. */
import { readFileSync } from "node:fs";
import {
  Account,
  Address,
  Asset,
  Contract,
  Keypair,
  Networks,
  Operation,
  TransactionBuilder,
  hash,
  rpc,
  scValToNative,
  xdr,
} from "@stellar/stellar-sdk";

/**
 * Testnet RPC that retries when a request gets no answer. Safe for sending too:
 * the network ignores a second copy of the same signed transaction.
 */
export const server = new Proxy(new rpc.Server("https://soroban-testnet.stellar.org"), {
  get(target, property) {
    const value = Reflect.get(target, property);
    if (typeof value !== "function") return value;
    return async (...args: unknown[]) => {
      for (let attempt = 1; ; attempt++) {
        try {
          return await value.apply(target, args);
        } catch (error: any) {
          const unanswered = error?.isAxiosError && (!error.response || error.response.status >= 429);
          if (!unanswered || attempt === 5) throw error;
          await new Promise((resolve) => setTimeout(resolve, 1_000 * attempt));
        }
      }
    };
  },
});
export const networkPassphrase = Networks.TESTNET;
export const networkId = hash(Buffer.from(networkPassphrase));
export const nativeToken = Asset.native().contractId(networkPassphrase);
export const deploymentsDir = new URL("../../deployments/", import.meta.url);
export const deployments = JSON.parse(readFileSync(new URL("testnet.json", deploymentsDir), "utf8"));

export const XLM = 10_000_000n;
export const txUrl = (txHash: string) => `https://stellar.expert/explorer/testnet/tx/${txHash}`;

export const u32 = (n: number) => xdr.ScVal.scvU32(n);
export const symbol = (s: string) => xdr.ScVal.scvSymbol(s);
export const bytes = (b: Uint8Array) => xdr.ScVal.scvBytes(Buffer.from(b));
export const address = (a: string) => new Address(a).toScVal();
export const vec = (items: xdr.ScVal[]) => xdr.ScVal.scvVec(items);
/** A contract struct: a map with symbol keys in alphabetical order. */
export const struct = (fields: Record<string, xdr.ScVal>) =>
  xdr.ScVal.scvMap(
    Object.keys(fields)
      .sort()
      .map((key) => new xdr.ScMapEntry({ key: symbol(key), val: fields[key] })),
  );

export async function fundedKeypair(): Promise<Keypair> {
  const keypair = Keypair.random();
  await server.fundAddress(keypair.publicKey());
  return keypair;
}

export type Resources = xdr.SorobanTransactionData;

export interface Receipt {
  txHash: string;
  succeeded: boolean;
  /** Codes of the contract errors raised, innermost first. */
  contractErrors: number[];
  instructions: number;
  txSizeBytes: number;
  feeChargedStroops: number;
  returnValue?: unknown;
}

const builder = (source: string, sequence: string, operation: xdr.Operation) =>
  new TransactionBuilder(new Account(source, sequence), { fee: "10000", networkPassphrase })
    .addOperation(operation)
    .setTimeout(180);

/** Simulates `operation`, checking any signatures it carries. */
export async function simulate(operation: xdr.Operation, source = Keypair.random().publicKey()) {
  const simulation = await server.simulateTransaction(builder(source, "0", operation).build());
  if (!rpc.Api.isSimulationSuccess(simulation)) {
    throw new Error(`simulation failed: ${(simulation as rpc.Api.SimulateTransactionErrorResponse).error}`);
  }
  return simulation;
}

/** Calls a read-only contract function. */
export async function read(contract: string, fn: string, ...args: xdr.ScVal[]): Promise<any> {
  const simulation = await simulate(new Contract(contract).call(fn, ...args));
  return scValToNative(simulation.result!.retval);
}

/**
 * Sends `operation`, paid by `payer`. Resources come from simulating it unless
 * `resources` is given, which is how a call that must fail gets on-chain.
 */
export async function send(payer: Keypair, operation: xdr.Operation, resources?: Resources): Promise<Receipt> {
  const source = payer.publicKey();
  const sequence = (await server.getAccount(source)).sequenceNumber();
  const unprepared = builder(source, sequence, operation);
  let tx;
  let data = resources;
  if (data) {
    tx = unprepared.setSorobanData(data).build();
  } else {
    const simulation = await simulate(operation, source);
    data = simulation.transactionData.build();
    tx = rpc.assembleTransaction(unprepared.build(), simulation).build();
  }
  tx.sign(payer);
  const sent = await server.sendTransaction(tx);
  if (sent.status !== "PENDING" && sent.status !== "DUPLICATE") {
    throw new Error(`transaction not accepted: ${sent.status} ${JSON.stringify(sent.errorResult?.toJson?.())}`);
  }
  const response = await server.pollTransaction(sent.hash, { attempts: 60 });
  if (response.status === rpc.Api.GetTransactionStatus.NOT_FOUND) throw new Error(`${sent.hash} not found`);

  const events = JSON.stringify((response.diagnosticEventsXdr ?? []).map((event) => event.toJson()));
  const succeeded = response.status === rpc.Api.GetTransactionStatus.SUCCESS;
  const returned = succeeded ? response.returnValue : undefined;
  return {
    txHash: sent.hash,
    succeeded,
    contractErrors: [...new Set([...events.matchAll(/"error":\{"contract":(\d+)\}/g)].map((m) => Number(m[1])))],
    instructions: data.resources.instructions,
    txSizeBytes: Buffer.from(tx.toXDR(), "base64").length,
    feeChargedStroops: Number(response.resultXdr.feeCharged),
    returnValue: returned && scValToNative(returned),
  };
}

export async function sendOk(payer: Keypair, operation: xdr.Operation): Promise<Receipt> {
  const receipt = await send(payer, operation);
  if (!receipt.succeeded) throw new Error(`transaction failed: ${txUrl(receipt.txHash)}`);
  return receipt;
}

/** Deploys a contract from an uploaded wasm hash. Returns its ID and the receipt. */
export async function deploy(payer: Keypair, wasmHash: string, constructorArgs: xdr.ScVal[]) {
  const receipt = await sendOk(
    payer,
    Operation.createCustomContract({
      address: new Address(payer.publicKey()),
      wasmHash: Buffer.from(wasmHash, "hex"),
      constructorArgs,
    }),
  );
  return { contractId: String(receipt.returnValue), receipt };
}
