/**
 * Read-only access to testnet or mainnet for the scanner. There is nothing here
 * that can sign or send: contract functions are only ever simulated.
 */
import { bytesToHex } from "@noble/hashes/utils.js";
import { Account, Address, Asset, Contract, Keypair, Networks, TransactionBuilder, rpc, scValToNative, xdr } from "@stellar/stellar-sdk";
import { rpcUrl } from "./stellar.js";

export type NetworkName = "testnet" | "mainnet";

export const networks = {
  testnet: {
    passphrase: Networks.TESTNET as string,
    rpc: [rpcUrl],
    horizon: "https://horizon-testnet.stellar.org",
    explorer: "https://stellar.expert/explorer/testnet",
  },
  mainnet: {
    passphrase: Networks.PUBLIC as string,
    // Public endpoints that need no key. The next one is used if one is down.
    rpc: ["https://mainnet.sorobanrpc.com", "https://rpc.lightsail.network", "https://soroban-rpc.mainnet.stellar.gateway.fm"],
    horizon: "https://horizon.stellar.org",
    explorer: "https://stellar.expert/explorer/public",
  },
};

/** The network did not answer, which says nothing about the address. */
export class Unreachable extends Error {}

/** The contract refused a call or has no such function. */
export class CallFailed extends Error {}

/** What a contract runs: code pinned by hash, the built-in token, or code its owner can swap. */
export type Executable = { type: "wasm"; hash: string } | { type: "token" } | { type: "reference" };

export interface Instance {
  executable: Executable;
  /** The contract's instance storage, keyed by the first part of each key. */
  storage: Map<string, unknown>;
}

export class ChainReader {
  readonly config: (typeof networks)[NetworkName];
  readonly nativeToken: string;
  private readonly servers: rpc.Server[];
  private readonly instances = new Map<string, Promise<Instance | undefined>>();

  constructor(readonly network: NetworkName) {
    this.config = networks[network];
    this.nativeToken = Asset.native().contractId(this.config.passphrase);
    this.servers = this.config.rpc.map((url) => new rpc.Server(url, { timeout: 15_000 }));
  }

  /** Asks each endpoint in turn, twice over. */
  private async ask<T>(request: (server: rpc.Server) => Promise<T>): Promise<T> {
    let last: unknown;
    for (const server of [...this.servers, ...this.servers]) {
      try {
        return await request(server);
      } catch (error) {
        last = error;
        await new Promise((resolve) => setTimeout(resolve, 700));
      }
    }
    throw new Unreachable(`Stellar ${this.network} did not answer`, { cause: last });
  }

  ledger = () => this.ask(async (server) => (await server.getLatestLedger()).sequence);

  /** `undefined` if there is no such contract, or it was archived. */
  instance(contract: string): Promise<Instance | undefined> {
    let found = this.instances.get(contract);
    if (!found) this.instances.set(contract, (found = this.fetchInstance(contract)));
    return found;
  }

  private async fetchInstance(contract: string): Promise<Instance | undefined> {
    const key = new Contract(contract).getFootprint();
    const { entries } = await this.ask((server) => server.getLedgerEntries(key));
    const data = entries[0]?.val;
    if (data?.type !== "contractData" || data.contractData.val.type !== "scvContractInstance") return undefined;
    const { executable, storage } = data.contractData.val.instance;
    return {
      executable:
        executable.type === "contractExecutableWasm"
          ? { type: "wasm", hash: bytesToHex(executable.wasmHash.toXdr()) }
          : { type: executable.type === "contractExecutableStellarAsset" ? "token" : "reference" },
      storage: new Map(
        (storage ?? []).map(({ key, val }) => {
          const name = scValToNative(key);
          return [String(Array.isArray(name) ? name[0] : name), scValToNative(val)];
        }),
      ),
    };
  }

  /** Whether a contract has a persistent storage entry under `key`. */
  async hasEntry(contract: string, key: xdr.ScVal): Promise<boolean> {
    const entry = xdr.LedgerKey.contractData(
      new xdr.LedgerKeyContractData({ contract: new Address(contract).toScAddress(), key, durability: xdr.ContractDataDurability.persistent }),
    );
    return (await this.ask((server) => server.getLedgerEntries(entry))).entries.length > 0;
  }

  /** Runs a contract function without sending anything. */
  async read(contract: string, fn: string, ...args: xdr.ScVal[]): Promise<any> {
    return scValToNative(await this.readRaw(contract, fn, ...args));
  }

  async readRaw(contract: string, fn: string, ...args: xdr.ScVal[]): Promise<xdr.ScVal> {
    const nobody = new Account(Keypair.random().publicKey(), "0");
    const call = new TransactionBuilder(nobody, { fee: "100", networkPassphrase: this.config.passphrase })
      .addOperation(new Contract(contract).call(fn, ...args))
      .setTimeout(180)
      .build();
    const result = await this.ask((server) => server.simulateTransaction(call));
    if (rpc.Api.isSimulationError(result)) throw new CallFailed(result.error);
    if (!result.result) throw new CallFailed("no result");
    return result.result.retval;
  }

  /** A Horizon resource, or `undefined` if it does not exist. */
  async horizon(path: string): Promise<any> {
    for (let attempt = 1; ; attempt++) {
      try {
        const response = await fetch(`${this.config.horizon}/${path}`, { signal: AbortSignal.timeout(15_000) });
        if (response.status === 404) return undefined;
        if (response.ok) return await response.json();
        throw new Error(`Horizon answered ${response.status}`);
      } catch (cause) {
        if (attempt === 3) throw new Unreachable(`Stellar ${this.network} did not answer`, { cause });
        await new Promise((resolve) => setTimeout(resolve, 700 * attempt));
      }
    }
  }
}
