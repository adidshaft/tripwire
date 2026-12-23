/** What each step of the drill does on testnet. Every function can be run again after a failure. */
import { bytesToHex, hexToBytes } from "@noble/hashes/utils.js";
import { BASE_FEE, Keypair, Operation, TransactionBuilder, xdr } from "@stellar/stellar-sdk";
import { type AccountSigner, randomNonce, signedCall, signedLock, withNonce } from "../../client/src/account.js";
import { arm, deployKitWallet } from "../../client/src/arm.js";
import {
  LIMIT,
  REFUSED,
  claimDrillCanary,
  deployDrillCanary,
  pay,
  payment,
} from "../../client/src/drill.js";
import {
  type Receipt,
  XLM,
  address,
  deployments,
  nativeToken,
  networkPassphrase,
  read,
  send,
  sendOk,
  server,
  simulate,
  u32,
} from "../../client/src/stellar.js";
import { createWallet, passkeySigner } from "./passkey.js";
import type { ColdKey } from "./recovery-file.js";
import type { Session, StepId, TxRecord } from "./session.js";

export const WALLET_FUNDS = 1_000n * XLM;
export const PAYMENT = 60n * XLM;
const BOUNTY = 50n * XLM;

export interface Context {
  session: Session;
  /** Changes the session, saves it and redraws the page. */
  update(change: Partial<Session>): void;
  /** Says what is happening while the visitor waits. */
  progress(text: string): void;
}

const policy = deployments.tripwire_policy.contractId;
const payerOf = (session: Session) => Keypair.fromSecret(session.payer);

function record({ session, update }: Context, step: StepId, label: string, hash: string, refusedWith?: number) {
  const tx: TxRecord = { step, label, hash, refusedWith };
  update({ txs: [...session.txs, tx] });
}

function passkeyOf(session: Session): AccountSigner {
  const { publicKey, credentialId } = session.passkey!;
  return passkeySigner(hexToBytes(publicKey), credentialId);
}

/** Friendbot funds the payer, and the payer opens the other accounts. */
async function fundAccounts({ session, update }: Context) {
  if (session.funded) return;
  const payer = payerOf(session);
  // Friendbot refuses an account it already funded, which happens on a retry.
  await server.getAccount(payer.publicKey()).catch(() => server.fundAddress(payer.publicKey()));
  const open = (destination: string, startingBalance: string) =>
    Operation.createAccount({ destination, startingBalance });
  const tx = new TransactionBuilder(await server.getAccount(payer.publicKey()), {
    fee: String(Number(BASE_FEE) * 10),
    networkPassphrase,
  })
    .addOperation(open(Keypair.fromSecret(session.hunter).publicKey(), "200"))
    .addOperation(open(session.shop, "10"))
    .setTimeout(90)
    .build();
  tx.sign(payer);
  const { hash } = await server.sendTransaction(tx);
  const { status } = await server.pollTransaction(hash, { attempts: 60 });
  if (status !== "SUCCESS") throw new Error("Could not open the test accounts. Try again.");
  update({ funded: true });
}

async function setUpCanary(context: Context) {
  if (context.session.canary) return;
  const hunter = Keypair.fromSecret(context.session.hunter);
  const { contractId, receipt } = await deployDrillCanary(hunter);
  await sendOk(hunter, pay(hunter.publicKey(), contractId, BOUNTY));
  context.update({ canary: contractId });
  record(context, "wallet", "Drill canary deployed", receipt.txHash);
}

interface Setup {
  funded: Promise<void>;
  canary: Promise<void>;
}
const setups = new WeakMap<Session, Setup>();

/**
 * Test money and the drill canary, prepared while the visitor is at the passkey
 * prompt. If that is cancelled, the next try picks up the same work.
 */
function prepare(context: Context): Setup {
  const running = setups.get(context.session);
  if (running) return running;
  const funded = fundAccounts(context);
  const canary = funded.then(() => setUpCanary(context));
  canary.catch(() => setups.delete(context.session)); // makeWallet reports the error.
  const setup = { funded, canary };
  setups.set(context.session, setup);
  return setup;
}

export async function makeWallet(context: Context) {
  const { session, update, progress } = context;
  const payer = payerOf(session);
  const { funded, canary } = prepare(context);
  if (!session.account) {
    progress("Waiting for your passkey");
    const wallet = await createWallet(payer, async () => {
      progress("Passkey saved. Getting test money");
      await funded;
      progress("Deploying the wallet and a drill canary");
    });
    const { account, credentialId, publicKey, txHash } = wallet;
    update({ account, passkey: { credentialId, publicKey: bytesToHex(publicKey) } });
    record(context, "wallet", "Wallet created with your passkey", txHash);
  }
  await canary;
  progress("Putting 1,000 test XLM in the wallet");
  const receipt = await sendOk(payer, pay(payer.publicKey(), session.account!, WALLET_FUNDS));
  record(context, "wallet", "1,000 test XLM paid in", receipt.txHash);
  update({ walletReady: true });
}

const ARM_LABELS: Record<string, string> = {
  "add ML-DSA root rule": "Cold key added as owner",
  "add passkey daily rule": "Passkey given a 100 XLM daily limit",
  "remove original passkey rule": "Passkey's full access removed, signed by the cold key",
};

export async function armWallet(context: Context, key: ColdKey) {
  const { session, update, progress } = context;
  const passkey = passkeyOf(session);
  const approve: AccountSigner = {
    ...passkey,
    async sign(digest) {
      const change = session.arming.rootRule === undefined ? 1 : 2;
      progress(`Approve change ${change} of 2 with your passkey`);
      const signature = await passkey.sign(digest);
      progress(`Sending change ${change} of 2`);
      return signature;
    },
  };
  if (session.arming.dailyRule === undefined) progress("Preparing the changes");
  await arm({
    payer: payerOf(session),
    account: session.account!,
    passkey: approve,
    mlDsa: key.signer,
    token: nativeToken,
    canary: session.canary!,
    dailyLimit: LIMIT,
    progress: session.arming,
    onStep({ name, receipt }) {
      record(context, "arm", ARM_LABELS[name], receipt.txHash);
      if (session.arming.originalRemoved) progress("Checking the wallet's rules");
      else if (session.arming.dailyRule !== undefined) progress("The cold key is removing the passkey's full access");
    },
  });
  update({ armed: true });
}

const transferCall = (session: Session, amount: bigint) => ({
  account: session.account!,
  signer: passkeyOf(session),
  rule: session.arming.dailyRule!,
  contract: nativeToken,
  fn: "transfer",
  args: payment(session.account!, session.shop, amount),
});

/** A payment within the limit. Keeps its resources for the calls that get refused. */
export async function payWithinLimit(context: Context) {
  const { session, update, progress } = context;
  progress("Waiting for your passkey");
  const operation = await signedCall(transferCall(session, PAYMENT));
  progress("Sending 60 XLM");
  const resources = (await simulate(operation)).transactionData.build();
  const receipt = await sendOk(payerOf(session), operation);
  update({ paymentResources: resources.toXdr("base64") });
  record(context, "limit", "Passkey paid 60 XLM", receipt.txHash);
}

/** Sends a call that the chain must refuse with `error`. Anything else is a failed drill. */
async function mustBeRefused(
  context: Context,
  step: StepId,
  label: string,
  call: Omit<Parameters<typeof signedCall>[0], "nonce">,
  error: number,
) {
  const { session, progress } = context;
  progress("Waiting for your passkey");
  const nonce = randomNonce();
  const operation = await signedCall({ ...call, nonce });
  progress("Sending it anyway, to see it refused");
  const resources = xdr.SorobanTransactionData.fromXdr(session.paymentResources!, "base64");
  const receipt: Receipt = await send(payerOf(session), operation, withNonce(resources, nonce));
  if (receipt.succeeded) throw new Error(`This should have been refused, but it went through: ${receipt.txHash}`);
  if (!receipt.contractErrors.includes(error)) {
    throw new Error(
      `Refused, but not for the expected reason (${receipt.contractErrors.join(", ") || "no contract error"}): ${receipt.txHash}`,
    );
  }
  record(context, step, label, receipt.txHash, error);
}

export async function payOverLimit(context: Context) {
  await mustBeRefused(
    context,
    "limit",
    "Passkey tried 60 XLM more",
    transferCall(context.session, PAYMENT),
    REFUSED.overLimit,
  );
  context.update({ limitTested: true });
}

/** Someone who stole the passkey would want to drop the limit first. */
export async function tryToRemoveLimit(context: Context) {
  const { session } = context;
  const rule = session.arming.dailyRule!;
  await mustBeRefused(
    context,
    "limit",
    "Passkey tried to remove its own limit",
    {
      ...transferCall(session, 0n),
      contract: session.account!,
      fn: "remove_policy",
      args: [u32(rule), u32(0)],
    },
    REFUSED.rule,
  );
}

export async function tripCanary(context: Context) {
  const { session, update, progress } = context;
  progress("Claiming the drill canary's bounty");
  const hunter = Keypair.fromSecret(session.hunter);
  const receipt = await sendOk(hunter, claimDrillCanary(session.canary!, hunter.publicKey()));
  record(context, "alarm", "Drill canary claimed", receipt.txHash);
  update({ alarm: "canary" });
}

export async function lockByHand(context: Context, key: ColdKey) {
  const { session, update, progress } = context;
  progress("Locking the passkey out");
  const lock = await signedLock(policy, session.account!, session.arming.dailyRule!, key.signer);
  const receipt = await sendOk(payerOf(session), lock);
  record(context, "alarm", "Cold key locked the passkey out", receipt.txHash);
  update({ alarm: "lock" });
}

export async function payAfterAlarm(context: Context) {
  await mustBeRefused(
    context,
    "refused",
    "Passkey tried 10 XLM",
    transferCall(context.session, 10n * XLM),
    context.session.alarm === "lock" ? REFUSED.locked : REFUSED.tripped,
  );
  context.update({ refusedAfterAlarm: true });
}

export async function recoverFunds(context: Context, key: ColdKey) {
  const { session, update, progress } = context;
  if (!session.newWallet) {
    progress("Making a new wallet that only the cold key owns");
    const { contractId, receipt } = await deployKitWallet(payerOf(session), key.signer);
    update({ newWallet: contractId });
    record(context, "recover", "New wallet made, owned by the cold key alone", receipt.txHash);
  }
  progress("Moving everything with the cold key");
  const balance = BigInt(await read(nativeToken, "balance", address(session.account!)));
  const operation = await signedCall({
    account: session.account!,
    signer: key.signer,
    rule: session.arming.rootRule!,
    contract: nativeToken,
    fn: "transfer",
    args: payment(session.account!, session.newWallet!, balance),
  });
  const receipt = await sendOk(payerOf(session), operation);
  record(context, "recover", `Cold key moved ${balance / XLM} XLM to the new wallet`, receipt.txHash);
  update({ recovered: true });
}
