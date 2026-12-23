/** `npm run arm`: makes a fresh wallet the way Smart Account Kit does and arms it. */
import { mlDsaSigner } from "./account.js";
import { arm, deployKitWallet } from "./arm.js";
import { softwarePasskey } from "./software-passkey.js";
import { XLM, deployments, fundedKeypair, nativeToken, txUrl } from "./stellar.js";

const payer = await fundedKeypair();
const passkey = softwarePasskey(deployments.openzeppelin.webauthnVerifier);
const mlDsa = mlDsaSigner(deployments.mldsa_verifier.contractId);
const { contractId: account } = await deployKitWallet(payer, passkey);
console.log(`wallet ${account}`);
await arm({
  payer,
  account,
  passkey,
  mlDsa,
  token: nativeToken,
  canary: deployments.canary.contractId,
  dailyLimit: 100n * XLM,
  onStep: ({ name, receipt }) => console.log(`${name}: ${txUrl(receipt.txHash)}`),
});
console.log("armed: the passkey can only spend 100 XLM a day, the ML-DSA key is root");
