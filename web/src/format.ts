import { XLM } from "../../client/src/stellar.js";

export const xlm = (stroops: bigint) =>
  `${(Number(stroops) / Number(XLM)).toLocaleString("en-US", { maximumFractionDigits: 2 })} XLM`;

export const short = (id: string) => `${id.slice(0, 5)}…${id.slice(-5)}`;

export const contractUrl = (id: string) => `https://stellar.expert/explorer/testnet/contract/${id}`;
export const accountUrl = (id: string) => `https://stellar.expert/explorer/testnet/account/${id}`;

/** Turns an error into something the visitor can act on. */
export function explain(error: unknown): string {
  const { name = "", message = String(error) } = (error ?? {}) as Error;
  const cause = String((error as Error)?.cause ?? "");
  const text = `${name} ${message} ${cause}`;
  if (/NotAllowedError|AbortError|not allowed|timed out or was/i.test(text)) {
    return "The passkey prompt was closed or timed out. Nothing was sent. Press the button to try again.";
  }
  if (/fetch failed|Network ?Error|Failed to fetch|status code 5|status code 429/i.test(text)) {
    return "Stellar testnet did not answer. Wait a few seconds and press the button again.";
  }
  return message;
}
