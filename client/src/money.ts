/** Amounts and rough prices for the scanner. */
import { Asset } from "@stellar/stellar-sdk";
import type { ChainReader } from "./chain-reader.js";

/** Circle's USDC on mainnet. Anyone can issue an asset called USDC, so the issuer matters. */
export const USDC_ISSUER = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN";

/** A contract amount as decimal text. */
export function fromUnits(amount: bigint, decimals: number): string {
  const digits = amount.toString().padStart(decimals + 1, "0");
  return decimals ? `${digits.slice(0, -decimals)}.${digits.slice(-decimals)}` : digits;
}

/** "1234.5000000" as "1,234.5". Never rounds a non-zero amount to 0. */
export function amountText(decimal: string): string {
  const [whole, fraction = ""] = decimal.split(".");
  const rest = fraction.replace(/0+$/, "");
  return BigInt(whole).toLocaleString("en-US") + (rest && `.${rest}`);
}

type Price = (code: string, issuer: string | undefined, amount: string) => number | undefined;

/**
 * Dollar values for XLM and Circle's USDC. XLM is priced at the middle of
 * Stellar's own XLM/USDC order book, and a USDC is taken as a dollar. Other
 * assets get no value: thin markets make their prices easy to fake.
 */
export async function dollarPrice(chain: ChainReader): Promise<Price> {
  if (chain.network !== "mainnet") return () => undefined;
  const pair = `selling_asset_type=native&buying_asset_type=credit_alphanum4&buying_asset_code=USDC&buying_asset_issuer=${USDC_ISSUER}`;
  const book = await chain.horizon(`order_book?${pair}&limit=1`).catch(() => undefined);
  const bid = Number(book?.bids?.[0]?.price);
  const ask = Number(book?.asks?.[0]?.price);
  // A wide gap means there is no real market right now.
  const xlm = bid > 0 && ask / bid < 1.05 ? (bid + ask) / 2 : undefined;
  return (code, issuer, amount) => {
    if (code === "XLM" && !issuer) return xlm && xlm * Number(amount);
    if (code === "USDC" && issuer === USDC_ISSUER) return Number(amount);
    return undefined;
  };
}

export const usdcContract = (chain: ChainReader) =>
  chain.network === "mainnet" ? new Asset("USDC", USDC_ISSUER).contractId(chain.config.passphrase) : undefined;
