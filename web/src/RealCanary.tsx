/** The live canary, and a check that nobody can have its key. */
import { useEffect, useState } from "preact/hooks";
import { PHRASE, checkCanary, deriveCanaryKey } from "../../client/src/canary-key.js";
import { deployments } from "../../client/src/stellar.js";
import { ExternalLink } from "./ExternalLink.js";
import { contractUrl, explain, xlm } from "./format.js";

type Canary = Awaited<ReturnType<typeof checkCanary>>;

/** x is bytes 1 to 32 of the uncompressed key, y the rest. */
const x = (key: string) => key.slice(2, 66);
const y = (key: string) => key.slice(66);

function KeyCheck({ canary }: { canary: Canary }) {
  const [derived, setDerived] = useState<ReturnType<typeof deriveCanaryKey>>();
  if (!derived) {
    return (
      <button type="button" class="secondary" onClick={() => setDerived(deriveCanaryKey())}>
        Re-derive the key in this browser
      </button>
    );
  }
  const matches = Object.values(canary.checks).every(Boolean);
  return (
    <div class="keycheck">
      <dl>
        <dt>SHA-256 of the phrase and counter {derived.counter}, used as x</dt>
        <dd class="hex">{x(canary.derivedKey)}</dd>
        <dt>The even y on the P-256 curve for that x</dt>
        <dd class="hex">{y(canary.derivedKey)}</dd>
        <dt>x and y stored in the live contract</dt>
        <dd class="hex">
          {x(canary.onChainKey)} {y(canary.onChainKey)}
        </dd>
      </dl>
      <p class={matches ? "verdict good" : "verdict bad"}>
        {matches
          ? "They match. The contract also runs the code from this repo and its bounty is native XLM."
          : `Something is off: ${Object.keys(canary.checks)
              .filter((name) => !canary.checks[name as keyof Canary["checks"]])
              .join(", ")} is not true.`}
      </p>
    </div>
  );
}

export function RealCanary() {
  const { contractId } = deployments.canary;
  const [canary, setCanary] = useState<Canary>();
  const [error, setError] = useState<string>();
  useEffect(() => {
    checkCanary().then(setCanary, (cause) => setError(explain(cause)));
  }, []);
  return (
    <section class="real">
      <h2>The real canary</h2>
      <p>
        The drill uses a canary you can trip. This is the one real wallets would watch. It is locked to a passkey-type
        key that nobody has: the key was made by hashing a sentence, so there never was a private half. The only way to
        take the bounty is to break the curve.
      </p>
      <p>
        Why would a forger claim it and give themselves away? Money: on mainnet the bounty has to be worth more than
        staying quiet. A forger who does stay quiet is held to each wallet's daily limit. This one holds test money, so
        it shows how it works and guards nothing yet.
      </p>
      <dl class="facts">
        <div>
          <dt>Status</dt>
          <dd class={canary?.tripped ? "bad" : "good"}>
            {canary ? (canary.tripped ? "Tripped" : "Not tripped") : "Reading from testnet"}
          </dd>
        </div>
        <div>
          <dt>Bounty</dt>
          <dd>{canary ? `${xlm(canary.bounty)} (testnet)` : "–"}</dd>
        </div>
        <div class="wide">
          <dt>Contract</dt>
          <dd>
            <ExternalLink class="hex" href={contractUrl(contractId)}>
              {contractId}
            </ExternalLink>
          </dd>
        </div>
        <div class="wide">
          <dt>The sentence</dt>
          <dd>“{PHRASE}”</dd>
        </div>
      </dl>
      {error && <p class="error">{error}</p>}
      {canary && <KeyCheck canary={canary} />}
    </section>
  );
}
