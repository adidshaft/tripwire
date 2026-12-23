import type { Holding, Key, KeyKind, Report, TripwireState } from "../../client/src/scan.js";
import { networks } from "../../client/src/chain-reader.js";
import { ExternalLink } from "./ExternalLink.js";
import { Zone } from "./Panel.js";
import { short } from "./format.js";

const KINDS: Record<KeyKind, [css: string, label: string]> = {
  classical: ["classical", "Elliptic curve, could be forged"],
  "post-quantum": ["quantum", "Post-quantum"],
  hash: ["other", "Not a signature"],
  dead: ["other", "Can never sign"],
  unknown: ["other", "Unknown to this scanner"],
};

const SHOWN = 8;

const Keys = ({ keys }: { keys: Key[] }) => (
  <ul class="keys">
    {keys.map(({ kind, type, id, detail }) => (
      <li key={id} class={KINDS[kind][0]}>
        <strong>{type}</strong> <span class="kind">{KINDS[kind][1]}</span>
        <span class="hex">
          {id.length > 70 ? `${id.slice(0, 32)}…${id.slice(-16)}` : id}
          {detail && `, ${detail}`}
        </span>
      </li>
    ))}
  </ul>
);

const HoldingRow = ({ name, issuer, amount, usd }: Holding) => (
  <li>
    <span>
      <strong>{amount}</strong> {name}
      {issuer && <span class="hint"> from {short(issuer)}</span>}
    </span>
    {usd !== undefined && usd > 0 && <span>{dollars(usd)}</span>}
  </li>
);

const dollars = (usd: number) =>
  usd < 0.01 ? "under a cent" : `≈ $${usd.toLocaleString("en-US", { maximumFractionDigits: usd < 100 ? 2 : 0 })}`;

function Holdings({ holdings, network }: { holdings: Holding[]; network: Report["network"] }) {
  const priced = holdings.filter(({ usd }) => usd !== undefined);
  const total = priced.reduce((sum, { usd }) => sum + usd!, 0);
  const rest = holdings.slice(SHOWN);
  return (
    <section class="holdings">
      <h3>What it holds</h3>
      <ul>{holdings.slice(0, SHOWN).map((holding) => <HoldingRow {...holding} />)}</ul>
      {rest.length > 0 && (
        <details>
          <summary>{rest.length} more</summary>
          <ul>{rest.map((holding) => <HoldingRow {...holding} />)}</ul>
        </details>
      )}
      <p class="hint">
        {network === "testnet"
          ? "Test money, worth nothing."
          : priced.length
            ? `Roughly ${total < 0.01 ? "nothing" : dollars(total).replace("≈ ", "")} in XLM and Circle's USDC, at the price on Stellar's own exchange just now. Anything else is listed without a value.`
            : "No price was available, so there is no dollar value."}
      </p>
    </section>
  );
}

function TripwirePanel({ tripwire, network }: { tripwire: TripwireState; network: Report["network"] }) {
  const armed = !tripwire.shut;
  return (
    <aside class={armed ? "panel" : "panel alarmed"} aria-label="Tripwire state">
      <p class="status">{tripwire.mode}</p>
      <dl>
        <Zone name="Daily limit" lamp={armed ? "ok" : "off"}>
          {tripwire.dailyLimit}
        </Zone>
        <Zone name="Left to spend now" lamp={armed ? "ok" : "alarm"}>
          {tripwire.leftToday}
        </Zone>
        <Zone name="Canary" lamp={tripwire.tripped ? "alarm" : "ok"}>
          {tripwire.tripped ? "Tripped" : "Not tripped"}
        </Zone>
      </dl>
      <p class="source canarylink">
        <ExternalLink href={`${networks[network].explorer}/contract/${tripwire.canary}`}>
          Canary {short(tripwire.canary)}
        </ExternalLink>
      </p>
    </aside>
  );
}

const NextStep = ({ report }: { report: Report }) => (
  <section class="next">
    <h3>What you can do about it</h3>
    <p>
      {report.issuer
        ? "This account issues an asset, and an asset cannot move to a new issuer. Nothing here fixes that: Stellar itself would have to accept post-quantum keys for accounts. For money you hold rather than issue, the way out is a smart wallet with a post-quantum owner. "
        : report.what === "Stellar account"
        ? "A Stellar account cannot take a post-quantum key, so it cannot be fixed in place. The way out is a new smart wallet with a post-quantum owner. "
        : "This wallet needs a post-quantum owner and a limit on its elliptic curve keys. It is safer to make a new wallet than to change this one. "}
      The drill makes one with you on testnet and then breaks it on purpose.
    </p>
    <p>
      <a class="button" href="#drill">
        Make a Tripwire wallet
      </a>
    </p>
    <p class="hint">
      It is practice, not a rescue. Tripwire is not on mainnet and not audited, and nothing here moves your funds:
      moving them to a new wallet is a transfer you make yourself.
    </p>
  </section>
);

export function ScanResult({ report }: { report: Report }) {
  const { verdict, headline, reason, facts, keys, rules, tripwire, holdings, notes, readRule } = report;
  return (
    <article class="result">
      <header class={`sign ${verdict}`}>
        <p>
          {report.what}, {report.network}
        </p>
        <h2>{headline}</h2>
        <p class="reason">{reason}</p>
        <p class="hex">
          <ExternalLink href={report.explorer}>{report.address}</ExternalLink>
        </p>
      </header>
      <div class={holdings || tripwire ? "split" : undefined}>
        <div class="findings">
          {facts.length > 0 && (
            <section>
              <h3>What this rests on</h3>
              <ul class="factlist">
                {facts.map(({ text, href }) => (
                  <li key={text}>
                    {text} {href && <ExternalLink href={href}>Check</ExternalLink>}
                  </li>
                ))}
              </ul>
              {readRule && (
                <details>
                  <summary>Read the rules yourself</summary>
                  <p class="hint">Explorers do not show rules. This Stellar CLI command does, without sending anything. Change the last number for the other rules.</p>
                  <pre>{readRule}</pre>
                </details>
              )}
            </section>
          )}
          {keys && keys.length > 0 && (
            <section>
              <h3>Keys on this account</h3>
              <Keys keys={keys} />
            </section>
          )}
          {rules?.map((rule) => (
            <section key={rule.id}>
              <h3>
                Keys on rule {rule.id}, “{rule.name}”
              </h3>
              <Keys keys={rule.keys} />
              {rule.policies.length > 0 && <p class="hint">Held back by: {rule.policies.join("; ")}</p>}
            </section>
          ))}
          {notes.length > 0 && (
            <section>
              <h3>What this leaves out</h3>
              <ul class="factlist">
                {notes.map((note) => (
                  <li key={note}>{note}</li>
                ))}
              </ul>
            </section>
          )}
          {verdict === "exposed" && <NextStep report={report} />}
        </div>
        {(holdings || tripwire) && (
          <div class="side">
            {tripwire && <TripwirePanel tripwire={tripwire} network={report.network} />}
            {holdings && <Holdings holdings={holdings} network={report.network} />}
          </div>
        )}
      </div>
    </article>
  );
}
