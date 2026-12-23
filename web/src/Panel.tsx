/** The alarm panel: what the chain says about the visitor's wallet right now. */
import type { WalletState } from "./chain.js";
import { accountUrl, contractUrl, short, xlm } from "./format.js";
import type { Session } from "./session.js";
import type { Drill } from "./useDrill.js";

type Lamp = "off" | "ok" | "warn" | "alarm";

function headline(wallet?: WalletState): [Lamp, string] {
  if (!wallet) return ["off", "No wallet yet"];
  if (wallet.tripped) return ["alarm", "Canary tripped, passkey dead"];
  if (wallet.locked) return ["alarm", "Locked by hand, passkey dead"];
  if (wallet.armed) return ["ok", "Armed and watching"];
  return ["warn", "Not protected yet"];
}

function passkeyZone(wallet?: WalletState): [Lamp, string] {
  if (!wallet) return ["off", "Not made yet"];
  if (wallet.tripped || wallet.locked) return ["alarm", "Can do nothing"];
  if (wallet.armed) return ["ok", `Can spend ${xlm(wallet.leftToday ?? 0n)} more today`];
  return ["warn", "Can do anything, no limit"];
}

function coldKeyZone(session: Session, wallet?: WalletState): [Lamp, string] {
  if (wallet?.coldKeyIsOwner) return ["ok", "Owns the wallet, no limit"];
  return ["off", session.keyId ? "Made, not in the wallet yet" : "Not made yet"];
}

function Zone({ name, lamp, children }: { name: string; lamp: Lamp; children: preact.ComponentChildren }) {
  return (
    <div class="zone">
      <span class={`lamp ${lamp}`} aria-hidden="true" />
      <dt>{name}</dt>
      <dd>{children}</dd>
    </div>
  );
}

export function Panel({ drill: { session, wallet, stale } }: { drill: Drill }) {
  const [mainLamp, status] = headline(wallet);
  const [passkeyLamp, passkey] = passkeyZone(wallet);
  const [coldLamp, coldKey] = coldKeyZone(session, wallet);
  return (
    <aside class="panel" aria-label="Your wallet, live from testnet">
      <p class={`status ${mainLamp}`} role="status">
        {status}
      </p>
      <dl>
        <Zone name="Passkey" lamp={passkeyLamp}>
          {passkey}
        </Zone>
        <Zone name="Cold key" lamp={coldLamp}>
          {coldKey}
        </Zone>
        <Zone name="Drill canary" lamp={!wallet ? "off" : wallet.tripped ? "alarm" : "ok"}>
          {!wallet ? "Not deployed yet" : wallet.tripped ? "Tripped, for good" : "Untouched"}
        </Zone>
      </dl>
      <dl class="money">
        <div>
          <dt>In your wallet</dt>
          <dd>{wallet ? xlm(wallet.balance) : "–"}</dd>
        </div>
        <div>
          <dt>At the safe address</dt>
          <dd>{wallet ? xlm(wallet.safe) : "–"}</dd>
        </div>
      </dl>
      {session.account && (
        <p class="addresses">
          <a href={contractUrl(session.account)}>Wallet {short(session.account)}</a>
          {session.canary && <a href={contractUrl(session.canary)}>Drill canary {short(session.canary)}</a>}
          <a href={accountUrl(session.safe)}>Safe address {short(session.safe)}</a>
        </p>
      )}
      <p class="source">
        {stale ? "Testnet is not answering, this may be out of date." : "Read from testnet every few seconds."}
      </p>
    </aside>
  );
}
