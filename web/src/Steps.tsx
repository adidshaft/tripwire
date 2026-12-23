import type { ComponentChildren } from "preact";
import { useEffect, useRef, useState } from "preact/hooks";
import { txUrl } from "../../client/src/stellar.js";
import {
  armWallet,
  lockByHand,
  makeWallet,
  payAfterAlarm,
  payOverLimit,
  payWithinLimit,
  recoverFunds,
  tripCanary,
  tryToRemoveLimit,
} from "./actions.js";
import { LoadColdKey, SaveColdKey } from "./ColdKeyBox.js";
import { ExternalLink } from "./ExternalLink.js";
import { short } from "./format.js";
import { type ColdKey, keyIdOf, newColdKey } from "./recovery-file.js";
import { type Alarm, type StepId, type TxRecord, currentStep } from "./session.js";
import type { Drill } from "./useDrill.js";

const TITLES: Record<StepId, string> = {
  wallet: "Make a wallet with your passkey",
  key: "Save the cold key",
  arm: "Arm the wallet",
  limit: "Pay with the passkey, then go over the limit",
  alarm: "Set off the alarm",
  refused: "Try the passkey again",
  recover: "Get the money out with the cold key",
};
const ORDER = Object.keys(TITLES) as StepId[];

const ERROR_MEANING: Record<number, string> = {
  3002: "the passkey's rule does not cover this",
  4205: "canary tripped",
  4206: "locked by the cold key",
  4208: "over the daily limit",
};

const Transactions = ({ txs }: { txs: TxRecord[] }) => (
  <ul class="txs">
    {txs.map(({ hash, label, refusedWith }) => (
      <li key={hash} class={refusedWith ? "refused" : "ok"}>
        <span class="label">{label}</span>
        <span class="outcome">
          {refusedWith ? `Refused on-chain: ${ERROR_MEANING[refusedWith]} (error ${refusedWith})` : "Went through"}
        </span>
        <ExternalLink href={txUrl(hash)}>See transaction {hash.slice(0, 8)}</ExternalLink>
      </li>
    ))}
  </ul>
);

const WhyRefused = ({ alarm }: { alarm: Alarm }) => (
  <p class="hint">
    To see why it failed, open the transaction and expand its operation. The passkey signature checks out, then the
    policy {alarm === "lock" ? "finds the lock and stops with error 4206" : "asks the canary, hears that it is tripped and stops with error 4205"}.
  </p>
);

/** Asks for the recovery file when it is not loaded, then shows the step that needs it. */
function WithColdKey({ drill, children }: { drill: Drill; children: (key: ColdKey) => ComponentChildren }) {
  const { session, coldKey, setColdKey } = drill;
  if (!coldKey) return <LoadColdKey wallet={session.account!} keyId={session.keyId!} onLoad={setColdKey} />;
  return <>{children(coldKey)}</>;
}

function WalletStep({ run }: Drill) {
  if (!window.PublicKeyCredential) {
    return (
      <p class="error">
        This browser cannot use passkeys here. Open the page over https, or as http://localhost:5173 when you run it
        yourself (127.0.0.1 does not work).
      </p>
    );
  }
  return (
    <>
      <p>
        Your device asks to save a passkey. It becomes the only key of a new smart wallet, which gets 1,000 test XLM.
        For now it works like any passkey wallet: whoever can sign as the passkey can take everything.
      </p>
      <button type="button" onClick={() => run(makeWallet)}>
        Make my wallet
      </button>
    </>
  );
}

function KeyStep({ session, coldKey, setColdKey, run }: Drill) {
  const create = () =>
    run(async ({ update }) => {
      const key = newColdKey();
      setColdKey(key);
      update({ keyId: keyIdOf(key) });
    });
  return (
    <>
      <p>
        This is your emergency key. It uses ML-DSA-65, a signature standard made to hold up against quantum computers.
        It will own the wallet, so it belongs offline: a USB stick, a printout. You need it again later in the drill.
      </p>
      {coldKey ? (
        <>
          <SaveColdKey
            coldKey={coldKey}
            wallet={session.account!}
            onSaved={() => run(async ({ update }) => update({ keySaved: true }))}
          />
          <p class="hint">
            The key is in this tab's memory until the wallet is armed, then the page drops it. It is not stored in the
            browser. For real funds you would make it on an offline machine, not on a web page.
          </p>
        </>
      ) : (
        <>
          {session.keyId && (
            <p>
              The page was reloaded, so the last cold key is gone. Make a new one and delete any recovery file you
              already saved for this wallet.
            </p>
          )}
          <button type="button" onClick={create}>
            Make the cold key
          </button>
        </>
      )}
    </>
  );
}

function ArmStep(drill: Drill) {
  const { session, run, setColdKey } = drill;
  const started = session.arming.rootRule !== undefined;
  return (
    <>
      <p>
        Three changes to your wallet. The passkey approves two: the cold key becomes an owner, and the passkey gets a
        small rule of its own (send XLM, 100 a day, only while the drill canary is untouched). Then the cold key
        removes the passkey's full access.
      </p>
      {!drill.coldKey && <p>The page was reloaded and no longer has your cold key. Load the recovery file to go on.</p>}
      <WithColdKey drill={drill}>
        {(key) => (
          <button
            type="button"
            onClick={() =>
              run(async (context) => {
                await armWallet(context, key);
                setColdKey(undefined);
              })
            }
          >
            {started ? "Finish arming" : "Arm the wallet"}
          </button>
        )}
      </WithColdKey>
    </>
  );
}

function LimitStep({ session, run }: Drill) {
  if (!session.paymentResources) {
    return (
      <>
        <p>Everyday use still works with just the passkey. Send 60 XLM to a test shop, within the 100 a day.</p>
        <button type="button" onClick={() => run(payWithinLimit)}>
          Pay 60 XLM
        </button>
      </>
    );
  }
  const triedToRemove = session.txs.some(({ refusedWith }) => refusedWith === 3002);
  return (
    <>
      <p>Only 40 XLM is left for today. Try another 60. The passkey signature is valid, and the wallet still says no.</p>
      <div class="buttons">
        <button type="button" onClick={() => run(payOverLimit)}>
          Pay 60 XLM more
        </button>
        {!triedToRemove && (
          <button type="button" class="secondary" onClick={() => run(tryToRemoveLimit)}>
            Optional: try to remove the limit
          </button>
        )}
      </div>
    </>
  );
}

function AlarmStep(drill: Drill) {
  const { run } = drill;
  const [choice, setChoice] = useState<Alarm>("canary");
  return (
    <>
      <p>Two things can shut the passkey off. Pick one, the rest of the drill is the same for both.</p>
      <div class="choices" role="radiogroup" aria-label="How to set off the alarm">
        <label>
          <input type="radio" name="alarm" checked={choice === "canary"} onChange={() => setChoice("canary")} />
          <span>
            <strong>Trip the canary</strong>
            Someone proves passkey signatures can be forged by claiming the bounty. You do nothing.
          </span>
        </label>
        <label>
          <input type="radio" name="alarm" checked={choice === "lock"} onChange={() => setChoice("lock")} />
          <span>
            <strong>Lock it by hand</strong>
            You are worried before the canary goes, so you lock the passkey with the cold key.
          </span>
        </label>
      </div>
      {choice === "canary" ? (
        <>
          <p>
            Your wallet watches its own drill canary, because a canary can only trip once. Its key is public on purpose,
            so the page can claim it. That stands in for a forged signature.
          </p>
          <button type="button" class="danger" onClick={() => run(tripCanary)}>
            Trip the drill canary
          </button>
        </>
      ) : (
        <WithColdKey drill={drill}>
          {(key) => (
            <>
              <button type="button" class="danger" onClick={() => run((context) => lockByHand(context, key))}>
                Lock the passkey out
              </button>
              <p class="hint">The cold key stays in this tab's memory until you have moved the money.</p>
            </>
          )}
        </WithColdKey>
      )}
    </>
  );
}

const RefusedStep = ({ session, run }: Drill) => (
  <>
    <p>
      {session.alarm === "lock" ? "You locked the passkey." : "The canary is gone."} Send 10 XLM with the passkey, well
      within the daily limit. An attacker with a perfect copy of the passkey gets the same answer you do.
    </p>
    <button type="button" onClick={() => run(payAfterAlarm)}>
      Pay 10 XLM
    </button>
  </>
);

const RecoverStep = (drill: Drill) => (
  <>
    <p>
      The cold key still owns the wallet. {drill.coldKey ? "It is loaded and ready." : "Load your recovery file."} It
      makes a new wallet that has no passkey at all, only the cold key, and moves everything there.
    </p>
    <WithColdKey drill={drill}>
      {(key) => (
        <button
          type="button"
          onClick={() =>
            drill.run(async (context) => {
              await recoverFunds(context, key);
              drill.setColdKey(undefined);
            })
          }
        >
          Move everything out
        </button>
      )}
    </WithColdKey>
  </>
);

const BODIES: Record<StepId, (drill: Drill) => ComponentChildren> = {
  wallet: WalletStep,
  key: KeyStep,
  arm: ArmStep,
  limit: LimitStep,
  alarm: AlarmStep,
  refused: RefusedStep,
  recover: RecoverStep,
};

function Finished({ drill }: { drill: Drill }) {
  const other = drill.session.alarm === "lock" ? "trip the canary" : "lock it by hand";
  return (
    <div class="finished">
      <h2>Drill complete, the money is out</h2>
      <p>
        The old passkey is dead for good, and the funds are in a wallet that only a post-quantum key can move. To see the other alarm, run the drill again and
        pick “{other}” in step 5. It makes a new wallet and a new passkey.
      </p>
      <button type="button" class="secondary" onClick={drill.restart}>
        Run it again
      </button>
      <p class="hint">
        You can delete the “Tripwire fire drill” passkey from your device and the recovery file. Neither is worth
        anything.
      </p>
    </div>
  );
}

export function Steps({ drill }: { drill: Drill }) {
  const { session, busy, error, restart } = drill;
  const current = currentStep(session);
  const active = useRef<HTMLLIElement>(null);
  const previous = useRef(current);
  useEffect(() => {
    if (previous.current === current) return;
    previous.current = current;
    active.current?.scrollIntoView({ block: "nearest" });
  }, [current]);

  const startOver = () => {
    if (window.confirm("Start over with a new wallet? The page forgets this one.")) restart();
  };

  return (
    <div class="steps">
      <ol>
        {ORDER.map((id, i) => {
          const Body = BODIES[id];
          const isCurrent = id === current;
          const done = !isCurrent && (current === undefined || i < ORDER.indexOf(current));
          const txs = session.txs.filter(({ step }) => step === id);
          return (
            <li key={id} ref={isCurrent ? active : null} class={isCurrent ? "current" : done ? "done" : "later"}>
              <span class="number" aria-hidden="true">
                {done ? "✓" : i + 1}
              </span>
              <div class="body">
                <h2 aria-current={isCurrent ? "step" : undefined}>{TITLES[id]}</h2>
                {isCurrent && (
                  <fieldset disabled={busy !== undefined}>
                    <Body {...drill} />
                  </fieldset>
                )}
                {isCurrent && busy && (
                  <p class="busy" role="status">
                    {busy}…
                  </p>
                )}
                {isCurrent && error && (
                  <p class="error" role="alert">
                    {error}
                  </p>
                )}
                {id === "key" && done && <p class="hint">Key ID {short(session.keyId!)}, saved by you.</p>}
                {txs.length > 0 && <Transactions txs={txs} />}
                {id === "refused" && done && <WhyRefused alarm={session.alarm!} />}
              </div>
            </li>
          );
        })}
      </ol>
      {current === undefined && <Finished drill={drill} />}
      {current !== undefined && session.account && !busy && (
        <button type="button" class="link" onClick={startOver}>
          Start over with a new wallet
        </button>
      )}
    </div>
  );
}
