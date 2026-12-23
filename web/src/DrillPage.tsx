import { Limits } from "./Limits.js";
import { Panel, StatusStrip } from "./Panel.js";
import { RealCanary } from "./RealCanary.js";
import { Steps } from "./Steps.js";
import { useDrill } from "./useDrill.js";

export function DrillPage() {
  const drill = useDrill();
  return (
    <>
      <header class="intro">
        <h1>Fire drill for the day passkeys break</h1>
        <p>
          Passkeys sign with elliptic curves, and a big enough quantum computer could forge those signatures. A
          Tripwire wallet watches a bounty that only a forger could take. If someone takes it, the passkey stops
          working at once and a post-quantum key gets your money out.
        </p>
        <p>
          Do it here with a real wallet and your own passkey, on Stellar testnet with no real money. It takes about
          three minutes, your device asks for the passkey six times, and you need no account, extension or funds.
        </p>
        <p>
          Have a wallet already? <a href="#scan">Check if its keys could be forged</a>.
        </p>
      </header>
      <main class="drill">
        <StatusStrip wallet={drill.wallet} />
        <Steps drill={drill} />
        <Panel drill={drill} />
      </main>
      <RealCanary />
      <Limits />
    </>
  );
}
