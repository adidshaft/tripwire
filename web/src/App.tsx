import { ExternalLink } from "./ExternalLink.js";
import { Limits } from "./Limits.js";
import { Panel, StatusStrip } from "./Panel.js";
import { RealCanary } from "./RealCanary.js";
import { Steps } from "./Steps.js";
import { useDrill } from "./useDrill.js";

export function App() {
  const drill = useDrill();
  return (
    <>
      <header class="intro">
        <p class="brand">
          Tripwire <span>on Stellar testnet, no real money</span>
        </p>
        <h1>Fire drill for the day passkeys break</h1>
        <p>
          Passkeys sign with elliptic curves, and a big enough quantum computer could forge those signatures. A
          Tripwire wallet watches a bounty that only a forger could take. If someone takes it, the passkey stops
          working at once and a post-quantum key gets your money out.
        </p>
        <p>
          Do it here with a real wallet and your own passkey. It takes about three minutes, your device asks for the
          passkey six times, and you need no account, extension or funds.
        </p>
      </header>
      <main class="drill">
        <StatusStrip wallet={drill.wallet} />
        <Steps drill={drill} />
        <Panel drill={drill} />
      </main>
      <RealCanary />
      <Limits />
      <footer class="foot">
        <ExternalLink href="https://github.com/adidshaft/tripwire">Code, contracts and tests on GitHub</ExternalLink>
      </footer>
    </>
  );
}
