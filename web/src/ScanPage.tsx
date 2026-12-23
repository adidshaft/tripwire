/** The scanner: paste an address, see whether a forger could empty it. Read-only. */
import { useEffect, useRef, useState } from "preact/hooks";
import { type NetworkName, Unreachable } from "../../client/src/chain-reader.js";
import { type Report, SECRET_WARNING, parseAddress, scan } from "../../client/src/scan.js";
import examples from "../../deployments/scan-examples.json" with { type: "json" };
import { ScanResult } from "./ScanResult.js";
import { scanLink } from "./route.js";

/** By name, so the page and the check script always use the same addresses. */
const TRY: [label: string, name: string][] = [
  ["Circle's USDC issuer", "multisig account, circle's usdc issuer"],
  ["A new passkey wallet", "new smart account kit wallet, not armed"],
  ["An armed Tripwire wallet", "armed tripwire wallet, watching the real canary"],
  ["The same, after the alarm", "armed tripwire wallet, after its drill canary tripped"],
  ["The canary itself", "the real canary"],
];

type State =
  | { status: "idle" }
  | { status: "scanning" }
  | { status: "failed"; problem: string; again: boolean }
  | { status: "done"; report: Report };

export function ScanPage({ network, address, secret }: { network?: NetworkName; address?: string; secret?: boolean }) {
  const [input, setInput] = useState(address ?? "");
  const [chosen, setChosen] = useState<NetworkName>(network ?? "mainnet");
  const [state, setState] = useState<State>({ status: "idle" });
  /** Counts scans, so that a slow old one cannot replace a newer result. */
  const latest = useRef(0);

  const start = async (on: NetworkName, text: string) => {
    const mine = ++latest.current;
    const show = (next: State) => mine === latest.current && setState(next);
    const parsed = parseAddress(text);
    if ("problem" in parsed) {
      if (parsed.secret) {
        setInput("");
        history.replaceState(null, "", "#scan");
      }
      return show({ status: "failed", problem: parsed.problem, again: false });
    }
    show({ status: "scanning" });
    try {
      show({ status: "done", report: await scan(parsed.address, on) });
    } catch (cause) {
      console.warn(cause);
      show({
        status: "failed",
        again: true,
        problem:
          cause instanceof Unreachable
            ? `Stellar ${on} did not answer. This says nothing about the address.`
            : "Something in this address could not be read, so there is no result. This says nothing about whether it is safe.",
      });
    }
  };

  // The address bar is what starts a scan, also for a shared link and the back button.
  useEffect(() => {
    if (network) setChosen(network);
    if (network && address) {
      setInput(address);
      void start(network, address);
    } else {
      latest.current++;
      setState(secret ? { status: "failed", problem: SECRET_WARNING, again: false } : { status: "idle" });
    }
  }, [network, address, secret]);

  const submit = (event: Event) => {
    event.preventDefault();
    const text = input.trim();
    const parsed = parseAddress(text);
    // What is not an address stays out of the address bar.
    if ("problem" in parsed || (network === chosen && address === text)) void start(chosen, text);
    else location.hash = scanLink(chosen, parsed.address);
  };

  return (
    <main>
      <header class="intro">
        <h1>Could a forged signature empty this wallet?</h1>
        <p>
          Paste any Stellar address. The page looks up which keys control it and whether a big enough quantum computer
          could forge them. No such computer is known to exist today.
        </p>
        <p>It only reads public data. It never signs or sends anything, on mainnet or testnet, and has nothing to connect.</p>
      </header>
      <form class="scanform" onSubmit={submit}>
        <label for="address">Address, starting with G or C</label>
        <div class="field">
          <input
            id="address"
            value={input}
            onInput={(event) => setInput(event.currentTarget.value)}
            placeholder="G… or C…"
            autocomplete="off"
            autocapitalize="characters"
            spellcheck={false}
          />
          <button type="submit">Check it</button>
        </div>
        <fieldset class="networks">
          <legend>Network</legend>
          {(["mainnet", "testnet"] as const).map((name) => (
            <label key={name}>
              <input type="radio" name="network" checked={chosen === name} onChange={() => setChosen(name)} />
              {name === "mainnet" ? "Mainnet, real money" : "Testnet"}
            </label>
          ))}
        </fieldset>
        <p class="hint">
          Or try:{" "}
          {TRY.map(([label, name], i) => {
            const example = examples.find((entry) => entry.name === name)!;
            return (
              <>
                {i > 0 && ", "}
                <a key={name} href={scanLink(example.network as NetworkName, example.address)}>
                  {label}
                </a>
              </>
            );
          })}
        </p>
      </form>
      <div aria-live="polite">
        {state.status === "scanning" && <p class="busy">Reading from Stellar {network}</p>}
        {state.status === "failed" && (
          <div class="error" role="alert">
            <p>{state.problem}</p>
            {state.again && (
              <button type="button" class="link" onClick={() => void start(network!, address!)}>
                Try again
              </button>
            )}
          </div>
        )}
        {state.status === "done" && <ScanResult report={state.report} />}
      </div>
      <VerdictKey />
    </main>
  );
}

const VerdictKey = () => (
  <section class="limits">
    <h2>What the verdicts mean</h2>
    <dl class="verdicts">
      <dt class="exposed">Exposed</dt>
      <dd>Forged elliptic curve signatures (Ed25519 or a passkey) are enough to act without a limit.</dd>
      <dt class="partly">Partly protected</dt>
      <dd>They are enough for something, but a limit holds them back. Usually that is a daily spending limit.</dd>
      <dt class="protected">Protected</dt>
      <dd>Every way in needs a post-quantum key, or is shut for good.</dd>
      <dt class="none">No verdict</dt>
      <dd>There is nothing to judge, nobody can use it, or the scanner cannot read it. It says which.</dd>
    </dl>
    <p>
      It looks at signatures and nothing else. It does not know about stolen devices, leaked keys, scams or bugs in a
      contract. It cannot list token approvals a wallet gave out, or tokens and DeFi positions it was not told about.
      It recognises OpenZeppelin smart accounts by the exact code they run, so other smart wallets get no verdict.
    </p>
    <p>
      Your browser asks public Stellar servers directly (Horizon and RPC), so whoever runs those can see which address
      you looked up. This site does not.
    </p>
  </section>
);
