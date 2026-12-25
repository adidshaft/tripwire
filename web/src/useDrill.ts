import { useCallback, useEffect, useRef, useState } from "preact/hooks";
import type { Context } from "./actions.js";
import { type WalletState, readWallet } from "./chain.js";
import { explain } from "./format.js";
import type { ColdKey } from "./recovery-file.js";
import { loadSession, newSession, saveSession } from "./session.js";

const REFRESH_MS = 6_000;

/** The drill's state, and `run` to do a step with progress and error reporting. */
export function useDrill() {
  const session = useRef(loadSession());
  const [, redraw] = useState(0);
  const [busy, setBusy] = useState<string>();
  const [error, setError] = useState<string>();
  /** Only in this tab's memory, and only while a step needs it. */
  const [coldKey, setColdKey] = useState<ColdKey>();
  const [wallet, setWallet] = useState<WalletState>();
  const [stale, setStale] = useState(false);

  const save = useCallback(() => {
    saveSession(session.current);
    redraw((n) => n + 1);
  }, []);

  const refresh = useCallback(async () => {
    const asked = session.current;
    try {
      const state = await readWallet(asked);
      if (asked !== session.current) return; // the drill was restarted meanwhile
      setWallet(state);
      setStale(false);
    } catch {
      setStale(true);
    }
  }, []);

  useEffect(() => {
    void refresh();
    const timer = setInterval(() => {
      if (!document.hidden) void refresh();
    }, REFRESH_MS);
    return () => clearInterval(timer);
  }, [refresh]);

  const run = async (action: (context: Context) => Promise<void>) => {
    let running = true;
    const context: Context = {
      session: session.current,
      update(change) {
        Object.assign(session.current, change);
        save();
      },
      progress(text) {
        // Work that outlives a failed run must not bring the spinner back.
        if (running) setBusy(text);
      },
    };
    setError(undefined);
    setBusy("Starting");
    try {
      await action(context);
    } catch (cause) {
      console.error(cause);
      setError(explain(cause));
    } finally {
      running = false;
      save();
      // The panel should catch up first, but a slow network must not lock the buttons.
      await Promise.race([refresh(), new Promise((resolve) => setTimeout(resolve, 4_000))]);
      setBusy(undefined);
    }
  };

  const restart = () => {
    session.current = newSession();
    setColdKey(undefined);
    setWallet(undefined);
    setError(undefined);
    save();
  };

  return { session: session.current, busy, error, coldKey, setColdKey, wallet, stale, run, restart };
}

export type Drill = ReturnType<typeof useDrill>;
