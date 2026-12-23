/** Showing the cold key once, and asking for it back. */
import { useState } from "preact/hooks";
import { explain, short } from "./format.js";
import { type ColdKey, readRecoveryFile, writeRecoveryFile } from "./recovery-file.js";

export function SaveColdKey({ coldKey, wallet, onSaved }: { coldKey: ColdKey; wallet: string; onSaved(): void }) {
  const [saved, setSaved] = useState<"downloaded" | "copied">();
  const [error, setError] = useState<string>();
  const file = writeRecoveryFile(coldKey, wallet);
  const download = () => {
    const url = URL.createObjectURL(new Blob([file], { type: "application/json" }));
    const link = document.createElement("a");
    link.href = url;
    link.download = `tripwire-recovery-${wallet.slice(-6)}.json`;
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1_000);
    setSaved("downloaded");
  };
  const copy = () =>
    navigator.clipboard.writeText(file).then(
      () => setSaved("copied"),
      () => setError("The browser blocked copying. Download the file instead."),
    );
  return (
    <div class="keybox">
      <div class="buttons">
        <button type="button" class={saved && "secondary"} onClick={download}>
          Download recovery file
        </button>
        <button type="button" class="secondary" onClick={copy}>
          Copy it instead
        </button>
      </div>
      {error && <p class="error">{error}</p>}
      {saved && (
        <div class="buttons">
          <button type="button" onClick={onSaved}>
            I have it saved, continue
          </button>
          <span class="hint">{saved === "copied" ? "Copied. Paste it somewhere you can find it." : "Check your downloads folder."}</span>
        </div>
      )}
      <pre tabIndex={0} aria-label="Recovery file">
        {file}
      </pre>
    </div>
  );
}

export function LoadColdKey({ wallet, keyId, onLoad }: { wallet: string; keyId: string; onLoad(key: ColdKey): void }) {
  const [text, setText] = useState("");
  const [error, setError] = useState<string>();
  const load = (content: string) => {
    try {
      onLoad(readRecoveryFile(content, keyId));
    } catch (cause) {
      setError(explain(cause));
    }
  };
  return (
    <form
      class="keybox"
      onSubmit={(event) => {
        event.preventDefault();
        load(text);
      }}
    >
      <label class="filepick">
        Choose tripwire-recovery-{wallet.slice(-6)}.json
        <input
          type="file"
          accept=".json,application/json,text/plain"
          onChange={async (event) => {
            const file = event.currentTarget.files?.[0];
            event.currentTarget.value = "";
            if (file) load(await file.text());
          }}
        />
      </label>
      <label class="paste">
        or paste what you copied
        <textarea
          rows={3}
          spellcheck={false}
          autocomplete="off"
          value={text}
          onInput={(event) => setText(event.currentTarget.value)}
        />
      </label>
      {text.trim() && (
        <button type="submit" class="secondary">
          Use this key
        </button>
      )}
      {error && <p class="error">{error}</p>}
      <p class="hint">This wallet's key has ID {short(keyId)}. It is read in this tab and never uploaded.</p>
    </form>
  );
}
