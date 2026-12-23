import { useEffect, useState } from "preact/hooks";
import { DrillPage } from "./DrillPage.js";
import { ExternalLink } from "./ExternalLink.js";
import { ScanPage } from "./ScanPage.js";
import { useRoute } from "./route.js";

const TITLES = { drill: "Tripwire fire drill", scan: "Tripwire: check a Stellar address" };

export function App() {
  const route = useRoute();
  // Once opened, the drill stays mounted: a cold key that is not saved yet lives in it.
  const [drillOpened, setDrillOpened] = useState(route.view === "drill");
  useEffect(() => {
    document.title = TITLES[route.view];
    if (route.view === "drill") setDrillOpened(true);
  }, [route.view]);
  const current = (view: typeof route.view) => (route.view === view ? "page" : undefined);
  return (
    <>
      <nav class="top" aria-label="Pages">
        <strong>Tripwire</strong>
        <a href="#scan" aria-current={current("scan")}>
          Check an address
        </a>
        <a href="#drill" aria-current={current("drill")}>
          Fire drill
        </a>
      </nav>
      {route.view === "scan" && <ScanPage network={route.network} address={route.address} secret={route.secret} />}
      {(drillOpened || route.view === "drill") && (
        <div hidden={route.view !== "drill"}>
          <DrillPage />
        </div>
      )}
      <footer class="foot">
        <ExternalLink href="https://github.com/adidshaft/tripwire">Code, contracts and tests on GitHub</ExternalLink>
      </footer>
    </>
  );
}
