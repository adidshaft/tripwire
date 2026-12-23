/** The address bar decides the view, so a scan can be shared: #scan/mainnet/G... */
import { useEffect, useState } from "preact/hooks";
import type { NetworkName } from "../../client/src/chain-reader.js";

export type Route = { view: "drill" } | { view: "scan"; network?: NetworkName; address?: string };

/** The part after # never reaches the web host. */
export const scanLink = (network: NetworkName, address: string) => `#scan/${network}/${address}`;

function currentRoute(): Route {
  const [view, network, address] = decodeURIComponent(location.hash.slice(1)).split("/");
  if (view !== "scan") return { view: "drill" };
  if (network !== "testnet" && network !== "mainnet") return { view: "scan" };
  return { view: "scan", network, address: address || undefined };
}

export function useRoute(): Route {
  const [route, setRoute] = useState(currentRoute);
  useEffect(() => {
    const update = () => {
      setRoute(currentRoute());
      scrollTo(0, 0);
    };
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, []);
  return route;
}
