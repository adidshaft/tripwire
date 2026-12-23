import { render } from "preact";
import "@fontsource-variable/overpass";
import "./style.css";
import { App } from "./App.js";

render(<App />, document.getElementById("app")!);
