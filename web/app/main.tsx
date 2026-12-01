import { render } from "preact";
import "./styles/tokens.css";
import "./styles/base.css";
import "./styles/components.css";
import "./styles/shell.css";
import "./styles/workspace.css";
import "./styles/map.css";
import "./styles/views.css";
import { loadMe } from "./core/auth";
import "./core/prefs";
import { listen } from "./core/route";
import { Shell } from "./shell/Shell";

listen();
void loadMe();
render(<Shell />, document.getElementById("app")!);

if ("serviceWorker" in navigator && location.protocol !== "file:") {
  navigator.serviceWorker.register("sw.js").catch(() => undefined);
}
