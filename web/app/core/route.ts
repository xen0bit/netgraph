// Where the page is: a path and a query in the hash, as #/fleet/machines/box?from=..
// Going somewhere is a history entry, so Back works; changing the window or a
// filter replaces the entry instead. Links from the first UI (#tab=..&open=..)
// still lead where they did.
import { signal } from "@preact/signals";

export interface Route {
  path: string[];
  query: URLSearchParams;
}

export function parse(hash: string): Route {
  const h = hash.replace(/^#/, "");
  if (!h.startsWith("/")) return legacy(new URLSearchParams(h));
  const [p = "", q = ""] = h.split("?", 2) as [string, string?];
  const path = p
    .split("/")
    .filter(Boolean)
    .map((s) => {
      try {
        return decodeURIComponent(s);
      } catch {
        return s;
      }
    });
  return { path, query: new URLSearchParams(q) };
}

export function format(r: Route): string {
  const p = r.path.map(encodeURIComponent).join("/");
  const q = r.query.toString();
  return `#/${p}${q ? `?${q}` : ""}`;
}

// The first UI's tabs, and where each lives now.
export const legacyTabs: Record<string, string[]> = {
  home: ["home"],
  graph: ["map"],
  devices: ["devices"],
  processes: ["devices", "programs"],
  presence: ["devices", "presence"],
  links: ["devices", "confirm"],
  passport: ["devices", "passport"],
  flows: ["activity"],
  destinations: ["activity", "destinations"],
  dns: ["activity", "dns"],
  facts: ["activity", "facts"],
  pulse: ["activity", "live"],
  quality: ["activity", "internet"],
  sessions: ["vpn"],
  vpnusers: ["vpn", "users"],
  findings: ["findings"],
  anomalies: ["findings", "anomalies"],
  incidents: ["findings", "incidents"],
  insights: ["findings", "insights"],
  policy: ["rules"],
  manage: ["rules", "saved"],
  wifi: ["wireless"],
  airspace: ["wireless", "airspace"],
  clients: ["fleet"],
  sensors: ["fleet", "sensors"],
  agents: ["fleet", "agents"],
  edges: ["fleet", "edges"],
  settings: ["settings"],
};

// The query keys that carry over from a first-UI link as they are.
const legacyKeys = ["from", "to", "live", "span", "q", "open", "sort", "device", "fstatus", "asev", "istatus", "dgroup",
  "collapse", "dns", "sites", "anomalies", "networks", "processes", "identity", "top", "rec", "rec_at", "rec_lookback", "follow"];

function legacy(q: URLSearchParams): Route {
  const tab = q.get("tab");
  // A link with no tab, but a window, was a link to the map.
  const path = tab ? (legacyTabs[tab] ?? ["home"]) : q.has("from") || q.has("open") ? ["map"] : [];
  const query = new URLSearchParams();
  for (const k of legacyKeys) {
    const v = q.get(k);
    if (v !== null) query.set(k, v);
  }
  return { path: [...path], query };
}

const read = (): Route => parse(typeof location !== "undefined" ? location.hash : "");
export const route = signal<Route>(read());

export function go(path: string[], query: URLSearchParams | Record<string, string> = {}, opt: { replace?: boolean } = {}): void {
  const r: Route = { path, query: query instanceof URLSearchParams ? query : new URLSearchParams(query) };
  const h = format(r);
  if (h !== location.hash) {
    if (opt.replace) history.replaceState(null, "", h);
    else history.pushState(null, "", h);
  }
  route.value = r;
}

// setQuery changes the query of where the page is, replacing the entry.
export function setQuery(change: Record<string, string | null>): void {
  const q = new URLSearchParams(route.value.query);
  for (const [k, v] of Object.entries(change)) {
    if (v === null || v === "") q.delete(k);
    else q.set(k, v);
  }
  go(route.value.path, q, { replace: true });
}

export function listen(): void {
  const sync = () => {
    const r = read();
    // A first-UI link is rewritten to the new form, in place.
    if (!location.hash.startsWith("#/")) history.replaceState(null, "", format(r));
    route.value = r;
  };
  addEventListener("hashchange", sync);
  addEventListener("popstate", sync);
  sync();
}

// The window, filter and map options carry from view to view; what belongs to
// one view (a sort, what's open, its own filters) doesn't.
const carries = ["from", "to", "live", "span", "q", "rec", "rec_at", "rec_lookback", "follow", "collapse", "dns", "sites", "anomalies", "networks", "processes", "identity", "top"];
export function carried(q: URLSearchParams = route.peek().query): URLSearchParams {
  const out = new URLSearchParams();
  for (const k of carries) {
    const v = q.get(k);
    if (v !== null) out.set(k, v);
  }
  return out;
}
