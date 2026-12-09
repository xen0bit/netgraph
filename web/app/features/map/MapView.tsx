// The map: the window's graph on a canvas that keeps its places, with its
// options, a selection bar, right-click actions, and downloads. In the
// Recorder it draws from the reel, so moving the head asks nothing.
import { effect } from "@preact/signals";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { api } from "../../core/api";
import { download, fileStamp } from "../../core/csv";
import { filterTerm, kindWords, toggleTerm } from "../../core/filters";
import { ago, distinct } from "../../core/format";
import { theme } from "../../core/prefs";
import { loadRange, range } from "../../core/range";
import { setQuery } from "../../core/route";
import { can } from "../../core/auth";
import { filter, following, recording, setFilter, setLive, setWindow, tick, win } from "../../core/workspace";
import { LivingMap } from "../../map/map.js";
import { reelDiff, reelFrame } from "../../map/reel.js";
import { Button } from "../../ui/Button";
import { showMenu, type MenuItem } from "../../ui/Menu";
import { toast } from "../../ui/Toast";
import { openNote, openWhatIf } from "../dialogs/dialogs";
import { addEdgeToPolicy, muteFinding } from "../entity/Entity";
import { diff, follow, head, loadReel, reel, setAt } from "../recorder/state";
import { blockPolicy, expansionQueries, markGraph, mergeExpansion } from "./graphs";
import { expanded, type Graph, type GraphEdge, type GraphNode, graph, graphQuery, openEdge, opts, optKeys, report, setOpt, theMap } from "./state";

const optLabels: Record<(typeof optKeys)[number], [string, string]> = {
  collapse: ["Collapse addresses into names", "A destination reached by name is one node listing its addresses, not a node per address. Clients connecting in are always drawn by address."],
  dns: ["Lookups", "Draw DNS lookups, and lookups that led to no connection"],
  sites: ["Group by domain", "One node per registrable domain: time.com for www.time.com, auth.time.com, …"],
  anomalies: ["Anomalies", "Outline what medium and high anomalies are about"],
  networks: ["Networks", "One node per network (AS) for addresses whose network the server knows"],
  processes: ["Processes", "The programs a host agent named, between a device and what they connected to"],
  identity: ["Identity", "Link a private address that looks like a device you already know, by name and how it behaves"],
};

// The map lives as long as the page: leaving it and coming back keeps its
// view, its places and what's hidden.
let el: HTMLDivElement | null = null;
let map: LivingMap | null = null;
const selection = { set: (_: string[]) => {} };

function toggleExpand(id: string): void {
  if (recording.peek()) return void toast("Leave the Recorder to open nodes in place");
  const node = graph.peek()?.nodes?.find((n) => n.id === id);
  const from = node?.attrs?.expanded_from;
  const next = new Set(expanded.peek());
  if (from) next.delete(from);
  else if (expansionQueries(id)) next.add(id);
  else return;
  expanded.value = next;
}

function unfilterable(n: GraphNode): string {
  if (n.kind === "fingerprint") return "Only TLS (JA4) fingerprints are recorded per connection";
  return "Nothing the filter can name";
}

function addTerm(term: string, leaveOut = false): void {
  const f = filter.peek();
  setFilter(term.includes(" ") ? `${f} ${term}`.trim() : toggleTerm(f, term, leaveOut));
}

async function unpin(ids: string[]): Promise<void> {
  if (!map) return;
  try {
    await api.del("map/pins", {}, { ids });
    for (const id of ids) {
      map.pins.delete(id);
      const d = map.nodes.get(id);
      if (d) d.pinned = false;
    }
    map.wake();
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), "err");
  }
}

function hideNodes(ids: string[]): void {
  map?.hide(ids);
  map?.selected.clear();
  selection.set([]);
  map?.wake();
}

function menuFor(target: { node: GraphNode | null; edge: GraphEdge | null; pinned: boolean }): MenuItem[] {
  const items: MenuItem[] = [];
  const { node: n, edge: e } = target;
  const write = can("operator");
  if (n) {
    const term = filterTerm(n.id);
    items.push({ label: "Details", run: () => setQuery({ open: n.id }) });
    const what = n.kind === "other" ? (n.id.startsWith("other:clients:") ? "these clients" : "these destinations") : `this ${kindWords[n.kind] ?? n.kind}`;
    if (term) {
      items.push({ label: `Filter to ${what}`, run: () => setFilter(term) });
      if (!term.includes(" ")) items.push({ label: `Leave ${what} out`, run: () => addTerm(term, true) });
    } else items.push({ label: `Filter to ${what}`, why: unfilterable(n) });
    if (["device", "domain", "site", "ip", "asn"].includes(n.kind)) items.push({ label: "Follow in Recorder", run: () => follow(n.id) });
    if (write) items.push({ label: "Add a note…", run: () => openNote(n.id) });
    if (expansionQueries(n.id)) items.push({ label: n.id.startsWith("site:") ? "Open into its names" : "Show all of them here", run: () => toggleExpand(n.id) });
    if (n.attrs?.expanded_from) items.push({ label: "Close back up", run: () => toggleExpand(n.id) });
    items.push(target.pinned ? { label: "Unpin", run: () => void unpin([n.id]) } : { label: "Hide from the map", run: () => hideNodes([n.id]) });
    if (write) {
      for (const a of (report.peek()?.anomalies ?? []).filter((a) => a.device === n.id || a.entity === n.id).slice(0, 3)) {
        items.push({ label: `Mute “${a.kind.replaceAll("_", " ")}” for 1 hour`, run: () => void muteFinding(a) });
      }
    }
  } else if (e) {
    items.push({ label: "Show its connections", run: () => (openEdge.value = e) });
    const f = [filterTerm(e.from), filterTerm(e.to)].filter(Boolean).join(" ");
    if (f) items.push({ label: "Filter to these", run: () => setFilter(f) });
    if (e.rel === "connects") {
      items.push({ label: "What if this were blocked?", run: () => openWhatIf(blockPolicy(e)) });
      items.push({ label: "Allow in the policy", run: () => void addEdgeToPolicy(e, "allow") }, { label: "Deny in the policy", run: () => void addEdgeToPolicy(e, "deny") });
    }
  } else {
    items.push({ label: "Fit to view", run: () => map?.fit() }, { label: "Re-arrange", run: () => map?.rearrange() });
  }
  return items;
}

function ensureMap(): { el: HTMLDivElement; map: LivingMap } {
  if (!el || !map) {
    el = document.createElement("div");
    el.id = "diagram";
    el.className = "diagram";
    map = new LivingMap(el, {
      onSelect: (id: string) => ((openEdge.value = null), setQuery({ open: id })),
      onEdge: (e: GraphEdge) => (openEdge.value = e),
      onExpand: (id: string) => toggleExpand(id),
      onMenu: (target: { node: GraphNode | null; edge: GraphEdge | null; pinned: boolean }, x: number, y: number) => showMenu(menuFor(target), x, y, () => map?.canvas.focus()),
      onPin: (id: string, x: number, y: number) => {
        if (can("operator")) api.put("map/pins", { pins: [{ id, x, y }] }).catch((e: unknown) => toast(e instanceof Error ? e.message : String(e), "err"));
      },
      onSelection: (ids: string[]) => selection.set(ids),
    });
    theMap.value = map;
    // The map's colours follow the theme the page shows.
    const media = matchMedia("(prefers-color-scheme: dark)");
    const apply = () => map?.setTheme(theme.peek() || (media.matches ? "dark" : "light"));
    media.addEventListener("change", apply);
    effect(() => {
      void theme.value;
      apply();
    });
  }
  return { el, map };
}

let pinsLoaded = false;
let last: { what: string; from: number; to: number } | null = null;
let seq = 0;

export function MapView() {
  const host = useRef<HTMLDivElement>(null);
  const [note, setNote] = useState("");
  const [sel, setSel] = useState<string[]>([]);
  const [hidden, setHidden] = useState(0);
  const [more, setMore] = useState(false);
  const w = win.value;
  const f = filter.value;
  const o = opts.value;
  const t = tick.value;
  const rec = recording.value;
  const fol = following.value;
  const exp = expanded.value;
  selection.set = setSel;

  useLayoutEffect(() => {
    const m = ensureMap();
    host.current?.prepend(m.el);
    return () => m.el.remove();
  }, []);

  // The graph, whenever what it shows changes: Live turned off where it was
  // is the same window, and asks nothing.
  const moment = rec ? `rec ${fol}` : `${Math.round(w.from)} ${Math.round(w.to)}`;
  const view = JSON.stringify([graphQuery(), f, moment]);
  const what = JSON.stringify([graphQuery(), f, rec]);
  useEffect(() => {
    const { map: m } = ensureMap();
    const n = ++seq;
    void (async () => {
      void loadRange();
      m.loading("Loading map…");
      let g: Graph;
      try {
        if (!pinsLoaded) {
          m.setPins((await api.get<unknown[]>("map/pins")) ?? []);
          pinsLoaded = true;
        }
        if (rec) {
          const r = await loadReel();
          if (n !== seq) return;
          // The same reel is the same graph: only its frame moves.
          if (m.graphSource === r) {
            m.done();
            return;
          }
          g = r.graph;
        } else {
          g = await api.get<Graph>("graph", { window: true, query: { ...graphQuery(), anomalies: "0" } });
          for (const id of exp) {
            if (!g.nodes?.some((x) => x.id === id)) continue;
            const parts = await Promise.all(expansionQueries(id)!.map((q) => api.get<Graph>("graph", { window: true, query: { ...graphQuery(), ...q } })));
            g = mergeExpansion(g, id, parts);
          }
        }
      } catch (e) {
        if (n === seq) m.message(e instanceof Error ? e.message : String(e));
        return;
      }
      if (n !== seq) return;
      // Two devices with one name are told apart by the end of their MAC.
      const devs = (g.nodes ?? []).filter((x) => x.kind === "device");
      const name = distinct(devs, (x) => x.label || x.id, (x) => x.id);
      for (const d of devs) d.label = name(d);
      graph.value = g;
      m.graphSource = rec ? reel.peek() : null;
      markGraph(g, report.peek()?.anomalies, o.anomalies);
      if (!g.nodes?.length) {
        const r = range.peek();
        const ww = win.peek();
        if (r && !r.last_ms) m.message("No activity in this window. No sensor has reported yet.");
        else if (r?.last_ms && (r.last_ms < ww.from || (r.first_ms ?? 0) >= ww.to))
          m.message("No activity in this window.", {
            label: `Latest data: ${ago(Date.now() - r.last_ms)} →`,
            run: () => (rec ? setAt(r.last_ms! + 1000) : setWindow(r.last_ms! + 1000, ww.span)),
          });
        else if (f || fol) m.message("No activity in this window.", { label: f ? "Clear filter" : "Stop following", run: () => (f ? setFilter("") : setQuery({ follow: null })) });
        else m.message("No activity in this window.");
      } else {
        // The person's pan and zoom stay while the map shows the same things
        // in an overlapping window: Live moving on, a step back, a refresh.
        const ww0 = ww();
        const keep = !!last && last.what === what && (rec || (ww0.from < last.to && ww0.to > last.from));
        m.show(g, { keepView: keep, spanMS: ww0.span });
        if (!rec && m.frame) m.applyFrame(null);
      }
      last = { what, from: ww().from, to: ww().to };
      const h = m.hiddenCount();
      setHidden(h);
      setNote(
        `${g.nodes?.length ?? 0} nodes · ${g.edges?.length ?? 0} edges` +
          (g.truncated ? ` · showing each device's top ${o.top} destinations and clients` : "") +
          (g.precision === "hour" ? " · hourly precision" : "") +
          (h ? ` · ${h} hidden` : ""),
      );
    })();
  }, [view, t, rec ? "" : [...exp].join(","), rec]);

  // The anomaly report: it can take far longer than the graph, which doesn't
  // wait for it; what it's about is outlined when it comes.
  useEffect(() => {
    if (rec) return;
    const ctl = new AbortController();
    api
      .get<{ anomalies?: import("./state").Anomaly[] }>("anomalies", { window: true, signal: ctl.signal })
      .then((r) => {
        report.value = r;
        ensureMap().map.applyMarks((g: Graph) => markGraph(g, r.anomalies, opts.peek().anomalies));
      })
      .catch(() => undefined);
    return () => ctl.abort();
  }, [Math.round(w.from), Math.round(w.to), f, t, rec]);

  // In the Recorder, the head's frame, from the reel; a diff's two frames.
  const h = head.value;
  const r = reel.value;
  const dfx = diff.value;
  useEffect(() => {
    const m = ensureMap().map;
    if (!rec || !r) {
      if (m.frame) m.applyFrame(null);
      m.setDiff(null);
      return;
    }
    if (m.graph !== r.graph) m.show(r.graph, { keepView: true, spanMS: w.span });
    m.graphSource = r;
    if (dfx) {
      const fa = reelFrame(r, dfx.a, w.span);
      const fb = reelFrame(r, dfx.b, w.span);
      m.setDiff(reelDiff(fa, fb));
      m.applyFrame(new Map([...fa, ...fb]), w.span);
      return;
    }
    m.setDiff(null);
    m.applyFrame(reelFrame(r, h || w.to, w.span), w.span);
  }, [rec, r, h, dfx, w.span]);

  const get = async (format: "svg" | "d2") => {
    try {
      const text = await api.get<string>("graph", { window: true, query: { ...graphQuery(), format }, text: true });
      download(`netgraph-${fileStamp()}.${format}`, text, format === "svg" ? "image/svg+xml" : "text/plain");
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  };
  return (
    <div class="map-view">
      <div class={`graph-tools${more ? " open" : ""}`}>
        <Button size="sm" id="g-more" aria-expanded={more} aria-controls="g-options" onClick={() => setMore(!more)}>
          Map options
        </Button>
        <div id="g-options" class="g-options">
          {optKeys.map((k) => (
            <label key={k} class="check" title={optLabels[k][1]}>
              <input type="checkbox" id={`g-${k}`} checked={o[k]} onChange={(e) => setOpt(k, e.currentTarget.checked)} /> {optLabels[k][0]}
            </label>
          ))}
          <label class="check" title="Draw each device's busiest N destinations and N clients; the rest become one node each (-1: all)">
            Top <input type="number" id="g-top" class="input num-input" min={-1} max={500} value={o.top} onChange={(e) => setOpt("top", Number(e.currentTarget.value) || 15)} />
          </label>
        </div>
        <span class="spacer" />
        {hidden > 0 && (
          <Button size="sm" id="g-unhide" onClick={() => (map?.showHidden(), map?.wake(), setHidden(0), setNote((n) => n.replace(/ · \d+ hidden$/, "")))}>
            Show hidden
          </Button>
        )}
        <Button size="sm" variant="ghost" id="g-arrange" title="Lay the map out again; pinned nodes stay" onClick={() => map?.rearrange()}>
          Re-arrange
        </Button>
        <Button size="sm" variant="ghost" id="g-fit" title="Fit to view (0)" onClick={() => map?.fit()}>
          Fit
        </Button>
        <Button size="sm" variant="ghost" id="g-png" title="Download this view as a picture" onClick={() => map && downloadURL(`netgraph-${fileStamp()}.png`, map.toPNG())}>
          PNG
        </Button>
        <Button size="sm" variant="ghost" id="g-svg" title="Download the graph as SVG, drawn by the server" onClick={() => void get("svg")}>
          SVG
        </Button>
        <Button size="sm" variant="ghost" id="g-d2" title="Download the d2 script" onClick={() => void get("d2")}>
          d2
        </Button>
      </div>
      <div class="map-wrap" ref={host}>
        {sel.length > 0 && (
          <div id="map-selection" class="map-selection">
            <span id="map-selection-count">{sel.length} selected</span>
            <Button size="sm" id="map-selection-hide" onClick={() => hideNodes(sel)}>
              Hide
            </Button>
            <Button size="sm" id="map-selection-unpin" onClick={() => void unpin(sel)}>
              Unpin
            </Button>
            <Button size="sm" id="map-selection-clear" onClick={() => (map?.selected.clear(), map?.wake(), setSel([]))}>
              Clear
            </Button>
          </div>
        )}
      </div>
      {dfx && (
        <div id="diff-legend" class="legend">
          <span class="diff-added">added</span>
          <span class="diff-removed">removed</span>
          <span class="diff-changed">much busier or quieter</span>
        </div>
      )}
      <div id="graph-note" class="muted note">
        {note}
      </div>
      <details class="map-help">
        <summary>How to read the map</summary>
        <ul class="tight">
          <li>
            <b>Arrows point from client to server.</b> Width is volume. Dots flow up to the server and down from it.
          </li>
          <li>Drag a node to pin it · shift-drag to select · right-click for actions · double-click “N more” or a site to open it.</li>
          <li>Arrow keys move between nodes, Enter opens one, + and − zoom, 0 fits.</li>
        </ul>
      </details>
    </div>
  );
}

const ww = () => win.peek();

function downloadURL(name: string, url: string): void {
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  a.click();
}

export { setLive };
