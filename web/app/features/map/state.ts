// What the map's parts share: its options (in the link), the graph on screen,
// the anomaly report it's marked with, and the map itself.
import { computed, signal } from "@preact/signals";
import { route, setQuery } from "../../core/route";
import type { LivingMap } from "../../map/map.js";

export interface GraphNode {
  id: string;
  kind: string;
  label: string;
  sub?: string;
  bytes_in?: number;
  bytes_out?: number;
  attrs?: Record<string, string>;
}
export interface GraphEdge {
  from: string;
  to: string;
  rel: string;
  ports?: number[];
  bytes_in?: number;
  bytes_out?: number;
  count?: number;
  peak?: number;
  attrs?: Record<string, string>;
}
export interface Graph {
  nodes?: GraphNode[];
  edges?: GraphEdge[];
  truncated?: boolean;
  precision?: string;
}
export interface Anomaly {
  kind: string;
  severity: string;
  ts: number;
  device?: string;
  device_name?: string;
  entity?: string;
  summary: string;
  evidence?: Record<string, unknown>;
}

export const optKeys = ["collapse", "dns", "sites", "anomalies", "networks", "processes", "identity"] as const;
export type OptKey = (typeof optKeys)[number];
const defaults: Record<OptKey, boolean> = { collapse: true, dns: true, sites: true, anomalies: true, networks: true, processes: true, identity: false };

export const opts = computed(() => {
  const q = route.value.query;
  const o = {} as Record<OptKey, boolean>;
  for (const k of optKeys) o[k] = q.has(k) ? q.get(k) === "1" : defaults[k];
  const top = Number(q.get("top"));
  return { ...o, top: top === -1 || (top >= 1 && top <= 1000) ? top : 15 };
});

export function setOpt(k: OptKey | "top", v: boolean | number): void {
  if (k === "top") setQuery({ top: v === 15 ? null : String(v) });
  else setQuery({ [k]: v === defaults[k] ? null : v ? "1" : "0" });
}

// graphQuery is the map's options as the API reads them.
export function graphQuery(): Record<string, string> {
  const o = opts.peek();
  const b = (k: OptKey) => (o[k] ? "1" : "0");
  return { collapse: b("collapse"), dns: b("dns"), sites: b("sites"), anomalies: b("anomalies"), networks: b("networks"), processes: b("processes"), identity: b("identity"), top: String(o.top) };
}

export const graph = signal<Graph | null>(null);
export const report = signal<{ anomalies?: Anomaly[] } | null>(null);
export const theMap = signal<LivingMap | null>(null);
// expanded are nodes opened in place: a device's "N more", or a site's names.
export const expanded = signal<Set<string>>(new Set());
// edge is the edge whose details are open (edges have no id to link to).
export const openEdge = signal<GraphEdge | null>(null);

export const nodeLabel = (id: string) => graph.peek()?.nodes?.find((n) => n.id === id)?.label ?? id;
