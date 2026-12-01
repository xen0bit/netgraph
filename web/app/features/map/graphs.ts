// Pure work on graphs: opening a node in place, and marking anomalies.
import type { Anomaly, Graph, GraphEdge, GraphNode } from "./state";

// expansionQueries says what to ask for to open a node in place, or null.
export function expansionQueries(id: string): Record<string, string>[] | null {
  const b = (k: Record<string, string>) => ({ top: "-1", anomalies: "0", ...k });
  if (id.startsWith("other:")) {
    const clients = id.startsWith("other:clients:");
    const dev = id.slice(clients ? "other:clients:".length : "other:".length);
    const [kind, ...rest] = dev.split(":");
    const key = rest.join(":");
    const who: Record<string, string> = kind === "device" ? { device: key } : { ip: key };
    return [b({ ...who, dir: clients ? "in" : "out" })];
  }
  if (id.startsWith("site:")) {
    const key = id.slice("site:".length);
    return [b({ domain: key, sites: "0" }), b({ domain: `*.${key}`, sites: "0" })];
  }
  return null;
}

const ek = (e: GraphEdge) => `${e.from}\u0000${e.to}\u0000${e.rel}`;

// mergeExpansion replaces a node with what it stands for.
export function mergeExpansion(g: Graph, id: string, parts: Graph[]): Graph {
  const nodes = new Map((g.nodes ?? []).filter((n) => n.id !== id).map((n) => [n.id, n] as const));
  const edges = new Map((g.edges ?? []).filter((e) => e.from !== id && e.to !== id).map((e) => [ek(e), e] as const));
  for (const p of parts) {
    for (const n of p.nodes ?? []) if (!nodes.has(n.id)) nodes.set(n.id, { ...n, attrs: { ...n.attrs, expanded_from: id } });
    for (const e of p.edges ?? []) if (!edges.has(ek(e))) edges.set(ek(e), e);
  }
  // Asking again for the same device can bring back another "N more" for it.
  nodes.delete(id);
  return { ...g, nodes: [...nodes.values()], edges: [...edges.values()].filter((e) => nodes.has(e.from) && nodes.has(e.to)) };
}

// markGraph outlines what medium and high anomalies are about, on a graph
// already drawn, as graph.MarkAnomalies does on the server. A site's names
// are the names under it.
export function markGraph(g: Graph, anomalies: Anomaly[] | undefined, on: boolean): void {
  for (const x of [...(g.nodes ?? []), ...(g.edges ?? [])]) {
    if (x.attrs) {
      delete x.attrs.anomaly;
      delete x.attrs.anomalies;
    }
  }
  if (!on) return;
  const rank: Record<string, number> = { low: 1, medium: 2, high: 3 };
  const mark = (x: GraphNode | GraphEdge, a: Anomaly) => {
    x.attrs ??= {};
    if ((rank[a.severity] ?? 0) > (rank[x.attrs.anomaly ?? ""] ?? 0)) x.attrs.anomaly = a.severity;
    const lines = (x.attrs.anomalies ?? "").split("\n");
    if (!lines.includes(a.summary)) x.attrs.anomalies = [...lines.filter(Boolean), a.summary].join("\n");
  };
  const about = (n: GraphNode, id: string) => {
    if (n.id === id) return true;
    const i = id.indexOf(":");
    const kind = id.slice(0, i);
    const key = id.slice(i + 1);
    if (kind === "site") {
      if (n.kind === "domain") return n.label === key || n.label.endsWith(`.${key}`);
      return n.kind === "site" && n.id === id;
    }
    if (kind === "ip" && ["domain", "site", "asn"].includes(n.kind)) return (n.attrs?.addresses ?? "").split(",").includes(key);
    return false;
  };
  const byId = new Map((g.nodes ?? []).map((n) => [n.id, n] as const));
  for (const a of anomalies ?? []) {
    if ((rank[a.severity] ?? 0) < rank.medium!) continue;
    const dev = a.device ? byId.get(a.device) : undefined;
    if (dev) mark(dev, a);
    const targets = new Set<string>();
    if (a.entity) for (const n of g.nodes ?? []) if (about(n, a.entity)) (mark(n, a), targets.add(n.id));
    for (const e of g.edges ?? []) if ((e.from === a.device && targets.has(e.to)) || (e.to === a.device && targets.has(e.from))) mark(e, a);
  }
}

// blockPolicy is a what-if starting point: everything as it is, except this edge.
export function blockPolicy(e: GraphEdge) {
  const selector = (id: string) => {
    const i = id.indexOf(":");
    const kind = id.slice(0, i);
    return ["site", "domain", "ip", "asn"].includes(kind) ? `${kind}:${id.slice(i + 1)}` : "any";
  };
  const device = [e.from, e.to].find((id) => id.startsWith("device:"));
  const other = device === e.from ? e.to : e.from;
  const inbound = device === e.to;
  return {
    version: 1,
    zones: device ? [{ name: "this", devices: [device] }] : [],
    defaults: { egress: "allow", ingress: "allow", intra_zone: "allow", dns: "allow" },
    rules: [{ name: "block this", from: inbound ? selector(other) : device ? "zone:this" : selector(e.from), to: inbound ? "zone:this" : selector(other), ports: e.ports ?? [], action: "deny" }],
    dns: { block: [], allow: [] },
  };
}
