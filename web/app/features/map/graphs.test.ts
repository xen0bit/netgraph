import { expect, test } from "bun:test";
import { blockPolicy, expansionQueries, markGraph, mergeExpansion } from "./graphs";
import type { Graph } from "./state";

test("a device's N more opens into its destinations", () => {
  expect(expansionQueries("other:device:aa:bb")).toEqual([{ top: "-1", anomalies: "0", device: "aa:bb", dir: "out" }]);
  expect(expansionQueries("other:clients:ip:10.0.0.1")).toEqual([{ top: "-1", anomalies: "0", ip: "10.0.0.1", dir: "in" }]);
  expect(expansionQueries("site:example.com")?.length).toBe(2);
  expect(expansionQueries("device:aa")).toBeNull();
});

test("an expansion replaces its node and keeps edges whole", () => {
  const g = { nodes: [{ id: "d", kind: "device", label: "d" }, { id: "other:d", kind: "other", label: "3 more" }], edges: [{ from: "d", to: "other:d", rel: "connects" }] };
  const m = mergeExpansion(g, "other:d", [{ nodes: [{ id: "d", kind: "device", label: "d" }, { id: "ip:1", kind: "ip", label: "1" }], edges: [{ from: "d", to: "ip:1", rel: "connects" }, { from: "d", to: "ip:gone", rel: "connects" }] }]);
  expect(m.nodes!.map((n) => n.id).sort()).toEqual(["d", "ip:1"]);
  expect(m.nodes!.find((n) => n.id === "ip:1")!.attrs!.expanded_from).toBe("other:d");
  expect(m.edges!.length).toBe(1);
});

test("medium and high anomalies mark what they're about", () => {
  const g: Graph = { nodes: [{ id: "device:a", kind: "device", label: "a" }, { id: "domain:x.example.com", kind: "domain", label: "x.example.com" }], edges: [{ from: "device:a", to: "domain:x.example.com", rel: "connects" }] };
  markGraph(g, [{ kind: "k", severity: "high", ts: 0, device: "device:a", entity: "site:example.com", summary: "s" }, { kind: "k", severity: "low", ts: 0, device: "device:a", summary: "quiet" }], true);
  expect(g.nodes![0]!.attrs).toEqual({ anomaly: "high", anomalies: "s" });
  expect(g.nodes![1]!.attrs?.anomaly).toBe("high");
  expect(g.edges![0]!.attrs?.anomaly).toBe("high");
  markGraph(g, [], false);
  expect(g.nodes![0]!.attrs).toEqual({});
});

test("blocking an edge is a deny rule for it", () => {
  expect(blockPolicy({ from: "device:a", to: "domain:x.com", rel: "connects", ports: [443] }).rules[0]).toEqual({ name: "block this", from: "zone:this", to: "domain:x.com", ports: [443], action: "deny" });
});
