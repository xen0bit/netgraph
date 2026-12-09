// The policy builder's draft: it lives in this browser. Nothing here changes
// the network; the server only simulates a policy and writes it out.
import { signal } from "@preact/signals";
import { splitKey } from "../../core/sites";
import { keys, storage } from "../../core/storage";

export interface Rule {
  name: string;
  from: string;
  to: string;
  ports: string[];
  action: string;
}
export interface Policy {
  version: number;
  zones: Array<{ name: string; devices: string[] }>;
  defaults: { egress: string; ingress: string; intra_zone: string; dns: string };
  rules: Rule[];
  dns: { block: string[]; allow: string[] };
}

export const emptyPolicy = (): Policy => ({
  version: 1,
  zones: [],
  defaults: { egress: "allow", ingress: "allow", intra_zone: "allow", dns: "allow" },
  rules: [],
  dns: { block: [], allow: [] },
});

// asDraft is the builder's one idea of a policy; missing parts get defaults.
export function asDraft(p: unknown): Policy | null {
  const x = p as Partial<Policy> | null;
  if (x && Array.isArray(x.rules) && Array.isArray(x.zones) && x.defaults) return { ...emptyPolicy(), ...x } as Policy;
  return null;
}

function loadDraft(): Policy {
  try {
    return asDraft(JSON.parse(storage.get(keys.policyDraft) ?? "null")) ?? emptyPolicy();
  } catch {
    return emptyPolicy();
  }
}

export const draft = signal<Policy>(loadDraft());
export function saveDraft(p: Policy): void {
  draft.value = p;
  storage.set(keys.policyDraft, JSON.stringify(p));
}

function zoneFor(p: Policy, deviceID: string): string {
  const found = p.zones.find((z) => z.devices.length === 1 && z.devices[0] === deviceID);
  if (found) return found.name;
  // A device at another site keeps its site in the name: device-0242ac110002-s2.
  let name = `device-${deviceID.slice("device:".length).replaceAll(":", "").replace("@", "-s")}`;
  while (p.zones.some((z) => z.name === name)) name += "-";
  p.zones.push({ name, devices: [deviceID] });
  return name;
}

// A map node as a rule's selector; a device through a zone of its own. Never
// "any": denying one thing mustn't quietly deny everything.
function selectorFor(p: Policy, id: string): string | null {
  const i = id.indexOf(":");
  const kind = id.slice(0, i);
  if (kind === "device") return `zone:${zoneFor(p, id)}`;
  // Another site's address names nothing one firewall can tell apart.
  if (kind === "ip" && splitKey(id.slice(i + 1))[1]) return null;
  if (["site", "domain", "ip", "asn", "country"].includes(kind)) return `${kind}:${id.slice(i + 1)}`;
  return null;
}

// addEdge makes a rule from a connection on the map, ahead of the rest: the
// first to match decides, so the latest click wins. Asking again about the
// same two replaces the rule. null, changing nothing, if an end can't be named.
export function addEdge(p: Policy, edge: { from: string; to: string }, action: string, name: (id: string) => string): Policy | null {
  const kinds = ["device", "site", "domain", "ip", "asn", "country"];
  if (![edge.from, edge.to].every((id) => kinds.includes(id.slice(0, id.indexOf(":"))))) return null;
  const from = selectorFor(p, edge.from)!;
  const to = selectorFor(p, edge.to)!;
  p.rules = p.rules.filter((r) => !(r.from === from && r.to === to));
  p.rules.unshift({ name: `${action} ${name(edge.from)} to ${name(edge.to)}`, from, to, ports: [], action });
  return p;
}
