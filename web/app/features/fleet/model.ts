// What the Fleet pages know about machines, edges and listeners, without
// drawing anything: roles, states, and what each VPN protocol can do.

export const roles: ReadonlyArray<readonly [string, string, string]> = [
  ["sensor", "Sensor", "Captures traffic: a router or a mirror port (Linux)"],
  ["agent", "Host agent", "Names the program behind each connection (Linux, macOS, Windows)"],
  ["edge", "Edge", "Runs VPN listeners this server signs for it (Linux)"],
  ["vpn", "VPN", "Connects this machine through an edge's listener (Linux, macOS)"],
];
export const roleName = (r: string) => roles.find(([k]) => k === r)?.[1] ?? r;

// The roles the server can run itself: connecting out through an edge means
// nothing for the server, which is the other end.
export const localRoles: ReadonlyArray<readonly [string, string, string]> = [
  ["sensor", "Sensor", "Captures this server's own interfaces"],
  ["agent", "Host agent", "Names the program behind each of this machine's connections"],
  ["edge", "Edge (VPN server)", "Runs the VPN listeners you write under Fleet → Edges, here"],
];

export interface Requirement {
  name: string;
  ok: boolean;
  optional?: boolean;
  hint?: string;
}
export interface LocalRole {
  role: string;
  ready: boolean;
  built: boolean;
  allowed: boolean;
  running: boolean;
  disabled?: string;
  requirements: Requirement[];
  health?: RoleHealth;
}
export interface LocalInterface {
  name: string;
  up: boolean;
  addrs: string[];
  default?: boolean;
}
export interface LocalStatus {
  name: string;
  ceiling: string[];
  roles: LocalRole[];
  interfaces: LocalInterface[];
  capturing: string[];
  settings: { sensor: { interfaces: string[]; promisc?: boolean }; agent: { cmdlines?: boolean } };
}
export interface LocalAnswer {
  available: boolean;
  local?: LocalStatus;
}

export interface RoleHealth {
  version?: string;
  since?: string;
  restarts?: number;
  last_exit?: string;
  last_exit_at?: string;
}
export interface ClientVPN {
  edge: string;
  listener: string;
  endpoint?: string;
  protocol?: string;
  address?: string;
  routes?: string[];
}
export interface Client {
  name: string;
  roles?: string[];
  allowed?: string[];
  running?: Record<string, string>;
  health?: Record<string, RoleHealth>;
  os?: string;
  arch?: string;
  version?: string;
  enrolled?: string;
  last_seen?: string;
  awaiting_enrollment?: boolean;
  enroll_expires?: string;
  vpn?: ClientVPN;
  vpn_key?: string;
  local?: boolean;
}
export interface Dist {
  enabled?: boolean;
  offer?: string;
  server?: string;
}

export type Tone = "neutral" | "ok" | "warn" | "err" | "info";
const ms = (t?: string) => (t ? Date.parse(t) : 0);

// looping is the roles that keep stopping: three restarts or more, the last
// within ten minutes. The server alerts on the same.
export function looping(c: Client, now = Date.now()): string[] {
  return Object.entries(c.health ?? {})
    .filter(([, h]) => (h.restarts ?? 0) >= 3 && h.last_exit_at && now - ms(h.last_exit_at) < 10 * 60_000)
    .map(([r]) => r);
}

// clientState is what a machine is doing, in a word, and how it reads.
export function clientState(c: Client, offer?: string, now = Date.now()): { text: string; tone: Tone } {
  if (c.awaiting_enrollment) {
    const exp = ms(c.enroll_expires);
    return exp && exp < now ? { text: "Link expired", tone: "warn" } : { text: "Waiting to be installed", tone: "info" };
  }
  if (!c.last_seen) return { text: c.local ? "Starting" : "Enrolled, not yet run", tone: "warn" };
  if (now - ms(c.last_seen) > 15 * 60_000) return { text: "Quiet", tone: "warn" };
  const l = looping(c, now);
  if (l.length) return { text: `Restarting: ${l.map(roleName).join(", ")}`, tone: "err" };
  const notAllowed = (c.roles ?? []).filter((r) => !(c.allowed ?? []).includes(r));
  if (notAllowed.length) return { text: `${c.local ? "Can't run" : "Not allowed here"}: ${notAllowed.map(roleName).join(", ")}`, tone: "warn" };
  if (c.local && !(c.roles ?? []).length) return { text: "Runs no roles", tone: "neutral" };
  if (offer && Object.values(c.running ?? {}).some((v) => v !== offer)) return { text: `Upgrading to ${offer}`, tone: "info" };
  return { text: "Running", tone: "ok" };
}

export interface Edge {
  name: string;
  awaiting_enrollment?: boolean;
  enrolled?: string;
  version?: number;
  confirmed_version?: number;
  confirmed_at?: string;
  report?: string;
}

// problems reads an edge's confirm report: the listeners that aren't
// running, and why it refused or rolled back a version (keyed "").
export function problems(e: Edge): string[] {
  try {
    const r = JSON.parse(e.report || "{}") as { errors?: Record<string, string> };
    return Object.entries(r.errors ?? {}).map(([name, why]) => (name ? `${name}: ${why}` : why));
  } catch {
    return e.report ? [e.report] : [];
  }
}

export function edgeState(e: Edge): { text: string; tone: Tone } {
  if (e.awaiting_enrollment) return { text: "Waiting to be enrolled", tone: "info" };
  if (!e.version) return { text: "No listeners yet", tone: "neutral" };
  if ((e.confirmed_version ?? 0) < e.version) return { text: `Running ${e.confirmed_version || "nothing"}, given ${e.version}`, tone: "warn" };
  return problems(e).length ? { text: "Running, with problems", tone: "err" } : { text: "Running", tone: "ok" };
}

// Protocols an edge serves, by what each can do: share a TLS port, take
// managed netgraph-clients (and with what credential), take users from the server.
export interface Proto {
  label: string;
  tls?: boolean;
  managed?: string;
  users?: boolean;
  always?: boolean;
}
export const protocols: Record<string, Proto> = {
  anyconnect: { label: "AnyConnect", tls: true, managed: "secret", users: true },
  gp: { label: "GlobalProtect", tls: true, managed: "secret", users: true },
  fortinet: { label: "Fortinet", tls: true, managed: "secret", users: true },
  pulse: { label: "Ivanti (Pulse)", tls: true, managed: "secret", users: true },
  sstp: { label: "SSTP", tls: true, managed: "secret the edge holds" },
  softether: { label: "SoftEther", tls: true, managed: "secret the edge holds" },
  cisco: { label: "Cisco IPsec", managed: "secret", users: true },
  l2tp: { label: "L2TP/IPsec", managed: "secret the edge holds" },
  ikev2: { label: "IKEv2", managed: "certificate" },
  openvpn: { label: "OpenVPN", managed: "certificate" },
  nebula: { label: "Nebula (lighthouse)", managed: "Nebula certificate" },
  wireguard: { label: "WireGuard", managed: "peer", always: true },
  amneziawg: { label: "AmneziaWG", managed: "peer", always: true },
  ssh: { label: "SSH" },
  masque: { label: "MASQUE" },
  l2tpv3: { label: "L2TPv3" },
};

// protocolOf is a protocol's entry, a pq- variant being its base's.
export const protocolOf = (p?: string): Proto => protocols[String(p ?? "").replace(/^pq-/, "")] ?? { label: p ?? "" };

export interface Listener {
  name: string;
  protocol: string;
  managed_clients?: boolean;
  setup_nat?: boolean;
  wan?: string;
  share?: { port: number; names?: string[]; default?: boolean };
  options?: Record<string, string>;
  files?: Record<string, string>;
  users_from?: string[];
  access?: unknown;
  [k: string]: unknown;
}

// takesMachine reports whether a listener takes a netgraph-client's vpn role.
export const takesMachine = (l: Listener) => {
  const p = protocolOf(l.protocol);
  return Boolean(p.managed && (p.always || l.managed_clients));
};

// suggestedEndpoint is where a client reaches a listener: a shared port's
// first name, when it has one.
export const suggestedEndpoint = (l: Listener) => (l.share?.names?.length ? `${l.share.names[0]}:${l.share.port}` : "");

// What a listener says it can do, in a sentence.
export function capabilities(protocol: string): string {
  const p = protocolOf(protocol);
  const parts: string[] = [];
  if (p.managed) parts.push(p.always ? `netgraph-clients connect with a ${p.managed}` : `managed netgraph-clients get a ${p.managed}`);
  if (p.users) parts.push("can take users from the server");
  if (p.tls) parts.push("can share a TLS port by name");
  return parts.length ? `${p.label}: ${parts.join("; ")}.` : "";
}

// optionsText and readOptions are a listener's options as "key = value" lines.
export const optionsText = (o?: Record<string, string>) =>
  Object.entries(o ?? {})
    .map(([k, v]) => `${k} = ${v}`)
    .join("\n");

export function readOptions(text: string, name: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    const at = line.indexOf("=");
    if (at > 0) out[line.slice(0, at).trim()] = line.slice(at + 1).trim();
    else if (line.trim()) throw new Error(`listener ${name || "?"}: "${line.trim()}" isn't key = value`);
  }
  return out;
}

// onboardURL is an issued enrollment's link: the server's, or this page's.
export const onboardURL = (r: { url?: string; token: string }, origin: string) => r.url || `${origin}/e/${r.token}`;
