// The filter box's grammar. The text stays the source of truth: chips and
// suggestions are a view of it, so a typed filter and a clicked one are the
// same thing, and a link holds either. internal/model/filtertext.go reads the
// same text into the same API parameters, and
// internal/model/testdata/filtertext.json holds both to it.

export const filterKeys: ReadonlyArray<readonly [string, string]> = [
  ["device:", "a device: name, MAC or glob"],
  ["type:", "printer, phone, tv…"],
  ["owner:", "whose it is"],
  ["group:", "a group you named"],
  ["domain:", "a name: example.com or *.example.com"],
  ["ip:", "an address or CIDR"],
  ["port:", "the server's port"],
  ["proto:", "tcp, udp, icmp"],
  ["app:", "tls, quic, http, dns…"],
  ["dir:", "out, in, local, external"],
  ["asn:", "a network number"],
  ["cc:", "a country code"],
  ["process:", "a program a host agent named: device:MAC/name"],
  ["user:", "a VPN user, as an edge proved them"],
  ["session:", "one VPN session's number"],
  ["sensor:", "what one sensor or edge recorded"],
  ["site:", "one site: what its sensors recorded"],
  ["ja4:", "a TLS client fingerprint"],
  ["-", "put in front of a term to leave out what it matches"],
];

const aliases: Record<string, string> = { dev: "device", d: "device", name: "domain", host: "domain", as: "asn", country: "cc", direction: "dir", fp: "ja4" };
const keys = ["device", "type", "owner", "group", "ip", "domain", "port", "proto", "app", "dir", "asn", "cc", "process", "user", "session", "sensor", "site", "ja4", "multicast"];
const colons = (s: string) => (s.match(/:/g) ?? []).length;
const looksIP = (s: string) => /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(s);
// A key outside the default site carries the site's id: 172.17.0.2@2.
const scoped = (s: string) => /^(.+)@[1-9][0-9]*$/.exec(s)?.[1];

// splitFilter splits on spaces outside quotes, honouring backslash escapes.
export function splitFilter(s: string): string[] {
  const out: string[] = [];
  let b = "";
  let quote = "";
  let escaped = false;
  for (const r of String(s)) {
    if (escaped) {
      b += r;
      escaped = false;
    } else if (r === "\\") escaped = true;
    else if (quote) {
      if (r === quote) quote = "";
      else b += r;
    } else if (r === '"' || r === "'") quote = r;
    else if (r === " " || r === "\t") {
      if (b) {
        out.push(b);
        b = "";
      }
    } else b += r;
  }
  if (b) out.push(b);
  return out;
}

// filterParams reads the filter's text into API parameters. A term with "-"
// in front leaves out what it matches (not_domain=…). A key the server
// doesn't know reads as a name, and the server answers what it can.
export function filterParams(s: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (let tok of splitFilter(s)) {
    let pre = "";
    if (tok.length > 1 && tok[0] === "-") {
      pre = "not_";
      tok = tok.slice(1);
    }
    const i = tok.indexOf(":");
    const one = colons(tok) === 1;
    let k = i >= 0 ? tok.slice(0, i) : "";
    const v = tok.slice(i + 1);
    if (one && aliases[k]) k = aliases[k]!;
    if (i < 0 || (!one && !keys.includes(k))) {
      const base = scoped(tok);
      if (base && colons(base) === 5 && base.length === 17) out[`${pre}device`] = tok;
      else if (base && looksIP(base) && !base.includes("/")) out[`${pre}ip`] = tok;
      else if (colons(tok) === 5 && tok.length === 17) out[`${pre}device`] = tok;
      else if (colons(tok) >= 2 && looksIP(tok)) out[`${pre}ip`] = tok;
      else out[`${pre}domain`] = tok;
    } else if (k === "type" || k === "owner" || k === "group") out[`${pre}device`] = `${k}:${v}`;
    else if (k === "multicast") {
      if (!pre) out.multicast = v;
    } else if (keys.includes(k)) out[pre + k] = v;
    else out[`${pre}domain`] = tok;
  }
  return out;
}

// How a connection's direction reads: the short badge, and what it means.
export const dirs: Record<string, readonly [string, string]> = {
  out: ["out", "A device here connected out"],
  in: ["in", "Opened from outside to a device here"],
  local: ["lan", "Both ends are here"],
  external: ["transit", "Neither end is here"],
};

const fixed: Record<string, ReadonlyArray<readonly [string, string]>> = {
  type: [["router", ""], ["ap", "access point"], ["switch", ""], ["phone", ""], ["tablet", ""], ["laptop", "computer"], ["tv", ""], ["speaker", ""], ["printer", ""], ["camera", ""], ["nas", "storage"], ["server", ""], ["game", "console"], ["iot", "smart home"]],
  dir: Object.entries(dirs).map(([k, [, hint]]) => [k, hint] as const),
  proto: [["tcp", ""], ["udp", ""], ["icmp", ""], ["icmpv6", ""]],
  app: [["tls", ""], ["quic", ""], ["http", ""], ["dns", ""], ["dhcp", ""], ["mdns", ""], ["ssdp", ""]],
};

// terms splits a filter into the words a chip each, keeping quotes as typed.
export const terms = (s: string): string[] => String(s).trim().split(/\s+/).filter(Boolean);

// lastToken splits what is typed into what's settled and the word in progress.
export function lastToken(s: string): { head: string; word: string } {
  const i = Math.max(s.lastIndexOf(" "), s.lastIndexOf("\t"));
  return { head: s.slice(0, i + 1), word: s.slice(i + 1) };
}

export interface Suggestion {
  text: string;
  hint: string;
  // partial is a key still to be given a value.
  partial?: boolean;
}

// localSuggestions are the ones that need no server: keys and fixed values.
export function localSuggestions(word: string): Suggestion[] {
  const i = word.indexOf(":");
  if (i < 0) {
    const w = word.toLowerCase();
    return filterKeys.filter(([k]) => k.startsWith(w)).map(([k, hint]) => ({ text: k, hint, partial: true }));
  }
  const key = word.slice(0, i);
  const v = word.slice(i + 1).toLowerCase();
  return (fixed[key] ?? []).filter(([x]) => x.startsWith(v)).map(([x, hint]) => ({ text: `${key}:${x}`, hint }));
}

// What each key's value is searched for on the server. MACs rather than
// names: a filter's words can't hold spaces.
export const searched: Record<string, string> = { device: "device", domain: "domain", ip: "ip", asn: "asn" };

// addTerm adds a term to a filter, or takes it out when it's there; with
// exclude, the term leaves out what it matches.
export function toggleTerm(filter: string, term: string, exclude = false): string {
  const t = exclude ? `-${term}` : term;
  const have = terms(filter);
  if (have.includes(t)) return have.filter((x) => x !== t).join(" ");
  return [...have.filter((x) => x !== (exclude ? term : `-${term}`)), t].join(" ");
}

// filterTerm is the filter for one thing on the map, as the grammar writes it:
// "" for a kind that has none.
export function filterTerm(id: string): string {
  const i = id.indexOf(":");
  const kind = id.slice(0, i);
  const key = id.slice(i + 1);
  switch (kind) {
    case "device":
    case "domain":
    case "ip":
    case "asn":
    case "process":
    case "sensor":
      return `${kind}:${key}`;
    case "site":
      return `domain:*${key}`;
    case "fingerprint":
      return key.startsWith("ja4:") ? `ja4:${key.slice(4)}` : "";
    case "other": {
      // "N more clients" of a device are its inbound connections, "N more
      // destinations" its outbound ones.
      const clients = key.startsWith("clients:");
      const dev = clients ? key.slice("clients:".length) : key;
      const end = dev.startsWith("device:") ? `device:${dev.slice(7)}` : dev.startsWith("ip:") ? `ip:${dev.slice(3)}` : "";
      return end ? `${end} dir:${clients ? "in" : "out"}` : "";
    }
  }
  return "";
}

export const kindWords: Record<string, string> = { process: "program", asn: "network", ip: "address", domain: "name", fingerprint: "fingerprint" };
