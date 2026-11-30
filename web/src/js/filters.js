// The filter box's pure parts. The text grammar stays the source of truth;
// chips and suggestions are a view of it, so a typed filter and a clicked one
// are the same thing and a link holds either.

export const filterKeys = [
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
  ["ja4:", "a TLS client fingerprint"],
  ["-", "put in front of a term to leave out what it matches"],
];

// The grammar, as internal/model/filtertext.go reads it: the TUI and this page
// read the same text into the same API parameters, and
// internal/model/testdata/filtertext.json holds both to it.
const aliases = { dev: "device", d: "device", name: "domain", host: "domain", as: "asn", country: "cc", direction: "dir", fp: "ja4" };
const keys = ["device", "type", "owner", "group", "ip", "domain", "port", "proto", "app", "dir", "asn", "cc", "process", "user", "session", "sensor", "ja4", "multicast"];
const colons = (s) => (s.match(/:/g) || []).length;
const looksIP = (s) => /^[0-9a-f:.]+(\/\d{1,3})?$/i.test(s);

// splitFilter splits on spaces outside quotes, honouring backslash escapes.
export function splitFilter(s) {
  const out = [];
  let b = "", quote = "", escaped = false;
  for (const r of String(s)) {
    if (escaped) { b += r; escaped = false; }
    else if (r === "\\") escaped = true;
    else if (quote) { if (r === quote) quote = ""; else b += r; }
    else if (r === '"' || r === "'") quote = r;
    else if (r === " " || r === "\t") { if (b) { out.push(b); b = ""; } }
    else b += r;
  }
  if (b) out.push(b);
  return out;
}

// filterParams reads the filter box's text into API parameters. A term with
// "-" in front leaves out what it matches (not_domain=…). A key the server
// doesn't know reads as a name, and the server answers what it can.
export function filterParams(s) {
  const out = {};
  for (let tok of splitFilter(s)) {
    let pre = "";
    if (tok.length > 1 && tok[0] === "-") { pre = "not_"; tok = tok.slice(1); }
    const i = tok.indexOf(":"), one = colons(tok) === 1;
    let k = i >= 0 ? tok.slice(0, i) : "";
    const v = tok.slice(i + 1);
    if (one && aliases[k]) k = aliases[k];
    if (i < 0 || (!one && !keys.includes(k))) {
      if (colons(tok) === 5 && tok.length === 17) out[pre + "device"] = tok;
      else if (colons(tok) >= 2 && looksIP(tok)) out[pre + "ip"] = tok;
      else out[pre + "domain"] = tok;
    } else if (k === "type" || k === "owner" || k === "group") out[pre + "device"] = `${k}:${v}`;
    else if (k === "multicast") { if (!pre) out.multicast = v; }
    else if (keys.includes(k)) out[pre + k] = v;
    else out[pre + "domain"] = tok;
  }
  return out;
}

// How a connection's direction reads in a table: the short badge, and what it
// means. The filter suggestions use the same words.
export const dirs = {
  out: ["out", "A device here connected out"],
  in: ["in", "Opened from outside to a device here"],
  local: ["lan", "Both ends are here"],
  external: ["transit", "Neither end is here"],
};

const fixed = {
  type: [["router", ""], ["ap", "access point"], ["switch", ""], ["phone", ""], ["tablet", ""], ["laptop", "computer"], ["tv", ""], ["speaker", ""], ["printer", ""], ["camera", ""], ["nas", "storage"], ["server", ""], ["game", "console"], ["iot", "smart home"]],
  dir: Object.entries(dirs).map(([k, [, hint]]) => [k, hint]),
  proto: [["tcp", ""], ["udp", ""], ["icmp", ""], ["icmpv6", ""]],
  app: [["tls", ""], ["quic", ""], ["http", ""], ["dns", ""], ["dhcp", ""], ["mdns", ""], ["ssdp", ""]],
};

export const tokens = (s) => String(s).trim().split(/\s+/).filter(Boolean);

// lastToken splits what is typed into what's settled and the word in progress.
export function lastToken(s) {
  const i = Math.max(s.lastIndexOf(" "), s.lastIndexOf("\t"));
  return { head: s.slice(0, i + 1), word: s.slice(i + 1) };
}

// localSuggestions are the ones that need no server: keys and fixed values.
export function localSuggestions(word) {
  const i = word.indexOf(":");
  if (i < 0) {
    const w = word.toLowerCase();
    return filterKeys.filter(([k]) => k.startsWith(w)).map(([k, hint]) => ({ text: k, hint, partial: true }));
  }
  const key = word.slice(0, i), v = word.slice(i + 1).toLowerCase();
  return (fixed[key] || []).filter(([x]) => x.startsWith(v)).map(([x, hint]) => ({ text: `${key}:${x}`, hint }));
}

// What each key's value is searched for on the server, and how a result fills
// it in. MACs rather than names: a filter's words can't hold spaces.
export const searched = { device: "device", domain: "domain", ip: "ip", asn: "asn" };

// A filter for one thing on the map, as the filter box's grammar writes it:
// every kind the map draws has one, or a reason it hasn't (unfilterable).
export function filterTerm(id) {
  const i = id.indexOf(":");
  const kind = id.slice(0, i), key = id.slice(i + 1);
  if (kind === "device") return `device:${key}`;
  if (kind === "domain") return `domain:${key}`;
  if (kind === "site") return `domain:*${key}`;
  if (kind === "ip") return `ip:${key}`;
  if (kind === "asn") return `asn:${key}`;
  if (kind === "process") return `process:${key}`;
  if (kind === "sensor") return `sensor:${key}`;
  if (kind === "fingerprint" && key.startsWith("ja4:")) return `ja4:${key.slice(4)}`;
  if (kind === "other") {
    // "N more clients" of a device are its inbound connections, "N more
    // destinations" its outbound ones: the device's end, and the direction.
    const clients = key.startsWith("clients:");
    const dev = clients ? key.slice("clients:".length) : key;
    const end = dev.startsWith("device:") ? `device:${dev.slice(7)}` : dev.startsWith("ip:") ? `ip:${dev.slice(3)}` : "";
    return end ? `${end} dir:${clients ? "in" : "out"}` : "";
  }
  return "";
}

// What a kind of node is called in a sentence.
export const kindWords = { process: "program", asn: "network", ip: "address", domain: "name", fingerprint: "fingerprint" };

