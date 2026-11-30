// The VPN view: the sessions netgraph-edge reported in the window, each the
// identity a handshake proved, the inner addresses it held, where it connected
// from, and the traffic attributed to it. Users, listener names and addresses
// come from edges and from VPN clients: everything goes through esc().
import { esc, bytes, stamp, badge } from "./util.js";

const ms = (t) => (t ? Date.parse(t) : 0);

// What each auth value proves about the user, for the column's tooltips.
export const authSays = {
  "public-key": "The client proved it holds this WireGuard key",
  certificate: "The client proved it holds a certificate the listener trusts, issued to this identity",
  "eap-mschapv2": "The user proved their password through EAP",
  password: "The user proved their password",
  "password+totp": "The user proved their password and a one-time code",
  psk: "Every client shares one key: the user is whatever name a key-holder sent",
};

const reasonText = { disconnected: "Disconnected", expired: "Expired", unreachable: "Unreachable", shutdown: "Edge stopped", kicked: "Disconnected by an admin" };

// short shortens a WireGuard key, which is a name too long for a column.
const short = (u) => (/^[A-Za-z0-9+/]{43}=$/.test(u) ? `${u.slice(0, 10)}…` : u);

const duration = (from, to) => {
  const s = Math.max(0, Math.round((to - from) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
};

export const sessionStatus = (v) =>
  v.end ? badge(reasonText[v.reason] || v.reason || "Closed") : badge("Connected", "dir-in");

// sessionsSpec is the table's columns; when formats a time as the other
// tables do.
export function sessionsSpec(when) {
  return {
    cols: ["User", "How", "Protocol", "Edge", "Addresses", "From", "Started", "Lasted", "Status", "Conns", "Sent", "Received"],
    titles: {
      1: "How the handshake proved who the user is",
      3: "The edge and the listener the session came in on",
      4: "The addresses inside the tunnel the session held",
      5: "Where the client connected from",
      9: "Connections attributed to this session: from its addresses, on its edge, while it held them",
      10: "Bytes the user sent through the tunnel", 11: "Bytes they received",
    },
    num: [9, 10, 11],
    row: (v) => [
      `<b class="mono" title="${esc(v.user)}">${esc(short(v.user))}</b>${v.name ? `<div class="sub">${esc(v.name)}</div>` : ""}`,
      v.auth ? `<span title="${esc(authSays[v.auth] || "")}">${esc(v.auth)}</span>` : "",
      esc(v.protocol),
      esc(v.sensor) + `<div class="sub">${esc(v.listener)}</div>`,
      (v.prefixes || []).map((p) => `<div class="mono">${esc(p)}</div>`).join(""),
      `<span class="mono">${esc(v.outer || "")}</span>`,
      when(ms(v.start)),
      duration(ms(v.start), v.end ? ms(v.end) : Date.now()),
      sessionStatus(v),
      v.flows ? String(Number(v.flows)) : "", v.flows ? bytes(v.bytes_out) : "", v.flows ? bytes(v.bytes_in) : "",
    ],
    keys: [(v) => v.user, (v) => v.auth, (v) => v.protocol, (v) => `${v.sensor} ${v.listener}`, (v) => v.prefixes?.[0], (v) => v.outer,
      (v) => ms(v.start), (v) => (v.end ? ms(v.end) : Date.now()) - ms(v.start), (v) => (v.end ? v.reason : ""), (v) => v.flows,
      (v) => v.bytes_out, (v) => v.bytes_in],
    id: (v) => `vpn:${v.id}`,
  };
}

// sessionDetail is one session, in the details panel. Its addresses link to
// their connections: a filter on the address, which the panel says is wider
// than the session if the address was held by someone else at another time.
export function sessionDetail(v, admin) {
  const addrs = (v.prefixes || []).map((p) => p.replace(/\/(32|128)$/, ""));
  return `<h2 class="mono">${esc(v.user)}</h2>
    <p>${esc(authSays[v.auth] || "A VPN session")}${v.auth ? ` (<code>${esc(v.auth)}</code>)` : ""}.</p>
    <dl>
      <dt>status</dt><dd>${sessionStatus(v)}</dd>
      <dt>edge</dt><dd>${esc(v.sensor)}, listener <b>${esc(v.listener)}</b> (${esc(v.protocol)})</dd>
      <dt>held</dt><dd>${(v.prefixes || []).map((p) => `<span class="mono">${esc(p)}</span>`).join(", ")}</dd>
      ${v.outer ? `<dt>from</dt><dd class="mono">${esc(v.outer)}</dd>` : ""}
      <dt>started</dt><dd>${stamp(ms(v.start))}</dd>
      ${v.end ? `<dt>ended</dt><dd>${stamp(ms(v.end))}</dd>` : ""}
      <dt>connections</dt><dd>${Number(v.flows)}: ${bytes(v.bytes_out)} sent, ${bytes(v.bytes_in)} received</dd>
    </dl>
    ${addrs.length ? `<p>${addrs.map((a) => `<button type="button" data-vpn-filter="ip:${esc(a)}">Connections from ${esc(a)}</button>`).join(" ")}</p>
    <p class="muted">That shows every connection from the address in the window, including any from whoever held it before or after this session.</p>` : ""}
    ${admin && !v.end ? `<h3>Disconnect</h3>
    <p class="muted">The edge ends the session within seconds. The client may connect again if its credential still stands: to keep it out, disable the user or forget the machine.</p>
    <p><button type="button" data-vpn-disconnect="${Number(v.id)}">Disconnect</button> <span data-vpn-said role="status"></span></p>` : ""}`;
}
