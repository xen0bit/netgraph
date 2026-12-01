// Fleet → Clients: machines enrolled to run netgraph-client, which runs the
// roles named here (a sensor, a host agent, an edge, a VPN connection) from
// the release this server offers, within the roles each machine allows. Names,
// versions and platforms come from the machines: everything goes through esc().
import { protocolOf } from "./listeners.js";
import { esc, stamp, ago, badge } from "./util.js";

export const roles = [
  ["sensor", "Sensor", "Captures traffic: a router or a mirror port (Linux)"],
  ["agent", "Host agent", "Names the program behind each connection (Linux, macOS, Windows)"],
  ["edge", "Edge", "Runs the VPN listeners signed under Edges (Linux)"],
  ["vpn", "VPN", "Connects this machine through an edge's listener: WireGuard, or any that takes managed clients (Linux, macOS)"],
];

const ms = (t) => (t ? Date.parse(t) : 0);
const roleName = (r) => roles.find(([k]) => k === r)?.[1] || r;

// looping_ is the roles that keep stopping: three restarts or more, the last
// within ten minutes. The server alerts on the same.
function looping_(c) {
  return Object.entries(c.health || {})
    .filter(([, h]) => (h.restarts || 0) >= 3 && h.last_exit_at && Date.now() - ms(h.last_exit_at) < 10 * 60_000)
    .map(([r]) => r);
}

// healthHTML is each role as the client last said: running since when, how
// often it restarted, and why it last stopped, in its own (escaped) words.
export function healthHTML(c) {
  const rows = Object.entries(c.health || {}).map(([r, h]) => `<tr>
      <td>${esc(roleName(r))}</td>
      <td class="mono">${esc(h.version || "")}</td>
      <td>${h.since ? esc(ago(Date.now() - ms(h.since))) : `<span class="muted">not running</span>`}</td>
      <td class="num">${Number(h.restarts || 0)}</td>
      <td>${h.last_exit ? `<span class="mono">${esc(h.last_exit)}</span> <span class="muted">${esc(ago(Date.now() - ms(h.last_exit_at)))}</span>` : ""}</td>
    </tr>`).join("");
  return rows ? `<h3>Running</h3><table class="mini"><thead><tr><th>Role</th><th>Release</th><th>Up</th><th>Restarts</th><th>Last stopped</th></tr></thead><tbody>${rows}</tbody></table>` : "";
}

// state is what a client is doing, in a word, and what's wrong.
export function clientState(c, offer) {
  if (c.awaiting_enrollment) {
    const exp = ms(c.enroll_expires);
    return exp && exp < Date.now() ? { text: "Token expired", cls: "sev-medium" } : { text: "Awaiting enrollment", cls: "sev-medium" };
  }
  if (!c.last_seen) return { text: "Enrolled, not yet run", cls: "sev-medium" };
  const quiet = Date.now() - ms(c.last_seen) > 15 * 60_000;
  if (quiet) return { text: "Quiet", cls: "sev-medium" };
  const looping = looping_(c);
  if (looping.length) return { text: `Restarting: ${looping.map(roleName).join(", ")}`, cls: "sev-high" };
  const notAllowed = (c.roles || []).filter((r) => !(c.allowed || []).includes(r));
  if (notAllowed.length) return { text: `Not allowed here: ${notAllowed.map(roleName).join(", ")}`, cls: "sev-medium" };
  const behind = offer && Object.values(c.running || {}).some((v) => v !== offer);
  if (behind) return { text: `Upgrading to ${offer}`, cls: "" };
  return { text: "Running", cls: "" };
}

export function clientsHTML(clients, dist, admin) {
  const rows = clients.map((c) => {
    const st = clientState(c, dist?.offer);
    const running = Object.entries(c.running || {}).map(([r, v]) => `${esc(roleName(r))} ${esc(v)}`).join(", ");
    return `<tr data-client="${esc(c.name)}">
      <td><b>${esc(c.name)}</b>${c.os ? `<div class="sub">${esc([c.os, c.arch].filter(Boolean).join("/"))}${c.version ? ` · client ${esc(c.version)}` : ""}</div>` : ""}</td>
      <td>${(c.roles || []).map((r) => badge(roleName(r), (c.allowed || []).includes(r) || !c.last_seen ? "" : "sev-medium")).join(" ")}</td>
      <td>${badge(st.text, st.cls)}</td>
      <td>${esc(running)}</td>
      <td>${c.last_seen ? esc(ago(Date.now() - ms(c.last_seen))) : ""}</td>
      <td>${c.vpn ? `${esc(c.vpn.edge)}/${esc(c.vpn.listener)} <span class="mono">${esc(c.vpn.address || c.vpn.protocol || "")}</span>` : ""}</td>
    </tr>`;
  }).join("");
  const offer = !dist?.enabled
    ? `<p class="muted">This server keeps no releases, so clients enroll but get nothing to run. Start it with <code>-dist-dir</code>, then <code>netgraph dist fetch -version ${esc(dist?.server || "vX.Y.Z")}</code>.</p>`
    : dist.offer
      ? `<p class="muted">Clients run release <b>${esc(dist.offer)}</b>${dist.offer !== String(dist.server).replace(/^v/, "") ? ` (this server is ${esc(dist.server)}: <code>netgraph dist fetch -version v${esc(String(dist.server).replace(/^v/, ""))}</code> to match it)` : ", this server's own"}, each binary checked against the release's signature before it runs.</p>`
      : `<p class="muted">No releases fetched yet: <code>netgraph dist fetch -version ${esc(dist.server)}</code>.</p>`;
  return `<p class="muted note">A client is <code>netgraph-client</code> on a machine: enrolled once, it runs what's ticked here from a release this server keeps, and nothing the machine's own <code>-roles</code> doesn't allow (<a href="https://github.com/xen0bit/netgraph/blob/main/docs/clients.md" target="_blank" rel="noopener">docs/clients.md</a>).</p>
    ${offer}
    ${clients.length ? `<table class="mini clients"><thead><tr><th>Client</th><th>Roles</th><th>State</th><th>Runs</th><th>Last heard</th><th>VPN</th></tr></thead><tbody>${rows}</tbody></table>` : `<p>No clients yet.</p>`}
    ${admin ? `<section class="card"><h3>Add a client</h3>
      <form data-client-add>
        <label>Name <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}" placeholder="living-room-router" autocomplete="off"></label>
        <fieldset class="roles"><legend>Roles</legend>${roles.map(([k, l, hint]) => `<label title="${esc(hint)}"><input type="checkbox" name="role" value="${k}"${k === "sensor" ? " checked" : ""}> ${esc(l)}</label>`).join(" ")}</fieldset>
        <button type="submit">Make a token</button>
      </form>
      <div id="client-issued" hidden></div></section>` : `<p class="muted">An admin adds clients.</p>`}
    <p class="muted" id="client-said" role="status"></p>`;
}

// issuedHTML shows an enrollment, once: its one-time onboarding URL, and the
// commands to use it. The values are put in with textContent (showClientToken).
export function issuedHTML(r, origin, roleList) {
  return `<h3>Add ${esc(r.client)}</h3>
    <p>Shown once, and good until ${esc(stamp(r.expires))}. Open this link on the machine for its installer, or run one of the commands below there. Either way it installs <code>netgraph-client</code> from the release this server offers, enrolls it, and runs it as a service with the roles you ticked.</p>
    <pre class="mono" data-onboard-url></pre>
    <div class="actions"><button type="button" data-copy="" data-copy-url>Copy link</button></div>
    <div class="qr-box" data-onboard-qr></div>
    <p>Linux or macOS (systemd, OpenRC, OpenWrt or launchd):</p>
    <pre class="mono" data-onboard-sh></pre>
    <div class="actions"><button type="button" data-copy="" data-copy-sh>Copy</button></div>
    <p>Windows, from an elevated PowerShell:</p>
    <pre class="mono" data-onboard-ps></pre>
    <details><summary>By hand, or with the OS package</summary>
      <p>With <code>netgraph-client</code> from the <a href="https://github.com/xen0bit/netgraph/releases" target="_blank" rel="noopener">releases</a> or its package:</p>
      <pre class="mono" data-enroll-cmd></pre>
      <p>Then run it as a service. <code>-roles</code> is the machine's own limit: this server can ask for less, never more.</p>
      <pre class="mono" data-run-cmd></pre>
    </details>`;
}

// onboardURL is an issued enrollment's link: the server's, or this page's.
export function onboardURL(r, origin) {
  return r.url || `${origin}/e/${r.token}`;
}

// clientDetail is one client, in the details panel.
export function clientDetail(c, dist, edges, admin) {
  const st = clientState(c, dist?.offer);
  const facts = [
    ["State", badge(st.text, st.cls)],
    ["Platform", esc([c.os, c.arch].filter(Boolean).join("/"))],
    ["Client", esc(c.version || "")],
    ["Allowed here", esc((c.allowed || []).map(roleName).join(", ") || "—")],
    ["Runs", esc(Object.entries(c.running || {}).map(([r, v]) => `${roleName(r)} ${v}`).join(", ") || "nothing yet")],
    ["Enrolled", c.enrolled ? esc(stamp(ms(c.enrolled))) : "not yet"],
    ["Last heard", c.last_seen ? esc(ago(Date.now() - ms(c.last_seen))) : "never"],
  ].map(([k, v]) => `<dt>${k}</dt><dd>${v}</dd>`).join("");
  const wg = (edges || []).map((e) => `<option value="${esc(e.name)}">${esc(e.name)}</option>`).join("");
  const vpn = !(c.roles || []).includes("vpn") ? "" : c.vpn
    ? `<h3>VPN</h3><p>Connects through <b>${esc(c.vpn.edge)}</b>/${esc(c.vpn.listener)} at <span class="mono">${esc(c.vpn.endpoint)}</span>, over ${esc(protocolOf(c.vpn.protocol || "wireguard").label || c.vpn.protocol)}, ${c.vpn.address
      ? `as <span class="mono">${esc(c.vpn.address)}</span>`
      : `as <span class="mono">${esc(c.name)}@client</span>, with a ${esc(protocolOf(c.vpn.protocol).managed || "credential")} made for this machine`}${c.vpn.routes?.length ? `, routing ${c.vpn.routes.map((r) => `<span class="mono">${esc(r)}</span>`).join(", ")}` : ""}.</p>
      ${admin ? `<p><button type="button" data-client-vpn-clear="${esc(c.name)}">Disconnect</button></p>` : ""}`
    : `<h3>VPN</h3>${!c.vpn_key ? `<p class="muted">Waiting for the machine to report its WireGuard key: run it with <code>-roles</code> including vpn.</p>`
      : admin ? `<p class="muted">The listeners that take this machine: WireGuard and AmneziaWG ones, which make a peer for its key, and any with <code>"managed_clients": true</code>, which make it a credential of its own (a certificate for its key, or a secret) as <span class="mono">${esc(c.name)}@client</span>.</p>
      <form data-client-vpn="${esc(c.name)}">
        <label>Edge <select name="edge" required data-vpn-edge>${wg}</select></label>
        <label>Listener <select name="listener" required data-vpn-listener><option value="" disabled selected>…</option></select></label>
        <p class="muted" data-vpn-listener-hint></p>
        <label>Endpoint <input name="endpoint" required placeholder="vpn.example.com" autocomplete="off"></label>
        <label>Routes <input name="routes" placeholder="the tunnel's subnet" autocomplete="off"></label>
        <button type="submit">Connect</button>
      </form>` : `<p class="muted">Not connected to an edge.</p>`}`;
  return `<h2>${esc(c.name)}</h2>
    <dl class="facts-list">${facts}</dl>
    ${admin ? `<h3>Roles</h3><form data-client-roles="${esc(c.name)}">${roles.map(([k, l, hint]) => `<label title="${esc(hint)}"><input type="checkbox" name="role" value="${k}"${(c.roles || []).includes(k) ? " checked" : ""}> ${esc(l)}</label>`).join(" ")}
      <button type="submit">Save</button></form>` : ""}
    ${healthHTML(c)}
    ${vpn}
    ${admin ? `<h3>Credential</h3><p><button type="button" data-client-reenroll="${esc(c.name)}">Re-enroll</button> <span class="muted">A new token; the machine's credential stops working until it enrolls with it.</span></p>
    <h3>Forget</h3><p class="muted">Revokes its credential: what it runs stops reporting, and its sensor and agent leave their lists. What they recorded stays.</p>
    <p><button type="button" class="danger" data-client-forget="${esc(c.name)}">Forget ${esc(c.name)}</button></p>` : ""}
    <p class="muted" data-client-panel-said role="status"></p>`;
}
