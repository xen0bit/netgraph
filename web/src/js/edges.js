// Fleet → Edges: the netgraph-edge boxes this server controls. Anyone may see
// which edges exist and whether they run what they were given; enrolling one,
// and reading or writing its listeners, is an admin's, because a configuration
// holds listener keys and passwords. Names, reports and listeners come from
// people and edges: everything goes through esc() or textContent.
import { esc, stamp, ago } from "./util.js";
import { protocolList } from "./listeners.js";

const ms = (t) => (t ? Date.parse(t) : 0);

// problems reads an edge's confirm report: the listeners that aren't running,
// and why it refused or rolled back a version (keyed "").
export function problems(e) {
  try {
    const r = JSON.parse(e.report || "{}");
    return Object.entries(r.errors || {}).map(([name, why]) => (name ? `${name}: ${why}` : why));
  } catch {
    return e.report ? [e.report] : [];
  }
}

export function edgeState(e) {
  if (e.awaiting_enrollment) return { text: "Awaiting enrollment", cls: "sev-medium" };
  if (!e.version) return { text: "No configuration yet", cls: "" };
  if (e.confirmed_version < e.version) return { text: `Running ${e.confirmed_version || "nothing"}, given ${e.version}`, cls: "sev-medium" };
  return problems(e).length ? { text: "Running, with problems", cls: "sev-high" } : { text: "Running", cls: "" };
}

// edgesHTML is the whole view. admin decides whether the controls are there:
// the server refuses them to anyone else regardless.
export function edgesHTML(edges, admin) {
  const rows = edges.map((e) => {
    const st = edgeState(e);
    const probs = problems(e);
    return `<tr>
      <td><b>${esc(e.name)}</b></td>
      <td><span class="badge ${st.cls}">${esc(st.text)}</span>${probs.length ? `<ul class="sub">${probs.map((p) => `<li>${esc(p)}</li>`).join("")}</ul>` : ""}</td>
      <td>${e.enrolled ? esc(stamp(ms(e.enrolled))) : ""}</td>
      <td class="num">${e.version ? Number(e.version) : ""}</td>
      <td>${e.confirmed_at ? `${Number(e.confirmed_version)} <span class="muted">${esc(ago(Date.now() - ms(e.confirmed_at)))}</span>` : ""}</td>
      <td>${admin ? `<button type="button" data-edge-listeners="${esc(e.name)}">Listeners</button>
        <button type="button" data-edge-peers="${esc(e.name)}">Peers</button>
        <button type="button" data-edge-enroll="${esc(e.name)}" title="A new token: the edge's current credential stops working">Re-enroll</button>
        <button type="button" data-edge-delete="${esc(e.name)}">Forget</button>` : ""}</td>
    </tr>`;
  }).join("");
  return `<p class="muted note">Edges run the VPN listeners this server signs for them (<a href="https://github.com/xen0bit/netgraph/blob/main/docs/edge.md" target="_blank" rel="noopener">docs/edge.md</a>). Each confirms what it runs; one that can't reach the server after a change puts the previous configuration back by itself. A new edge is easiest as a client with the edge role, under Fleet → Clients: it's onboarded with one link and updated with the server.</p>
    ${edges.length ? `<table class="mini edges"><thead><tr><th>Edge</th><th>State</th><th>Enrolled</th><th>Given</th><th>Confirmed</th><th></th></tr></thead><tbody>${rows}</tbody></table>`
      : `<p>No edges yet.</p>`}
    ${admin ? `<form class="edge-enroll" data-edge-enroll-form>
      <label>Enroll an edge named <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._\\-]{0,63}" placeholder="branch-1" autocomplete="off"></label>
      <button type="submit">Enroll</button></form>
      <div id="edge-issued" hidden></div>
      <div id="edge-editor" hidden></div>` : `<p class="muted">An admin enrolls edges and writes their listeners.</p>`}
    <p class="muted" id="edge-said" role="status"></p>`;
}

// issuedHTML shows an enrollment token, once: it's never shown again, and the
// server keeps only its hash.
export function issuedHTML(r, origin) {
  const cmd = `netgraph-edge run -server ${origin} -name ${r.edge} \\
  -controller-key /etc/netgraph-edge/controller.pub \\
  -enroll-token-file /etc/netgraph-edge/enroll.token`;
  return `<h3>Enrollment for ${esc(r.edge)}</h3>
    <p>Shown once. Put these two files on the edge, then start it within a day: the token is spent on first contact, and expires unspent after 24 hours. The edge keeps its own credential after that.</p>
    <dl class="facts-list">
      <dt>/etc/netgraph-edge/enroll.token</dt><dd><code class="mono">${esc(r.token)}</code> <button type="button" data-copy="${esc(r.token)}">Copy</button></dd>
      <dt>/etc/netgraph-edge/controller.pub</dt><dd><code class="mono">${esc(r.controller_key.trim())}</code> <button type="button" data-copy="${esc(r.controller_key.trim())}">Copy</button></dd>
    </dl>
    <pre class="mono">${esc(cmd)}</pre>`;
}

// editorHTML is the listener editor's frame: listeners.js mounts the forms
// (and the JSON view) in it. A file option (a certificate, a key, a users
// file) goes in as the file's content, never as a path; the edge refuses a
// path.
export function editorHTML(name, bundle) {
  return `<h3>Listeners on ${esc(name)}</h3>
    <p class="muted">Version ${Number(bundle.version || 0)}${bundle.issued ? `, signed ${esc(stamp(ms(bundle.issued)))}` : ""}. Saving signs the next version; the edge picks it up within half a minute. Options are those of <code>veepin serve &lt;protocol&gt;</code>.</p>
    <form data-edge-save="${esc(name)}">
      ${protocolList()}
      <div data-listener-cards></div>
      <div data-listener-json hidden><textarea class="mono" rows="18" spellcheck="false" aria-label="Listeners, as JSON"></textarea></div>
      <div class="actions"><button type="button" data-listener-add>Add a listener</button> <button type="button" data-listener-view>Edit as JSON</button>
        <button type="submit">Sign and save</button> <button type="button" data-edge-close>Close</button></div>
    </form>`;
}

// usersHTML is the VPN users card: people who may log in to listeners that
// take their users from the server. Only a verifier is kept, so a password is
// typed here once and never shown.
export function usersHTML(users, admin) {
  const rows = users.map((u) => `<tr>
      <td><b>${esc(u.name)}</b>${u.disabled ? ` <span class="badge sev-medium">Disabled</span>` : ""}</td>
      <td>${(u.groups || []).map((g) => `<span class="badge">${esc(g)}</span>`).join(" ")}</td>
      <td>${esc(stamp(ms(u.updated)))}</td>
      <td>${admin ? `<button type="button" data-vpnuser-toggle="${esc(u.name)}" data-groups="${esc((u.groups || []).join(","))}" data-disabled="${u.disabled ? "1" : ""}">${u.disabled ? "Enable" : "Disable"}</button>
        <button type="button" data-vpnuser-delete="${esc(u.name)}">Delete</button>` : ""}</td></tr>`).join("");
  return `<h3>VPN users</h3>
    <p class="muted">People who may log in to listeners that take their users from here (<code>"users_from": ["group:remote"]</code>), on AnyConnect, GlobalProtect, Fortinet, Ivanti and Cisco. An access rule may name <code>group:NAME</code>. Only a bcrypt verifier is kept; a change reaches every edge that refers to users as a new version.</p>
    ${users.length ? `<table class="mini vpn-users"><thead><tr><th>User</th><th>Groups</th><th>Changed</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : `<p>No VPN users yet.</p>`}
    ${admin ? `<form class="vpnuser-form" data-vpnuser-form>
      <label>User <input name="name" required pattern="[A-Za-z0-9][A-Za-z0-9._@+\\-]{0,63}" autocomplete="off"></label>
      <label>Password <input name="password" type="password" minlength="8" maxlength="72" autocomplete="new-password" placeholder="unchanged if empty"></label>
      <label>Groups <input name="groups" placeholder="remote, engineering" autocomplete="off"></label>
      <button type="submit">Save user</button></form>` : ""}`;
}

// peersHTML is an edge's WireGuard peers: the devices the server made
// profiles for. A peer's client config, with its private key, is shown once,
// when it's made.
export function peersHTML(edge, peers, listeners = []) {
  const rows = peers.map((p) => `<tr><td><b>${esc(p.name)}</b></td><td>${esc(p.listener)}</td><td class="mono">${esc(p.address)}</td>
    <td class="mono" title="${esc(p.public_key)}">${esc(p.public_key.slice(0, 10))}…</td><td>${esc(stamp(ms(p.created)))}</td>
    <td><button type="button" data-peer-delete="${Number(p.id)}" data-peer-name="${esc(p.name)}">Delete</button></td></tr>`).join("");
  return `<h3>WireGuard peers on ${esc(edge)}</h3>
    ${peers.length ? `<table class="mini peers"><thead><tr><th>Peer</th><th>Listener</th><th>Address</th><th>Key</th><th>Made</th><th></th></tr></thead><tbody>${rows}</tbody></table>` : `<p class="muted">None yet.</p>`}
    <form data-peer-form="${esc(edge)}">
      <label>Listener <select name="listener" required>${listeners.filter((l) => l.protocol === "wireguard").map((l) => `<option value="${esc(l.name)}">${esc(l.name)}</option>`).join("") || `<option value="" disabled selected>no WireGuard listener</option>`}</select></label>
      <label>Peer <input name="name" required placeholder="carol-laptop" autocomplete="off"></label>
      <label>Endpoint <input name="endpoint" required placeholder="vpn.example.com" autocomplete="off"></label>
      <label>Routes <input name="routes" placeholder="the tunnel's subnet" autocomplete="off"></label>
      <button type="submit">Make a profile</button>
    </form>
    <div data-peer-made hidden></div>`;
}

// madeHTML shows a new peer's client config, once.
export function madeHTML(r) {
  return `<p>The profile for <b>${esc(r.peer.name)}</b>, at ${esc(r.peer.address)}. Shown once: the server doesn't keep its private key.</p>
    <pre class="mono" data-peer-config></pre>
    <div class="actions"><button type="button" data-copy="">Copy</button> <button type="button" data-peer-download="${esc(r.peer.name)}">Download ${esc(r.peer.name)}.conf</button></div>
    <p class="muted">Or scan it with the WireGuard app on a phone. The code holds the private key: show it only to the device it's for.</p>
    <div class="qr-box" data-peer-qr></div>`;
}
