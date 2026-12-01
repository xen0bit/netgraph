// The listener editor (Fleet → Edges → Listeners): each listener as a form,
// with the configuration as JSON one click away. Every value is set through
// .value or textContent after the markup is built, never into the markup: a
// listener's options hold passwords and certificates a person pasted.
import { esc } from "./util.js";

// Protocols an edge serves, by what each can do: share a TLS port, take
// managed netgraph-clients (and how), take users from the server.
export const protocols = {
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
export const protocolOf = (p) => protocols[String(p || "").replace(/^pq-/, "")] || {};

// takesMachine reports whether a listener takes a netgraph-client's vpn role.
export const takesMachine = (l) => {
  const p = protocolOf(l.protocol);
  return Boolean(p.managed && (p.always || l.managed_clients));
};

// suggestedEndpoint is where a client reaches a listener: a shared port's
// first name, when it has one.
export const suggestedEndpoint = (l) => (l.share?.names?.length ? `${l.share.names[0]}:${l.share.port}` : "");

const known = new Set(["name", "protocol", "managed_clients", "setup_nat", "wan", "share", "options", "files", "users_from", "access"]);

// cardHTML is one listener's form, empty: fill(card, l) puts its values in.
// protocolList is the datalist every card's protocol field offers.
export const protocolList = () =>
  `<datalist id="listener-protocols">${Object.entries(protocols).map(([k, p]) => `<option value="${k}">${esc(p.label)}</option>`).join("")}</datalist>`;

function cardHTML(i) {
  return `<fieldset class="listener-card" data-listener="${i}">
    <legend>Listener</legend>
    <div class="row">
      <label>Name <input name="name" required pattern="[a-z][a-z0-9\\-]{0,31}" autocomplete="off"></label>
      <label>Protocol <input name="protocol" required list="listener-protocols" autocomplete="off"></label>
      <button type="button" data-listener-remove>Remove</button>
    </div>
    <p class="muted" data-listener-hint></p>
    <div class="row">
      <label><input type="checkbox" name="managed_clients"> Takes managed netgraph-clients</label>
      <label><input type="checkbox" name="setup_nat"> NAT the tunnel out of</label>
      <label>WAN <input name="wan" placeholder="eth0" autocomplete="off" size="8"></label>
    </div>
    <div class="row" data-listener-share>
      <label>Shared port <input name="share_port" type="number" min="1" max="65535" size="6"></label>
      <label>by names <input name="share_names" placeholder="vpn.example.com, sstp.example.com" autocomplete="off"></label>
      <label><input type="checkbox" name="share_default"> the port's default</label>
    </div>
    <label class="block">Options, one <code>key = value</code> a line <textarea name="options" class="mono" rows="4" spellcheck="false"></textarea></label>
    <div data-listener-files></div>
    <div class="row"><input name="file_key" placeholder="file option, e.g. cert" autocomplete="off" size="16"> <button type="button" data-listener-add-file>Add a file</button></div>
    <details><summary>Users and access</summary>
      <label class="block">Users from the server <input name="users_from" placeholder="group:remote, carol" autocomplete="off"></label>
      <label class="block">Access policy, as JSON <textarea name="access" class="mono" rows="5" spellcheck="false" placeholder='{"default": "deny", "rules": []}'></textarea></label>
    </details>
  </fieldset>`;
}

function fileHTML(key) {
  return `<div class="listener-file" data-file="${esc(key)}">
    <label class="block"><span class="mono">${esc(key)}</span> (the file's content)
      <textarea class="mono" rows="3" spellcheck="false"></textarea></label>
    <input type="file" aria-label="Load ${esc(key)} from a file"> <button type="button" data-listener-remove-file>Remove</button>
  </div>`;
}

function hint(card) {
  const p = protocolOf(card.querySelector("[name=protocol]").value);
  const parts = [];
  if (p.managed) parts.push(p.always ? `netgraph-clients connect with a ${p.managed}` : `managed netgraph-clients get a ${p.managed}`);
  if (p.users) parts.push("can take users from the server");
  if (p.tls) parts.push("can share a TLS port by name");
  card.querySelector("[data-listener-hint]").textContent = parts.length ? `${p.label}: ${parts.join("; ")}.` : "";
  card.querySelector("[data-listener-share]").hidden = !p.tls;
  card.querySelector("[name=managed_clients]").closest("label").hidden = !p.managed || p.always;
}

function addFile(card, key, content = "") {
  const box = card.querySelector("[data-listener-files]");
  box.insertAdjacentHTML("beforeend", fileHTML(key));
  const f = box.lastElementChild;
  f.querySelector("textarea").value = content;
  f.querySelector("input[type=file]").onchange = async (e) => {
    const file = e.target.files[0];
    if (file) f.querySelector("textarea").value = await file.text();
  };
}

function fill(card, l) {
  const set = (n, v) => { card.querySelector(`[name=${n}]`).value = v ?? ""; };
  set("name", l.name);
  set("protocol", l.protocol);
  card.querySelector("[name=managed_clients]").checked = Boolean(l.managed_clients);
  card.querySelector("[name=setup_nat]").checked = Boolean(l.setup_nat);
  set("wan", l.wan);
  set("share_port", l.share?.port || "");
  set("share_names", (l.share?.names || []).join(", "));
  card.querySelector("[name=share_default]").checked = Boolean(l.share?.default);
  set("options", Object.entries(l.options || {}).map(([k, v]) => `${k} = ${v}`).join("\n"));
  for (const [k, v] of Object.entries(l.files || {})) addFile(card, k, v);
  set("users_from", (l.users_from || []).join(", "));
  set("access", l.access ? JSON.stringify(l.access, null, 2) : "");
  hint(card);
}

// read turns a card back into a listener, keeping fields the form doesn't
// know from the one it was made from.
function read(card, from) {
  const v = (n) => card.querySelector(`[name=${n}]`).value.trim();
  const l = {};
  for (const [k, val] of Object.entries(from || {})) if (!known.has(k)) l[k] = val;
  l.name = v("name");
  l.protocol = v("protocol");
  if (card.querySelector("[name=managed_clients]").checked && !card.querySelector("[name=managed_clients]").closest("label").hidden) l.managed_clients = true;
  if (card.querySelector("[name=setup_nat]").checked) l.setup_nat = true;
  if (v("wan")) l.wan = v("wan");
  const port = Number(v("share_port"));
  const names = v("share_names").split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  const dflt = card.querySelector("[name=share_default]").checked;
  if (port && !card.querySelector("[data-listener-share]").hidden) l.share = { port, ...(names.length ? { names } : {}), ...(dflt ? { default: true } : {}) };
  const options = {};
  for (const line of v("options").split("\n")) {
    const at = line.indexOf("=");
    if (at > 0) options[line.slice(0, at).trim()] = line.slice(at + 1).trim();
    else if (line.trim()) throw new Error(`listener ${l.name || "?"}: "${line.trim()}" isn't key = value`);
  }
  if (Object.keys(options).length) l.options = options;
  const files = {};
  for (const f of card.querySelectorAll("[data-file]")) files[f.dataset.file] = f.querySelector("textarea").value;
  if (Object.keys(files).length) l.files = files;
  const users = v("users_from").split(",").map((s) => s.trim()).filter(Boolean);
  if (users.length) l.users_from = users;
  if (v("access")) {
    try { l.access = JSON.parse(v("access")); } catch (err) { throw new Error(`listener ${l.name || "?"}: the access policy isn't JSON: ${err.message}`); }
  }
  return l;
}

// mount builds the editor in box for listeners, and returns how to read
// them back: as the form says, or as the JSON view says when it is open.
export function mount(box, listeners, onError = () => {}) {
  const list = box.querySelector("[data-listener-cards]");
  const json = box.querySelector("[data-listener-json]");
  let originals = [];
  const render = (ls) => {
    originals = ls.map((l) => ({ ...l }));
    list.innerHTML = ls.map((_, i) => cardHTML(i)).join("");
    list.querySelectorAll("[data-listener]").forEach((card, i) => fill(card, ls[i]));
  };
  const fromForm = () => [...list.querySelectorAll("[data-listener]")].map((card) => read(card, originals[Number(card.dataset.listener)]));
  render(listeners);
  list.oninput = (e) => {
    const card = e.target.closest("[data-listener]");
    if (card && e.target.name === "protocol") hint(card);
  };
  box.onclick = (e) => {
    try { click(e.target); } catch (err) { onError(err.message); }
  };
  const click = (t) => {
    if (t.matches("[data-listener-remove]")) t.closest("[data-listener]").remove();
    else if (t.matches("[data-listener-remove-file]")) t.closest("[data-file]").remove();
    else if (t.matches("[data-listener-add-file]")) {
      const card = t.closest("[data-listener]");
      const key = card.querySelector("[name=file_key]").value.trim();
      if (/^[a-z][a-z0-9-]{0,31}$/.test(key) && !card.querySelector(`[data-file="${key}"]`)) {
        addFile(card, key);
        card.querySelector("[name=file_key]").value = "";
      }
    } else if (t.matches("[data-listener-add]")) {
      const i = originals.length;
      originals.push({});
      list.insertAdjacentHTML("beforeend", cardHTML(i));
      fill(list.lastElementChild, { name: "", protocol: "" });
    } else if (t.matches("[data-listener-view]")) {
      if (json.hidden) {
        json.querySelector("textarea").value = JSON.stringify(fromForm(), null, 2);
        json.hidden = false;
        list.hidden = true;
        t.textContent = "Edit as a form";
      } else {
        render(fromJSON());
        json.hidden = true;
        list.hidden = false;
        t.textContent = "Edit as JSON";
      }
    }
  };
  const fromJSON = () => {
    try {
      const ls = JSON.parse(json.querySelector("textarea").value);
      if (!Array.isArray(ls)) throw new Error("want a list of listeners");
      return ls;
    } catch (err) {
      throw new Error(`Not JSON: ${err.message}`);
    }
  };
  return () => (json.hidden ? fromForm() : fromJSON());
}
