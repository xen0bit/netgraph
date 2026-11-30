// Sensors: how each is doing, whether it's behind the server, and what's asked of it.
// Names and versions come from the sensors themselves, so they go through esc().
import { esc, ago } from "./util.js";

const statusText = { ok: "Reporting", quiet: "Quiet", struggling: "Struggling" };
const statusClass = { ok: "", quiet: "sev-medium", struggling: "sev-high" };

// A source the server runs itself (its DNS server, a NetFlow listener) reports
// as a sensor would, with this for a version: it's part of the server, so it has
// nothing to upgrade or set, and nothing to forget.
export const builtIn = (s) => s.version === "source";

export const sensorStatus = (s) => {
  const state = `<span class="badge ${statusClass[s.status] || ""}">${esc(statusText[s.status] || s.status || "")}</span>`;
  if (builtIn(s)) return `${state} <span class="badge" title="Runs inside the server">Built in</span>`;
  return s.upgrade_to ? `${state} <span class="badge" title="${esc(`The server is on ${s.upgrade_to}`)}">Upgrade</span>` : state;
};

const releases = "https://github.com/xen0bit/netgraph/releases";

// upgradeHTML says how to bring a sensor, edge or agent up to the server's
// version. Doing it is a person's: netgraph doesn't change software by itself.
export function upgradeHTML(what, binary, version, to, platform) {
  const tag = /^v\d+\.\d+\.\d+$/.test(to) ? to : "";
  const link = tag ? `${releases}/tag/${encodeURIComponent(tag)}` : releases;
  return `<h3>Upgrade available</h3><p>This ${esc(what)} runs <b>${esc(version || "an unknown version")}</b> and the server <b>${esc(to)}</b>.
    Install the ${esc(platform || "matching")} build of <code>${esc(binary)}</code> from <a href="${esc(link)}" target="_blank" rel="noopener">the ${tag ? esc(tag) + " " : ""}release</a>, then restart it.
    netgraph won't change software on another machine by itself.</p>`;
}

const num = (v) => (v ? String(v) : "");

function settingsForm(values, inEffect) {
  const o = values || {};
  const rdns = o.rdns === undefined || o.rdns === null ? "" : String(o.rdns);
  const hint = (v) => (v === undefined || v === null || v === "" ? "" : `<span class="muted">now ${esc(v)}</span>`);
  return `<form class="fleet-settings" data-fleet-form>
    <label>Log level <select name="log_level">
      ${[["", "Leave as started"], ["debug", "debug"], ["info", "info"], ["warn", "warn"], ["error", "error"]].map(([v, t]) => `<option value="${v}" ${o.log_level === v || (!o.log_level && !v) ? "selected" : ""}>${t}</option>`).join("")}
    </select> ${hint(inEffect?.log_level)}</label>
    <label>Reverse DNS <select name="rdns">
      ${[["", "Leave as started"], ["true", "On"], ["false", "Off"]].map(([v, t]) => `<option value="${v}" ${rdns === v ? "selected" : ""}>${t}</option>`).join("")}
    </select> ${hint(inEffect?.rdns === undefined ? "" : inEffect.rdns ? "on" : "off")}</label>
    <label>Seconds between records of a long flow <input name="active_timeout_s" type="number" min="5" max="600" value="${num(o.active_timeout_s)}" placeholder="as started"> ${hint(inEffect?.active_timeout_s)}</label>
    <label>Seconds between batches <input name="flush_s" type="number" min="1" max="60" value="${num(o.flush_s)}" placeholder="as started"> ${hint(inEffect?.flush_s)}</label>
    <button type="submit">Save</button> <span class="muted" data-fleet-said role="status"></span>
  </form>`;
}

export function readSettings(form) {
  const f = new FormData(form);
  const out = {};
  if (f.get("log_level")) out.log_level = f.get("log_level");
  if (f.get("rdns")) out.rdns = f.get("rdns") === "true";
  if (f.get("active_timeout_s")) out.active_timeout_s = Number(f.get("active_timeout_s"));
  if (f.get("flush_s")) out.flush_s = Number(f.get("flush_s"));
  return out;
}

// fleetSettingsHTML is the panel for what's asked of every sensor.
export function fleetSettingsHTML(values) {
  return `<h2>All sensors</h2>
    <p class="muted">Sensors ask for these every minute, and keep them in memory only. A sensor's own settings override them. Nothing here can run anything on a sensor, or change where it sends data.</p>
    ${settingsForm(values)}`;
}

// sensorDetail is one sensor, in the details panel.
export function sensorDetail(s) {
  const when = s.last_seen ? ago(Date.now() - s.last_seen) : "never";
  const problems = (s.problems || []).map((p) => `<li>${esc(p)}</li>`).join("");
  const platform = [s.os, s.arch].filter(Boolean).join("/");
  const edge = s.edge;
  const upgrade = s.upgrade_to
    ? upgradeHTML(edge ? "edge" : "sensor", edge ? "netgraph-edge" : "netgraph-sensor", s.version, s.upgrade_to, platform)
    : "";
  let settings = edge
    ? `<p class="muted">An edge runs the listeners this server signs for it, under Fleet → Edges, not sensor settings.</p>`
    : `<p class="muted">This source runs inside the server, so it has nothing to set.</p>`;
  if (s.settable) {
    settings = s.takes_config
      ? `<p class="muted">${s.config_applied ? "It's doing what's asked." : "It hasn't picked this up yet: sensors ask every minute."} Empty leaves the setting as the sensor started, or as set for all sensors.</p>${settingsForm(s.config, s.in_effect)}`
      : `<p class="muted">This sensor doesn't take settings from the server: it's too old, or started with <code>-remote-config=false</code>. Saved settings apply if that changes.</p>${settingsForm(s.config)}`;
  }
  return `<h2>${esc(s.name)}</h2>
    <p>${sensorStatus(s)} <span class="muted">${esc(s.version || "")}${platform ? ` · ${esc(platform)}` : ""} · last heard ${esc(when)}</span></p>
    ${problems ? `<h3>What's wrong now</h3><ul class="tight">${problems}</ul>` : ""}
    ${upgrade}
    <h3>Settings</h3>${settings}
    ${edge ? "" : `<p><button type="button" data-fleet-all>Settings for all sensors</button></p>`}
    ${builtIn(s) ? "" : `<h3>Forget</h3><p class="muted">Takes it off this list and drops its own settings. What it recorded stays. Stop it first: a sensor that reports again comes back.</p>
    <p><button type="button" class="danger" data-fleet-forget="${esc(s.name)}">Forget ${esc(s.name)}</button></p>`}`;
}

// agentDetail is one host agent, in the details panel.
export function agentDetail(a) {
  const platform = [a.os, a.arch].filter(Boolean).join("/");
  return `<h2>${esc(a.name)}</h2>
    <p class="muted">${esc(a.host || "")}${platform ? ` · ${esc(platform)}` : ""} · ${esc(a.version || "unknown version")} · last heard ${esc(a.last_seen ? ago(Date.now() - a.last_seen) : "never")}</p>
    <dl class="facts-list">
      <dt>Enforces</dt><dd>${(a.capabilities || []).includes("enforce") ? "yes, in its own nftables table" : "no"}</dd>
      <dt>Processes</dt><dd>${Number(a.processes) || 0}</dd>
      <dt>Connections</dt><dd>${Number(a.connections) || 0}</dd>
    </dl>
    ${a.upgrade_to ? upgradeHTML("agent", "netgraph-agent", a.version, a.upgrade_to, platform) : ""}
    <p><button type="button" data-agent-programs="${esc(a.name)}">Its programs</button></p>
    <h3>Forget</h3><p class="muted">Takes it off this list. What it reported stays until retention. Stop it first: an agent that reports again comes back.</p>
    <p><button type="button" class="danger" data-agent-forget="${esc(a.name)}">Forget ${esc(a.name)}</button></p>`;
}
