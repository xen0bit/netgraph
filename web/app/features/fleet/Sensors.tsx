// Sensors and host agents: how each is doing, whether it's behind the server,
// what's asked of it, and forgetting one. To a standalone one, an upgrade is
// prompted, never performed.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { ago, stamp } from "../../core/format";
import { go, setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { Badge, type Tone } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout, Card } from "../../ui/Card";
import { type Column, DataTable } from "../../ui/DataTable";
import { confirm } from "../../ui/Dialog";
import { Drawer } from "../../ui/Drawer";
import { Said } from "../../ui/Said";
import { Sub } from "../cells";
import { useAction } from "../../ui/action";
import { toast } from "../../ui/Toast";

interface SensorSettings {
  log_level?: string;
  rdns?: boolean | null;
  active_timeout_s?: number;
  flush_s?: number;
}
export interface Sensor {
  name: string;
  site?: string;
  site_hint?: string;
  status?: string;
  version?: string;
  upgrade_to?: string;
  interfaces?: string[];
  first_seen: number;
  last_seen: number;
  os?: string;
  arch?: string;
  edge?: boolean;
  problems?: string[];
  settable?: boolean;
  takes_config?: boolean;
  config_applied?: boolean;
  config?: SensorSettings;
  in_effect?: SensorSettings;
  stats?: Record<string, number>;
}
export interface Agent {
  name: string;
  site?: string;
  site_hint?: string;
  host?: string;
  os?: string;
  arch?: string;
  version?: string;
  upgrade_to?: string;
  capabilities?: string[];
  processes?: number;
  connections?: number;
  first_seen: number;
  last_seen: number;
}

const statusText: Record<string, [string, Tone]> = { ok: ["Reporting", "ok"], quiet: ["Quiet", "warn"], struggling: ["Struggling", "err"] };
// A source the server runs itself (its DNS server, a NetFlow listener).
const builtIn = (s: Sensor) => s.version === "source";

function SensorStatus({ s }: { s: Sensor }) {
  const [t, tone] = statusText[s.status ?? ""] ?? [s.status ?? "", "neutral" as Tone];
  return (
    <span class="badges">
      <Badge tone={tone} icon>
        {t}
      </Badge>
      {builtIn(s) && <Badge>Built in</Badge>}
      {!builtIn(s) && s.upgrade_to && <Badge tone="info">Upgrade</Badge>}
    </span>
  );
}

const n = (v?: number) => v ?? "";
// SiteCell is where a person placed it, and the site it asked for when that's another one.
function SiteCell({ r }: { r: { site?: string; site_hint?: string } }) {
  return (
    <>
      {r.site || "default"}
      {r.site_hint && <Sub>asks for {r.site_hint}</Sub>}
    </>
  );
}
const sensorCols: Column<Sensor>[] = [
  { label: "Sensor", cell: (s) => <b>{s.name}</b>, sort: (s) => s.name },
  { label: "Status", cell: (s) => <SensorStatus s={s} />, sort: (s) => s.status },
  { label: "Site", cell: (s) => <SiteCell r={s} />, sort: (s) => s.site, term: (s) => `site:${s.site || "default"}` },
  { label: "Version", cell: (s) => s.version, sort: (s) => s.version },
  { label: "Interfaces", cell: (s) => (s.interfaces ?? []).join(", "), sort: (s) => (s.interfaces ?? []).join(" ") },
  { label: "First seen", cell: (s) => stamp(s.first_seen), sort: (s) => s.first_seen },
  { label: "Last seen", cell: (s) => stamp(s.last_seen), sort: (s) => s.last_seen },
  { label: "Packets", num: true, cell: (s) => n(s.stats?.packets), sort: (s) => s.stats?.packets },
  { label: "Kernel drops", num: true, cell: (s) => n(s.stats?.kernel_drops), sort: (s) => s.stats?.kernel_drops },
  { label: "Active flows", num: true, cell: (s) => n(s.stats?.flows_active), sort: (s) => s.stats?.flows_active },
  { label: "Evicted", num: true, cell: (s) => n(s.stats?.flows_evicted), sort: (s) => s.stats?.flows_evicted },
  { label: "Queued", num: true, cell: (s) => n(s.stats?.events_queued), sort: (s) => s.stats?.events_queued },
  { label: "Sent", num: true, cell: (s) => n(s.stats?.batches_sent), sort: (s) => s.stats?.batches_sent },
  { label: "Send errors", num: true, cell: (s) => n(s.stats?.send_errors), sort: (s) => s.stats?.send_errors },
];

export function Sensors() {
  const r = useApi<Sensor[]>("sensors", { window: true });
  return (
    <>
      <div class="row">
        <span class="grow muted">Sensors capture traffic and report it; most run as a machine's sensor role.</span>
        {can("operator") && (
          <Button size="sm" data-fleet-all onClick={() => setQuery({ open: "sensor:*" })}>
            Settings for all sensors
          </Button>
        )}
      </div>
      <DataTable name="sensors" rows={r.data} columns={sensorCols} loading={r.loading} empty="No sensor has reported." onOpen={(s) => setQuery({ open: `sensor:${s.name}` })} />
      <Links sensors={(r.data ?? []).filter((s) => !builtIn(s)).map((s) => s.name)} />
    </>
  );
}

interface Link {
  a: string;
  b: string;
  created: number;
}

// Links: two sensors that see the same path (a router and the edge behind
// it, both ends of a tunnel). A connection both record is kept once, as the
// copy that saw the device's MAC. Nothing is merged without one.
function Links({ sensors }: { sensors: string[] }) {
  const r = useApi<Link[]>("links");
  const [a, setA] = useState("");
  const [b, setB] = useState("");
  const [state, link] = useAction(async () => {
    await api.put("links", { a, b });
    r.reload();
    return `${a} and ${b}: one copy of what both see, from now on.`;
  });
  const unlink = async (l: Link) => {
    await api.del("links", {}, { a: l.a, b: l.b });
    r.reload();
  };
  const links = r.data ?? [];
  if (!can("operator") && !links.length) return null;
  return (
    <Card title="Sensors that see the same path">
      <p class="muted">
        A connection both sensors record counts once: the copy that saw the device's MAC, else the one at the device's site. It changes what's recorded from now on, never before.
      </p>
      <ul class="saved-list" data-links>
        {links.map((l) => (
          <li key={`${l.a}|${l.b}`} class="row">
            <span class="grow">
              <b>{l.a}</b> and <b>{l.b}</b> <span class="muted">since {stamp(l.created)}</span>
            </span>
            {can("operator") && (
              <Button size="sm" variant="ghost" data-unlink={`${l.a}|${l.b}`} onClick={() => void unlink(l)}>
                Unlink
              </Button>
            )}
          </li>
        ))}
      </ul>
      {can("operator") && sensors.length > 1 && (
        <form data-link-form class="row" onSubmit={(e) => (e.preventDefault(), void link())}>
          <select name="a" class="input" aria-label="One sensor" required value={a} onChange={(e) => setA(e.currentTarget.value)}>
            <option value="">A sensor…</option>
            {sensors.map((n) => (
              <option key={n} value={n}>
                {n}
              </option>
            ))}
          </select>
          <span>and</span>
          <select name="b" class="input" aria-label="The other sensor" required value={b} onChange={(e) => setB(e.currentTarget.value)}>
            <option value="">another…</option>
            {sensors
              .filter((n) => n !== a)
              .map((n) => (
                <option key={n} value={n}>
                  {n}
                </option>
              ))}
          </select>
          <Button type="submit" size="sm" variant="primary" disabled={state.pending}>
            See the same path
          </Button>
          <Said state={state} id="link-said" />
        </form>
      )}
    </Card>
  );
}

const agentCols: Column<Agent>[] = [
  { label: "Agent", cell: (a) => <b>{a.name}</b>, sort: (a) => a.name },
  { label: "Host", cell: (a) => a.host, sort: (a) => a.host },
  { label: "Site", cell: (a) => <SiteCell r={a} />, sort: (a) => a.site },
  { label: "Platform", cell: (a) => [a.os, a.arch].filter(Boolean).join("/"), sort: (a) => a.os },
  { label: "Version", cell: (a) => (<>{a.version}{a.upgrade_to && <> <Badge tone="info">Upgrade</Badge></>}</>), sort: (a) => a.version },
  { label: "Enforces", cell: (a) => ((a.capabilities ?? []).includes("enforce") ? "yes" : "no"), sort: (a) => (a.capabilities ?? []).includes("enforce") ? 1 : 0 },
  { label: "Programs", num: true, cell: (a) => Number(a.processes) || 0, sort: (a) => a.processes },
  { label: "Connections", num: true, cell: (a) => Number(a.connections) || 0, sort: (a) => a.connections },
  { label: "First seen", cell: (a) => stamp(a.first_seen), sort: (a) => a.first_seen },
  { label: "Last seen", cell: (a) => stamp(a.last_seen), sort: (a) => a.last_seen },
];

export function Agents() {
  const r = useApi<Agent[]>("agents", { window: true });
  return <DataTable name="agents" rows={r.data} columns={agentCols} loading={r.loading} empty="No host agent has reported." onOpen={(a) => setQuery({ open: `agent:${a.name}` })} />;
}

function Upgrade({ what, binary, version, to, platform }: { what: string; binary: string; version?: string; to: string; platform: string }) {
  const tag = /^v\d+\.\d+\.\d+$/.test(to) ? to : "";
  const link = tag ? `https://github.com/xen0bit/netgraph/releases/tag/${encodeURIComponent(tag)}` : "https://github.com/xen0bit/netgraph/releases";
  return (
    <Callout tone="info" title="Upgrade available">
      This {what} runs <b>{version || "an unknown version"}</b> and the server <b>{to}</b>. Install the {platform || "matching"} build of <code>{binary}</code> from{" "}
      <a href={link} target="_blank" rel="noopener noreferrer">
        the {tag ? `${tag} ` : ""}release
      </a>
      , then restart it. netgraph won't change software on another machine by itself.
    </Callout>
  );
}

// SettingsForm is what's asked of a sensor: a short list of bounded settings,
// held in memory only. Nothing here runs anything or changes where data goes.
function SettingsForm({ path, values, inEffect, done }: { path: string; values?: SensorSettings; inEffect?: SensorSettings; done?: () => void }) {
  const o = values ?? {};
  const [log, setLog] = useState(o.log_level ?? "");
  const [rdns, setRdns] = useState(o.rdns === undefined || o.rdns === null ? "" : String(o.rdns));
  const [active, setActive] = useState(o.active_timeout_s ? String(o.active_timeout_s) : "");
  const [flush, setFlush] = useState(o.flush_s ? String(o.flush_s) : "");
  const [state, save] = useAction(async () => {
    const out: SensorSettings = {};
    if (log) out.log_level = log;
    if (rdns) out.rdns = rdns === "true";
    if (active) out.active_timeout_s = Number(active);
    if (flush) out.flush_s = Number(flush);
    await api.put(path, out);
    done?.();
    return "Saved. Sensors pick this up within a minute.";
  });
  const now = (v: unknown) => (v === undefined || v === null || v === "" ? null : <span class="muted">now {String(v)}</span>);
  return (
    <form class="form" data-fleet-form onSubmit={(e) => (e.preventDefault(), void save())}>
      <label class="field">
        <span>Log level {now(inEffect?.log_level)}</span>
        <select name="log_level" class="input" value={log} onChange={(e) => setLog(e.currentTarget.value)}>
          <option value="">Leave as started</option>
          {["debug", "info", "warn", "error"].map((x) => (
            <option key={x}>{x}</option>
          ))}
        </select>
      </label>
      <label class="field">
        <span>Reverse DNS {now(inEffect?.rdns === undefined ? "" : inEffect.rdns ? "on" : "off")}</span>
        <select name="rdns" class="input" value={rdns} onChange={(e) => setRdns(e.currentTarget.value)}>
          <option value="">Leave as started</option>
          <option value="true">On</option>
          <option value="false">Off</option>
        </select>
      </label>
      <label class="field">
        <span>Seconds between records of a long flow {now(inEffect?.active_timeout_s)}</span>
        <input name="active_timeout_s" class="input" type="number" min={5} max={600} placeholder="as started" value={active} onInput={(e) => setActive(e.currentTarget.value)} />
      </label>
      <label class="field">
        <span>Seconds between batches {now(inEffect?.flush_s)}</span>
        <input name="flush_s" class="input" type="number" min={1} max={60} placeholder="as started" value={flush} onInput={(e) => setFlush(e.currentTarget.value)} />
      </label>
      <div class="row">
        <Button type="submit" size="sm" variant="primary">
          Save
        </Button>
        <Said state={state} id="fleet-said" />
      </div>
    </form>
  );
}

async function forget(kind: string, name: string, what: string): Promise<void> {
  if (!(await confirm(`Forget ${name}?`, { body: `It leaves this list, and what it recorded stays. A ${what} that reports again comes back, so stop it first.`, ok: "Forget", danger: true }))) return;
  try {
    await api.del(`${kind}/${encodeURIComponent(name)}`);
    setQuery({ open: null });
    toast(`Forgot ${name}.`, "ok");
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), "err");
  }
}

export function SensorPanel({ name }: { name: string }) {
  const all = name === "*";
  const r = useApi<Sensor[]>(all ? null : "sensors", { window: true });
  const cfg = useApi<SensorSettings>(all ? "sensors/%2A/config" : null);
  const s = r.data?.find((x) => x.name === name);
  const write = can("operator");
  useEffect(() => void 0, [name]);
  if (all)
    return (
      <Drawer title="All sensors" onClose={() => setQuery({ open: null })}>
        <p class="muted">Sensors ask for these every minute, and keep them in memory only. A sensor's own settings override them. Nothing here can run anything on a sensor, or change where it sends data.</p>
        {cfg.data !== undefined || cfg.error ? <SettingsForm path="sensors/%2A/config" values={cfg.data ?? {}} /> : <p class="muted">Loading…</p>}
      </Drawer>
    );
  const platform = [s?.os, s?.arch].filter(Boolean).join("/");
  return (
    <Drawer title={name} onClose={() => setQuery({ open: null })}>
      {!s && <p class="muted">{r.loading ? "Loading…" : "Not reported in this window."}</p>}
      {s && (
        <>
          <p>
            <SensorStatus s={s} />{" "}
            <span class="muted">
              {s.version}
              {platform ? ` · ${platform}` : ""} · last heard {s.last_seen ? ago(Date.now() - s.last_seen) : "never"}
            </span>
          </p>
          {!!s.problems?.length && (
            <Callout tone="warn" title="What's wrong now">
              <ul class="tight">
                {s.problems.map((p) => (
                  <li key={p}>{p}</li>
                ))}
              </ul>
            </Callout>
          )}
          {s.upgrade_to && <Upgrade what={s.edge ? "edge" : "sensor"} binary={s.edge ? "netgraph-edge" : "netgraph-sensor"} version={s.version} to={s.upgrade_to} platform={platform} />}
          <h3>Settings</h3>
          {s.edge ? (
            <p class="muted">
              An edge runs the listeners this server signs for it: <a href={`#/fleet/edges/${encodeURIComponent(s.name)}`}>see its page</a>.
            </p>
          ) : !s.settable ? (
            <p class="muted">This source runs inside the server, so it has nothing to set.</p>
          ) : (
            <>
              <p class="muted">
                {s.takes_config
                  ? `${s.config_applied ? "It's doing what's asked." : "It hasn't picked this up yet: sensors ask every minute."} Empty leaves the setting as the sensor started, or as set for all sensors.`
                  : "This sensor doesn't take settings from the server: it's too old, or started with -remote-config=false. Saved settings apply if that changes."}
              </p>
              {write && <SettingsForm path={`sensors/${encodeURIComponent(s.name)}/config`} values={s.config} inEffect={s.in_effect} done={r.reload} />}
            </>
          )}
          {!builtIn(s) && write && (
            <>
              <h3>Forget</h3>
              <p class="muted">Takes it off this list and drops its own settings. What it recorded stays. Stop it first: a sensor that reports again comes back.</p>
              <Button size="sm" variant="danger" data-fleet-forget={s.name} onClick={() => void forget("sensors", s.name, "sensor").then(r.reload)}>
                Forget {s.name}
              </Button>
            </>
          )}
        </>
      )}
    </Drawer>
  );
}

export function AgentPanel({ name }: { name: string }) {
  const r = useApi<Agent[]>("agents", { window: true });
  const a = r.data?.find((x) => x.name === name);
  const platform = [a?.os, a?.arch].filter(Boolean).join("/");
  return (
    <Drawer title={name} onClose={() => setQuery({ open: null })}>
      {!a && <p class="muted">{r.loading ? "Loading…" : "Not reported in this window."}</p>}
      {a && (
        <>
          <p class="muted">
            {a.host}
            {platform ? ` · ${platform}` : ""} · {a.version || "unknown version"} · last heard {a.last_seen ? ago(Date.now() - a.last_seen) : "never"}
          </p>
          <dl class="kv">
            <div>
              <dt>Enforces</dt>
              <dd>{(a.capabilities ?? []).includes("enforce") ? "yes, in its own nftables table" : "no"}</dd>
            </div>
            <div>
              <dt>Programs</dt>
              <dd>{Number(a.processes) || 0}</dd>
            </div>
            <div>
              <dt>Connections</dt>
              <dd>{Number(a.connections) || 0}</dd>
            </div>
          </dl>
          {a.upgrade_to && <Upgrade what="agent" binary="netgraph-agent" version={a.version} to={a.upgrade_to} platform={platform} />}
          <Button size="sm" data-agent-programs={a.name} onClick={() => go(["devices", "programs"])}>
            Its programs
          </Button>
          {can("operator") && (
            <>
              <h3>Forget</h3>
              <p class="muted">Takes it off this list. What it reported stays until retention. Stop it first: an agent that reports again comes back.</p>
              <Button size="sm" variant="danger" data-agent-forget={a.name} onClick={() => void forget("agents", a.name, "host agent").then(r.reload)}>
                Forget {a.name}
              </Button>
            </>
          )}
        </>
      )}
    </Drawer>
  );
}
