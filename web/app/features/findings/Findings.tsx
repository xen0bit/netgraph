// What the checks found, and what's been decided about it: the inbox, this
// window's anomalies (and their mutes), saved incidents, and insights.
import { signal } from "@preact/signals";
import { useEffect, useLayoutEffect, useRef, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { ago, bytes, distinct, fmtSpan, stamp, units } from "../../core/format";
import { go, route, setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { refresh, setFilter, setWindow, tick } from "../../core/workspace";
import { Badge, type Tone } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout, Card, EmptyState } from "../../ui/Card";
import { type Column, DataTable } from "../../ui/DataTable";
import { Drawer } from "../../ui/Drawer";
import { toast } from "../../ui/Toast";
import { openAnomaly } from "../entity/Entity";
import type { Anomaly } from "../map/state";
import { useTable } from "../useTable";

export const sevTone = (s: string): Tone => (s === "high" ? "err" : s === "medium" ? "warn" : s === "low" ? "info" : "neutral");
const kindName = (k: string) => k.replaceAll("_", " ");
const statusNames: Record<string, string> = { new: "New", seen: "Seen", acknowledged: "Acknowledged", resolved: "Resolved", dismissed: "Fine" };

interface Finding {
  id: number;
  kind: string;
  severity: string;
  status: string;
  summary: string;
  why?: string;
  usual?: string;
  advice?: string;
  note?: string;
  device?: string;
  entity?: string;
  first_seen: number;
  last_seen: number;
  occurrences: number;
  recurrences?: number;
  auto_resolved?: boolean;
  evidence?: Record<string, string>;
}
interface Findings {
  findings: Finding[];
  counts?: Record<string, number>;
  groups?: Array<{ ids: number[]; severity: string; device?: string; device_name?: string; from: number; to: number }>;
  scanned_at?: number;
  learning?: boolean;
}

// newFindings is the count of unread findings, for the nav.
export const newFindings = signal(0);
let lastCount = 0;
export function pollFindingCount(force = false): void {
  if (!force && Date.now() - lastCount < 30_000) return;
  lastCount = Date.now();
  api
    .get<Findings>("findings", { query: { limit: 1 } })
    .then((l) => (newFindings.value = l.counts?.new ?? 0))
    .catch(() => undefined);
}

function Row({ f }: { f: Finding }) {
  return (
    <li class={`finding${f.status === "new" ? " unread" : ""}`}>
      <button type="button" class="row-link" data-finding={f.id} onClick={() => setQuery({ open: `finding:${f.id}` })}>
        <Badge tone={sevTone(f.severity)}>{f.severity}</Badge>
        <span class="finding-what">
          {f.summary}
          {!!f.recurrences && (
            <span title={`Came back ${f.recurrences} times after being resolved`}>
              {" "}
              <Badge tone="info">back</Badge>
            </span>
          )}
        </span>
        <span class="muted finding-meta">
          {kindName(f.kind)} · {statusNames[f.status] ?? f.status}
          {f.auto_resolved ? " (went quiet)" : ""} · {ago(Date.now() - f.last_seen)}
          {f.occurrences > 1 ? ` · ${f.occurrences} times` : ""}
        </span>
      </button>
    </li>
  );
}

export function Inbox() {
  const status = route.value.query.get("fstatus") ?? "open";
  const st = status === "all" ? "" : status;
  const l = useApi<Findings>("findings", { query: st ? { status: st } : {} });
  useEffect(() => {
    if (l.data) newFindings.value = l.data.counts?.new ?? 0;
  }, [l.data]);
  const n = l.data?.counts ?? {};
  const open = (n.new ?? 0) + (n.seen ?? 0) + (n.acknowledged ?? 0);
  const tabs: Array<[string, string]> = [
    ["open", `Open ${open}`],
    ["resolved", `Resolved ${n.resolved ?? 0}`],
    ["dismissed", `Fine ${n.dismissed ?? 0}`],
    ["all", "All"],
  ];
  const d = l.data;
  let items: Array<{ ts: number; el: preact.JSX.Element }> = [];
  if (d) {
    const byID = new Map(d.findings.map((f) => [f.id, f]));
    const grouped = new Set<number>();
    const stories = (d.groups ?? []).map((g) => {
      const list = g.ids.map((id) => byID.get(id)).filter((x): x is Finding => !!x);
      for (const f of list) grouped.add(f.id);
      return {
        ts: g.to,
        el: (
          <li class="finding-group" key={`g${g.from}${g.device}`}>
            <details open>
              <summary>
                <Badge tone={sevTone(g.severity)}>{g.severity}</Badge> <b>{g.device_name || g.device}</b>{" "}
                <span class="muted">
                  {list.length} findings close together, {stamp(g.from)}
                </span>
              </summary>
              <ul class="findings">
                {list.map((f) => (
                  <Row key={f.id} f={f} />
                ))}
              </ul>
            </details>
          </li>
        ),
      };
    });
    const rest = d.findings.filter((f) => !grouped.has(f.id)).map((f) => ({ ts: f.last_seen, el: <Row key={f.id} f={f} /> }));
    items = [...stories, ...rest].sort((a, b) => b.ts - a.ts);
  }
  return (
    <div id="findings-body">
      <div class="table-tools finding-tools">
        <div class="segmented" role="group" aria-label="Which findings">
          {tabs.map(([v, t]) => (
            <button key={v} type="button" data-findings-status={v === "all" ? "" : v} aria-pressed={status === v} onClick={() => setQuery({ fstatus: v === "open" ? null : v })}>
              {t}
            </button>
          ))}
        </div>
        <span class="spacer" />
        {!!n.new && can("operator") && (
          <Button
            size="sm"
            data-findings-seen
            onClick={() =>
              api
                .post("findings/seen", {})
                .then(() => (l.reload(), pollFindingCount(true)))
                .catch((e: unknown) => toast(String(e), "err"))
            }
          >
            Mark {n.new} as seen
          </Button>
        )}
        <span class="muted">{d ? (d.scanned_at ? `checked ${ago(Date.now() - d.scanned_at)}` : "first check running") : ""}</span>
      </div>
      {d?.learning && <p class="muted">Still learning this network: checks that compare with history start after a day.</p>}
      {l.error && <Callout tone="err">{l.error}</Callout>}
      {d && !d.findings.length && <EmptyState title={status === "open" ? (d.scanned_at ? "Nothing needs a look." : "Nothing yet.") : "None."}>{status === "open" && !d.scanned_at ? "The first check runs when the server starts, then every five minutes." : undefined}</EmptyState>}
      {!!items.length && <ul class="findings">{items.map((x) => x.el)}</ul>}
    </div>
  );
}

export function FindingPanel({ id }: { id: number }) {
  const r = useApi<Finding>(`findings/${id}`);
  const f = r.data;
  const [note, setNote] = useState("");
  // Opening a new finding marks it seen; an action waits for that, or the
  // mark could land after it and undo it.
  const seen = useRef<Promise<unknown>>(Promise.resolve());
  // A layout effect, so the mark is under way before any click can be.
  useLayoutEffect(() => {
    setNote(f?.note ?? "");
    if (f?.status === "new" && can("operator")) seen.current = api.patch(`findings/${id}`, { status: "seen" }).then(() => pollFindingCount(true)).catch(() => undefined);
  }, [f?.id]);
  const act = (p: () => Promise<unknown>) =>
    seen.current
      .then(p)
      .then(() => {
        r.reload();
        refresh();
        pollFindingCount(true);
      })
      .catch((e: unknown) => toast(e instanceof Error ? e.message : String(e), "err"));
  const closed = f?.status === "resolved" || f?.status === "dismissed";
  const write = can("operator");
  return (
    <Drawer title={f?.summary ?? `Finding ${id}`} onClose={() => setQuery({ open: null })}>
      {r.error && <Callout tone="err">{r.error}</Callout>}
      {f && (
        <>
          <div class="row">
            <Badge tone={sevTone(f.severity)}>{f.severity}</Badge> <Badge>{kindName(f.kind)}</Badge> <Badge>{statusNames[f.status] ?? f.status}</Badge>
          </div>
          <h3>Why this fired</h3>
          <p>{f.why}</p>
          {f.usual && (
            <>
              <h3>Is this normal here?</h3>
              <p>{f.usual}</p>
            </>
          )}
          <h3>What you could do</h3>
          <p>{f.advice}</p>
          <div class="row finding-actions">
            {write &&
              (closed ? (
                <Button size="sm" data-fstatus="new" onClick={() => act(() => api.patch(`findings/${id}`, { status: "new" }))}>
                  Reopen
                </Button>
              ) : (
                <>
                  <Button size="sm" data-fstatus="acknowledged" disabled={f.status === "acknowledged"} onClick={() => act(() => api.patch(`findings/${id}`, { status: "acknowledged" }))}>
                    Acknowledge
                  </Button>
                  <Button size="sm" data-fstatus="resolved" onClick={() => act(() => api.patch(`findings/${id}`, { status: "resolved" }))}>
                    Resolve
                  </Button>
                </>
              ))}
            {write && f.status !== "dismissed" && (
              <Button size="sm" data-ffine title="Stops this being reported, for this device and this thing. Anomalies lists these, to undo." onClick={() => act(() => api.post(`findings/${id}/fine`, { note: "" }))}>
                This is fine
              </Button>
            )}
            {f.device && (
              <Button size="sm" data-fdevice={f.device} onClick={() => go(["devices", "passport"], { device: f.device! })}>
                The device
              </Button>
            )}
            <Button
              size="sm"
              data-fmoment
              onClick={() => {
                const narrow = [f.entity, f.device].find((x) => /^(ip|asn|device):/.test(x ?? ""));
                go(["map"], { from: String(f.last_seen + 5 * units.m - units.h), to: String(f.last_seen + 5 * units.m), ...(narrow ? { q: narrow } : {}) });
              }}
            >
              See that moment
            </Button>
          </div>
          {write && (
            <>
              <h3>Note</h3>
              <form class="finding-note row" onSubmit={(e) => (e.preventDefault(), act(() => api.patch(`findings/${id}`, { status: "", note })))}>
                <input name="note" class="input grow" maxLength={500} value={note} aria-label="Note" onInput={(e) => setNote(e.currentTarget.value)} />
                <Button size="sm" type="submit">
                  Save
                </Button>
              </form>
            </>
          )}
          <dl class="kv">
            <div>
              <dt>first seen</dt>
              <dd>{stamp(f.first_seen)}</dd>
            </div>
            <div>
              <dt>last seen</dt>
              <dd>{stamp(f.last_seen)}</dd>
            </div>
            <div>
              <dt>times</dt>
              <dd>{f.occurrences}</dd>
            </div>
            {!!f.recurrences && (
              <div>
                <dt>came back</dt>
                <dd>{f.recurrences}</dd>
              </div>
            )}
            {Object.entries(f.evidence ?? {})
              .sort(([a], [b]) => a.localeCompare(b))
              .map(([k, v]) => (
                <div key={k}>
                  <dt>{k.replaceAll("_", " ")}</dt>
                  <dd>{String(v)}</dd>
                </div>
              ))}
          </dl>
        </>
      )}
    </Drawer>
  );
}

// --- this window's anomalies ---------------------------------------------------

const anomalyCols: Column<Anomaly>[] = [
  { label: "Severity", cell: (a) => <Badge tone={sevTone(a.severity)}>{a.severity}</Badge>, sort: (a) => ({ high: 3, medium: 2, low: 1 })[a.severity] ?? 0 },
  { label: "When", cell: (a) => stamp(a.ts), sort: (a) => a.ts },
  { label: "Kind", cell: (a) => kindName(a.kind), sort: (a) => a.kind },
  { label: "Device", cell: (a) => a.device_name ?? "", sort: (a) => a.device_name },
  { label: "What", title: "Click a row to see it on the map", cell: (a) => a.summary, sort: (a) => a.summary },
];

interface Mute {
  kind?: string;
  device?: string;
  entity?: string;
  until: number;
}

function Mutes() {
  const m = useApi<{ mutes?: Mute[] }>("anomalies/mutes");
  const list = m.data?.mutes ?? [];
  if (!list.length) return null;
  return (
    <Card title="Muted findings" class="mutes">
      <ul id="mutes" class="tight">
        {list.map((x, i) => (
          <li key={i}>
            {x.kind || "any kind"} {x.device} {x.entity} until {stamp(x.until)}{" "}
            {can("operator") && (
              <Button
                size="sm"
                onClick={() =>
                  api
                    .del("anomalies/mute", { query: { kind: x.kind ?? "", device: x.device ?? "", entity: x.entity ?? "" } })
                    .then(() => m.reload())
                    .catch((e: unknown) => toast(String(e), "err"))
                }
              >
                Unmute
              </Button>
            )}
          </li>
        ))}
      </ul>
    </Card>
  );
}

export function Anomalies() {
  const sev = route.value.query.get("asev") ?? "";
  const r = useApi<{ anomalies?: Anomaly[]; learning?: boolean; baseline_ms?: number }>("anomalies", { window: true });
  const days = r.data?.baseline_ms ? Math.round(r.data.baseline_ms / units.d) : 7;
  const rows = (r.data?.anomalies ?? []).filter((a) => !sev || a.severity === sev);
  return (
    <>
      <p id="anomaly-note" class="muted">
        {r.data && (r.data.learning ? `Learning the network: history checks start after a day. Destination and traffic baselines look back ${days} days; only checks that need no history run now.` : `History checks active. Baselines look back ${days} days.`)}
      </p>
      <label class="muted field-inline">
        Severity
        <select id="anomaly-sev" class="input" aria-label="Filter anomalies by severity" value={sev} onChange={(e) => setQuery({ asev: e.currentTarget.value || null })}>
          <option value="">all</option>
          <option value="high">high</option>
          <option value="medium">medium</option>
          <option value="low">low</option>
        </select>
      </label>
      <DataTable
        name="anomalies"
        rows={r.data ? rows : undefined}
        columns={anomalyCols}
        loading={r.loading}
        onOpen={(a) => {
          // On the map, narrowed to what it's about, with the anomaly in the details.
          const id = a.device || a.entity;
          if (!id) return;
          const narrow = [a.entity, a.device].find((x) => /^(ip|asn|device):/.test(x ?? ""));
          openAnomaly.value = a;
          const q = new URLSearchParams(route.peek().query);
          q.set("open", id);
          if (narrow) q.set("q", narrow);
          q.delete("asev");
          q.delete("sort");
          go(["map"], q);
        }}
      />
      <Mutes />
    </>
  );
}

// --- incidents -----------------------------------------------------------------

interface IncidentRow {
  id: number;
  opened: number;
  status: string;
  severity: string;
  kind: string;
  title: string;
  entities?: string[];
}

const incidentCols: Column<IncidentRow>[] = [
  { label: "Opened", cell: (i) => stamp(i.opened), sort: (i) => i.opened },
  { label: "Status", cell: (i) => <Badge>{i.status}</Badge>, sort: (i) => i.status },
  { label: "Severity", cell: (i) => <Badge tone={sevTone(i.severity)}>{i.severity}</Badge>, sort: (i) => i.severity },
  { label: "Kind", cell: (i) => i.kind, sort: (i) => i.kind },
  { label: "Title", cell: (i) => i.title, sort: (i) => i.title },
  {
    label: "Entities",
    cell: (i) =>
      (i.entities ?? []).map((x, n) => (
        <span key={x}>
          {n > 0 && ", "}
          <a href="#" data-id={x} onClick={(e) => (e.preventDefault(), e.stopPropagation(), setQuery({ open: x }))}>
            {x}
          </a>
        </span>
      )),
    sort: (i) => (i.entities ?? []).join(" "),
  },
];

export function Incidents() {
  const status = route.value.query.get("istatus") ?? "";
  const r = useApi<IncidentRow[]>("incidents", { query: status ? { status } : {} });
  return (
    <>
      <label class="muted field-inline">
        Status
        <select id="incident-status" class="input" aria-label="Filter incidents by status" value={status} onChange={(e) => setQuery({ istatus: e.currentTarget.value || null })}>
          <option value="">all</option>
          <option value="open">open</option>
          <option value="acknowledged">acknowledged</option>
          <option value="resolved">resolved</option>
        </select>
      </label>
      <DataTable name="incidents" rows={r.data} columns={incidentCols} loading={r.loading} empty="No incidents saved. Save one from an anomaly's details." onOpen={(i) => setQuery({ open: `incident:${i.id}` })} />
    </>
  );
}

// --- insights ------------------------------------------------------------------

interface Exposure {
  findings?: Array<{ severity: string; kind: string; summary: string }>;
  gaps?: string[];
}
interface Coverage {
  sensors?: Array<{ name: string; devices: number; only_device: number; last_seen: number; version?: string }>;
  devices?: Array<{ device: string; label: string; only_one: boolean; sensors: string[] }>;
}
interface Airspace {
  networks?: Array<{ bssid: string; ssid: string; security?: string; channel: number; clients?: unknown[]; rogue?: boolean }>;
}
interface Weather {
  step: number;
  points?: Array<{ ts: number; bytes_in: number; bytes_out: number; forecast?: boolean; lower?: number; upper?: number }>;
  gaps?: string[];
}

function Bar({ h, forecast, title }: { h: number; forecast?: boolean; title: string }) {
  return <span class={`wbar${forecast ? " forecast" : ""}`} title={title} ref={(el) => void (el && (el.style.height = `${h}px`))} />;
}

export function Insights() {
  const e = useApi<Exposure>("exposure", { window: true });
  const c = useApi<Coverage>("coverage", { window: true });
  const a = useApi<Airspace>("airspace", { window: true });
  const w = useApi<Weather>("weather", { window: true });
  void tick.value;
  const watching = (c.data?.sensors ?? []).filter((s) => s.version !== "source");
  const onlyOne = (c.data?.devices ?? []).filter((d) => d.only_one);
  const label = distinct(onlyOne, (d) => d.label, (d) => d.device);
  const pts = w.data?.points ?? [];
  const level = (p: (typeof pts)[number]) => (p.forecast ? (p.upper ?? 0) : p.bytes_out + p.bytes_in);
  const max = Math.max(1, ...pts.map(level));
  return (
    <div id="insights-body" class="grid-2">
      <Card title="Exposure">
        <p class="muted">Reachable or weak things, from evidence.</p>
        <ul class="tight">
          {(e.data?.findings ?? []).length ? (
            e.data!.findings!.map((f, i) => (
              <li key={i}>
                <Badge tone={sevTone(f.severity)}>{f.severity}</Badge> <b>{kindName(f.kind)}</b> {f.summary}
              </li>
            ))
          ) : (
            <li class="muted">{e.data ? "Nothing stands out." : "Reading…"}</li>
          )}
        </ul>
        {(e.data?.gaps ?? []).map((g) => (
          <p key={g} class="muted">
            {g}
          </p>
        ))}
      </Card>
      <Card title="Sensor coverage">
        <table class="mini">
          <thead>
            <tr>
              <th>Sensor</th>
              <th class="num">Devices</th>
              <th class="num">Only seen</th>
              <th>Last seen</th>
            </tr>
          </thead>
          <tbody>
            {(c.data?.sensors ?? []).map((s) => (
              <tr key={s.name}>
                <td>{s.name}</td>
                <td class="num">{s.devices}</td>
                <td class="num">{s.only_device}</td>
                <td>{stamp(s.last_seen)}</td>
              </tr>
            ))}
          </tbody>
        </table>
        {watching.length >= 2 && !!onlyOne.length && (
          <>
            <h4>Only one sensor saw</h4>
            <ul class="tight">
              {onlyOne.slice(0, 20).map((d) => (
                <li key={d.device}>
                  {label(d)} <span class="muted">only by {d.sensors.join(", ")}</span>
                </li>
              ))}
            </ul>
          </>
        )}
        <p class="muted">Coverage is where traffic was observed, not an RF survey.</p>
      </Card>
      <Card title="Wi-Fi airspace">
        {(a.data?.networks ?? []).length ? (
          <table class="mini">
            <thead>
              <tr>
                <th>BSSID</th>
                <th>SSID</th>
                <th>Security</th>
                <th class="num">Ch</th>
                <th class="num">Clients</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {a.data!.networks!.slice(0, 50).map((n) => (
                <tr key={n.bssid}>
                  <td class="mono">{n.bssid}</td>
                  <td>{n.ssid}</td>
                  <td>{n.security || "unknown"}</td>
                  <td class="num">{n.channel}</td>
                  <td class="num">{(n.clients ?? []).length}</td>
                  <td>{n.rogue && <Badge tone="err">rogue</Badge>}</td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p class="muted">No Wi-Fi heard in this window. This needs a sensor on a monitor-mode interface.</p>
        )}
      </Card>
      <Card title="Network weather">
        <div class="weather">
          {pts.map((p, i) => (
            <Bar key={i} h={Math.max(2, (level(p) / max) * 54)} forecast={p.forecast} title={`${stamp(p.ts)} ${p.forecast ? `forecast ${bytes(p.lower ?? 0)} to ${bytes(p.upper ?? 0)}` : bytes(p.bytes_out + p.bytes_in)}`} />
          ))}
        </div>
        <p class="muted">{w.data ? `${pts.length} buckets of ${fmtSpan(w.data.step)} · the last six are a moving-mean forecast with a band` : "No traffic data."}</p>
        {(w.data?.gaps ?? []).map((g) => (
          <p key={g} class="muted">
            {g}
          </p>
        ))}
      </Card>
    </div>
  );
}

export { setFilter, setWindow };
