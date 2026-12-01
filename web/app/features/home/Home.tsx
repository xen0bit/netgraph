// The landing page: is everything reporting, what's new since the last
// visit, who is here, who is busy. Values off the network are text.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { ago, bytes, clock, plural, stamp, units } from "../../core/format";
import { go, setQuery } from "../../core/route";
import { keys, storage } from "../../core/storage";
import { tick } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Card, Stat } from "../../ui/Card";
import { CodeBlock } from "../../ui/Code";
import { Icon } from "../../ui/icons";
import { typeName } from "../devices/Devices";
import { sevTone } from "../findings/Findings";
import type { DNSStatus } from "../rules/DNSRules";

interface HomeDevice {
  id: string;
  label: string;
  mac?: string;
  owner?: string;
  type?: string;
  randomized?: boolean;
  vendor?: string;
  vendor_short?: string;
  ips?: string[];
  first_seen?: number;
  bytes_in: number;
  bytes_out: number;
}
interface HomeReport {
  state: "ok" | "quiet" | "no_data" | string;
  now: number;
  as_of: number;
  since: number;
  since_clamped?: boolean;
  sensors: Array<{ name: string; quiet?: boolean; last_seen: number }>;
  summary_since?: { bytes_in: number; bytes_out: number };
  new_devices: HomeDevice[];
  active: HomeDevice[];
  top_talkers: HomeDevice[];
  traffic?: { step: number; buckets: Array<{ ts: number; bytes_in: number; bytes_out: number }> };
}
interface FindingsReport {
  findings?: Array<{ severity: string; summary: string }>;
  learning?: boolean;
  scanned_at?: number;
}

// A visit is a session: the page counts as seen while someone keeps coming
// back within half an hour, and a longer gap starts a new "since you were
// last here" from where the last session ended.
function visitSince(): number {
  const now = Date.now();
  let v: { since: number; beat: number } | null = null;
  try {
    v = JSON.parse(storage.get(keys.visit) ?? "null");
  } catch {
    /* start over */
  }
  if (!v || typeof v.beat !== "number") v = { since: 0, beat: now };
  else if (now - v.beat > 30 * units.m) v = { since: v.beat, beat: now };
  else v.beat = now;
  storage.set(keys.visit, JSON.stringify(v));
  return v.since;
}

const recent = (h: HomeReport, span: string) => (h.state === "ok" ? `in the last ${span}` : `in the ${span} before the newest data`);
const cap = (t: string) => t[0]!.toUpperCase() + t.slice(1);
const deviceSub = (d: HomeDevice) => [d.owner, d.type ? typeName(d.type) : d.randomized ? "private MAC" : d.vendor_short || d.vendor || d.ips?.[0] || d.mac].filter(Boolean).join(" · ");
const open = (id: string) => setQuery({ open: id });

function Status({ h }: { h: HomeReport }) {
  const asOf = h.as_of ? ago(h.now - h.as_of) : "";
  const live = h.sensors.filter((s) => !s.quiet).length;
  const [cls, icon, head, sub] =
    h.state === "ok"
      ? (["ok", "ok", `${plural(live, "sensor")} reporting`, h.sensors.length > live ? `${h.sensors.length - live} quiet · newest data ${asOf}` : `newest data ${asOf}`] as const)
      : h.state === "quiet"
        ? (["warn", "warning", "No sensor is reporting", `Everything below is as of ${stamp(h.as_of)}, ${asOf}.`] as const)
        : (["info", "info", "Showing recorded data", `No sensor is connected. The data ends ${stamp(h.as_of)}, ${asOf}.`] as const);
  return (
    <div class={`home-status ${cls}`} role="status">
      <Icon name={icon} size={20} />
      <b>{head}</b>
      <span>{sub}</span>
    </div>
  );
}

function Traffic({ t }: { t: HomeReport["traffic"] }) {
  const buckets = t?.buckets ?? [];
  if (!t || !buckets.length) return <p class="muted">Nothing moved in the last day.</p>;
  const total = (b: (typeof buckets)[number]) => b.bytes_in + b.bytes_out;
  const peak = Math.max(1, ...buckets.map(total));
  const sum = buckets.reduce((a, b) => a + total(b), 0);
  const end = buckets[buckets.length - 1]!.ts + t.step;
  const start = Math.ceil((end - units.d) / t.step) * t.step;
  const byTS = new Map(buckets.map((b) => [b.ts, b]));
  const bars: preact.JSX.Element[] = [];
  for (let ts = start; ts < end; ts += t.step) {
    const b = byTS.get(ts);
    const v = b ? total(b) : 0;
    const tip = `${stamp(ts)} · ${bytes(v)}`;
    bars.push(
      <button key={ts} type="button" class="tbar" data-jump={ts} title={tip} aria-label={tip} onClick={() => go(["map"], { from: String(ts + t.step - Math.max(t.step, units.h)), to: String(ts + t.step) })}>
        <span ref={(el) => void (el && (el.style.height = `${v ? Math.max(3, (v / peak) * 100).toFixed(1) : 0}%`))} />
      </button>,
    );
  }
  return (
    <>
      <div class="tchart" role="group" aria-label={`Traffic over the last day: ${bytes(sum)} in all, at most ${bytes(peak)} per ${Math.round(t.step / units.m)} minutes`}>
        {bars}
      </div>
      <div class="taxis">
        <span>{stamp(start)}</span>
        <span>
          peak {bytes(peak)} per {Math.round(t.step / units.m)} min
        </span>
        <span>{clock(end)}</span>
      </div>
    </>
  );
}

function Findings({ rep }: { rep: FindingsReport | null }) {
  if (!rep)
    return (
      <p class="muted">
        <span class="spinner inline" aria-hidden="true" /> Checking for findings…
      </p>
    );
  const list = rep.findings ?? [];
  if (!list.length) return <p class="muted">{rep.learning ? "Still learning this network: checks that compare with history start after a day." : rep.scanned_at ? "Nothing needs a look." : "The first check is still running."}</p>;
  const order: Record<string, number> = { high: 0, medium: 1, low: 2 };
  // The same sentence from several findings is one line, counted.
  const lines = new Map<string, { a: (typeof list)[number]; n: number }>();
  for (const a of [...list].sort((x, y) => (order[x.severity] ?? 3) - (order[y.severity] ?? 3))) {
    const k = `${a.severity}\u0000${a.summary}`;
    const l = lines.get(k);
    if (l) l.n++;
    else lines.set(k, { a, n: 1 });
  }
  const top = [...lines.values()].slice(0, 5);
  const rest = top.reduce((n, l) => n - l.n, list.length);
  return (
    <>
      <ul class="finds">
        {top.map(({ a, n }) => (
          <li key={a.summary + a.severity}>
            <Badge tone={sevTone(a.severity)}>{a.severity}</Badge> {a.summary}
            {n > 1 && <span class="muted"> ×{n}</span>}
          </li>
        ))}
      </ul>
      {rest > 0 && <p class="muted">and {rest} more.</p>}
      <Button size="sm" data-home-findings onClick={() => go(["findings"])}>
        Review {plural(list.length, "finding")} →
      </Button>
    </>
  );
}

export function FirstRun({ h }: { h: HomeReport }) {
  const origin = location.origin;
  return (
    <div class="first-run">
      <h2>Welcome to netgraph</h2>
      <p>It shows what's on your network and what it talks to, as a map you can scrub through time. It only needs a sensor to tell it what it sees.</p>
      <Card title="Connect a sensor">
        <p>
          <b>The easiest way:</b> add a machine under Fleet, give it the sensor role, and open its link on your router.
        </p>
        <Button variant="primary" onClick={() => go(["fleet"], { add: "1" })}>
          Add a machine
        </Button>
        <p>
          <b>Or by hand, on your router or any Linux box that forwards your LAN.</b> It needs <code>CAP_NET_RAW</code>, and <code>-iface</code> is the interface your LAN is on.
        </p>
        <CodeBlock text={`NETGRAPH_TOKEN=<your ingest token> netgraph-sensor run -iface br-lan -server ${origin}`} wrap />
        <p>
          <b>Or watch a Docker host</b> with the sidecar.
        </p>
        <CodeBlock text={"export NETGRAPH_TOKEN=<your ingest token>\ndocker compose -f deploy/compose/sidecar.yml up -d"} />
      </Card>
      <p class="waiting" role="status">
        <span class="spinner inline" aria-hidden="true" /> {h.sensors.length ? `${h.sensors[0]!.name} has connected; waiting for its first packets…` : "Waiting for the first packets…"} This page updates by itself.
      </p>
      <p class="muted">
        Just looking around? <code>make demo</code> in a checkout serves a generated home network, no capture needed.
      </p>
    </div>
  );
}

export function Home() {
  const [h, setH] = useState<HomeReport | null>(null);
  const [rep, setRep] = useState<FindingsReport | null>(null);
  const [firstVisit, setFirst] = useState(false);
  const [links, setLinks] = useState(0);
  const [dns, setDNS] = useState<DNSStatus | null>(null);
  const [again, setAgain] = useState(0);
  const [error, setError] = useState("");
  const t = tick.value;
  useEffect(() => {
    let live = true;
    const since = visitSince();
    setFirst(!since);
    api
      .get<HomeReport>("home", { query: since ? { since } : {} })
      .then(async (report) => {
        if (!live) return;
        setH(report);
        setError("");
        if (report.state === "no_data") return;
        api
          .get<DNSStatus>("dns/server")
          .then((st) => (st?.enabled ? api.get<DNSStatus>("dns/stats", { query: { from: "-24h" } }) : null))
          .then((d) => live && setDNS(d))
          .catch(() => undefined);
        api
          .get<unknown[]>("devices/links")
          .then((l) => live && setLinks(l.length))
          .catch(() => undefined);
        const f = await api.get<FindingsReport>("findings", { query: { status: "open", since: report.since, limit: 200 } }).catch(() => null);
        if (live && f) setRep(f);
      })
      .catch((e: unknown) => live && setError(e instanceof Error ? e.message : String(e)));
    // Every 30 s, or 3 s while waiting for the first data.
    const timer = setTimeout(() => setAgain((n) => n + 1), h?.state === "no_data" ? 3000 : 30_000);
    return () => ((live = false), clearTimeout(timer));
  }, [again, t]);
  if (error && !h) return <p class="said-err">{error}</p>;
  if (!h) return <p class="muted">Loading…</p>;
  if (h.state === "no_data") return <FirstRun h={h} />;
  const s = h.summary_since;
  const quiet = h.sensors.filter((x) => x.quiet);
  const title = firstVisit ? cap(recent(h, "day")) : h.since_clamped ? cap(recent(h, "7 days")) : `Since you were last here, ${ago(h.as_of - h.since)}`;
  return (
    <div class="home" id="home-body">
      <Status h={h} />
      <div class="home-grid">
        <Card
          class="since"
          title={title}
          actions={
            !firstVisit && (
              <Button
                size="sm"
                data-home-seen
                onClick={() => {
                  const now = Date.now();
                  storage.set(keys.visit, JSON.stringify({ since: now, beat: now }));
                  setRep(null);
                  setAgain((n) => n + 1);
                }}
              >
                Mark as seen
              </Button>
            )
          }
        >
          <div class="stats">
            <Stat label={`new ${h.new_devices.length === 1 ? "device" : "devices"}`} value={h.new_devices.length} />
            <Stat label="open findings" value={rep ? (rep.findings ?? []).length : "…"} />
            <Stat label="sent" value={bytes(s?.bytes_out)} />
            <Stat label="received" value={bytes(s?.bytes_in)} />
          </div>
          {!!h.new_devices.length && (
            <>
              <h4>New devices</h4>
              <ul class="new-devices">
                {h.new_devices.slice(0, 6).map((d) => (
                  <li key={d.id}>
                    <button type="button" class="row-link" data-open={d.id} onClick={() => open(d.id)}>
                      <b>{d.label}</b>{" "}
                      <span class="muted">
                        {deviceSub(d)} · first seen {stamp(d.first_seen ?? 0)}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
            </>
          )}
          <h4>Findings</h4>
          <Findings rep={rep} />
        </Card>
        {links > 0 && (
          <Card title={links === 1 ? "A device to confirm" : `${links} devices to confirm`} actions={<Button size="sm" onClick={() => go(["devices", "confirm"])}>Review →</Button>}>
            <p class="muted">{links === 1 ? "A private address looks like" : "Private addresses look like"} a device you already know.</p>
          </Card>
        )}
        <Card title={h.state === "ok" ? "Here now" : "Active when the data ends"} actions={<span class="muted">{h.active.length}</span>}>
          {h.active.length ? (
            <>
              {(() => {
                const owners = [...new Set(h.active.map((d) => d.owner).filter(Boolean))].sort();
                return owners.length ? (
                  <p class="owners">
                    {owners.map((o, i) => (
                      <span key={o}>
                        {i > 0 && " · "}
                        <b>{o}</b>
                      </span>
                    ))}{" "}
                    <span class="muted">home</span>
                  </p>
                ) : null;
              })()}
              <div class="chips">
                {h.active.slice(0, 24).map((d) => (
                  <button key={d.id} type="button" class="device-chip" data-open={d.id} onClick={() => open(d.id)}>
                    <b>{d.label}</b>
                    <span>{deviceSub(d)}</span>
                  </button>
                ))}
                {h.active.length > 24 && (
                  <button type="button" class="device-chip more" onClick={() => go(["devices"])}>
                    <b>{h.active.length - 24} more</b>
                    <span>all devices</span>
                  </button>
                )}
              </div>
            </>
          ) : (
            <p class="muted">No device was active in the 10 minutes before the newest data.</p>
          )}
        </Card>
        {dns && (
          <Card title="Lookups blocked" actions={<Button size="sm" onClick={() => go(["activity", "dns"])}>See the lookups →</Button>}>
            <p class="big">
              <b>{dns.blocked}</b> of {dns.queries} lookups in the last day
            </p>
            {(dns.top_blocked ?? []).length ? (
              <ul class="tight">
                {dns.top_blocked!.slice(0, 5).map((n) => (
                  <li key={n.name}>
                    <a href="#" data-open={`domain:${n.name}`} onClick={(e) => (e.preventDefault(), open(`domain:${n.name}`))}>
                      {n.name}
                    </a>{" "}
                    <span class="muted">×{n.count}</span>
                  </li>
                ))}
              </ul>
            ) : (
              <p class="muted">Nothing was blocked.</p>
            )}
          </Card>
        )}
        <Card title={`Busiest ${recent(h, "hour")}`}>
          {h.top_talkers.length ? (
            <ul class="talkers">
              {(() => {
                const total = (d: HomeDevice) => d.bytes_in + d.bytes_out;
                const peak = Math.max(1, ...h.top_talkers.map(total));
                return h.top_talkers.map((d) => (
                  <li key={d.id}>
                    <button type="button" class="row-link" data-open={d.id} onClick={() => open(d.id)}>
                      <span class="talker-name">{d.label}</span>
                      <span class="talker-value" title={`sent ${bytes(d.bytes_out)}, received ${bytes(d.bytes_in)}`}>
                        {bytes(total(d))}
                      </span>
                      <span class="talker-bar">
                        <span ref={(el) => void (el && (el.style.width = `${((total(d) / peak) * 100).toFixed(1)}%`))} />
                      </span>
                    </button>
                  </li>
                ));
              })()}
            </ul>
          ) : (
            <p class="muted">No device here moved traffic {recent(h, "hour")}.</p>
          )}
        </Card>
        <Card class="wide" title={`Traffic, ${h.state === "ok" ? "last 24 hours" : "the 24 hours before the newest data"}`} actions={<Button size="sm" onClick={() => go(["map"])}>Open the map →</Button>}>
          <Traffic t={h.traffic} />
        </Card>
        {!!quiet.length && (
          <Card title="Quiet sensors" actions={<Button size="sm" onClick={() => go(["fleet", "sensors"])}>Fleet →</Button>}>
            <ul class="finds">
              {quiet.map((x) => (
                <li key={x.name}>
                  <b>{x.name}</b> <span class="muted">last heard {ago(h.now - x.last_seen)}</span>
                </li>
              ))}
            </ul>
          </Card>
        )}
      </div>
    </div>
  );
}
