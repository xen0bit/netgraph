// Devices' other views: when each moved traffic (Presence), private addresses
// that may be known devices (To confirm), and one device's passport.
import { useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { ago, bytes, clock, distinct, pad2, stamp, units } from "../../core/format";
import { go, route, setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { refresh } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { type Bar, Bars } from "../../ui/Bars";
import { Button } from "../../ui/Button";
import { Callout, Card, EmptyState, Stat } from "../../ui/Card";
import { toast } from "../../ui/Toast";
import { follow } from "../recorder/state";
import { typeName } from "./Devices";

// --- presence ---------------------------------------------------------------

interface Presence {
  from: number;
  to: number;
  gap: number;
  precision: string;
  devices: Array<{ id: string; label: string; owner?: string; type?: string; intervals: Array<[number, number]> }>;
}

export function PresenceView() {
  const r = useApi<Presence>("presence", { window: true });
  const p = r.data;
  if (r.error) return <Callout tone="err">{r.error}</Callout>;
  if (!p) return <p class="muted">Loading…</p>;
  if (!p.devices.length) return <EmptyState title="No device moved traffic in this window." />;
  const span = p.to - p.from;
  const pct = (ms: number) => ((ms - p.from) / span) * 100;
  const short = (ms: number) => (span > units.d ? stamp(ms).slice(5, 16) : clock(ms));
  const groups = new Map<string, Presence["devices"]>();
  for (const d of p.devices) {
    const k = d.owner ?? "";
    if (!groups.has(k)) groups.set(k, []);
    groups.get(k)!.push(d);
  }
  const name = distinct(p.devices, (d) => d.label, (d) => d.id);
  const named = [...groups.entries()].sort(([a], [b]) => Number(!a) - Number(!b) || a.localeCompare(b));
  return (
    <div class="presence" id="presence-body">
      <div class="presence-row axis">
        <span />
        <div class="taxis">
          <span>{short(p.from)}</span>
          <span>{short(p.to)}</span>
        </div>
      </div>
      {named.map(([owner, list]) => (
        <div key={owner || "_"}>
          {(owner || groups.size > 1) && <h3 class="presence-owner">{owner || "No owner"}</h3>}
          {list.map((d) => (
            <div class="presence-row" key={d.id}>
              <button type="button" class="row-link" data-open={d.id} onClick={() => setQuery({ open: d.id })}>
                <b>{name(d)}</b>
                {d.type && <span class="muted"> {typeName(d.type)}</span>}
              </button>
              <div class="presence-track" role="img" aria-label={`${name(d)}: ${d.intervals.map(([a, b]) => `${short(a)} to ${short(b)}`).join(", ")}`}>
                {d.intervals.map(([a, b]) => (
                  <span
                    key={a}
                    title={`${short(a)} to ${short(b)}`}
                    ref={(el) => {
                      if (!el) return;
                      el.style.left = `${pct(a).toFixed(2)}%`;
                      el.style.width = `${(pct(b) - pct(a)).toFixed(2)}%`;
                    }}
                  />
                ))}
              </div>
            </div>
          ))}
        </div>
      ))}
      <p class="muted">
        “Seen” means it moved traffic, from {p.precision === "minute" ? "per-minute" : "hourly"} totals: a quiet gap under {Math.round(p.gap / units.m)} minutes doesn't count, and a phone asleep on the network doesn't show. Multicast and broadcast chatter is left out.
      </p>
    </div>
  );
}

// --- to confirm -------------------------------------------------------------

interface Link {
  device: { mac: string; label: string; first_seen: number };
  same: { mac: string; label: string; last_seen: number };
  confidence: string;
  reasons: Array<{ signal: string; value: string }>;
}
const reasonNames: Record<string, string> = { hostname: "same name", service: "announces the same service", fingerprint: "same fingerprint", user_agent: "same browser" };

export function Confirm() {
  const r = useApi<Link[]>("devices/links");
  const answer = async (l: Link, decision: "same" | "different") => {
    try {
      await api.post(`devices/${encodeURIComponent(l.device.mac)}/link`, { same: l.same.mac, decision });
      toast(decision === "same" ? `Linked ${l.device.label} to ${l.same.label}` : "Noted: they're different", "ok");
      r.reload();
      refresh();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  };
  if (!r.data) return <p class="muted">{r.error ?? "Loading…"}</p>;
  if (!r.data.length)
    return (
      <EmptyState title="Nothing to ask">
        Phones and laptops change to a private address on some networks. When one looks like a device already known, by name or announced service and never online alongside it, it's asked about here.
      </EmptyState>
    );
  return (
    <div class="links stack" id="links-body">
      {r.data.map((l) => (
        <Card
          key={l.device.mac + l.same.mac}
          title={
            <>
              Is <em>{l.device.label}</em> also <em>{l.same.label}</em>?
            </>
          }
        >
          <p class="muted">
            {l.device.mac}, first seen {stamp(l.device.first_seen)}, may be {l.same.mac}, last seen {stamp(l.same.last_seen)}. They were never online together. {l.confidence === "high" ? "Several things match." : "Only one strong thing matches."}
          </p>
          <ul class="tight">
            {l.reasons.map((x, i) => (
              <li key={i}>
                <span class="muted">{reasonNames[x.signal] ?? x.signal}</span> {x.value}
              </li>
            ))}
          </ul>
          {can("operator") && (
            <div class="row">
              <Button variant="primary" size="sm" data-link="same" onClick={() => void answer(l, "same")}>
                Yes, the same device
              </Button>
              <Button size="sm" data-link="different" onClick={() => void answer(l, "different")}>
                No
              </Button>
            </div>
          )}
          <p class="muted">Yes links them and copies the name, owner and groups across. History stays under each address, and a passport's “Undo the link” takes it back.</p>
        </Card>
      ))}
    </div>
  );
}

// --- passport ---------------------------------------------------------------

interface Totals {
  bytes_in: number;
  bytes_out: number;
  flows: number;
  destinations: number;
}
interface PassportData {
  device: {
    id: string;
    label: string;
    auto_label?: string;
    user_label?: string;
    owner?: string;
    groups?: string[];
    randomized?: boolean;
    vendor?: string;
    mac: string;
    ips?: string[];
    hostnames?: string[];
    services?: string[];
    serves?: number[];
    role?: string;
    type?: string;
    user_type?: string;
    first_seen: number;
    last_seen: number;
    same_as?: string;
  };
  this_week: Totals;
  last_week: Totals;
  has_last_week: boolean;
  new_destinations: number;
  hours: number[];
  days: Array<{ ts: number; bytes_in: number; bytes_out: number; flows: number }>;
  as_of: number;
  destinations: Array<{ key: string; new?: boolean; direction: string; flows: number; bytes_in: number; bytes_out: number }>;
  also_seen_as?: Array<{ id: string; label: string; mac: string; last_seen: number }>;
  story?: { segments?: Array<{ kind: string; label: string; from: number }> };
}

function compare(now: number, then: number, has: boolean): string {
  if (!has) return "new this week";
  if (!then) return now ? "nothing the week before" : "same as the week before";
  const r = now / then;
  if (r >= 1.5) return `${r.toFixed(1)}× the week before`;
  if (r <= 0.67) return r < 0.1 ? "far below the week before" : `${Math.round(r * 100)}% of the week before`;
  return "about the same as the week before";
}

export function Passport() {
  const id = route.value.query.get("device") ?? "";
  const r = useApi<PassportData>(id ? "passport" : null, { query: { id, tz: -new Date().getTimezoneOffset() } });
  const [copied, setCopied] = useState("");
  if (!id)
    return (
      <EmptyState title="Passport" action={<Button onClick={() => go(["devices"])}>Devices →</Button>}>
        A device's profile: who it is, when it's busy, and how this week compares. Pick one from Devices, the map or Find, then choose “Open its passport”.
      </EmptyState>
    );
  if (r.error) return <Callout tone="err">{r.error}</Callout>;
  const p = r.data;
  if (!p) return <p class="muted">Loading…</p>;
  const d = p.device;
  const w = p.this_week;
  const l = p.last_week;
  const total = (x: { bytes_in: number; bytes_out: number }) => x.bytes_in + x.bytes_out;
  const mac = id.slice("device:".length);
  const identity: Array<[string, string | undefined]> = [
    ["Type", d.type ? `${typeName(d.type)}${d.user_type ? " (you said)" : ""}` : "unknown"],
    ["Owner", d.owner],
    ["Groups", (d.groups ?? []).join(", ")],
    ["Vendor", d.randomized ? "private MAC (it changes; the vendor isn't known)" : d.vendor],
    ["MAC", d.mac],
    ["Addresses", (d.ips ?? []).join(", ")],
    ["Hostnames", (d.hostnames ?? []).join(", ")],
    ["Services", (d.services ?? []).join(", ")],
    ["Serves", (d.serves ?? []).join(", ")],
    ["Role", d.role],
    ["First seen", stamp(d.first_seen)],
    ["Last seen", `${stamp(d.last_seen)}, ${ago(Date.now() - d.last_seen)}`],
  ];
  const peakHour = p.hours.indexOf(Math.max(...p.hours));
  // Fourteen slots whatever the data holds.
  const label = (ms: number) => stamp(ms).slice(0, 10);
  const byDay = new Map(p.days.map((x) => [label(x.ts), x]));
  const slots: Bar[] = [];
  const day = new Date(p.as_of);
  day.setHours(12, 0, 0, 0);
  day.setDate(day.getDate() - 13);
  for (let i = 0; i < 14; i++) {
    const name = label(day.getTime());
    const x = byDay.get(name);
    slots.push(
      x
        ? { key: name, value: total(x), title: `${name} · ${bytes(total(x))} · ${x.flows} connections`, onPick: () => go(["map"], { from: String(x.ts), to: String(x.ts + units.d), q: `device:${mac}` }) }
        : { key: name, value: 0, title: `${name} · nothing` },
    );
    day.setDate(day.getDate() + 1);
  }
  return (
    <article class="passport" id="passport-body">
      <header class="passport-head">
        <div>
          <h2>{d.label}</h2>
          {d.user_label && d.auto_label && <div class="muted">also known as {d.auto_label}</div>}
        </div>
        <div class="row">
          <Button size="sm" data-pp-details onClick={() => setQuery({ open: id })}>
            Details
          </Button>
          <Button size="sm" data-pp-map onClick={() => go(["map"], { q: `device:${mac}` })}>
            On the map
          </Button>
          <Button size="sm" data-pp-follow onClick={() => (go(["map"]), follow(id))}>
            Follow in Recorder
          </Button>
          <Button
            size="sm"
            data-pp-copy
            onClick={() =>
              navigator.clipboard.writeText(location.href).then(
                () => setCopied("Copied"),
                () => setCopied("Copy from the address bar"),
              )
            }
          >
            {copied || "Copy link"}
          </Button>
        </div>
      </header>
      <div class="home-grid">
        <Card title="Identity">
          <dl class="kv">
            {identity
              .filter(([, v]) => v)
              .map(([k, v]) => (
                <div key={k}>
                  <dt>{k}</dt>
                  <dd>{v}</dd>
                </div>
              ))}
          </dl>
          {!!p.also_seen_as?.length && (
            <>
              <h4>Also seen as</h4>
              <ul class="finds">
                {p.also_seen_as.map((x) => (
                  <li key={x.id}>
                    <button type="button" class="row-link" data-pp-open={x.id} onClick={() => go(["devices", "passport"], { device: x.id })}>
                      <b>{x.label}</b>{" "}
                      <span class="muted">
                        {x.mac}, last seen {stamp(x.last_seen)}
                      </span>
                    </button>
                  </li>
                ))}
              </ul>
              {d.same_as && can("operator") && (
                <Button
                  size="sm"
                  data-pp-unlink={d.mac}
                  onClick={() =>
                    api
                      .post(`devices/${encodeURIComponent(d.mac)}/link`, { decision: "undo" })
                      .then(() => (r.reload(), refresh()))
                      .catch((e: unknown) => toast(String(e), "err"))
                  }
                >
                  Undo the link
                </Button>
              )}
            </>
          )}
        </Card>
        <Card title="This week">
          <div class="stats">
            <Stat label={compare(total(w), total(l), p.has_last_week)} value={bytes(total(w))} />
            <Stat label={`connections${p.has_last_week ? ` · ${compare(w.flows, l.flows, true)}` : ""}`} value={w.flows} />
            <Stat label={`destinations${p.has_last_week ? ` · ${p.new_destinations} new` : ""}`} value={w.destinations} />
          </div>
          <h4>When it's busy</h4>
          {p.hours.some(Boolean) ? (
            <Bars
              short
              label={`Traffic by hour of the day this week; busiest around ${pad2(peakHour)}:00`}
              bars={p.hours.map((v, h) => ({ key: h, value: v, title: `${pad2(h)}:00 · ${bytes(v)} this week` }))}
              axis={
                <>
                  <span>00:00</span>
                  <span>12:00</span>
                  <span>23:00</span>
                </>
              }
            />
          ) : (
            <p class="muted">Nothing this week.</p>
          )}
          <h4>Last two weeks</h4>
          {p.days.length ? (
            <Bars
              short
              label="Traffic per day, last two weeks"
              bars={slots}
              axis={
                <>
                  <span>two weeks ago</span>
                  <span>{label(p.as_of)}</span>
                </>
              }
            />
          ) : (
            <p class="muted">Nothing in the last two weeks.</p>
          )}
        </Card>
        <Card title="What it talked to this week">
          {p.destinations.length ? (
            <table class="data mini">
              <thead>
                <tr>
                  <th>Name or address</th>
                  <th />
                  <th class="num">Conns</th>
                  <th class="num">Sent</th>
                  <th class="num">Received</th>
                </tr>
              </thead>
              <tbody>
                {p.destinations.map((x) => (
                  <tr key={x.key + x.direction}>
                    <td>
                      {x.key} {x.new && <Badge tone="info">new</Badge>}
                    </td>
                    <td>
                      <span class={`badge dir dir-${x.direction}`}>{x.direction === "local" ? "lan" : x.direction}</span>
                    </td>
                    <td class="num">{x.flows}</td>
                    <td class="num">{bytes(x.bytes_out)}</td>
                    <td class="num">{bytes(x.bytes_in)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p class="muted">Nothing this week.</p>
          )}
        </Card>
        <Card title="Last 24 hours">
          {(p.story?.segments ?? []).length ? (
            <ul class="finds">
              {p.story!.segments!.slice(0, 12).map((s, i) => (
                <li key={i}>
                  <Badge>{s.kind}</Badge> {s.label} <span class="muted">{stamp(s.from).slice(11)}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p class="muted">Nothing recorded.</p>
          )}
        </Card>
      </div>
      <p class="muted">Counted from hourly totals, so a week's edges are rounded to the hour. As of {stamp(p.as_of)}.</p>
    </article>
  );
}
