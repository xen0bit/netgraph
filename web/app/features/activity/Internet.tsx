// How the network is doing, in words first: delay upstream and here, what was
// sent again, DNS, and outages. Measured from TCP handshakes and retransmits.
import { stamp } from "../../core/format";
import { setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { Bars } from "../../ui/Bars";
import { Callout, Card, Stat } from "../../ui/Card";
import { Icon } from "../../ui/icons";

interface P {
  p50_ms: number;
  samples: number;
}
interface Quality {
  verdict: string;
  summary: string;
  from: number;
  to: number;
  wan: P;
  lan: P;
  usual: P;
  dns: P;
  dns_timeouts?: number;
  retrans_pct: number;
  outages: Array<{ from: number; to: number; attempts: number }>;
  series: Array<{ ts: number; wan_p50_ms: number; lan_p50_ms: number; retrans_pct: number }>;
  devices: Array<{ id: string; label: string; lan: P; wan: P; retrans_pct: number }>;
  gaps?: string[];
}

const marks: Record<string, ["ok" | "info" | "warn", "ok" | "info" | "warning"]> = {
  good: ["ok", "ok"],
  unknown: ["info", "info"],
  slow_local: ["warn", "warning"],
  slow_upstream: ["warn", "warning"],
  lossy: ["warn", "warning"],
  outage: ["warn", "warning"],
};
const ms = (v: number, samples: number) => (samples ? `${v < 10 ? v.toFixed(1) : Math.round(v)} ms` : "no data");

export function Internet() {
  const r = useApi<Quality>("quality", { window: true });
  const q = r.data;
  if (r.error) return <Callout tone="err">{r.error}</Callout>;
  if (!q) return <p class="muted">Loading…</p>;
  const [cls, icon] = marks[q.verdict] ?? marks.unknown!;
  const peak = Math.max(1, ...q.series.map((p) => p.wan_p50_ms));
  return (
    <div class="home" id="quality-body">
      <div class={`home-status ${cls}`} role="status">
        <Icon name={icon} size={20} />
        <b>{q.summary}</b>
      </div>
      <div class="home-grid">
        <Card title="In numbers">
          <div class="stats">
            <Stat label={`upstream${q.usual.samples ? `, usually ${ms(q.usual.p50_ms, q.usual.samples)}` : ""}`} value={ms(q.wan.p50_ms, q.wan.samples)} />
            <Stat label="to devices here" value={ms(q.lan.p50_ms, q.lan.samples)} />
            <Stat label="sent again" value={`${q.retrans_pct.toFixed(1)}%`} />
            <Stat label={`DNS${q.dns_timeouts ? `, ${q.dns_timeouts} unanswered` : ""}`} value={ms(q.dns.p50_ms, q.dns.samples)} />
          </div>
          {!!q.outages.length && (
            <>
              <h4>Outages</h4>
              <ul class="finds">
                {q.outages.map((o) => (
                  <li key={o.from}>
                    {stamp(o.from)} to {stamp(o.to).slice(11)} <span class="muted">{o.attempts} connections unanswered</span>
                  </li>
                ))}
              </ul>
            </>
          )}
          <h4>Upstream over the window</h4>
          {q.series.length ? (
            <Bars
              short
              label={`Delay upstream over the window, at most ${Math.round(peak)} ms`}
              bars={q.series.map((p) => ({ key: p.ts, value: p.wan_p50_ms, title: `${stamp(p.ts)} · upstream ${ms(p.wan_p50_ms, p.wan_p50_ms)} · here ${ms(p.lan_p50_ms, p.lan_p50_ms)} · ${p.retrans_pct.toFixed(1)}% sent again` }))}
              axis={
                <>
                  <span>{stamp(q.from)}</span>
                  <span>at most {Math.round(peak)} ms</span>
                  <span>{stamp(q.to)}</span>
                </>
              }
            />
          ) : (
            <p class="muted">No handshakes in this window.</p>
          )}
        </Card>
        <Card title="By device, slowest link first">
          {q.devices.length ? (
            <table class="data mini">
              <thead>
                <tr>
                  <th>Device</th>
                  <th class="num">Here</th>
                  <th class="num">Upstream</th>
                  <th class="num">Sent again</th>
                </tr>
              </thead>
              <tbody>
                {q.devices.slice(0, 20).map((d) => (
                  <tr key={d.id} data-open={d.id} tabIndex={0} class="openable" onClick={() => setQuery({ open: d.id })} onKeyDown={(e) => e.key === "Enter" && setQuery({ open: d.id })}>
                    <td>{d.label}</td>
                    <td class="num">{ms(d.lan.p50_ms, d.lan.samples)}</td>
                    <td class="num">{ms(d.wan.p50_ms, d.wan.samples)}</td>
                    <td class="num">{d.retrans_pct.toFixed(1)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          ) : (
            <p class="muted">Nothing measured.</p>
          )}
        </Card>
      </div>
      {(q.gaps ?? []).map((g) => (
        <p key={g} class="muted">
          {g}
        </p>
      ))}
      <p class="muted">Measured from TCP handshakes and retransmits as they pass the sensor. This is delay and loss, not speed. From a sensor on the router, “upstream” and “here” are the two sides of it; elsewhere, they mean less.</p>
    </div>
  );
}
