// Wireless: the Wi-Fi networks heard, and the air they share. Network names
// are chosen by whoever runs the network, a neighbour or an attacker: text.
import { ago, plural, stamp } from "../../core/format";
import { setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Card, EmptyState } from "../../ui/Card";
import { type Column, DataTable } from "../../ui/DataTable";
import { useTable } from "../useTable";

interface Network {
  ssid?: string;
  bssid: string;
  security?: string;
  channel?: number;
  clients?: number;
  first_seen: number;
  last_seen: number;
}

const columns: Column<Network>[] = [
  { label: "SSID", cell: (n) => n.ssid || <Badge>hidden</Badge>, sort: (n) => n.ssid },
  { label: "BSSID", cell: (n) => <span class="mono">{n.bssid}</span>, sort: (n) => n.bssid },
  { label: "Security", cell: (n) => n.security && <Badge>{n.security}</Badge>, sort: (n) => n.security },
  { label: "Channel", num: true, cell: (n) => n.channel || "", sort: (n) => n.channel },
  { label: "Clients", num: true, cell: (n) => n.clients ?? 0, sort: (n) => n.clients },
  { label: "First seen", cell: (n) => stamp(n.first_seen), sort: (n) => n.first_seen },
  { label: "Last seen", cell: (n) => stamp(n.last_seen), sort: (n) => n.last_seen },
];

export function Networks() {
  const t = useTable<Network>("wifi", "wifi", columns, [1000, 10000]);
  return <DataTable name="wifi" rows={t.rows} columns={columns} limit={t.limit} exportKind="wifi" loading={t.loading} empty="No Wi-Fi heard in this window." onOpen={(n) => setQuery({ open: `device:${n.bssid}` })} />;
}

interface Air {
  networks: Array<{ ssid?: string; bssid: string; security?: string; band?: string; channel?: number; signal?: number; clients?: string[]; rogue?: boolean; last_seen: number }>;
  channels: Array<{ band: string; channel: number; networks: number; clients: number; strongest?: number; overlapping: number }>;
}

const nonOverlapping = [1, 6, 11];
// The least crowded of the three 2.4 GHz channels that don't overlap.
function quietest24(channels: Air["channels"]): number {
  const score = (ch: number) => {
    const here = channels.find((c) => c.channel === ch);
    if (here) return here.networks + here.overlapping;
    return channels.filter((c) => Math.abs(c.channel - ch) < 5).reduce((s, c) => s + c.networks, 0);
  };
  return [...nonOverlapping].sort((a, b) => score(a) - score(b) || a - b)[0]!;
}
const signalWords = (dbm?: number) => (!dbm ? "" : dbm >= -55 ? "strong" : dbm >= -70 ? "good" : dbm >= -80 ? "weak" : "faint");

export function Airspace() {
  const r = useApi<Air>("airspace", { window: true });
  const a = r.data;
  if (!a) return <p class="muted">{r.error ?? "Loading…"}</p>;
  if (!a.networks.length) return <EmptyState title="No Wi-Fi heard in this window.">This needs a sensor on a monitor-mode interface.</EmptyState>;
  const bands = [...new Set(a.channels.map((c) => c.band))];
  const rogue = a.networks.filter((n) => n.rogue).length;
  return (
    <div class="stack" id="airspace-body">
      <p>
        {plural(a.networks.length, "network")} on {plural(a.channels.length, "channel")}
        {rogue ? (
          <>
            , <b>{rogue} unexpected</b>
          </>
        ) : null}
        .
      </p>
      <div class="grid-2">
        {bands.map((b) => {
          const chans = a.channels.filter((c) => c.band === b);
          const peak = Math.max(1, ...chans.map((c) => c.networks));
          return (
            <Card key={b} title={b}>
              <ul class="air-bars" aria-label={`Networks per channel on ${b}`}>
                {chans.map((c) => (
                  <li key={c.channel} class="air-bar" title={`Channel ${c.channel}: ${plural(c.networks, "network")}, ${plural(c.clients, "client")}${c.strongest ? `, loudest ${c.strongest} dBm` : ""}${c.overlapping ? `, overlapped by ${plural(c.overlapping, "network")} nearby` : ""}`}>
                    <span class="air-count">{c.networks}</span>
                    <span class={`air-fill${c.overlapping ? " crowded" : ""}`} ref={(el) => void (el && (el.style.height = `${((c.networks / peak) * 100).toFixed(1)}%`))} />
                    <span class="air-channel">{c.channel}</span>
                  </li>
                ))}
              </ul>
              {b === "2.4 GHz" && (
                <p class="muted">
                  Of the channels that don't overlap (1, 6, 11), <b>{quietest24(chans)}</b> has the fewest networks sharing it. A darker bar has neighbours close enough to share its air.
                </p>
              )}
            </Card>
          );
        })}
      </div>
      <table class="data">
        <thead>
          <tr>
            <th>Network</th>
            <th>BSSID</th>
            <th>Security</th>
            <th class="num">Channel</th>
            <th class="num">Signal</th>
            <th class="num">Clients</th>
            <th>Heard</th>
          </tr>
        </thead>
        <tbody>
          {a.networks.map((n) => (
            <tr key={n.bssid} class={n.rogue ? "air-rogue" : undefined}>
              <td>
                {n.ssid || <span class="muted">hidden</span>} {n.rogue && <Badge tone="err">unexpected</Badge>}
              </td>
              <td class="mono">{n.bssid}</td>
              <td>{n.security && <Badge>{n.security}</Badge>}</td>
              <td class="num">
                {n.band} {n.channel}
              </td>
              <td class="num">
                {n.signal ? (
                  <>
                    {n.signal} dBm <span class="muted">{signalWords(n.signal)}</span>
                  </>
                ) : null}
              </td>
              <td class="num" title={(n.clients ?? []).join(", ")}>
                {(n.clients ?? []).length}
              </td>
              <td class="muted">{ago(Date.now() - n.last_seen)}</td>
            </tr>
          ))}
        </tbody>
      </table>
      <p class="muted">What a sensor heard from where it sits, not a survey. It counts networks rather than how busy each one is, and only sees channels a monitor-mode sensor visits.</p>
    </div>
  );
}
