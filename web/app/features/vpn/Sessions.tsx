// VPN sessions edges reported: the identity each handshake proved, the inner
// addresses it held, where it came from, and the traffic attributed to it.
// Users and listener names come from edges and clients: text only.
import { useCallback } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { bytes, stamp } from "../../core/format";
import { go, route, setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { when } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout } from "../../ui/Card";
import { type Column, DataTable } from "../../ui/DataTable";
import { Drawer } from "../../ui/Drawer";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";
import { Sub } from "../cells";
import { useFleetLive } from "../fleet/live";

export interface Session {
  id: number;
  sensor: string;
  listener: string;
  protocol: string;
  user: string;
  name?: string;
  auth?: string;
  prefixes?: string[];
  outer?: string;
  start: string;
  end?: string;
  reason?: string;
  flows: number;
  bytes_in: number;
  bytes_out: number;
}

// What each auth value proves about the user.
export const authSays: Record<string, string> = {
  "public-key": "The client proved it holds this WireGuard key",
  certificate: "The client proved it holds a certificate the listener trusts, issued to this identity",
  "eap-mschapv2": "The user proved their password through EAP",
  password: "The user proved their password",
  "password+totp": "The user proved their password and a one-time code",
  psk: "Every client shares one key: the user is whatever name a key-holder sent",
};
const reasonText: Record<string, string> = { disconnected: "Disconnected", expired: "Expired", unreachable: "Unreachable", shutdown: "Edge stopped", kicked: "Disconnected by an admin" };
const ms = (t?: string) => (t ? Date.parse(t) : 0);
const short = (u: string) => (/^[A-Za-z0-9+/]{43}=$/.test(u) ? `${u.slice(0, 10)}…` : u);
function duration(from: number, to: number): string {
  const s = Math.max(0, Math.round((to - from) / 1000));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
}
export const Status = ({ v }: { v: Session }) => (v.end ? <Badge>{reasonText[v.reason ?? ""] ?? v.reason ?? "Closed"}</Badge> : <Badge tone="ok" icon>Connected</Badge>);

const columns: Column<Session>[] = [
  { label: "User", cell: (v) => (<><b class="mono" title={v.user}>{short(v.user)}</b>{v.name && <Sub>{v.name}</Sub>}</>), sort: (v) => v.user },
  { label: "How", title: "How the handshake proved who the user is", cell: (v) => v.auth && <span title={authSays[v.auth]}>{v.auth}</span>, sort: (v) => v.auth },
  { label: "Protocol", cell: (v) => v.protocol, sort: (v) => v.protocol },
  { label: "Edge", title: "The edge and the listener the session came in on", cell: (v) => (<>{v.sensor}<Sub>{v.listener}</Sub></>), sort: (v) => `${v.sensor} ${v.listener}` },
  { label: "Addresses", title: "The addresses inside the tunnel the session held", cell: (v) => (v.prefixes ?? []).map((p) => <div key={p} class="mono">{p}</div>), sort: (v) => v.prefixes?.[0] },
  { label: "From", title: "Where the client connected from", cell: (v) => <span class="mono">{v.outer}</span>, sort: (v) => v.outer },
  { label: "Started", cell: (v) => when(ms(v.start)), sort: (v) => ms(v.start) },
  { label: "Lasted", cell: (v) => duration(ms(v.start), v.end ? ms(v.end) : Date.now()), sort: (v) => (v.end ? ms(v.end) : Date.now()) - ms(v.start) },
  { label: "Status", cell: (v) => <Status v={v} />, sort: (v) => (v.end ? (v.reason ?? "") : "") },
  { label: "Conns", title: "Connections attributed to this session: from its addresses, on its edge, while it held them", num: true, cell: (v) => (v.flows ? Number(v.flows) : ""), sort: (v) => v.flows },
  { label: "Sent", num: true, cell: (v) => (v.flows ? bytes(v.bytes_out) : ""), sort: (v) => v.bytes_out },
  { label: "Received", num: true, cell: (v) => (v.flows ? bytes(v.bytes_in) : ""), sort: (v) => v.bytes_in },
];

// Sessions is the table: the window's, or one edge's in the last day.
export function Sessions({ edge }: { edge?: string }) {
  const r = useApi<Session[]>("vpn/sessions", edge ? { query: { from: "-24h", to: "now" } } : { window: true });
  const reload = useCallback(() => r.reload(), [r.reload]);
  useFleetLive(reload, ["session"]);
  const rows = edge ? r.data?.filter((v) => v.sensor === edge) : r.data;
  return (
    <DataTable
      name={edge ? "edge-sessions" : "sessions"}
      rows={rows}
      columns={edge ? columns.filter((c) => c.label !== "Edge") : columns}
      loading={r.loading}
      empty={edge ? "No sessions in the last day." : "No VPN sessions in this window."}
      onOpen={(v) => (edge ? go(["vpn"], { open: `vpn:${v.id}` }) : setQuery({ open: `vpn:${v.id}` }))}
    />
  );
}

export function SessionPanel({ id }: { id: number }) {
  const r = useApi<Session[]>("vpn/sessions", { window: true });
  const all = useApi<Session[]>(r.data && !r.data.some((x) => x.id === id) ? "vpn/sessions" : null, { query: { from: "-30d", to: "now", limit: 5000 } });
  const v = r.data?.find((x) => x.id === id) ?? all.data?.find((x) => x.id === id);
  const [state, kick] = useAction(async () => {
    await api.post(`vpn/sessions/${id}/disconnect`, {});
    r.reload();
    return "Asked the edge to end it.";
  });
  const addrs = (v?.prefixes ?? []).map((p) => p.replace(/\/(32|128)$/, ""));
  return (
    <Drawer title={v ? <span class="mono">{v.user}</span> : `Session ${id}`} onClose={() => setQuery({ open: null })}>
      {!v && <p class="muted">{r.loading || all.loading ? "Loading…" : "Not in the last 30 days."}</p>}
      {v && (
        <>
          <p>
            {authSays[v.auth ?? ""] ?? "A VPN session"}
            {v.auth && (
              <>
                {" "}
                (<code>{v.auth}</code>)
              </>
            )}
            .
          </p>
          <dl class="kv">
            <div>
              <dt>status</dt>
              <dd>
                <Status v={v} />
              </dd>
            </div>
            <div>
              <dt>edge</dt>
              <dd>
                <a href={`#/fleet/edges/${encodeURIComponent(v.sensor)}`}>{v.sensor}</a>, listener <b>{v.listener}</b> ({v.protocol})
              </dd>
            </div>
            <div>
              <dt>held</dt>
              <dd class="mono">{(v.prefixes ?? []).join(", ")}</dd>
            </div>
            {v.outer && (
              <div>
                <dt>from</dt>
                <dd class="mono">{v.outer}</dd>
              </div>
            )}
            <div>
              <dt>started</dt>
              <dd>{stamp(ms(v.start))}</dd>
            </div>
            {v.end && (
              <div>
                <dt>ended</dt>
                <dd>{stamp(ms(v.end))}</dd>
              </div>
            )}
            <div>
              <dt>connections</dt>
              <dd>
                {Number(v.flows)}: {bytes(v.bytes_out)} sent, {bytes(v.bytes_in)} received
              </dd>
            </div>
          </dl>
          {!!addrs.length && (
            <>
              <div class="row">
                {addrs.map((a) => (
                  <Button key={a} size="sm" data-vpn-filter={`ip:${a}`} onClick={() => go(["activity"], { ...Object.fromEntries(new URLSearchParams(route.peek().query)), q: `ip:${a}`, open: "" })}>
                    Connections from {a}
                  </Button>
                ))}
              </div>
              <p class="muted">That shows every connection from the address in the window, including any from whoever held it before or after this session.</p>
            </>
          )}
          {can("admin") && !v.end && (
            <>
              <h3>Disconnect</h3>
              <p class="muted">The edge ends the session within seconds. The client may connect again if its credential still stands: to keep it out, disable the user or forget the machine.</p>
              <div class="row">
                <Button variant="danger" size="sm" data-vpn-disconnect={v.id} disabled={state.pending || !!state.said} onClick={() => void kick()}>
                  Disconnect
                </Button>
                <Said state={state} id="vpn-said" />
              </div>
            </>
          )}
        </>
      )}
      {all.error && <Callout tone="err">{all.error}</Callout>}
    </Drawer>
  );
}
