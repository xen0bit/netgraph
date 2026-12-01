import { bytes } from "../../core/format";
import { setQuery } from "../../core/route";
import { when } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { type Column, DataTable, addrKey } from "../../ui/DataTable";
import { asName, DirBadge, hostPort, Proc, Sub } from "../cells";
import { useTable } from "../useTable";

export interface Flow {
  first_seen: number;
  last_seen: number;
  direction: string;
  device?: string;
  device_name?: string;
  peer_device?: string;
  peer_name?: string;
  client_ip: string;
  client_port?: number;
  server_ip: string;
  server_port: number;
  remote_ip?: string;
  proto: string;
  name?: string;
  sni?: string;
  qname?: string;
  app?: string;
  state?: string;
  closed?: boolean;
  truncated?: boolean;
  end_reason?: string;
  bytes_in: number;
  bytes_out: number;
  asn?: number;
  as_org?: string;
  country?: string;
  process?: string;
  pid?: number;
  peer_process?: string;
}

function Net({ f }: { f: Flow }) {
  if (!f.asn) return null;
  return (
    <Sub title={asName(f.asn, f.as_org)}>
      {asName(f.asn, f.as_org)}
      {f.country ? ` · ${f.country}` : ""}
    </Sub>
  );
}

// The client and server ends: the device by name, the other end by address,
// the server with its port.
function Client({ f }: { f: Flow }) {
  if (f.direction === "in")
    return (
      <>
        <span class="mono">{hostPort(f.client_ip, f.client_port)}</span>
        <Net f={f} />
        <Proc name={f.peer_process} />
      </>
    );
  return (
    <>
      <b>{f.device_name || f.client_ip}</b>
      <Proc name={f.process} pid={f.pid} />
    </>
  );
}

function Server({ f }: { f: Flow }) {
  const port = (
    <span class="mono">
      :{f.server_port}/{f.proto}
    </span>
  );
  if (f.direction === "in")
    return (
      <>
        <b>{f.device_name || f.server_ip}</b>
        {port}
        <Proc name={f.process} pid={f.pid} />
      </>
    );
  if (f.peer_name)
    return (
      <>
        <b>{f.peer_name}</b>
        {port}
        <Proc name={f.peer_process} />
      </>
    );
  return (
    <>
      <span class="mono">
        {hostPort(f.server_ip, f.server_port)}/{f.proto}
      </span>
      <Net f={f} />
      <Proc name={f.peer_process} />
    </>
  );
}

const devTerm = (f: Flow) => (f.device?.startsWith("device:") ? `device:${f.device.slice(7)}` : "");

export const flowColumns: Column<Flow>[] = [
  { label: "Opened", cell: (f) => when(f.first_seen), sort: (f) => f.first_seen, server: "first_seen" },
  { label: "Dir", title: "out: a device here connected out · in: opened from outside · lan: both ends here", cell: (f) => <DirBadge d={f.direction} />, sort: (f) => f.direction, term: (f) => f.direction && `dir:${f.direction}` },
  {
    label: "Client",
    title: "The end that opened the connection",
    cell: (f) => <Client f={f} />,
    sort: (f) => (f.direction === "in" ? addrKey(f.client_ip) : f.device_name || addrKey(f.client_ip)),
    term: (f) => (f.direction !== "in" ? devTerm(f) || `ip:${f.client_ip}` : `ip:${f.client_ip}`),
  },
  { label: "", cell: () => <span class="muted">→</span> },
  {
    label: "Server",
    title: "The end that accepted it, with its port",
    cell: (f) => <Server f={f} />,
    sort: (f) => (f.direction === "in" ? f.device_name || addrKey(f.server_ip) : f.peer_name || addrKey(f.server_ip)),
    term: (f) => (f.direction !== "in" ? `ip:${f.server_ip}` : devTerm(f) || `ip:${f.server_ip}`),
  },
  {
    label: "Name",
    title: "What the client asked for (TLS SNI, HTTP Host) or the DNS name it looked up",
    cell: (f) => (
      <>
        {f.name}
        {f.sni && f.qname && f.sni !== f.qname && <Sub>dns: {f.qname}</Sub>}
      </>
    ),
    sort: (f) => f.name,
    term: (f) => !!f.name && !/\s/.test(f.name) && `domain:${f.name}`,
  },
  { label: "App", cell: (f) => f.app, sort: (f) => f.app, term: (f) => f.app && `app:${f.app}` },
  {
    label: "State",
    cell: (f) => (
      <>
        {f.state && <Badge tone={f.state === "established" ? "ok" : "neutral"}>{f.state}</Badge>}
        {f.closed && <Badge>{f.truncated ? "truncated" : f.end_reason || "closed"}</Badge>}
      </>
    ),
    sort: (f) => f.state,
  },
  { label: "Sent", title: "Bytes the device sent", num: true, cell: (f) => bytes(f.bytes_out), sort: (f) => f.bytes_out, server: "bytes_out" },
  { label: "Received", title: "Bytes the device received", num: true, cell: (f) => bytes(f.bytes_in), sort: (f) => f.bytes_in, server: "bytes_in" },
  { label: "Last", cell: (f) => when(f.last_seen), sort: (f) => f.last_seen, server: "last_seen" },
];

// peerID is what a connection's row opens: what the device talked to, or the
// client that reached it.
export const peerID = (f: Flow) => f.peer_device || (f.direction !== "in" && f.name ? `domain:${f.name}` : `ip:${f.remote_ip || (f.direction === "in" ? f.client_ip : f.server_ip)}`);

export function Connections() {
  const t = useTable<Flow>("flows", "flows", flowColumns, [1000, 100000]);
  return <DataTable name="flows" rows={t.rows} columns={flowColumns} limit={t.limit} exportKind="flows" loading={t.loading} onOpen={(f) => setQuery({ open: peerID(f) })} />;
}
