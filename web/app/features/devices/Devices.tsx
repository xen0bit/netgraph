import { bytes } from "../../core/format";
import { setQuery } from "../../core/route";
import { when } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { type Column, DataTable, addrKey } from "../../ui/DataTable";
import { Sub } from "../cells";
import { useTable } from "../useTable";
import { showKey } from "../../core/sites";

export interface Device {
  id: string;
  mac: string;
  label: string;
  auto_label?: string;
  user_label?: string;
  owner?: string;
  groups?: string[];
  type?: string;
  user_type?: string;
  type_confidence?: string;
  vendor?: string;
  vendor_short?: string;
  randomized?: boolean;
  role?: string;
  ips?: string[];
  hostnames?: string[];
  services?: string[];
  serves?: number[];
  flows: number;
  inbound?: number;
  dns_queries: number;
  bytes_in: number;
  bytes_out: number;
  active_from: number;
  active_to: number;
}

// A type's server name is the map's icon name; these are the words for people.
export const typeNames: Record<string, string> = { router: "Router", ap: "Access point", switch: "Network switch", phone: "Phone", tablet: "Tablet", laptop: "Computer", tv: "TV or streamer", speaker: "Speaker", printer: "Printer", camera: "Camera", nas: "Storage (NAS)", server: "Server", game: "Game console", iot: "Smart home" };
export const typeName = (t?: string) => (t ? (typeNames[t] ?? t) : "Unknown");

// A device's type is a judgement: say how sure, or that a person said so.
function Type({ d }: { d: Device }) {
  if (!d.type) return <span class="muted">unknown</span>;
  const how = d.user_type ? "you said" : d.type_confidence === "high" ? "" : `${d.type_confidence || "low"} confidence`;
  return (
    <>
      {typeName(d.type)}
      {how && (
        <span class="muted sub-inline" title={d.user_type ? "Set by a person" : "How sure the classifier is"}>
          {" "}
          {how}
        </span>
      )}
    </>
  );
}

const columns: Column<Device>[] = [
  {
    label: "Device",
    cell: (d) => (
      <>
        <b>{d.label}</b>
        {d.owner && <Badge>{d.owner}</Badge>}
        {(d.groups ?? []).map((g) => (
          <Badge key={g}>{g}</Badge>
        ))}
        {d.user_label && d.auto_label && <Sub>{d.auto_label}</Sub>}
        <Sub mono>{showKey(d.mac)}</Sub>
      </>
    ),
    sort: (d) => d.label,
    term: (d) => d.mac && `device:${d.mac}`,
  },
  { label: "Type", title: "What it probably is, from what it said about itself; open it for why", cell: (d) => <Type d={d} />, sort: (d) => d.type, term: (d) => d.type && `type:${d.type}` },
  { label: "Vendor", cell: (d) => (<>{d.randomized ? "private MAC" : d.vendor_short || d.vendor || ""}{d.role && <> <Badge>{d.role}</Badge></>}</>), sort: (d) => (d.randomized ? "private MAC" : d.vendor_short || d.vendor) },
  { label: "Addresses", cell: (d) => <span class="mono">{(d.ips ?? []).map((ip) => <div key={ip}>{showKey(ip)}</div>)}</span>, sort: (d) => addrKey(d.ips?.[0]) },
  {
    label: "Hostnames · services",
    cell: (d) => (
      <div class="badges">
        {d.serves?.length ? <span class="badge dir dir-in" title="Ports clients connected to">serves {d.serves.join(", ")}</span> : null}
        {[...(d.hostnames ?? []), ...(d.services ?? [])].map((x) => (
          <Badge key={x}>{x}</Badge>
        ))}
      </div>
    ),
    sort: (d) => [...(d.hostnames ?? []), ...(d.services ?? [])].join(" "),
  },
  { label: "Conns", title: "Connections; how many of them came in from outside", num: true, cell: (d) => (<>{d.flows}{d.inbound ? <Sub>{d.inbound} in</Sub> : null}</>), sort: (d) => d.flows },
  { label: "Lookups", num: true, cell: (d) => d.dns_queries, sort: (d) => d.dns_queries },
  { label: "Sent", title: "Bytes the device sent", num: true, cell: (d) => bytes(d.bytes_out), sort: (d) => d.bytes_out },
  { label: "Received", title: "Bytes the device received", num: true, cell: (d) => bytes(d.bytes_in), sort: (d) => d.bytes_in },
  { label: "Active", cell: (d) => `${when(d.active_from)}–${when(d.active_to)}`, sort: (d) => d.active_from },
];

const busiest = (a: Device, b: Device) => b.bytes_in + b.bytes_out - (a.bytes_in + a.bytes_out);

export function Devices() {
  const t = useTable<Device>("devices", "devices", columns);
  return <DataTable name="devices" rows={t.rows} columns={columns} order={busiest} loading={t.loading} exportKind="devices" onOpen={(d) => setQuery({ open: d.id })} />;
}
