// Assets: one row per real thing, as far as evidence goes. A device, the
// private MACs a person said are it, and the host agent, machine, sensor and
// VPN identity proved to be on it; where it was, and how it's seen.
import { bytes, stamp } from "../../core/format";
import { setQuery } from "../../core/route";
import { showKey } from "../../core/sites";
import { Badge } from "../../ui/Badge";
import { type Column, DataTable } from "../../ui/DataTable";
import { Sub } from "../cells";
import { useTable } from "../useTable";
import { typeName } from "./Devices";

export interface Asset {
  id: string;
  label: string;
  macs: string[];
  type?: string;
  owner?: string;
  groups?: string[];
  vendor?: string;
  role?: string;
  sites: string[];
  ips?: string[];
  first_seen: number;
  last_seen: number;
  bytes: number;
  agent?: string;
  host?: string;
  sensor?: string;
  client?: string;
  vpn?: string;
  coverage: string[];
}

const coverageWords: Record<string, string> = {
  network: "a sensor recorded its traffic",
  dns: "its lookups were seen",
  agent: "a host agent on it names its programs",
  vpn: "its machine connects through a VPN listener",
};

const columns: Column<Asset>[] = [
  {
    label: "Asset",
    cell: (a) => (
      <>
        <b>{a.label}</b>
        {a.owner && <Badge>{a.owner}</Badge>}
        {(a.groups ?? []).map((g) => (
          <Badge key={g}>{g}</Badge>
        ))}
        {a.macs.map((m) => (
          <Sub key={m} mono>
            {showKey(m)}
          </Sub>
        ))}
      </>
    ),
    sort: (a) => a.label,
    term: (a) => a.macs[0] && `device:${a.macs[0]}`,
  },
  { label: "Type", cell: (a) => (<>{typeName(a.type)}{a.role && <> <Badge>{a.role}</Badge></>}</>), sort: (a) => a.type, term: (a) => a.type && `type:${a.type}` },
  { label: "Vendor", cell: (a) => a.vendor, sort: (a) => a.vendor },
  { label: "Sites", cell: (a) => a.sites.join(", "), sort: (a) => a.sites.join(" "), term: (a) => a.sites.length === 1 && `site:${a.sites[0]}` },
  {
    label: "Proved on it",
    title: "What evidence ties to it: a host agent whose sockets matched its connections, the sensor it is, the machine reporting under that name, its VPN identity",
    cell: (a) => (
      <>
        {a.agent && <div>agent {a.agent}{a.host && a.host !== a.agent && <span class="muted"> on {a.host}</span>}</div>}
        {a.sensor && <div>sensor {a.sensor}</div>}
        {a.client && <div>machine {a.client}</div>}
        {a.vpn && <div class="mono">{a.vpn}</div>}
      </>
    ),
    sort: (a) => [a.agent, a.sensor, a.client, a.vpn].filter(Boolean).join(" "),
  },
  {
    label: "Seen by",
    title: "How netgraph sees it",
    cell: (a) => (
      <span class="badges">
        {a.coverage.map((c) => (
          <span key={c} class="badge" title={coverageWords[c]}>
            {c}
          </span>
        ))}
      </span>
    ),
    sort: (a) => a.coverage.length,
  },
  { label: "Addresses", cell: (a) => <span class="mono">{(a.ips ?? []).slice(0, 4).map((ip) => <div key={ip}>{showKey(ip)}</div>)}</span>, sort: (a) => a.ips?.[0] },
  { label: "Traffic", num: true, cell: (a) => bytes(a.bytes), sort: (a) => a.bytes },
  { label: "Last seen", cell: (a) => stamp(a.last_seen), sort: (a) => a.last_seen },
];

const busiest = (a: Asset, b: Asset) => b.bytes - a.bytes;

export function Assets() {
  const t = useTable<Asset>("assets", "assets", columns);
  return <DataTable name="assets" rows={t.rows} columns={columns} order={busiest} loading={t.loading} empty="Nothing active in this window." onOpen={(a) => setQuery({ open: a.id })} />;
}
