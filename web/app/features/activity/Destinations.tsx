import { bytes, stamp } from "../../core/format";
import { route, setQuery } from "../../core/route";
import { Badge } from "../../ui/Badge";
import { type Column, DataTable } from "../../ui/DataTable";
import { some, Sub } from "../cells";
import { useTable } from "../useTable";

interface Dest {
  key: string;
  kind: string;
  label: string;
  remote_ips?: string[];
  ports?: number[];
  connections: number;
  devices: number;
  bytes_in: number;
  bytes_out: number;
  first_seen: number;
  last_seen: number;
}

const idOf = (d: Dest) => (d.kind === "ip" ? `ip:${d.key}` : `domain:${d.key}`);

// A name a server answers for has thousands of visitors' addresses: list a
// few and count the rest.
const columns: Column<Dest>[] = [
  { label: "Destination", cell: (d) => (<>{d.label}{(d.remote_ips?.length ?? 0) > 1 && <Sub>{some(d.remote_ips!, 8)}</Sub>}</>), sort: (d) => d.label, term: idOf },
  { label: "Kind", cell: (d) => (<><Badge>{d.kind}</Badge>{d.ports?.length ? <Sub mono>{some(d.ports, 8)}</Sub> : null}</>), sort: (d) => d.kind },
  { label: "Connections", num: true, cell: (d) => d.connections, sort: (d) => d.connections },
  { label: "Devices", num: true, cell: (d) => d.devices, sort: (d) => d.devices },
  { label: "Sent", num: true, cell: (d) => bytes(d.bytes_out), sort: (d) => d.bytes_out },
  { label: "Received", num: true, cell: (d) => bytes(d.bytes_in), sort: (d) => d.bytes_in },
  { label: "First seen", cell: (d) => stamp(d.first_seen), sort: (d) => d.first_seen },
  { label: "Last seen", cell: (d) => stamp(d.last_seen), sort: (d) => d.last_seen },
];

export function Destinations() {
  const group = route.value.query.get("dgroup") ?? "";
  const t = useTable<Dest>("destinations", "destinations", columns, [1000, 100000], group ? { group } : undefined);
  return (
    <>
      <label class="muted field-inline">
        Group
        <select id="dest-group" class="input" aria-label="Group destinations" value={group} onChange={(e) => setQuery({ dgroup: e.currentTarget.value || null })}>
          <option value="">by name</option>
          <option value="site">by site</option>
        </select>
      </label>
      <DataTable name="destinations" rows={t.rows} columns={columns} limit={t.limit} exportKind="destinations" loading={t.loading} onOpen={(d) => setQuery({ open: idOf(d) })} />
    </>
  );
}
