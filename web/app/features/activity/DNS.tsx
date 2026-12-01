import { setQuery } from "../../core/route";
import { when } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { type Column, DataTable, addrKey } from "../../ui/DataTable";
import { Sub } from "../cells";
import { useTable } from "../useTable";

interface Query {
  ts: number;
  device_name?: string;
  client_ip: string;
  qtype: string;
  qname: string;
  count?: number;
  rcode: string;
  blocked_by?: string;
  latency_ms?: number;
  answers?: Array<{ data: string; ttl: number }>;
}

const columns: Column<Query>[] = [
  { label: "Time", cell: (q) => when(q.ts), sort: (q) => q.ts },
  { label: "Device", cell: (q) => q.device_name || q.client_ip, sort: (q) => q.device_name || addrKey(q.client_ip), term: (q) => `ip:${q.client_ip}` },
  { label: "Type", cell: (q) => q.qtype, sort: (q) => q.qtype },
  {
    label: "Name",
    cell: (q) => (<>{q.qname}{(q.count ?? 0) > 1 && <span class="muted"> ×{q.count}</span>}</>),
    sort: (q) => q.qname,
    term: (q) => !!q.qname && !/\s/.test(q.qname) && `domain:${q.qname}`,
  },
  {
    label: "Result",
    cell: (q) =>
      q.rcode === "NOERROR" ? q.rcode : q.rcode === "BLOCKED" ? (<><Badge tone="err">blocked</Badge>{q.blocked_by && <Sub>{q.blocked_by}</Sub>}</>) : <Badge tone="warn">{q.rcode}</Badge>,
    sort: (q) => q.rcode,
  },
  { label: "ms", num: true, cell: (q) => (q.latency_ms ? q.latency_ms.toFixed(1) : ""), sort: (q) => q.latency_ms },
  { label: "Answers (TTL)", cell: (q) => <span class="mono">{(q.answers ?? []).map((a, i) => <div key={i}>{a.data} ({a.ttl}s)</div>)}</span>, sort: (q) => q.answers?.length ?? 0 },
];

export function DNS() {
  const t = useTable<Query>("dns", "dns", columns, [500, 50000]);
  return <DataTable name="dns" rows={t.rows} columns={columns} limit={t.limit} exportKind="dns" loading={t.loading} onOpen={(q) => setQuery({ open: `domain:${q.qname}` })} />;
}
