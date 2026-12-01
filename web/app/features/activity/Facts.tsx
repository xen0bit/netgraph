import { stamp } from "../../core/format";
import { setQuery } from "../../core/route";
import { Badge } from "../../ui/Badge";
import { type Column, DataTable } from "../../ui/DataTable";
import { useTable } from "../useTable";

interface Fact {
  rel: string;
  src: string;
  src_label?: string;
  dst: string;
  dst_label?: string;
  first_seen: number;
  last_seen: number;
  count: number;
  source: string;
  attrs?: Record<string, string>;
}

const columns: Column<Fact>[] = [
  { label: "Relation", cell: (f) => <Badge>{f.rel}</Badge>, sort: (f) => f.rel },
  { label: "From", cell: (f) => f.src_label || f.src, sort: (f) => f.src_label || f.src },
  { label: "To", cell: (f) => f.dst_label || f.dst, sort: (f) => f.dst_label || f.dst },
  { label: "From time", cell: (f) => stamp(f.first_seen), sort: (f) => f.first_seen },
  { label: "Until", cell: (f) => stamp(f.last_seen), sort: (f) => f.last_seen },
  { label: "Seen", num: true, cell: (f) => f.count, sort: (f) => f.count },
  { label: "Source", cell: (f) => f.source, sort: (f) => f.source },
  { label: "Details", cell: (f) => Object.entries(f.attrs ?? {}).map(([k, v]) => `${k}=${v}`).join(" ") },
];

export function Facts() {
  const t = useTable<Fact>("facts", "facts", columns, [2000, 100000]);
  return <DataTable name="facts" rows={t.rows} columns={columns} limit={t.limit} exportKind="facts" loading={t.loading} onOpen={(f) => setQuery({ open: f.dst })} />;
}
