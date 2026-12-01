// Every program a host agent reported in the window: what it connected to and
// accepted, who started it, and the bytes of the sensor's connections matched
// to it. Command lines and paths come from the hosts: text only.
import { bytes } from "../../core/format";
import { setQuery } from "../../core/route";
import { when } from "../../core/workspace";
import { type Column, DataTable } from "../../ui/DataTable";
import { Sub } from "../cells";
import { useTable } from "../useTable";

interface Program {
  id?: string;
  name: string;
  path?: string;
  agent: string;
  device?: string;
  device_name?: string;
  pids?: number[];
  cmdlines?: string[];
  started_by?: string;
  connections: number;
  out?: number;
  in?: number;
  local?: number;
  peers?: string[];
  serves?: string[];
  flows?: number;
  bytes_in: number;
  bytes_out: number;
  last_seen: number;
}

const columns: Column<Program>[] = [
  { label: "Program", cell: (p) => (<><b>{p.name}</b>{p.path && <Sub mono>{p.path}</Sub>}</>), sort: (p) => p.name },
  { label: "Host", title: "The host agent that reported it, and the device the sensor saw it on", cell: (p) => (<>{p.agent}{(p.device_name || p.device) && <Sub>{p.device_name || p.device}</Sub>}</>), sort: (p) => `${p.agent} ${p.device_name ?? ""}` },
  { label: "PIDs", cell: (p) => <span class="mono">{(p.pids ?? []).slice(0, 3).map(Number).join(", ")}{(p.pids?.length ?? 0) > 3 ? ` +${p.pids!.length - 3}` : ""}</span>, sort: (p) => p.pids?.[0] },
  { label: "Command line", cell: (p) => (p.cmdlines ?? []).slice(0, 2).map((c, i) => <Sub key={i} mono>{c.replace(/^pid \d+: /, "")}</Sub>), sort: (p) => p.cmdlines?.[0] },
  { label: "Started by", cell: (p) => p.started_by, sort: (p) => p.started_by },
  {
    label: "Conns",
    title: "The agent's sockets: out, in, and local (both ends on this host, which no sensor sees)",
    num: true,
    cell: (p) => (<>{Number(p.connections)}<Sub>{[p.out ? `${Number(p.out)} out` : "", p.in ? `${Number(p.in)} in` : "", p.local ? `${Number(p.local)} local` : ""].filter(Boolean).join(" · ")}</Sub></>),
    sort: (p) => p.connections,
  },
  { label: "Talks to", title: "What it connected to, busiest first", cell: (p) => (p.peers ?? []).slice(0, 3).map((x) => <div key={x} class="mono">{x}</div>), sort: (p) => p.peers?.[0] },
  { label: "Serves", title: "Ports it accepted connections on", cell: (p) => (p.serves ?? []).map((x) => <span key={x} class="badge dir dir-in">{x}</span>), sort: (p) => p.serves?.[0] },
  { label: "Sent", num: true, cell: (p) => (p.flows ? bytes(p.bytes_out) : ""), sort: (p) => p.bytes_out },
  { label: "Received", num: true, cell: (p) => (p.flows ? bytes(p.bytes_in) : ""), sort: (p) => p.bytes_in },
  { label: "Last seen", cell: (p) => when(p.last_seen), sort: (p) => p.last_seen },
];

export function Programs() {
  const t = useTable<Program>("processes", "processes", columns);
  return <DataTable name="processes" rows={t.rows} columns={columns} loading={t.loading} empty="No host agent reported a program in this window." onOpen={(p) => p.device && setQuery({ open: p.id || p.device })} />;
}
