// Pieces of cells more than one table draws.
import type { ComponentChildren } from "preact";
import { dirs } from "../core/filters";
import { siteName, splitKey } from "../core/sites";
import { Badge } from "../ui/Badge";

export const Sub = ({ children, mono, title }: { children: ComponentChildren; mono?: boolean; title?: string }) => (
  <div class={`sub${mono ? " mono" : ""}`} title={title}>
    {children}
  </div>
);

export function DirBadge({ d }: { d: string }) {
  const [short, hint] = dirs[d] ?? [d, d];
  return (
    <span class={`badge dir dir-${d}`} title={hint}>
      {short}
    </span>
  );
}

// hostPort is an address and port as they are written: [v6]:port, and the
// site after them when the address is another site's.
export function hostPort(ip: string, port?: number): string {
  const [base, site] = splitKey(String(ip));
  const hp = (base.includes(":") ? `[${base}]` : base) + (port ? `:${port}` : "");
  return site ? `${hp} · ${siteName(site)}` : hp;
}

export const asName = (n: number, org?: string) => `AS${n}${org ? ` ${org}` : ""}`;

export function Proc({ name, pid }: { name?: string; pid?: number }) {
  if (!name) return null;
  return (
    <Sub title="The program, as the host agent on this device reported it">
      {name}
      {pid ? <span class="muted"> pid {Number(pid)}</span> : null}
    </Sub>
  );
}

export const some = (list: ReadonlyArray<string | number>, n: number) => (list.length <= n ? list.join(", ") : `${list.slice(0, n).join(", ")} and ${list.length - n} more`);

export function Badges({ list }: { list?: ReadonlyArray<string> }) {
  return <>{(list ?? []).map((x) => <Badge key={x}>{x}</Badge>)}</>;
}
