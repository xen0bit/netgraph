// Details is what a row opens: what the server knows of the thing in this
// window, its attributes and its latest events. The map and its fuller
// details come to this UI later; until then, a link leads to them there.
import { stamp } from "../core/format";
import { route } from "../core/route";
import { useApi } from "../core/useApi";
import { Badge } from "../ui/Badge";
import { Callout, Stat } from "../ui/Card";
import { Drawer } from "../ui/Drawer";

interface EntityDetail {
  id: string;
  kind: string;
  key: string;
  label: string;
  first_seen: number;
  last_seen: number;
  attrs?: Record<string, string>;
  flows?: unknown[];
  dns?: unknown[];
  facts?: unknown[];
  timeline?: Array<{ ts: number; type: string; detail: string }>;
}

export function Details({ id, onClose }: { id: string; onClose: () => void }) {
  const e = useApi<EntityDetail>("entity", { query: { id }, window: true });
  const d = e.data;
  const q = new URLSearchParams(route.value.query);
  q.set("tab", "graph");
  q.set("open", id);
  return (
    <Drawer
      title={d?.label || id}
      onClose={onClose}
      actions={
        <a class="btn btn-secondary btn-md" href={`../#${q}`}>
          Show on the map (current UI)
        </a>
      }
    >
      <div class="row">
        {d && <Badge>{d.kind}</Badge>}
        <span class="mono muted">{d?.key ?? id}</span>
      </div>
      {e.error && <Callout tone="err">{e.error}</Callout>}
      {e.loading && !d && <p class="muted">Loading…</p>}
      {d && (
        <>
          {d.first_seen > 0 && (
            <p class="muted">
              Seen {stamp(d.first_seen)} – {stamp(d.last_seen)}
            </p>
          )}
          <div class="stats">
            <Stat label="Connections" value={d.flows?.length ?? 0} />
            <Stat label="Lookups" value={d.dns?.length ?? 0} />
            <Stat label="Facts" value={d.facts?.length ?? 0} />
          </div>
          {d.attrs && Object.keys(d.attrs).length > 0 && (
            <dl class="kv">
              {Object.entries(d.attrs).map(([k, v]) => (
                <div key={k}>
                  <dt>{k.replaceAll("_", " ")}</dt>
                  <dd>{v}</dd>
                </div>
              ))}
            </dl>
          )}
          {d.timeline && d.timeline.length > 0 && (
            <>
              <h3>Latest</h3>
              <ol class="events">
                {d.timeline.slice(-20).reverse().map((t, i) => (
                  <li key={i}>
                    <span class="mono muted">{stamp(t.ts)}</span> <Badge>{t.type}</Badge> {t.detail}
                  </li>
                ))}
              </ol>
            </>
          )}
        </>
      )}
    </Drawer>
  );
}
