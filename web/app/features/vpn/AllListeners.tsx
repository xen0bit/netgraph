// VPN → Listeners: every edge's listeners in one list, and the way to each
// edge's editor. An admin's: a configuration holds keys and passwords.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { go } from "../../core/route";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Card, EmptyState } from "../../ui/Card";
import { useEdges } from "../fleet/Edges";
import { capabilities, edgeState, type Listener, protocolOf, suggestedEndpoint } from "../fleet/model";

export function AllListeners() {
  const es = useEdges();
  const [byEdge, setByEdge] = useState<Record<string, Listener[]>>({});
  const names = (es.data ?? []).map((e) => e.name).join(",");
  useEffect(() => {
    if (!can("admin")) return;
    for (const e of es.data ?? []) {
      api
        .get<{ listeners?: Listener[] }>(`edges/${encodeURIComponent(e.name)}/config`)
        .then((b) => setByEdge((m) => ({ ...m, [e.name]: b.listeners ?? [] })))
        .catch(() => undefined);
    }
  }, [names]);
  if (!can("admin")) return <p class="muted">An admin reads and writes listeners: they hold keys and passwords.</p>;
  if (es.data && !es.data.length)
    return (
      <EmptyState title="No edges yet" action={<Button variant="primary" onClick={() => go(["fleet"], { add: "1" })}>Add a machine as an edge</Button>}>
        Listeners run on edges: give a machine the edge role first.
      </EmptyState>
    );
  return (
    <div class="stack">
      {(es.data ?? []).map((e) => {
        const st = edgeState(e);
        const ls = byEdge[e.name];
        return (
          <Card
            key={e.name}
            title={
              <>
                <a href={`#/fleet/edges/${encodeURIComponent(e.name)}`}>{e.name}</a>{" "}
                <Badge tone={st.tone} icon>
                  {st.text}
                </Badge>
              </>
            }
            actions={
              <Button size="sm" variant="primary" data-edge-listeners={e.name} onClick={() => go(["vpn", "listeners", e.name])}>
                Edit listeners
              </Button>
            }
          >
            {!ls ? (
              <p class="muted">Loading…</p>
            ) : ls.length ? (
              <ul class="listener-list">
                {ls.map((l) => (
                  <li key={l.name}>
                    <b>{l.name}</b> <Badge>{protocolOf(l.protocol).label || l.protocol}</Badge>
                    {l.managed_clients && <Badge tone="info">takes machines</Badge>}
                    {suggestedEndpoint(l) && <span class="mono muted"> {suggestedEndpoint(l)}</span>}
                    <div class="sub">{capabilities(l.protocol)}</div>
                  </li>
                ))}
              </ul>
            ) : (
              <p class="muted">No listeners yet.</p>
            )}
          </Card>
        );
      })}
    </div>
  );
}
