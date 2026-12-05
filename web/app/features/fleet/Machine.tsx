// A machine's page: how it's doing, the roles it runs, each role's health,
// its VPN, and re-enrolling or forgetting it.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { ago, stamp } from "../../core/format";
import { go } from "../../core/route";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout, Card, EmptyState } from "../../ui/Card";
import { confirm } from "../../ui/Dialog";
import { Page } from "../../ui/Page";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";
import { toast } from "../../ui/Toast";
import { LocalAgent, LocalRoles, LocalSensor } from "./Local";
import { Onboarding, useClients } from "./Machines";
import { type Client, clientState, type Dist, type Edge, type Listener, protocolOf, roleName, roles, suggestedEndpoint, takesMachine } from "./model";

const ms = (t?: string) => (t ? Date.parse(t) : 0);

function Health({ c }: { c: Client }) {
  const rows = Object.entries(c.health ?? {});
  if (!rows.length) return <p class="muted">Nothing reported yet.</p>;
  return (
    <table class="data mini">
      <thead>
        <tr>
          <th>Role</th>
          <th>Release</th>
          <th>Up</th>
          <th class="num">Restarts</th>
          <th>Last stopped</th>
        </tr>
      </thead>
      <tbody>
        {rows.map(([r, h]) => (
          <tr key={r}>
            <td>{roleName(r)}</td>
            <td class="mono">{h.version}</td>
            <td>{h.since ? ago(Date.now() - ms(h.since)) : <span class="muted">not running</span>}</td>
            <td class="num">{Number(h.restarts ?? 0)}</td>
            <td>
              {h.last_exit && (
                <>
                  <span class="mono">{h.last_exit}</span> <span class="muted">{ago(Date.now() - ms(h.last_exit_at))}</span>
                </>
              )}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function Roles({ c, reload }: { c: Client; reload: () => void }) {
  const [picked, setPicked] = useState(c.roles ?? []);
  useEffect(() => setPicked(c.roles ?? []), [c.roles?.join()]);
  const [state, save] = useAction(async () => {
    await api.put(`clients/${encodeURIComponent(c.name)}`, { roles: picked });
    reload();
    return "Saved. The machine hears of it within seconds.";
  });
  return (
    <form data-client-roles={c.name} class="form" onSubmit={(e) => (e.preventDefault(), void save())}>
      {roles.map(([k, l, hint]) => {
        const allowed = !c.last_seen || (c.allowed ?? []).includes(k);
        return (
          <label key={k} class="role-choice">
            <input type="checkbox" name="role" value={k} checked={picked.includes(k)} onChange={(e) => setPicked(e.currentTarget.checked ? [...picked, k] : picked.filter((x) => x !== k))} />
            <span>
              <b>{l}</b> <span class="muted">{hint}</span>
              {!allowed && (
                <>
                  {" "}
                  <Badge tone="warn">this machine's -roles doesn't allow it</Badge>
                </>
              )}
            </span>
          </label>
        );
      })}
      <div class="row">
        <Button type="submit" size="sm" variant="primary" disabled={state.pending}>
          Save roles
        </Button>
        <Said state={state} />
      </div>
    </form>
  );
}

function VPN({ c, reload }: { c: Client; reload: () => void }) {
  const edges = useApi<Edge[]>("edges");
  const [edge, setEdge] = useState("");
  const [listeners, setListeners] = useState<Listener[] | null>(null);
  const [listener, setListener] = useState("");
  const [endpoint, setEndpoint] = useState("");
  const [routes, setRoutes] = useState("");
  const e = edge || edges.data?.[0]?.name || "";
  useEffect(() => {
    if (!e || c.vpn) return;
    setListeners(null);
    api
      .get<{ listeners?: Listener[] }>(`edges/${encodeURIComponent(e)}/config`)
      .then((b) => setListeners((b.listeners ?? []).filter(takesMachine)))
      .catch(() => setListeners([]));
  }, [e, !!c.vpn]);
  const l = listeners?.find((x) => x.name === listener) ?? listeners?.[0];
  useEffect(() => {
    if (l) setEndpoint((cur) => cur || suggestedEndpoint(l));
  }, [l?.name]);
  const [state, connect] = useAction(async () => {
    const rs = routes.split(",").map((x) => x.trim()).filter(Boolean);
    const r = await api.put<{ vpn: { edge: string; listener: string; address?: string }; version: number }>(`clients/${encodeURIComponent(c.name)}/vpn`, { edge: e, listener: l?.name ?? "", endpoint: endpoint.trim(), ...(rs.length ? { routes: rs } : {}) });
    reload();
    return `Connected through ${r.vpn.edge}/${r.vpn.listener}${r.vpn.address ? ` as ${r.vpn.address}` : `, as ${c.name}@client`}; signed version ${r.version} for ${r.vpn.edge}. The machine hears of it within seconds.`;
  });
  const [cstate, disconnect] = useAction(async () => {
    await api.del(`clients/${encodeURIComponent(c.name)}/vpn`);
    reload();
    return "Disconnected: its credential is gone from the edge's next configuration.";
  });
  if (!(c.roles ?? []).includes("vpn")) return <p class="muted">Give it the VPN role to connect it through an edge.</p>;
  if (c.vpn) {
    const p = protocolOf(c.vpn.protocol || "wireguard");
    return (
      <div class="stack" data-client-vpn-state>
        <p>
          Connects through{" "}
          <a href={`#/fleet/edges/${encodeURIComponent(c.vpn.edge)}`}>
            <b>{c.vpn.edge}</b>
          </a>
          /{c.vpn.listener} at <span class="mono">{c.vpn.endpoint}</span>, over {p.label || c.vpn.protocol},{" "}
          {c.vpn.address ? (
            <>
              as <span class="mono">{c.vpn.address}</span>
            </>
          ) : (
            <>
              as <span class="mono">{c.name}@client</span>, with a {p.managed || "credential"} made for this machine
            </>
          )}
          {c.vpn.routes?.length ? <>, routing {c.vpn.routes.join(", ")}</> : null}.
        </p>
        {can("admin") && (
          <div class="row">
            <Button size="sm" data-client-vpn-clear={c.name} onClick={() => void disconnect()}>
              Disconnect
            </Button>
            <Said state={cstate} />
          </div>
        )}
      </div>
    );
  }
  if (!c.vpn_key) return <p class="muted">Waiting for the machine to report its VPN key: run it with -roles including vpn.</p>;
  if (!can("admin")) return <p class="muted">Not connected to an edge.</p>;
  if (edges.data && !edges.data.length) return <p class="muted">No edges yet: give a machine the edge role, then add a listener that takes machines.</p>;
  return (
    <form data-client-vpn={c.name} class="form" onSubmit={(ev) => (ev.preventDefault(), void connect())}>
      <p class="muted">
        The listeners that take this machine: WireGuard and AmneziaWG ones, which make a peer for its key, and any with “Takes managed netgraph-clients”, which make it a credential of its own as <span class="mono">{c.name}@client</span>.
      </p>
      <div class="grid-form">
        <label class="field">
          <span>Edge</span>
          <select name="edge" class="input" required data-vpn-edge value={e} onChange={(ev) => (setEdge(ev.currentTarget.value), setListener(""), setEndpoint(""))}>
            {(edges.data ?? []).map((x) => (
              <option key={x.name} value={x.name}>
                {x.name}
              </option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Listener</span>
          <select name="listener" class="input" required data-vpn-listener value={l?.name ?? ""} onChange={(ev) => (setListener(ev.currentTarget.value), setEndpoint(""))}>
            {listeners === null && <option value="">…</option>}
            {listeners?.length === 0 && (
              <option value="" disabled>
                none takes netgraph-clients
              </option>
            )}
            {(listeners ?? []).map((x) => (
              <option key={x.name} value={x.name}>
                {x.name} ({protocolOf(x.protocol).label || x.protocol})
              </option>
            ))}
          </select>
        </label>
        <label class="field">
          <span>Endpoint</span>
          <input name="endpoint" class="input" required placeholder="vpn.example.com" autoComplete="off" value={endpoint} onInput={(ev) => setEndpoint(ev.currentTarget.value)} />
        </label>
        <label class="field">
          <span>Routes</span>
          <input name="routes" class="input" placeholder="the tunnel's subnet" autoComplete="off" value={routes} onInput={(ev) => setRoutes(ev.currentTarget.value)} />
        </label>
      </div>
      {l && (
        <p class="muted" data-vpn-listener-hint>
          It gets a {protocolOf(l.protocol).managed}.{suggestedEndpoint(l) ? ` The listener shares a port: reach it at ${suggestedEndpoint(l)}.` : ""}
        </p>
      )}
      <div class="row">
        <Button type="submit" variant="primary" disabled={state.pending || !l}>
          Connect
        </Button>
        <Said state={state} />
      </div>
    </form>
  );
}

export function MachinePage({ name }: { name: string }) {
  const cs = useClients();
  const dist = useApi<Dist>("dist").data;
  const c = cs.data?.find((x) => x.name === name);
  const [reissued, setReissued] = useState<{ client: string; token: string; url?: string; expires: number } | null>(null);
  const admin = can("admin");
  if (cs.data && !c)
    return (
      <Page title={name}>
        <EmptyState title={`No machine named ${name}`} action={<Button onClick={() => go(["fleet"])}>All machines</Button>}>
          It may have been forgotten.
        </EmptyState>
      </Page>
    );
  if (!c) return <Page title={name}><p class="muted">Loading…</p></Page>;
  const st = clientState(c, dist?.offer);
  return (
    <Page
      id="view-machine"
      title={
        <>
          <a href="#/fleet" class="crumb">
            Machines
          </a>{" "}
          / {c.name}
        </>
      }
      subtitle={
        <Badge tone={st.tone} icon>
          {st.text}
        </Badge>
      }
    >
      <div class="grid-2">
        <Card title="About">
          <dl class="kv">
            <div>
              <dt>Platform</dt>
              <dd>{[c.os, c.arch].filter(Boolean).join("/") || "not yet reported"}</dd>
            </div>
            <div>
              <dt>Client</dt>
              <dd>{c.version || "—"}</dd>
            </div>
            <div>
              <dt>Allowed here</dt>
              <dd>{(c.allowed ?? []).map(roleName).join(", ") || "—"}</dd>
            </div>
            <div>
              <dt>Runs</dt>
              <dd>
                {Object.entries(c.running ?? {})
                  .map(([r, v]) => `${roleName(r)} ${v}`)
                  .join(", ") || "nothing yet"}
              </dd>
            </div>
            <div>
              <dt>{c.local ? "Made" : "Enrolled"}</dt>
              <dd>{c.enrolled ? stamp(ms(c.enrolled)) : "not yet"}</dd>
            </div>
            <div>
              <dt>Last heard</dt>
              <dd>{c.last_seen ? ago(Date.now() - ms(c.last_seen)) : "never"}</dd>
            </div>
          </dl>
        </Card>
        {c.local ? (
          <Card title="Roles this server runs itself">
            <LocalRoles c={c} reload={cs.reload} />
          </Card>
        ) : (
          <Card title="Roles">{admin ? <Roles c={c} reload={cs.reload} /> : <p>{(c.roles ?? []).map(roleName).join(", ") || "none"}</p>}</Card>
        )}
        <Card title="Running">
          <Health c={c} />
        </Card>
        {c.local ? (
          <>
            <Card title="Its sensor">
              <LocalSensor />
            </Card>
            <Card title="Its host agent">
              <LocalAgent />
            </Card>
          </>
        ) : (
          <Card title="VPN">
            <VPN c={c} reload={cs.reload} />
          </Card>
        )}
        {admin && !c.local && (
          <Card title="Credential">
            {reissued ? (
              <Onboarding r={reissued} picked={c.roles ?? []} />
            ) : (
              <>
                <p class="muted">A new link: the machine's credential stops working until it enrolls with it.</p>
                <Button
                  size="sm"
                  data-client-reenroll={c.name}
                  onClick={async () => {
                    if (!(await confirm(`Re-enroll ${c.name}?`, { body: "Its current credential stops working until it enrolls with the new link.", ok: "Re-enroll", danger: true }))) return;
                    try {
                      setReissued(await api.post(`clients/${encodeURIComponent(c.name)}/enrollment`, { roles: c.roles }));
                      cs.reload();
                    } catch (e) {
                      toast(e instanceof Error ? e.message : String(e), "err");
                    }
                  }}
                >
                  Re-enroll
                </Button>
              </>
            )}
          </Card>
        )}
        {admin && !c.local && (
          <Card title="Forget">
            <p class="muted">Revokes its credential: what it runs stops at once, and its sensor and agent leave their lists. What they recorded stays.</p>
            <Button
              variant="danger"
              size="sm"
              data-client-forget={c.name}
              onClick={async () => {
                if (!(await confirm(`Forget ${c.name}?`, { body: "Its credential stops working at once: what it runs stops. What its sensor and agent recorded stays.", ok: "Forget", danger: true }))) return;
                try {
                  await api.del(`clients/${encodeURIComponent(c.name)}`);
                  toast(`Forgot ${c.name}.`, "ok");
                  go(["fleet"]);
                } catch (e) {
                  toast(e instanceof Error ? e.message : String(e), "err");
                }
              }}
            >
              Forget {c.name}
            </Button>
          </Card>
        )}
      </div>
      {c.awaiting_enrollment && <Callout tone="info">This machine hasn't used its link yet. Re-enroll it for a new one if that one's lost.</Callout>}
    </Page>
  );
}
