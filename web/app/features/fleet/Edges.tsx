// Edges: the netgraph-edge boxes this server controls, and each one's page:
// what it runs, its listeners, its WireGuard peers and its open sessions.
// Anyone may see which edges exist; enrolling one, and reading or writing its
// listeners, is an admin's: a configuration holds listener keys and passwords.
import { useCallback, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { download } from "../../core/csv";
import { ago, stamp } from "../../core/format";
import { go } from "../../core/route";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout, Card, EmptyState } from "../../ui/Card";
import { CodeBlock } from "../../ui/Code";
import { confirm } from "../../ui/Dialog";
import { Page } from "../../ui/Page";
import { QR } from "../../ui/QR";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";
import { toast } from "../../ui/Toast";
import { Sessions } from "../vpn/Sessions";
import { useFleetLive } from "./live";
import { capabilities, type Edge, edgeState, type Listener, problems, protocolOf, suggestedEndpoint } from "./model";

const ms = (t?: string) => (t ? Date.parse(t) : 0);

export function useEdges() {
  const e = useApi<Edge[]>("edges");
  const reload = useCallback(() => e.reload(), [e.reload]);
  useFleetLive(reload, ["edge"]);
  return e;
}

interface EdgeEnrollment {
  edge: string;
  token: string;
  controller_key: string;
}

function Issued({ r }: { r: EdgeEnrollment }) {
  return (
    <div id="edge-issued" class="stack">
      <h3>Enrollment for {r.edge}</h3>
      <p>Shown once. Put these two files on the edge, then start it within a day: the token is spent on first contact, and expires unspent after 24 hours.</p>
      <CodeBlock label="/etc/netgraph-edge/enroll.token" text={r.token} />
      <CodeBlock label="/etc/netgraph-edge/controller.pub" text={r.controller_key.trim()} />
      <CodeBlock
        label="Then run"
        text={`netgraph-edge run -server ${location.origin} -name ${r.edge} \\\n  -controller-key /etc/netgraph-edge/controller.pub \\\n  -enroll-token-file /etc/netgraph-edge/enroll.token`}
      />
    </div>
  );
}

export function Edges() {
  const es = useEdges();
  const [name, setName] = useState("");
  const [issued, setIssued] = useState<EdgeEnrollment | null>(null);
  const [state, enroll] = useAction(async () => {
    const r = await api.post<EdgeEnrollment>(`edges/${encodeURIComponent(name.trim())}/enrollment`, {});
    setIssued(r);
    es.reload();
    return `Enrolled ${r.edge}. Copy its token now: it isn't shown again.`;
  });
  const list = es.data ?? [];
  return (
    <div id="edges-body" class="stack">
      <p class="muted">
        Edges run the VPN listeners this server signs for them. Each confirms what it runs; one that can't reach the server after a change puts the previous configuration back by itself. A new edge is easiest as a machine with the edge role: one link onboards it, and it's updated with the server.
      </p>
      {es.data && !list.length && (
        <EmptyState title="No edges yet" action={can("admin") && <Button variant="primary" onClick={() => go(["fleet"], { add: "1" })}>Add a machine as an edge</Button>}>
          An edge runs VPN listeners: AnyConnect, WireGuard, IKEv2 and more.
        </EmptyState>
      )}
      {list.length > 0 && (
        <div class="table-scroll">
          <table class="data edges">
            <thead>
              <tr>
                <th>Edge</th>
                <th>State</th>
                <th>Enrolled</th>
                <th class="num">Given</th>
                <th>Confirmed</th>
              </tr>
            </thead>
            <tbody>
              {list.map((e) => {
                const st = edgeState(e);
                const probs = problems(e);
                return (
                  <tr key={e.name} data-edge={e.name} class="openable" tabIndex={0} onClick={() => go(["fleet", "edges", e.name])} onKeyDown={(ev) => ev.key === "Enter" && go(["fleet", "edges", e.name])}>
                    <td>
                      <b>{e.name}</b>
                    </td>
                    <td>
                      <Badge tone={st.tone} icon>
                        {st.text}
                      </Badge>
                      {!!probs.length && (
                        <ul class="sub tight">
                          {probs.map((p) => (
                            <li key={p}>{p}</li>
                          ))}
                        </ul>
                      )}
                    </td>
                    <td>{e.enrolled ? stamp(ms(e.enrolled)) : ""}</td>
                    <td class="num">{e.version ? Number(e.version) : ""}</td>
                    <td>
                      {e.confirmed_at && (
                        <>
                          {Number(e.confirmed_version)} <span class="muted">{ago(Date.now() - ms(e.confirmed_at))}</span>
                        </>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {can("admin") && (
        <Card title="Enroll a standalone edge">
          <form data-edge-enroll-form class="row" onSubmit={(e) => (e.preventDefault(), void enroll())}>
            <input name="name" class="input" required pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,63}" placeholder="branch-1" autoComplete="off" aria-label="Edge name" value={name} onInput={(e) => setName(e.currentTarget.value)} />
            <Button type="submit">Enroll</Button>
            <Said state={state} />
          </form>
          {issued && <Issued r={issued} />}
        </Card>
      )}
    </div>
  );
}

interface Peer {
  id: number;
  name: string;
  listener: string;
  address: string;
  public_key: string;
  created: string;
}
interface Made {
  peer: Peer;
  config: string;
  version: number;
}

function Peers({ edge, listeners }: { edge: string; listeners: Listener[] }) {
  const ps = useApi<Peer[]>(`edges/${encodeURIComponent(edge)}/peers`);
  const wg = listeners.filter((l) => l.protocol === "wireguard");
  const [f, setF] = useState({ listener: "", name: "", endpoint: "", routes: "" });
  const [made, setMade] = useState<Made | null>(null);
  const [state, make] = useAction(async () => {
    const routes = f.routes.split(",").map((x) => x.trim()).filter(Boolean);
    const r = await api.post<Made>(`edges/${encodeURIComponent(edge)}/peers`, { listener: f.listener || wg[0]?.name, name: f.name.trim(), endpoint: f.endpoint.trim(), ...(routes.length ? { routes } : {}) });
    setMade(r);
    ps.reload();
    return `Made ${r.peer.name}; signed version ${r.version} for ${edge}.`;
  });
  return (
    <Card title="WireGuard peers">
      <p class="muted">Profiles for devices that aren't netgraph machines: a phone, a laptop with the WireGuard app.</p>
      {(ps.data ?? []).length ? (
        <table class="data mini peers">
          <thead>
            <tr>
              <th>Peer</th>
              <th>Listener</th>
              <th>Address</th>
              <th>Key</th>
              <th>Made</th>
              <th />
            </tr>
          </thead>
          <tbody>
            {ps.data!.map((p) => (
              <tr key={p.id}>
                <td>
                  <b>{p.name}</b>
                </td>
                <td>{p.listener}</td>
                <td class="mono">{p.address}</td>
                <td class="mono" title={p.public_key}>
                  {p.public_key.slice(0, 10)}…
                </td>
                <td>{stamp(ms(p.created))}</td>
                <td>
                  <Button
                    size="sm"
                    data-peer-delete={p.id}
                    onClick={async () => {
                      if (!(await confirm(`Delete ${p.name}?`, { body: `Its profile stops working when ${edge} takes the new configuration.`, ok: "Delete", danger: true }))) return;
                      try {
                        const r = await api.del<{ version: number }>(`edges/${encodeURIComponent(edge)}/peers/${p.id}`);
                        toast(`Deleted ${p.name}; signed version ${r.version} for ${edge}.`, "ok");
                        ps.reload();
                      } catch (e) {
                        toast(e instanceof Error ? e.message : String(e), "err");
                      }
                    }}
                  >
                    Delete
                  </Button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      ) : (
        <p class="muted">None yet.</p>
      )}
      {wg.length ? (
        <form data-peer-form={edge} class="row" onSubmit={(e) => (e.preventDefault(), void make())}>
          <select name="listener" class="input" required aria-label="Listener" value={f.listener || wg[0]!.name} onChange={(e) => setF({ ...f, listener: e.currentTarget.value })}>
            {wg.map((l) => (
              <option key={l.name} value={l.name}>
                {l.name}
              </option>
            ))}
          </select>
          <input name="name" class="input" required placeholder="carol-laptop" aria-label="Peer" autoComplete="off" value={f.name} onInput={(e) => setF({ ...f, name: e.currentTarget.value })} />
          <input name="endpoint" class="input" required placeholder="vpn.example.com" aria-label="Endpoint" autoComplete="off" value={f.endpoint} onInput={(e) => setF({ ...f, endpoint: e.currentTarget.value })} />
          <input name="routes" class="input" placeholder="the tunnel's subnet" aria-label="Routes" autoComplete="off" value={f.routes} onInput={(e) => setF({ ...f, routes: e.currentTarget.value })} />
          <Button type="submit">Make a profile</Button>
          <Said state={state} />
        </form>
      ) : (
        <p class="muted">Add a WireGuard listener to make peers.</p>
      )}
      {made && (
        <div data-peer-made class="stack">
          <p>
            The profile for <b>{made.peer.name}</b>, at {made.peer.address}. Shown once: the server doesn't keep its private key.
          </p>
          <div class="onboard">
            <div class="grow stack">
              <CodeBlock label={`${made.peer.name}.conf`} text={made.config} />
              <pre hidden data-peer-config>
                {made.config}
              </pre>
              <Button size="sm" data-peer-download={made.peer.name} onClick={() => download(`${made.peer.name}.conf`, made.config, "text/plain")}>
                Download {made.peer.name}.conf
              </Button>
            </div>
            <QR text={made.config} label={`${made.peer.name}'s WireGuard profile, as a QR code`} data-peer-qr />
          </div>
          <p class="muted">Or scan it with the WireGuard app. The code holds the private key: show it only to the device it's for.</p>
        </div>
      )}
    </Card>
  );
}

export function EdgePage({ name }: { name: string }) {
  const es = useEdges();
  const e = es.data?.find((x) => x.name === name);
  const admin = can("admin");
  const cfg = useApi<{ listeners?: Listener[] }>(admin ? `edges/${encodeURIComponent(name)}/config` : null);
  const [reissued, setReissued] = useState<EdgeEnrollment | null>(null);
  if (es.data && !e)
    return (
      <Page title={name}>
        <EmptyState title={`No edge named ${name}`} action={<Button onClick={() => go(["fleet", "edges"])}>All edges</Button>} />
      </Page>
    );
  if (!e) return <Page title={name}><p class="muted">Loading…</p></Page>;
  const st = edgeState(e);
  const probs = problems(e);
  const listeners = cfg.data?.listeners ?? [];
  return (
    <Page
      id="view-edge"
      title={
        <>
          <a href="#/fleet/edges" class="crumb">
            Edges
          </a>{" "}
          / {e.name}
        </>
      }
      subtitle={
        <Badge tone={st.tone} icon>
          {st.text}
        </Badge>
      }
      actions={
        admin && (
          <Button variant="primary" data-edge-listeners={e.name} onClick={() => go(["vpn", "listeners", e.name])}>
            Edit listeners
          </Button>
        )
      }
    >
      {!!probs.length && (
        <Callout tone="err" title="What's wrong now">
          <ul class="tight">
            {probs.map((p) => (
              <li key={p}>{p}</li>
            ))}
          </ul>
        </Callout>
      )}
      <div class="grid-2">
        <Card title="Configuration">
          <dl class="kv">
            <div>
              <dt>Enrolled</dt>
              <dd>{e.enrolled ? stamp(ms(e.enrolled)) : "not yet"}</dd>
            </div>
            <div>
              <dt>Given</dt>
              <dd>{e.version ? `version ${e.version}` : "nothing yet"}</dd>
            </div>
            <div>
              <dt>Confirmed</dt>
              <dd>{e.confirmed_at ? `version ${e.confirmed_version}, ${ago(Date.now() - ms(e.confirmed_at))}` : "not yet"}</dd>
            </div>
          </dl>
          <p class="muted">Each version is signed for this edge. An edge that can't confirm one within a minute puts the previous back by itself, and doesn't try it again.</p>
        </Card>
        <Card title="Listeners">
          {!admin ? (
            <p class="muted">An admin reads an edge's listeners: they hold keys and passwords.</p>
          ) : listeners.length ? (
            <ul class="listener-list">
              {listeners.map((l) => (
                <li key={l.name}>
                  <b>{l.name}</b> <Badge>{protocolOf(l.protocol).label || l.protocol}</Badge>
                  {l.managed_clients && <Badge tone="info">takes machines</Badge>}
                  {suggestedEndpoint(l) && <span class="mono muted"> {suggestedEndpoint(l)}</span>}
                  <div class="sub">{capabilities(l.protocol)}</div>
                </li>
              ))}
            </ul>
          ) : (
            <EmptyState title="No listeners yet" action={<Button variant="primary" icon="plus" onClick={() => go(["vpn", "listeners", e.name])}>Add a listener</Button>} />
          )}
        </Card>
      </div>
      {admin && <Peers edge={e.name} listeners={listeners} />}
      <Card title="Open sessions">
        <Sessions edge={e.name} />
      </Card>
      {admin && (
        <div class="grid-2">
          <Card title="Credential">
            {reissued ? (
              <Issued r={reissued} />
            ) : (
              <>
                <p class="muted">A new token: the edge's current credential stops working until it enrolls with it.</p>
                <Button
                  size="sm"
                  data-edge-enroll={e.name}
                  onClick={async () => {
                    if (!(await confirm(`Re-enroll ${e.name}?`, { body: "Its current credential stops working until it enrolls with the new token.", ok: "Re-enroll", danger: true }))) return;
                    try {
                      setReissued(await api.post(`edges/${encodeURIComponent(e.name)}/enrollment`, {}));
                    } catch (err) {
                      toast(err instanceof Error ? err.message : String(err), "err");
                    }
                  }}
                >
                  Re-enroll
                </Button>
              </>
            )}
          </Card>
          <Card title="Forget">
            <p class="muted">Its credential and configuration are deleted; the edge keeps running what it has until it restarts.</p>
            <Button
              size="sm"
              variant="danger"
              data-edge-delete={e.name}
              onClick={async () => {
                if (!(await confirm(`Forget ${e.name}?`, { body: "Its credential and configuration are deleted; the edge keeps running what it has until it restarts.", ok: "Forget", danger: true }))) return;
                try {
                  await api.del(`edges/${encodeURIComponent(e.name)}`);
                  toast(`Forgot ${e.name}.`, "ok");
                  go(["fleet", "edges"]);
                } catch (err) {
                  toast(err instanceof Error ? err.message : String(err), "err");
                }
              }}
            >
              Forget {e.name}
            </Button>
          </Card>
        </div>
      )}
    </Page>
  );
}
