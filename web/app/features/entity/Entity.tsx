// What a row or a node opens, beside the page: a thing's details (a device's
// name, type, owner and groups can be changed here), an edge's connections,
// or a device's "N more". Everything shown came off the network: text only.
import { signal } from "@preact/signals";
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { filterTerm, kindWords, toggleTerm } from "../../core/filters";
import { bytes, stamp } from "../../core/format";
import { go, route, setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { can } from "../../core/auth";
import { filter, refresh, setFilter, when } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout } from "../../ui/Card";
import { Drawer } from "../../ui/Drawer";
import { toast } from "../../ui/Toast";
import { DirBadge, hostPort } from "../cells";
import { type Flow, peerID } from "../activity/Connections";
import { type Device, typeName, typeNames } from "../devices/Devices";
import { openNote, openWhatIf } from "../dialogs/dialogs";
import { blockPolicy } from "../map/graphs";
import { type Anomaly, expanded, graph, type GraphEdge, nodeLabel, openEdge, opts } from "../map/state";
import { follow } from "../recorder/state";
import { addEdge, draft, saveDraft } from "../rules/policy";
import { openAutopsy, openIncident } from "./Autopsy";
import { FindingPanel } from "../findings/Findings";
import { AgentPanel, SensorPanel } from "../fleet/Sensors";
import { SessionPanel } from "../vpn/Sessions";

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
}
interface Detail {
  id: string;
  kind: string;
  key: string;
  label: string;
  first_seen: number;
  last_seen: number;
  attrs?: Record<string, string>;
  device?: Device & { type_why?: Array<{ signal: string; value: string; says: string; weight: number }> };
  facts?: Fact[];
  flows?: Flow[];
  timeline?: Array<{ ts: number; type: string; detail: string }>;
}

// The anomaly a finding opened this with, if one did.
export const openAnomaly = signal<Anomaly | null>(null);

const fail = (e: unknown) => toast(e instanceof Error ? e.message : String(e), "err");

// Link opens another thing's details.
function Link({ id, children }: { id: string; children: preact.ComponentChildren }) {
  return (
    <a href={`#open=${encodeURIComponent(id)}`} data-id={id} onClick={(e) => (e.preventDefault(), setQuery({ open: id }))}>
      {children}
    </a>
  );
}

const hiddenAttrs = new Set(["user_label", "auto_label", "user_type", "owner", "groups", "same_as", "not_same_as", "link_copied"]);
const attrValue = (k: string, v: string) => (/^(joined|first_seen|last_seen)$/.test(k) && /^\d{12,14}$/.test(v) ? stamp(Number(v)) : v);
const signalNames: Record<string, string> = { vendor: "maker", hostname: "name", service: "announces", model: "model", fingerprint: "DHCP or TLS fingerprint", user_agent: "browser", upnp: "UPnP", port: "answers on", role: "role" };

function filterFor(d: Detail): string {
  if (d.kind === "site") return `domain:*${d.key}`;
  return filterTerm(`${d.kind}:${d.key}`);
}

function Rename({ d, done }: { d: Detail; done: () => void }) {
  const user = d.attrs?.user_label ?? "";
  const auto = d.attrs?.auto_label ?? "";
  const [v, setV] = useState(user);
  const [said, setSaid] = useState("");
  useEffect(() => setV(user), [user]);
  const save = async (label: string) => {
    setSaid("Saving…");
    try {
      await api.put(`devices/${encodeURIComponent(d.key)}/label`, { label });
      setSaid("");
      done();
    } catch (e) {
      setSaid(e instanceof Error ? e.message : String(e));
    }
  };
  return (
    <form class="rename row" autoComplete="off" onSubmit={(e) => (e.preventDefault(), void save((e.currentTarget.elements.namedItem("label") as HTMLInputElement).value.trim()))}>
      <input name="label" class="input grow" maxLength={64} aria-label="Device name" value={v} placeholder={user ? auto : d.label || "Name this device"} onInput={(e) => setV(e.currentTarget.value)} />
      <Button type="submit" size="sm">
        Rename
      </Button>
      {user && (
        <Button size="sm" data-clear onClick={() => void save("")}>
          Use “{auto || d.key}”
        </Button>
      )}
      <output class="muted">{said}</output>
    </form>
  );
}

function Profile({ d, done }: { d: Detail; done: () => void }) {
  const a = d.attrs ?? {};
  const [type, setType] = useState(a.user_type ?? "");
  const [owner, setOwner] = useState(a.owner ?? "");
  const [groups, setGroups] = useState((a.groups ?? "").replaceAll(",", " "));
  const [said, setSaid] = useState("");
  const auto = d.device?.type && !d.device.user_type ? ` (${typeName(d.device.type)})` : "";
  return (
    <form
      class="profile"
      autoComplete="off"
      onSubmit={async (e) => {
        e.preventDefault();
        try {
          await api.put(`devices/${encodeURIComponent(d.key)}/profile`, { type, owner, groups: groups.split(/[\s,]+/).filter(Boolean) });
          setSaid("Saved");
          done();
        } catch (err) {
          setSaid(err instanceof Error ? err.message : String(err));
        }
      }}
    >
      <label class="field">
        <span>Type</span>
        <select name="type" class="input" value={type} onChange={(e) => setType(e.currentTarget.value)}>
          <option value="">Automatic{auto}</option>
          {Object.entries(typeNames).map(([k, v]) => (
            <option key={k} value={k}>
              {v}
            </option>
          ))}
        </select>
      </label>
      <label class="field">
        <span>Owner</span>
        <input name="owner" class="input" maxLength={64} value={owner} placeholder="Alice" onInput={(e) => setOwner(e.currentTarget.value)} />
      </label>
      <label class="field">
        <span>Groups</span>
        <input name="groups" class="input" maxLength={200} value={groups} placeholder="iot guests" onInput={(e) => setGroups(e.currentTarget.value)} />
      </label>
      <div class="row">
        <Button type="submit" size="sm">
          Save
        </Button>
        <output class="muted">{said}</output>
      </div>
    </form>
  );
}

function AnomalyBox({ id }: { id: string }) {
  const a = openAnomaly.value;
  const flagged = a ? [a.summary, ...Object.entries(a.evidence ?? {}).map(([k, v]) => `${k}: ${String(v)}`)] : graph.value?.nodes?.find((n) => n.id === id)?.attrs?.anomalies?.split("\n");
  if (!flagged?.length) return null;
  return (
    <div class="anomaly-box">
      <b>{a ? `${a.severity} ${a.kind.replaceAll("_", " ")}` : "Anomalies"}</b>
      <ul class="tight">
        {flagged.map((l, i) => (
          <li key={i}>{l}</li>
        ))}
      </ul>
      {a && can("operator") && (
        <div class="row">
          <Button size="sm" id="autopsy-anomaly" onClick={() => void openAutopsy(a)}>
            Autopsy
          </Button>
          <Button
            size="sm"
            id="save-incident"
            onClick={async () => {
              try {
                const inc = await api.post<{ id: number }>("incidents", { anomaly: a, title: a.summary || a.kind });
                toast(`Incident #${inc.id} saved`, "ok");
              } catch (e) {
                fail(e);
              }
            }}
          >
            Save incident
          </Button>
          <Button size="sm" id="mute-anomaly" onClick={() => void muteFinding(a).then(() => setQuery({ open: null }))}>
            Mute this for 1 hour
          </Button>
        </div>
      )}
    </div>
  );
}

export async function muteFinding(a: Anomaly): Promise<void> {
  try {
    await api.post("anomalies/mute", { kind: a.kind, device: a.device ?? "", entity: a.entity ?? "", until: Date.now() + 3600_000, note: "muted from the web UI" });
    toast("Muted for 1 hour", "ok");
    refresh();
  } catch (e) {
    fail(e);
  }
}

function FlowLine({ f }: { f: Flow }) {
  const dev = f.device_name || (f.direction === "in" ? f.server_ip : f.client_ip);
  return (
    <li>
      <time>{when(f.first_seen)}</time> <DirBadge d={f.direction} />{" "}
      {f.direction === "in" ? (
        <>
          <Link id={peerID(f)}>{hostPort(f.client_ip, f.client_port)}</Link> → {dev}:{f.server_port}/{f.proto}
          {f.name && <span class="muted"> for {f.name}</span>}
        </>
      ) : (
        <>
          {dev} → <Link id={peerID(f)}>{f.name || f.server_ip}</Link>:{f.server_port}/{f.proto}
        </>
      )}
      {f.process && (
        <>
          {" "}
          <Badge>{f.process}</Badge>
        </>
      )}{" "}
      {f.state && <Badge>{f.state}</Badge>}
      {f.closed && <Badge>{f.end_reason || "closed"}</Badge>}{" "}
      <span class="muted">
        sent {bytes(f.bytes_out)} · received {bytes(f.bytes_in)}
      </span>
    </li>
  );
}

function EntityPanel({ id }: { id: string }) {
  const e = useApi<Detail>("entity", { query: { id }, window: true });
  const d = e.data;
  const reload = () => (e.reload(), refresh());
  useEffect(() => {
    if (d?.kind === "device") document.title = `${d.label || d.key} · netgraph`;
  }, [d]);
  const term = d ? filterFor(d) : "";
  const dev = d?.device;
  return (
    <Drawer title={d?.label || d?.key || id} onClose={() => ((openAnomaly.value = null), setQuery({ open: null }))}>
      <AnomalyBox id={id} />
      <div class="mono muted">{d?.id ?? id}</div>
      {e.error && <Callout tone="err">{e.error}</Callout>}
      {e.loading && !d && <p class="muted">Loading {id}…</p>}
      {d && (
        <>
          {d.kind === "process" && (
            <p>
              A program on <Link id={d.attrs?.device ?? ""}>{nodeLabel(d.attrs?.device ?? "") || (d.attrs?.device ?? "").slice(7)}</Link>, as its host agent{d.attrs?.agent && <b> {d.attrs.agent}</b>} reported it. Matched to the sensor's connections by addresses and ports.
            </p>
          )}
          {d.kind === "device" && (
            <p>
              <a href={`#/devices/passport?device=${encodeURIComponent(d.id)}`} data-passport={d.id} onClick={(ev) => (ev.preventDefault(), go(["devices", "passport"], { device: d.id }))}>
                Open its passport →
              </a>
            </p>
          )}
          {d.kind === "device" && can("operator") && <Rename d={d} done={reload} />}
          {d.kind === "device" && can("operator") && <Profile d={d} done={reload} />}
          <dl class="kv">
            <div>
              <dt>first seen</dt>
              <dd>{stamp(d.first_seen)}</dd>
            </div>
            <div>
              <dt>last seen</dt>
              <dd>{stamp(d.last_seen)}</dd>
            </div>
            {dev && (
              <>
                <div>
                  <dt>type</dt>
                  <dd>{dev.type ? typeName(dev.type) : "unknown"}</dd>
                </div>
                <div>
                  <dt>addresses</dt>
                  <dd class="mono">{(dev.ips ?? []).join(", ")}</dd>
                </div>
                <div>
                  <dt>hostnames</dt>
                  <dd>{(dev.hostnames ?? []).join(", ")}</dd>
                </div>
                <div>
                  <dt>services</dt>
                  <dd>{(dev.services ?? []).join(", ")}</dd>
                </div>
                {!!dev.serves?.length && (
                  <div>
                    <dt>serves</dt>
                    <dd class="mono">{dev.serves.join(", ")}</dd>
                  </div>
                )}
                <div>
                  <dt>traffic</dt>
                  <dd>
                    sent {bytes(dev.bytes_out)} · received {bytes(dev.bytes_in)} · {dev.flows} conns{dev.inbound ? ` (${dev.inbound} from outside)` : ""} · {dev.dns_queries} lookups
                  </dd>
                </div>
              </>
            )}
            {Object.entries(d.attrs ?? {})
              .filter(([k]) => !hiddenAttrs.has(k))
              .map(([k, v]) => (
                <div key={k}>
                  <dt>{k}</dt>
                  <dd class={String(v).includes("\n") ? "lines" : undefined}>{attrValue(k, String(v))}</dd>
                </div>
              ))}
          </dl>
          {dev && (
            <details class="why-box">
              <summary>Why this type</summary>
              {dev.user_type ? <p class="muted">You set this{dev.type_why?.length ? "; the signals below are what the classifier saw." : "."}</p> : dev.type_why?.length ? <p class="muted">Devices can claim anything, so this is a judgement, not a fact.</p> : <p class="muted">Nothing it said about itself points to a type.</p>}
              {!!dev.type_why?.length && (
                <ul class="tight">
                  {dev.type_why.map((r, i) => (
                    <li key={i}>
                      <span class="muted">{signalNames[r.signal] ?? r.signal}</span> {r.value}{" "}
                      <span class="muted">
                        → {typeName(r.says)}
                        {r.weight >= 8 ? ", strongly" : ""}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </details>
          )}
          {!!d.facts?.length && (
            <>
              <h3>Relationships in this window</h3>
              <ul class="tight lines-list">
                {d.facts.map((f, i) => {
                  const out = f.src === d.id;
                  return (
                    <li key={i}>
                      <time>
                        {when(f.first_seen)}–{when(f.last_seen)}
                      </time>{" "}
                      <Badge>{f.rel}</Badge> {out ? "→" : "←"} {out ? <Link id={f.dst}>{f.dst_label || f.dst}</Link> : <Link id={f.src}>{f.src_label || f.src}</Link>}{" "}
                      <span class="muted">
                        ×{f.count} {f.source}
                      </span>
                    </li>
                  );
                })}
              </ul>
            </>
          )}
          {!!d.flows?.length && (
            <>
              <h3>Connections</h3>
              <ul class="tight lines-list">
                {d.flows.slice(0, 100).map((f, i) => (
                  <FlowLine key={i} f={f} />
                ))}
              </ul>
            </>
          )}
          {!!d.timeline?.length && (
            <>
              <h3>Timeline</h3>
              <ul class="tight lines-list">
                {d.timeline.slice(-300).map((t, i) => (
                  <li key={i}>
                    <time>{when(t.ts)}</time> <Badge>{t.type}</Badge> {t.detail}
                  </li>
                ))}
              </ul>
            </>
          )}
        </>
      )}
      <div class="row">
        {term && (
          <Button size="sm" data-filter={term} onClick={() => setFilter(term)}>
            Filter the window to this {kindWords[d?.kind ?? ""] ?? d?.kind}
          </Button>
        )}
        <Button size="sm" data-follow={id} onClick={() => follow(id)}>
          Follow in Recorder
        </Button>
        {can("operator") && (
          <Button size="sm" onClick={() => openNote(id)}>
            Add a note
          </Button>
        )}
      </div>
    </Drawer>
  );
}

// addEdgeToPolicy makes a rule for an edge in the builder's draft, and says
// what it would do in this window.
export async function addEdgeToPolicy(e: GraphEdge, action: "allow" | "deny"): Promise<void> {
  const p = structuredClone(draft.peek());
  if (!addEdge(p, e, action, nodeLabel)) {
    toast(`A rule can't name ${nodeLabel(e.from)} or ${nodeLabel(e.to)}: write one by hand in Rules.`, "err");
    return;
  }
  saveDraft(p);
  try {
    const q = new URLSearchParams(route.peek().query);
    const r = await api.post<{ summary?: { blocked?: number; essential?: number } }>("whatif", { policy: p, from: q.get("from") ?? String(Date.now() - 3600_000), to: q.get("to") ?? String(Date.now()) });
    toast(`${action === "deny" ? "Denied" : "Allowed"} in the policy: it would stop ${r.summary?.blocked ?? 0} connections here, ${r.summary?.essential ?? 0} essential. See Rules.`, "ok", 7000);
  } catch (err) {
    fail(err);
  }
}

function EdgePanel({ e }: { e: GraphEdge }) {
  const q: Record<string, string> = {};
  for (const id of [e.from, e.to]) {
    const t = filterTerm(id);
    const i = t.indexOf(":");
    if (t && !t.includes(" ")) q[t.slice(0, i)] = t.slice(i + 1);
  }
  const flows = useApi<Flow[]>(e.rel === "connects" ? "flows" : null, { window: true, query: { ...q, limit: 200 } });
  const dns = useApi<Array<{ ts: number; qname: string; qtype: string; rcode: string }>>(e.rel === "queried" ? "dns" : null, { window: true, query: { ...q, limit: 200 } });
  const both = [filterTerm(e.from), filterTerm(e.to)].filter(Boolean).join(" ");
  const stats = [
    e.ports?.length ? e.ports.join(", ") : "",
    e.bytes_out || e.bytes_in ? `up ${bytes(e.bytes_out)} · down ${bytes(e.bytes_in)}` : "",
    e.count ? `${e.count} ${e.rel === "connects" ? "connections" : "times"}${e.peak ? `, peak ${e.peak} open` : ""}` : "",
  ].filter(Boolean);
  return (
    <Drawer title={`${nodeLabel(e.from)} → ${nodeLabel(e.to)}`} onClose={() => (openEdge.value = null)}>
      {stats.map((s) => (
        <div key={s} class="muted">
          {s}
        </div>
      ))}
      <div class="row">
        {both && (
          <Button size="sm" data-filter={both} onClick={() => setFilter(both)}>
            Filter the window to these
          </Button>
        )}
        {e.rel === "connects" && (
          <>
            <Button size="sm" data-whatif onClick={() => openWhatIf(blockPolicy(e))}>
              What if this were blocked?
            </Button>
            <Button size="sm" data-policy="allow" onClick={() => void addEdgeToPolicy(e, "allow")}>
              Allow in the policy
            </Button>
            <Button size="sm" data-policy="deny" onClick={() => void addEdgeToPolicy(e, "deny")}>
              Deny in the policy
            </Button>
          </>
        )}
      </div>
      <div id="edge-rows">
        {e.rel === "connects" &&
          (flows.data ? (
            flows.data.length ? (
              <>
                <h3>Connections</h3>
                <ul class="tight lines-list">
                  {flows.data.map((f, i) => (
                    <FlowLine key={i} f={f} />
                  ))}
                </ul>
              </>
            ) : (
              <p class="muted">No connections found for this edge.</p>
            )
          ) : (
            <p class="muted">{flows.error ?? "Loading…"}</p>
          ))}
        {e.rel === "queried" &&
          (dns.data ? (
            dns.data.length ? (
              <>
                <h3>Lookups</h3>
                <ul class="tight lines-list">
                  {dns.data.map((x, i) => (
                    <li key={i}>
                      <time>{when(x.ts)}</time> {x.qname}{" "}
                      <span class="muted">
                        {x.qtype} {x.rcode}
                      </span>
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <p class="muted">No lookups found for this edge.</p>
            )
          ) : (
            <p class="muted">{dns.error ?? "Loading…"}</p>
          ))}
        {e.rel !== "connects" && e.rel !== "queried" && !!e.attrs && (
          <dl class="kv">
            {Object.entries(e.attrs).map(([k, v]) => (
              <div key={k}>
                <dt>{k}</dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        )}
      </div>
    </Drawer>
  );
}

// RestPanel explains a "N more destinations" (or clients) node: what Top N
// left out for one device, and the ways to see it.
function RestPanel({ id }: { id: string }) {
  const n = graph.value?.nodes?.find((x) => x.id === id);
  const clients = id.startsWith("other:clients:");
  const dev = n?.attrs?.device ?? id.slice(clients ? "other:clients:".length : "other:".length);
  const what = clients ? "clients" : "destinations";
  const devFilter = dev.startsWith("device:") ? dev : `ip:${dev.slice(3)}`;
  const traffic = clients ? `they sent ${bytes(n?.bytes_out ?? 0)} and received ${bytes(n?.bytes_in ?? 0)}` : `the device sent ${bytes(n?.bytes_out ?? 0)} and received ${bytes(n?.bytes_in ?? 0)}`;
  return (
    <Drawer title={n?.label ?? `More ${what}`} onClose={() => setQuery({ open: null })}>
      <div class="muted">
        {clients ? "connecting to" : "of"} {nodeLabel(dev)}
      </div>
      <p>
        Top {opts.value.top} draws each device's busiest {what}; these {n?.attrs?.[what] ?? ""} are left out: {traffic}.
      </p>
      <div class="row">
        <Button size="sm" data-expand={id} onClick={() => (expanded.value = new Set([...expanded.peek(), id]))}>
          Show all of them here
        </Button>
        <Button size="sm" onClick={() => setQuery({ open: dev })}>
          Details of {nodeLabel(dev)}
        </Button>
        <Button size="sm" onClick={() => setFilter(toggleTerm(filter.peek(), `${devFilter} dir:${clients ? "in" : "out"}`))}>
          Filter the window to these {what}
        </Button>
      </div>
    </Drawer>
  );
}

// Panel is what's open beside the page, if anything.
export function Panel() {
  const e = openEdge.value;
  const id = route.value.query.get("open");
  if (e) return <EdgePanel e={e} />;
  if (!id) return null;
  if (id.startsWith("other:")) return <RestPanel id={id} />;
  if (id.startsWith("incident:")) return <IncidentOpener id={Number(id.slice("incident:".length))} />;
  if (id.startsWith("vpn:")) return <SessionPanel key={id} id={Number(id.slice("vpn:".length))} />;
  if (id.startsWith("sensor:")) return <SensorPanel key={id} name={id.slice("sensor:".length)} />;
  if (id.startsWith("agent:")) return <AgentPanel key={id} name={id.slice("agent:".length)} />;
  if (id.startsWith("finding:")) return <FindingPanel key={id} id={Number(id.slice("finding:".length))} />;
  return <EntityPanel key={id} id={id.replace(/^(dests|clients):/, "")} />;
}

// An incident opens as its autopsy, and leaves the link.
function IncidentOpener({ id }: { id: number }) {
  useEffect(() => {
    setQuery({ open: null });
    if (id) void openIncident(id);
  }, [id]);
  return null;
}
