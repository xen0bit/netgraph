// Fleet → Machines: every machine running netgraph-client, what it runs and
// how it's doing; adding one is a link to open on it.
import { useCallback, useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { ago, stamp } from "../../core/format";
import { go, route, setQuery } from "../../core/route";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout, Card, EmptyState } from "../../ui/Card";
import { CodeBlock } from "../../ui/Code";
import { Field } from "../../ui/Field";
import { QR } from "../../ui/QR";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";
import { loadSites, sites } from "../../core/sites";
import { useFleetLive } from "./live";
import { type Client, clientState, type Dist, onboardURL, roleName, roles } from "./model";

const ms = (t?: string) => (t ? Date.parse(t) : 0);

export function useClients() {
  const c = useApi<Client[]>("clients");
  const reload = useCallback(() => c.reload(), [c.reload]);
  useFleetLive(reload, ["client"]);
  return c;
}

export function ReleaseNote({ dist }: { dist: Dist | null | undefined }) {
  if (!dist) return null;
  if (!dist.enabled)
    return (
      <Callout tone="warn" title="No releases">
        This server keeps no releases, so machines enroll but get nothing to run. Start it with <code>-dist-dir</code>, then <code>netgraph dist fetch -version {dist.server || "vX.Y.Z"}</code>.
      </Callout>
    );
  if (!dist.offer)
    return (
      <Callout tone="warn" title="No releases fetched yet">
        <code>netgraph dist fetch -version {dist.server}</code>
      </Callout>
    );
  const own = dist.offer === String(dist.server).replace(/^v/, "");
  return (
    <p class="muted">
      Machines run release <b>{dist.offer}</b>
      {own ? ", this server's own" : <> (this server is {dist.server}: <code>netgraph dist fetch -version v{String(dist.server).replace(/^v/, "")}</code> to match it)</>}, each binary checked against the release's signature before it runs.
    </p>
  );
}

export function Machines() {
  const c = useClients();
  const dist = useApi<Dist>("dist").data;
  const adding = route.value.query.get("add") === "1";
  const list = c.data ?? [];
  return (
    <div id="clients-body" class="stack">
      <div class="row">
        <p class="muted grow">
          A machine runs <code>netgraph-client</code>: enrolled once, it runs the roles you give it from a release this server keeps, and nothing its own <code>-roles</code> doesn't allow.
        </p>
        {can("admin") && !adding && (
          <Button variant="primary" icon="plus" data-client-add-open onClick={() => setQuery({ add: "1" })}>
            Add a machine
          </Button>
        )}
      </div>
      <ReleaseNote dist={dist} />
      {adding && can("admin") && <AddMachine onDone={() => (setQuery({ add: null }), c.reload())} existing={list} />}
      {c.error && <Callout tone="err">{c.error}</Callout>}
      {c.data && !list.length && !adding && (
        <EmptyState title="No machines yet" action={can("admin") && <Button variant="primary" icon="plus" onClick={() => setQuery({ add: "1" })}>Add a machine</Button>}>
          A machine can capture traffic, name the programs behind connections, run VPN listeners, or connect through one.
        </EmptyState>
      )}
      {list.length > 0 && (
        <div class="table-scroll">
          <table class="data clients">
            <thead>
              <tr>
                <th>Machine</th>
                <th>Roles</th>
                <th>State</th>
                <th>Runs</th>
                <th>Last heard</th>
                <th>VPN</th>
              </tr>
            </thead>
            <tbody>
              {list.map((m) => {
                const st = clientState(m, dist?.offer);
                return (
                  <tr key={m.name} data-client={m.name} class="openable" tabIndex={0} onClick={() => go(["fleet", "machines", m.name])} onKeyDown={(e) => e.key === "Enter" && go(["fleet", "machines", m.name])}>
                    <td>
                      <b>{m.name}</b>
                      {m.local && (
                        <>
                          {" "}
                          <Badge tone="accent">this server</Badge>
                        </>
                      )}
                      {m.os && (
                        <div class="sub">
                          {[m.os, m.arch].filter(Boolean).join("/")}
                          {m.version ? ` · client ${m.version}` : ""}
                        </div>
                      )}
                    </td>
                    <td>
                      <div class="badges">
                        {(m.roles ?? []).map((r) => (
                          <Badge key={r} tone={(m.allowed ?? []).includes(r) || !m.last_seen ? "neutral" : "warn"}>
                            {roleName(r)}
                          </Badge>
                        ))}
                      </div>
                    </td>
                    <td>
                      <Badge tone={st.tone} icon>
                        {st.text}
                      </Badge>
                    </td>
                    <td>
                      {Object.entries(m.running ?? {})
                        .map(([r, v]) => `${roleName(r)} ${v}`)
                        .join(", ")}
                    </td>
                    <td>{m.last_seen ? ago(Date.now() - ms(m.last_seen)) : ""}</td>
                    <td>
                      {m.vpn && (
                        <>
                          {m.vpn.edge}/{m.vpn.listener} <span class="mono">{m.vpn.address || m.vpn.protocol}</span>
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
    </div>
  );
}

interface Issued {
  client: string;
  token: string;
  url?: string;
  expires: number;
}

// Onboarding is an issued link, shown once, with the ways to use it.
export function Onboarding({ r, picked }: { r: Issued; picked: string[] }) {
  const url = onboardURL(r, location.origin);
  return (
    <div id="client-issued" class="stack">
      <h3>Add {r.client}</h3>
      <p>
        Shown once, and good until {stamp(r.expires)}. Open this link on the machine for its installer, or run one of the commands below there. Either way it installs <code>netgraph-client</code> from the release this server offers, enrolls it, and runs it as a service with the roles you
        chose.
      </p>
      <div class="onboard">
        <div class="stack grow">
          <CodeBlock label="The link" text={url} wrap />
          <pre hidden data-onboard-url>
            {url}
          </pre>
          <CodeBlock label="Linux or macOS (systemd, OpenRC, OpenWrt or launchd)" text={`curl -fsSL ${url} | sudo sh`} wrap />
          <CodeBlock label="Windows, from an elevated PowerShell" text={`irm ${url}/install.ps1 | iex`} wrap />
        </div>
        <QR text={url} label="The onboarding link, as a QR code" data-onboard-qr />
      </div>
      <details>
        <summary>By hand, or with the OS package</summary>
        <CodeBlock label="Enroll" text={`netgraph-client enroll ${url}`} />
        <p class="muted">
          Then run it as a service. <code>-roles</code> is the machine's own limit: this server can ask for less, never more.
        </p>
        <CodeBlock label="Run" text={`netgraph-client run -roles ${picked.join(",")}`} />
      </details>
    </div>
  );
}

// AddMachine is the wizard: name and roles, then the link, then waiting for
// the machine to check in, then what's next.
function AddMachine({ onDone, existing }: { onDone: () => void; existing: Client[] }) {
  const [name, setName] = useState("");
  const [picked, setPicked] = useState<string[]>(["sensor"]);
  const [site, setSite] = useState("");
  const [issued, setIssued] = useState<Issued | null>(null);
  const [state, issue] = useAction(async () => {
    setIssued(await api.post<Issued>(`clients/${encodeURIComponent(name.trim())}/enrollment`, { roles: picked, ...(site ? { site } : {}) }));
  });
  useEffect(() => void loadSites(), []);
  const here = issued ? existing.find((c) => c.name === issued.client) : undefined;
  const arrived = !!here?.last_seen;
  useEffect(() => setIssued(null), []);
  return (
    <Card title="Add a machine" actions={<Button size="sm" variant="ghost" onClick={onDone}>Close</Button>}>
      <ol class="steps">
        <li class={issued ? "done" : "current"}>Name it and choose its roles</li>
        <li class={!issued ? "" : arrived ? "done" : "current"}>Open the link on it</li>
        <li class={arrived ? "current" : ""}>Done</li>
      </ol>
      {!issued && (
        <form data-client-add class="form" onSubmit={(e) => (e.preventDefault(), void issue())}>
          <Field label="Name" hint="Letters, digits, '.', '_' and '-'">
            {(id, d) => <input id={id} name="name" class="input" required pattern="[A-Za-z0-9][A-Za-z0-9._\-]{0,63}" placeholder="living-room-router" autoComplete="off" aria-describedby={d} value={name} onInput={(e) => setName(e.currentTarget.value)} />}
          </Field>
          <fieldset class="roles">
            <legend>Roles</legend>
            {roles.map(([k, l, hint]) => (
              <label key={k} class="role-choice">
                <input type="checkbox" name="role" value={k} checked={picked.includes(k)} onChange={(e) => setPicked(e.currentTarget.checked ? [...picked, k] : picked.filter((x) => x !== k))} />
                <span>
                  <b>{l}</b>
                  <span class="muted"> {hint}</span>
                </span>
              </label>
            ))}
          </fieldset>
          {sites.value.length > 1 && (
            <Field label="Site" hint="The network it's on: its private addresses are kept apart from another site's.">
              {(id, d) => (
                <select id={id} name="site" class="input" aria-describedby={d} value={site} onChange={(e) => setSite(e.currentTarget.value)}>
                  <option value="">default</option>
                  {sites.value
                    .filter((s) => s.id !== 1)
                    .map((s) => (
                      <option key={s.id} value={s.name}>
                        {s.name}
                      </option>
                    ))}
                </select>
              )}
            </Field>
          )}
          <div class="row">
            <Button type="submit" variant="primary" disabled={state.pending}>
              Make its link
            </Button>
            <Said state={state} id="client-said" />
          </div>
        </form>
      )}
      {issued && <Onboarding r={issued} picked={picked} />}
      {issued && !arrived && (
        <p class="waiting" role="status">
          <span class="spinner" aria-hidden="true" /> Waiting for {issued.client} to check in…
        </p>
      )}
      {issued && arrived && (
        <Callout tone="ok" title={`${issued.client} checked in`}>
          <div class="row">
            <span>It runs what you chose within a few seconds.</span>
            <Button size="sm" onClick={() => go(["fleet", "machines", issued.client])}>
              Open {issued.client}
            </Button>
            <Button size="sm" variant="ghost" onClick={() => (setIssued(null), setName(""))}>
              Add another
            </Button>
          </div>
        </Callout>
      )}
    </Card>
  );
}
