// Saved configuration and the passive decision queue: policies, blocklists,
// profiles and their triggers, decisions, purposes and the rule audit.
// Nothing here enforces traffic; it records what the active policy would do
// and what a person decides.
import type { ComponentChildren } from "preact";
import { useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { useApi } from "../../core/useApi";
import { refresh, win } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Card, EmptyState } from "../../ui/Card";
import { confirm } from "../../ui/Dialog";
import { toast } from "../../ui/Toast";

const when = (ms?: number) => (ms ? new Date(ms).toLocaleString() : "never");

async function act(fn: () => Promise<unknown>, ok: string, reload: () => void): Promise<void> {
  try {
    await fn();
    toast(ok, "ok");
    reload();
    refresh();
  } catch (e) {
    toast(e instanceof Error ? e.message : String(e), "err");
  }
}
const sure = (what: string) => confirm(`Delete ${what}?`, { body: "This can't be undone.", ok: "Delete", danger: true });

function Mini({ head, children }: { head: string[]; children: ComponentChildren }) {
  return (
    <div class="table-scroll">
      <table class="data mini">
        <thead>
          <tr>
            {head.map((h, i) => (
              <th key={i}>{h}</th>
            ))}
          </tr>
        </thead>
        <tbody>{children}</tbody>
      </table>
    </div>
  );
}

interface SavedPolicy {
  id: string;
  name: string;
  version: number;
  mode: string;
  rules: number;
  active?: boolean;
}

export function Saved() {
  const ps = useApi<SavedPolicy[]>("policies");
  const active = (ps.data ?? []).some((p) => p.active);
  const audit = useApi<{ findings?: Array<{ rule: string; kind: string; severity: string; detail: string }> }>(active ? "policy/audit" : null);
  const purposes = useApi<Array<{ application: string; host: string; purpose?: string; deny_consequences?: string }>>("purposes");
  const write = can("operator");
  const reload = () => (ps.reload(), audit.reload());
  return (
    <div id="manage-body" class="stack">
      <Card title="Saved policies">
        {(ps.data ?? []).length ? (
          <Mini head={["ID", "Name", "Version", "Rules", "", ""]}>
            {ps.data!.map((p) => (
              <tr key={p.id}>
                <td class="mono">{p.id}</td>
                <td>{p.name}</td>
                <td>
                  v{Number(p.version)} {p.mode}
                </td>
                <td>{Number(p.rules)}</td>
                <td>{p.active && <Badge tone="ok">active</Badge>}</td>
                <td class="row nowrap">
                  {write && (
                    <>
                      <Button size="sm" data-policy-activate={p.id} onClick={() => void act(() => api.post(`policies/${encodeURIComponent(p.id)}/activate`), "Policy activated", reload)}>
                        Activate
                      </Button>
                      <Button size="sm" data-policy-delete={p.id} onClick={async () => (await sure("this policy")) && void act(() => api.del(`policies/${encodeURIComponent(p.id)}`), "Policy deleted", reload)}>
                        Delete
                      </Button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </Mini>
        ) : (
          <p class="muted">No saved policies yet. Use the Policy builder to draft one and export it.</p>
        )}
        {write && (
          <label class="field">
            <span>Import a policy (JSON)</span>
            <input
              type="file"
              id="manage-policy-file"
              accept=".json,application/json"
              onChange={async (e) => {
                const f = e.currentTarget.files?.[0];
                if (f) await act(async () => api.post("policies", JSON.parse(await f.text())), "Policy imported", reload);
              }}
            />
          </label>
        )}
      </Card>
      <Card title="Rule audit">
        {(audit.data?.findings ?? []).length ? (
          <Mini head={["Rule", "Kind", "Why"]}>
            {audit.data!.findings!.map((f, i) => (
              <tr key={i}>
                <td>{f.rule}</td>
                <td>
                  <Badge tone={f.severity === "high" ? "err" : "neutral"}>{f.kind}</Badge>
                </td>
                <td>{f.detail}</td>
              </tr>
            ))}
          </Mini>
        ) : (
          <p class="muted">{active ? "No findings for the active policy." : "No policy is active."}</p>
        )}
      </Card>
      <Card title="Application purposes">
        {(purposes.data ?? []).length ? (
          <Mini head={["Application", "Host", "Purpose", "If denied"]}>
            {purposes.data!.slice(0, 100).map((p, i) => (
              <tr key={i}>
                <td>{p.application}</td>
                <td class="mono">{p.host}</td>
                <td>{p.purpose}</td>
                <td>{p.deny_consequences}</td>
              </tr>
            ))}
          </Mini>
        ) : (
          <p class="muted">No purpose metadata imported.</p>
        )}
      </Card>
    </div>
  );
}

interface Blocklist {
  id: number;
  name: string;
  format: string;
  entry_count: number;
  enabled: boolean;
  last_error?: string;
  last_success?: number;
}

export function Blocklists() {
  const ls = useApi<Blocklist[]>("blocklists");
  const [f, setF] = useState({ name: "", url: "", format: "auto" });
  const write = can("operator");
  return (
    <Card title="Blocklists">
      <p class="muted">Names a blocklist holds are refused by netgraph's DNS server, when it runs, and mark lookups everywhere.</p>
      {(ls.data ?? []).length ? (
        <Mini head={["Name", "Format", "Entries", "State", "Last", ""]}>
          {ls.data!.map((b) => (
            <tr key={b.id}>
              <td>{b.name}</td>
              <td class="mono">{b.format}</td>
              <td>{Number(b.entry_count)}</td>
              <td>{b.enabled ? <Badge tone="ok">enabled</Badge> : <Badge>disabled</Badge>}</td>
              <td>{b.last_error || when(b.last_success)}</td>
              <td class="row nowrap">
                {write && (
                  <>
                    <Button size="sm" data-blocklist-update={b.id} onClick={() => void act(() => api.post(`blocklists/${b.id}/update`, {}), "Blocklist updated", ls.reload)}>
                      Update
                    </Button>
                    <Button size="sm" data-blocklist-delete={b.id} onClick={async () => (await sure("this blocklist")) && void act(() => api.del(`blocklists/${b.id}`), "Blocklist deleted", ls.reload)}>
                      Delete
                    </Button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </Mini>
      ) : (
        <EmptyState title="No blocklists">Add one by URL: a hosts file, a list of domains or addresses.</EmptyState>
      )}
      {write && (
        <form id="manage-blocklist" class="row" onSubmit={(e) => (e.preventDefault(), void act(() => api.post("blocklists", { ...f, enabled: true }), "Blocklist added", ls.reload).then(() => setF({ name: "", url: "", format: "auto" })))}>
          <input name="name" class="input" placeholder="name" aria-label="Name" required value={f.name} onInput={(e) => setF({ ...f, name: e.currentTarget.value })} />
          <input name="url" class="input grow" placeholder="https://…/hosts.txt" aria-label="URL" value={f.url} onInput={(e) => setF({ ...f, url: e.currentTarget.value })} />
          <select name="format" class="input" aria-label="Format" value={f.format} onChange={(e) => setF({ ...f, format: e.currentTarget.value })}>
            {["auto", "hosts", "domains", "ips", "lsrules"].map((x) => (
              <option key={x}>{x}</option>
            ))}
          </select>
          <Button type="submit" variant="primary">
            Add blocklist
          </Button>
        </form>
      )}
    </Card>
  );
}

interface Profile {
  id: number;
  name: string;
  mode: string;
  is_default?: boolean;
  active?: boolean;
}
interface Trigger {
  id: number;
  profile_id: number;
  profile_name?: string;
  signature: string;
  action: string;
  enabled: boolean;
  last_triggered?: number;
}

export function Profiles() {
  const ps = useApi<Profile[]>("profiles");
  const ts = useApi<Trigger[]>("network-triggers");
  const net = useApi<{ signature?: string }>("network");
  const [p, setP] = useState({ name: "", mode: "alert", is_default: false });
  const [t, setT] = useState({ profile: "", signature: "", action: "activate" });
  const write = can("operator");
  const reload = () => (ps.reload(), ts.reload());
  return (
    <div class="stack">
      <Card title="Profiles">
        <p class="muted">
          This network: <code>{net.data?.signature || "unknown"}</code>. A trigger's signature is a glob over it, such as <code>*"ssid":"home"*</code>.
        </p>
        {(ps.data ?? []).length ? (
          <Mini head={["Name", "Mode", "", "", ""]}>
            {ps.data!.map((x) => (
              <tr key={x.id}>
                <td>{x.name}</td>
                <td>{x.mode}</td>
                <td>{x.is_default && <Badge>default</Badge>}</td>
                <td>{x.active && <Badge tone="ok">active</Badge>}</td>
                <td class="row nowrap">
                  {write && (
                    <>
                      <Button size="sm" data-profile-activate={x.id} onClick={() => void act(() => api.post(`profiles/${x.id}/activate`), "Profile activated", reload)}>
                        Activate
                      </Button>
                      <Button size="sm" data-profile-delete={x.id} onClick={async () => (await sure("this profile and its triggers")) && void act(() => api.del(`profiles/${x.id}`), "Profile deleted", reload)}>
                        Delete
                      </Button>
                    </>
                  )}
                </td>
              </tr>
            ))}
          </Mini>
        ) : (
          <p class="muted">No profiles.</p>
        )}
        {write && (
          <form id="manage-profile" class="row" onSubmit={(e) => (e.preventDefault(), void act(() => api.post("profiles", p), "Profile added", reload))}>
            <input name="name" class="input" placeholder="name" aria-label="Name" required value={p.name} onInput={(e) => setP({ ...p, name: e.currentTarget.value })} />
            <select name="mode" class="input" aria-label="Mode" value={p.mode} onChange={(e) => setP({ ...p, mode: e.currentTarget.value })}>
              {["alert", "silent-allow", "silent-deny"].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
            <label class="check">
              <input type="checkbox" name="default" checked={p.is_default} onChange={(e) => setP({ ...p, is_default: e.currentTarget.checked })} /> default for unknown networks
            </label>
            <Button type="submit" variant="primary">
              Add profile
            </Button>
          </form>
        )}
      </Card>
      <Card title="Network triggers">
        {(ts.data ?? []).length ? (
          <Mini head={["Profile", "Signature", "Action", "Last", ""]}>
            {ts.data!.map((x) => (
              <tr key={x.id}>
                <td>{x.profile_name || x.profile_id}</td>
                <td class="mono">{x.signature}</td>
                <td>
                  {x.action} {!x.enabled && <Badge>off</Badge>}
                </td>
                <td>{when(x.last_triggered)}</td>
                <td>
                  {write && (
                    <Button size="sm" data-trigger-delete={x.id} onClick={async () => (await sure("this trigger")) && void act(() => api.del(`network-triggers/${x.id}`), "Trigger deleted", reload)}>
                      Delete
                    </Button>
                  )}
                </td>
              </tr>
            ))}
          </Mini>
        ) : (
          <p class="muted">No network triggers.</p>
        )}
        {write && (ps.data ?? []).length > 0 && (
          <form
            id="manage-trigger"
            class="row"
            onSubmit={(e) => (e.preventDefault(), void act(() => api.post("network-triggers", { profile_id: Number(t.profile || ps.data![0]!.id), signature: t.signature, action: t.action, enabled: true }), "Trigger added", reload))}
          >
            <select name="profile" class="input" aria-label="Profile" value={t.profile} onChange={(e) => setT({ ...t, profile: e.currentTarget.value })}>
              {ps.data!.map((x) => (
                <option key={x.id} value={x.id}>
                  {x.name}
                </option>
              ))}
            </select>
            <input name="signature" class="input grow mono" placeholder='*"ssid":"home"*' aria-label="Signature" required title="A glob over this network's signature, shown above" value={t.signature} onInput={(e) => setT({ ...t, signature: e.currentTarget.value })} />
            <select name="action" class="input" aria-label="Action" value={t.action} onChange={(e) => setT({ ...t, action: e.currentTarget.value })}>
              {["activate", "deactivate", "ask", "none"].map((x) => (
                <option key={x}>{x}</option>
              ))}
            </select>
            <Button type="submit" variant="primary">
              Add trigger
            </Button>
          </form>
        )}
      </Card>
    </div>
  );
}

interface Decision {
  id: number;
  ts: number;
  device?: string;
  device_name?: string;
  remote: string;
  port: string;
  action: string;
  rule_name?: string;
}

export function Decisions() {
  const ds = useApi<Decision[]>("decisions", { query: { status: "open" } });
  const write = can("operator");
  const answer = (id: number, how: "allow" | "deny" | "rule", action?: string) =>
    void act(() => api.post(`decisions/${id}/${how}`, action ? { action } : {}), how === "rule" ? `Rule added: always ${action}` : how === "allow" ? "Allowed once" : "Denied once", ds.reload);
  return (
    <Card
      title="Open decisions"
      actions={
        write && (
          <Button
            size="sm"
            id="manage-scan"
            onClick={() => {
              const w = win.peek();
              void act(() => api.post("decisions/scan", { from: String(Math.round(w.from)), to: String(Math.round(w.to)), limit: 2000 }), "Decision scan finished", ds.reload);
            }}
          >
            Scan this window
          </Button>
        )
      }
    >
      {(ds.data ?? []).length ? (
        <Mini head={["When", "Device", "Remote", "Port", "Kind", "Rule", ""]}>
          {ds.data!.map((x) => (
            <tr key={x.id}>
              <td>{when(x.ts)}</td>
              <td>{x.device_name || x.device}</td>
              <td>{x.remote}</td>
              <td class="mono">{x.port}</td>
              <td>
                <Badge>{x.action}</Badge>
              </td>
              <td>{x.rule_name}</td>
              <td class="row nowrap">
                {write && (
                  <>
                    <Button size="sm" data-decision={`${x.id}:allow`} title="Record that this was fine; nothing changes" onClick={() => answer(x.id, "allow")}>
                      Allow once
                    </Button>
                    <Button size="sm" data-decision={`${x.id}:deny`} title="Record that this should not have happened; nothing changes" onClick={() => answer(x.id, "deny")}>
                      Deny once
                    </Button>
                    <Button size="sm" data-decision={`${x.id}:rule:allow`} title="Add an allow rule for this device and destination to the active policy" onClick={() => answer(x.id, "rule", "allow")}>
                      Always allow
                    </Button>
                    <Button size="sm" data-decision={`${x.id}:rule:deny`} title="Add a deny rule for this device and destination to the active policy" onClick={() => answer(x.id, "rule", "deny")}>
                      Always deny
                    </Button>
                  </>
                )}
              </td>
            </tr>
          ))}
        </Mini>
      ) : (
        <EmptyState title="No open decisions">Scan the window after saving an ask rule.</EmptyState>
      )}
    </Card>
  );
}
