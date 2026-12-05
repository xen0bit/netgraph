// The server's own machine: the roles it runs itself, each off until a person
// turns it on, and what each needs from the machine when it can't.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout } from "../../ui/Card";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";
import { type Client, type LocalAnswer, localRoles, roleName } from "./model";

export function useLocal() {
  return useApi<LocalAnswer>("local");
}

export function LocalRoles({ c, reload }: { c: Client; reload: () => void }) {
  const loc = useLocal();
  const [picked, setPicked] = useState(c.roles ?? []);
  useEffect(() => setPicked(c.roles ?? []), [c.roles?.join()]);
  const admin = can("admin");
  const [state, save] = useAction(async () => {
    await api.put(`clients/${encodeURIComponent(c.name)}`, { roles: picked });
    reload();
    loc.reload();
    return "Saved. The server starts and stops them within seconds.";
  });
  if (loc.error) return <Callout tone="err">{loc.error}</Callout>;
  const l = loc.data?.local;
  if (!l) return <p class="muted">Loading…</p>;
  return (
    <form data-local-roles class="form" onSubmit={(e) => (e.preventDefault(), void save())}>
      {localRoles.map(([k, label, hint]) => {
        const r = l.roles.find((x) => x.role === k);
        const off = !!r?.disabled;
        const on = picked.includes(k);
        return (
          <div key={k} class="local-role" data-local-role={k}>
            <label class="role-choice">
              <input type="checkbox" name="role" value={k} checked={on} disabled={!admin || (off && !on)} onChange={(e) => setPicked(e.currentTarget.checked ? [...picked, k] : picked.filter((x) => x !== k))} />
              <span>
                <b>{label}</b> <span class="muted">{hint}</span> {r?.running ? <Badge tone="ok">running</Badge> : on && off ? <Badge tone="warn">can't run here now</Badge> : null}
                {off && <div class="sub">{r?.disabled}</div>}
                {k === "edge" && (c.roles ?? []).includes("edge") && (
                  <div class="sub">
                    <a href={`#/fleet/edges/${encodeURIComponent(c.name)}`} data-local-edge-link>
                      Write its listeners
                    </a>
                  </div>
                )}
              </span>
            </label>
            {r && r.requirements.length > 0 && (
              <ul class="requirements">
                {r.requirements.map((q) => (
                  <li key={q.name} data-ok={q.ok ? "1" : "0"}>
                    <Badge tone={q.ok ? "ok" : q.optional ? "neutral" : "warn"} icon>
                      {q.ok ? "has" : q.optional ? "optional" : "needs"}
                    </Badge>{" "}
                    {q.name}
                    {!q.ok && q.hint && <div class="sub">{q.hint}</div>}
                  </li>
                ))}
              </ul>
            )}
          </div>
        );
      })}
      {admin && (
        <div class="row">
          <Button type="submit" size="sm" variant="primary" disabled={state.pending}>
            Save roles
          </Button>
          <Said state={state} />
        </div>
      )}
    </form>
  );
}

export function LocalSensor() {
  const loc = useLocal();
  const l = loc.data?.local;
  const [picked, setPicked] = useState<string[]>([]);
  const [promisc, setPromisc] = useState(false);
  useEffect(() => {
    if (!l) return;
    setPicked(l.settings.sensor.interfaces ?? []);
    setPromisc(!!l.settings.sensor.promisc);
  }, [l?.settings.sensor.interfaces?.join(), l?.settings.sensor.promisc]);
  const [state, save] = useAction(async () => {
    await api.put("local/settings", { ...l?.settings, sensor: { interfaces: picked, promisc } });
    loc.reload();
    return "Saved. The sensor restarts on the new interfaces.";
  });
  if (!l) return null;
  const admin = can("admin");
  return (
    <form data-local-sensor class="form" onSubmit={(e) => (e.preventDefault(), void save())}>
      <p class="muted">
        Captures <b>{l.capturing.join(", ") || "nothing"}</b>
        {picked.length ? "" : ", the default: the interface of the default route"}.
      </p>
      <fieldset class="roles">
        <legend>Interfaces</legend>
        {l.interfaces.map((i) => (
          <label key={i.name} class="role-choice" data-local-iface={i.name}>
            <input type="checkbox" disabled={!admin} checked={picked.includes(i.name)} onChange={(e) => setPicked(e.currentTarget.checked ? [...picked, i.name] : picked.filter((x) => x !== i.name))} />
            <span>
              <b class="mono">{i.name}</b> {i.default && <Badge tone="info">default route</Badge>} {!i.up && <Badge tone="warn">down</Badge>}
              <div class="sub mono">{i.addrs.join(" ")}</div>
            </span>
          </label>
        ))}
      </fieldset>
      <label class="role-choice">
        <input type="checkbox" disabled={!admin} checked={promisc} onChange={(e) => setPromisc(e.currentTarget.checked)} />
        <span>
          <b>Promiscuous</b> <span class="muted">for a mirror or SPAN port</span>
        </span>
      </label>
      {admin && (
        <div class="row">
          <Button type="submit" size="sm" variant="primary" disabled={state.pending}>
            Save
          </Button>
          <Said state={state} />
        </div>
      )}
    </form>
  );
}

export function LocalAgent() {
  const loc = useLocal();
  const l = loc.data?.local;
  const [cmdlines, setCmdlines] = useState(false);
  useEffect(() => setCmdlines(!!l?.settings.agent.cmdlines), [l?.settings.agent.cmdlines]);
  const [state, save] = useAction(async () => {
    await api.put("local/settings", { ...l?.settings, agent: { cmdlines } });
    loc.reload();
    return "Saved. The agent restarts with it.";
  });
  if (!l) return null;
  const admin = can("admin");
  return (
    <form data-local-agent class="form" onSubmit={(e) => (e.preventDefault(), void save())}>
      <label class="role-choice">
        <input type="checkbox" name="cmdlines" disabled={!admin} checked={cmdlines} onChange={(e) => setCmdlines(e.currentTarget.checked)} />
        <span>
          <b>Command lines</b> <span class="muted">send each program's arguments, not only its name: arguments can hold secrets</span>
        </span>
      </label>
      <p class="muted">It reads this machine's processes and never changes its firewall.</p>
      {admin && (
        <div class="row">
          <Button type="submit" size="sm" variant="primary" disabled={state.pending}>
            Save
          </Button>
          <Said state={state} />
        </div>
      )}
    </form>
  );
}

export const localRoleNames = (c: Client) => (c.roles ?? []).map(roleName).join(", ") || "none";
