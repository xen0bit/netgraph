// Sites: networks with their own address space. Two Docker hosts both number
// containers in 172.17.0.0/16; put at different sites, their containers stay
// different devices. A person places each sensor, agent and machine at a site;
// a machine's own -site is only a suggestion.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { setFilter } from "../../core/workspace";
import { go } from "../../core/route";
import { loadSites, type Site, sites } from "../../core/sites";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Card } from "../../ui/Card";
import { type Column, DataTable } from "../../ui/DataTable";
import { confirm } from "../../ui/Dialog";
import { Field } from "../../ui/Field";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";

const members = (s: Site) => s.sensors.length + s.agents.length + s.clients.length;

const cols: Column<Site>[] = [
  { label: "Site", cell: (s) => (<><b>{s.name}</b>{s.id === 1 && <> <Badge>default</Badge></>}</>), sort: (s) => s.name },
  { label: "Prefixes", cell: (s) => <span class="mono">{s.prefixes.join(", ")}</span>, sort: (s) => s.prefixes.join(" ") },
  { label: "Sensors", cell: (s) => s.sensors.join(", "), sort: (s) => s.sensors.length },
  { label: "Agents", cell: (s) => s.agents.join(", "), sort: (s) => s.agents.length },
  { label: "Machines", cell: (s) => s.clients.join(", "), sort: (s) => s.clients.length },
  { label: "Notes", cell: (s) => s.notes, sort: (s) => s.notes },
];

export function Sites() {
  const [open, setOpen] = useState<Site | "new" | null>(null);
  useEffect(() => void loadSites(true), []);
  const list = sites.value;
  return (
    <>
      <div class="row">
        <span class="grow muted">
          A site is a network with its own addresses. What's unique only within one (a private address, a MAC a device made up) is kept apart per site; a public address or a vendor's MAC is the
          same everywhere.
        </span>
        {can("operator") && (
          <Button size="sm" variant="primary" data-site-add onClick={() => setOpen("new")}>
            Add a site
          </Button>
        )}
      </div>
      {open && <SiteEditor site={open === "new" ? null : open} onDone={() => (setOpen(null), void loadSites(true))} />}
      <DataTable name="sites" rows={list} columns={cols} empty="No sites yet." onOpen={(s) => setOpen(s)} />
      {can("operator") && <Place list={list} />}
    </>
  );
}

function SiteEditor({ site, onDone }: { site: Site | null; onDone: () => void }) {
  const [name, setName] = useState(site?.name ?? "");
  const [prefixes, setPrefixes] = useState((site?.prefixes ?? []).join("\n"));
  const [notes, setNotes] = useState(site?.notes ?? "");
  const body = () => ({ name: name.trim(), notes: notes.trim(), prefixes: prefixes.split(/[\s,]+/).filter(Boolean) });
  const [state, save] = useAction(async () => {
    if (site) await api.put(`sites/${site.id}`, body());
    else await api.post("sites", body());
    onDone();
  });
  const [delState, remove] = useAction(async () => {
    if (!site || !(await confirm(`Delete ${site.name}?`, { body: "Only a site with nothing placed at it can go. What was recorded there stays.", ok: "Delete", danger: true }))) return;
    await api.del(`sites/${site.id}`);
    onDone();
  });
  const editable = can("operator");
  return (
    <Card title={site ? site.name : "A new site"} actions={<Button size="sm" variant="ghost" onClick={onDone}>Close</Button>}>
      <form data-site-form class="form" onSubmit={(e) => (e.preventDefault(), void save())}>
        <Field label="Name" hint="Letters, digits, '.', '_' and '-'. Renaming keeps what was recorded: keys hold the site's number, not its name.">
          {(id, d) => <input id={id} name="name" class="input" required disabled={!editable} pattern="[A-Za-z0-9._\-]{1,64}" placeholder="branch" autoComplete="off" aria-describedby={d} value={name} onInput={(e) => setName(e.currentTarget.value)} />}
        </Field>
        <Field label="Prefixes" hint="Its own networks, one a line (10.20.0.0/16). An address that reaches a sensor through a router, with no other sign of where it is, is placed at the one site whose prefixes hold it.">
          {(id, d) => <textarea id={id} name="prefixes" class="input mono" rows={3} disabled={!editable} aria-describedby={d} value={prefixes} onInput={(e) => setPrefixes(e.currentTarget.value)} />}
        </Field>
        <Field label="Notes">{(id, d) => <input id={id} name="notes" class="input" disabled={!editable} aria-describedby={d} value={notes} onInput={(e) => setNotes(e.currentTarget.value)} />}</Field>
        <div class="row">
          {editable && (
            <Button type="submit" variant="primary" disabled={state.pending}>
              Save
            </Button>
          )}
          {site && (
            <Button size="sm" onClick={() => (setFilter(`site:${site.name}`), go(["activity"]))}>
              Its connections
            </Button>
          )}
          {editable && site && site.id !== 1 && (
            <Button size="sm" variant="danger" disabled={delState.pending || members(site) > 0} title={members(site) > 0 ? "Move what's placed here first" : undefined} onClick={() => void remove()}>
              Delete
            </Button>
          )}
          <Said state={state.error || state.said ? state : delState} id="site-said" />
        </div>
      </form>
    </Card>
  );
}

// Place puts a sensor, host agent or machine at a site, whether or not it has
// reported yet. What it records from then on is recorded there; what it
// recorded before stays where it was.
function Place({ list }: { list: Site[] }) {
  const [kind, setKind] = useState("sensor");
  const [name, setName] = useState("");
  const [site, setSite] = useState("");
  const [state, place] = useAction(async () => {
    await api.put("sites/assign", { kind, name: name.trim(), site });
    await loadSites(true);
    return site ? `${name.trim()} records at ${site} from now on.` : `${name.trim()} goes where it suggests, or the default site.`;
  });
  return (
    <Card title="Place at a site">
      <form data-site-place class="form" onSubmit={(e) => (e.preventDefault(), void place())}>
        <div class="row">
          <Field label="What" inline>
            {(id) => (
              <select id={id} name="kind" class="input" value={kind} onChange={(e) => setKind(e.currentTarget.value)}>
                <option value="sensor">Sensor or edge</option>
                <option value="agent">Host agent</option>
                <option value="client">Machine (all its roles)</option>
              </select>
            )}
          </Field>
          <Field label="Name" inline>
            {(id) => <input id={id} name="name" class="input" required autoComplete="off" value={name} onInput={(e) => setName(e.currentTarget.value)} />}
          </Field>
          <Field label="Site" inline>
            {(id) => (
              <select id={id} name="site" class="input" value={site} onChange={(e) => setSite(e.currentTarget.value)}>
                <option value="">Its own suggestion</option>
                {list.map((s) => (
                  <option key={s.id} value={s.name}>
                    {s.name}
                  </option>
                ))}
              </select>
            )}
          </Field>
          <Button type="submit" variant="primary" disabled={state.pending}>
            Place
          </Button>
        </div>
        <Said state={state} id="place-said" />
      </form>
    </Card>
  );
}
