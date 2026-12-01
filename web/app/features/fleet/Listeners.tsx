// The listener editor: an edge's listeners, each a form, with the whole
// configuration as JSON a click away. Saving signs the next version. Values
// are bound with .value, never into markup: options hold passwords and
// certificates a person pasted.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { stamp } from "../../core/format";
import { go } from "../../core/route";
import { Button, IconButton } from "../../ui/Button";
import { Callout, Card } from "../../ui/Card";
import { Page } from "../../ui/Page";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";
import { capabilities, type Listener, optionsText, protocolOf, protocols, readOptions } from "./model";

interface Bundle {
  version?: number;
  issued?: string;
  listeners?: Listener[];
}

// A listener as the form holds it: text where the listener has lists.
interface Draft {
  from: Listener;
  name: string;
  protocol: string;
  managed: boolean;
  nat: boolean;
  wan: string;
  port: string;
  names: string;
  dflt: boolean;
  options: string;
  files: Array<[string, string]>;
  users: string;
  access: string;
}

const known = new Set(["name", "protocol", "managed_clients", "setup_nat", "wan", "share", "options", "files", "users_from", "access"]);

function toDraft(l: Listener): Draft {
  return {
    from: l,
    name: l.name ?? "",
    protocol: l.protocol ?? "",
    managed: !!l.managed_clients,
    nat: !!l.setup_nat,
    wan: l.wan ?? "",
    port: l.share?.port ? String(l.share.port) : "",
    names: (l.share?.names ?? []).join(", "),
    dflt: !!l.share?.default,
    options: optionsText(l.options),
    files: Object.entries(l.files ?? {}),
    users: (l.users_from ?? []).join(", "),
    access: l.access ? JSON.stringify(l.access, null, 2) : "",
  };
}

// fromDraft is the listener again, keeping fields the form doesn't know.
export function fromDraft(d: Draft): Listener {
  const l: Listener = { name: d.name.trim(), protocol: d.protocol.trim() };
  for (const [k, v] of Object.entries(d.from)) if (!known.has(k)) l[k] = v;
  const p = protocolOf(l.protocol);
  if (d.managed && p.managed && !p.always) l.managed_clients = true;
  if (d.nat) l.setup_nat = true;
  if (d.wan.trim()) l.wan = d.wan.trim();
  const port = Number(d.port);
  const names = d.names.split(",").map((s) => s.trim().toLowerCase()).filter(Boolean);
  if (port && p.tls) l.share = { port, ...(names.length ? { names } : {}), ...(d.dflt ? { default: true } : {}) };
  const options = readOptions(d.options, l.name);
  if (Object.keys(options).length) l.options = options;
  if (d.files.length) l.files = Object.fromEntries(d.files);
  const users = d.users.split(",").map((s) => s.trim()).filter(Boolean);
  if (users.length) l.users_from = users;
  if (d.access.trim()) {
    try {
      l.access = JSON.parse(d.access);
    } catch (e) {
      throw new Error(`listener ${l.name || "?"}: the access policy isn't JSON: ${e instanceof Error ? e.message : e}`);
    }
  }
  return l;
}

function ListenerCard({ d, i, set, remove }: { d: Draft; i: number; set: (d: Draft) => void; remove: () => void }) {
  const p = protocolOf(d.protocol);
  const [fileKey, setFileKey] = useState("");
  const up = (patch: Partial<Draft>) => set({ ...d, ...patch });
  return (
    <fieldset class="listener-card" data-listener={i}>
      <legend>{d.name || "New listener"}</legend>
      <div class="grid-form">
        <label class="field">
          <span>Name</span>
          <input name="name" class="input" required pattern="[a-z][a-z0-9\-]{0,31}" autoComplete="off" value={d.name} onInput={(e) => up({ name: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Protocol</span>
          <select name="protocol" class="input" required value={d.protocol} onChange={(e) => up({ protocol: e.currentTarget.value })}>
            <option value="" disabled>
              Choose one
            </option>
            {Object.entries(protocols).map(([k, x]) => (
              <option key={k} value={k}>
                {x.label}
              </option>
            ))}
            {d.protocol && !protocols[d.protocol.replace(/^pq-/, "")] && <option value={d.protocol}>{d.protocol}</option>}
            {d.protocol.startsWith("pq-") && <option value={d.protocol}>{d.protocol}</option>}
          </select>
        </label>
      </div>
      <p class="muted" data-listener-hint>
        {capabilities(d.protocol)}
      </p>
      <div class="row">
        {p.managed && !p.always && (
          <label class="check">
            <input type="checkbox" name="managed_clients" checked={d.managed} onChange={(e) => up({ managed: e.currentTarget.checked })} /> Takes managed netgraph-clients
          </label>
        )}
        <label class="check">
          <input type="checkbox" name="setup_nat" checked={d.nat} onChange={(e) => up({ nat: e.currentTarget.checked })} /> NAT the tunnel out of
        </label>
        <label class="field-inline">
          WAN <input name="wan" class="input" placeholder="eth0" autoComplete="off" size={8} value={d.wan} onInput={(e) => up({ wan: e.currentTarget.value })} />
        </label>
      </div>
      {p.tls && (
        <div class="row" data-listener-share>
          <label class="field-inline">
            Shared port <input name="share_port" class="input" type="number" min={1} max={65535} value={d.port} onInput={(e) => up({ port: e.currentTarget.value })} />
          </label>
          <label class="field-inline grow">
            by names <input name="share_names" class="input" placeholder="vpn.example.com, sstp.example.com" autoComplete="off" value={d.names} onInput={(e) => up({ names: e.currentTarget.value })} />
          </label>
          <label class="check">
            <input type="checkbox" name="share_default" checked={d.dflt} onChange={(e) => up({ dflt: e.currentTarget.checked })} /> the port's default
          </label>
        </div>
      )}
      <label class="field">
        <span>
          Options, one <code>key = value</code> a line
        </span>
        <textarea name="options" class="input mono" rows={4} spellcheck={false} value={d.options} onInput={(e) => up({ options: e.currentTarget.value })} />
      </label>
      {d.files.map(([k, v], j) => (
        <div class="listener-file" data-file={k} key={k}>
          <label class="field">
            <span>
              <span class="mono">{k}</span> (the file's content)
            </span>
            <textarea class="input mono" rows={3} spellcheck={false} value={v} onInput={(e) => up({ files: d.files.map((f, n) => (n === j ? [k, e.currentTarget.value] : f)) })} />
          </label>
          <div class="row">
            <input
              type="file"
              aria-label={`Load ${k} from a file`}
              onChange={async (e) => {
                const f = e.currentTarget.files?.[0];
                if (f) {
                  const text = await f.text();
                  up({ files: d.files.map((x, n) => (n === j ? [k, text] : x)) });
                }
              }}
            />
            <Button size="sm" variant="ghost" data-listener-remove-file onClick={() => up({ files: d.files.filter((_, n) => n !== j) })}>
              Remove {k}
            </Button>
          </div>
        </div>
      ))}
      <div class="row">
        <input name="file_key" class="input" placeholder="file option, e.g. cert" autoComplete="off" size={18} value={fileKey} onInput={(e) => setFileKey(e.currentTarget.value)} />
        <Button
          size="sm"
          data-listener-add-file
          onClick={() => {
            const k = fileKey.trim();
            if (/^[a-z][a-z0-9-]{0,31}$/.test(k) && !d.files.some(([x]) => x === k)) {
              up({ files: [...d.files, [k, ""]] });
              setFileKey("");
            }
          }}
        >
          Add a file
        </Button>
        <span class="muted">A certificate or key goes in as its content: the edge refuses a path.</span>
      </div>
      <details>
        <summary>Users and access</summary>
        {p.users && (
          <label class="field">
            <span>Users from the server</span>
            <input name="users_from" class="input" placeholder="group:remote, carol" autoComplete="off" value={d.users} onInput={(e) => up({ users: e.currentTarget.value })} />
          </label>
        )}
        <label class="field">
          <span>Access policy, as JSON</span>
          <textarea name="access" class="input mono" rows={5} spellcheck={false} placeholder='{"default": "deny", "rules": []}' value={d.access} onInput={(e) => up({ access: e.currentTarget.value })} />
        </label>
      </details>
      <div class="row">
        <Button size="sm" variant="ghost" data-listener-remove onClick={remove}>
          Remove this listener
        </Button>
      </div>
    </fieldset>
  );
}

export function ListenerEditor({ edge }: { edge: string }) {
  const [bundle, setBundle] = useState<Bundle | null>(null);
  const [error, setError] = useState("");
  const [drafts, setDrafts] = useState<Draft[]>([]);
  const [json, setJSON] = useState<string | null>(null);
  const load = () =>
    api
      .get<Bundle>(`edges/${encodeURIComponent(edge)}/config`)
      .then((b) => (setBundle(b), setDrafts((b.listeners ?? []).map(toDraft)), setJSON(null)))
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)));
  useEffect(() => void load(), [edge]);
  // What's on the page leaves it when the page closes: it holds listener secrets.
  useEffect(() => () => (setDrafts([]), setJSON(null)), []);
  const read = (): Listener[] => {
    if (json === null) return drafts.map(fromDraft);
    const ls = JSON.parse(json) as unknown;
    if (!Array.isArray(ls)) throw new Error("want a list of listeners");
    return ls as Listener[];
  };
  const [state, save] = useAction(async () => {
    const listeners = read();
    const r = await api.put<{ version: number }>(`edges/${encodeURIComponent(edge)}/config`, { listeners });
    await load();
    return `Signed version ${r.version} for ${edge}. The edge picks it up within half a minute; machines connected to its listeners hear of it within seconds.`;
  });
  return (
    <Page
      id="view-listeners"
      title={
        <>
          <a href={`#/fleet/edges/${encodeURIComponent(edge)}`} class="crumb">
            {edge}
          </a>{" "}
          / Listeners
        </>
      }
      subtitle={bundle && `Version ${Number(bundle.version ?? 0)}${bundle.issued ? `, signed ${stamp(Date.parse(bundle.issued))}` : ""}. Options are those of veepin serve <protocol>.`}
      actions={
        <Button
          size="sm"
          data-listener-view
          onClick={() => {
            try {
              if (json === null) setJSON(JSON.stringify(drafts.map(fromDraft), null, 2));
              else (setDrafts(read().map(toDraft)), setJSON(null));
            } catch (e) {
              setError(e instanceof Error ? e.message : String(e));
            }
          }}
        >
          {json === null ? "Edit as JSON" : "Edit as a form"}
        </Button>
      }
    >
      {error && <Callout tone="err">{error}</Callout>}
      {/* Nothing to edit until the edge's configuration is here: a card added
          before would be replaced by it. */}
      {!bundle && !error && <p class="muted">Loading…</p>}
      {bundle && <form data-edge-save={edge} class="stack" onSubmit={(e) => (e.preventDefault(), setError(""), void save())}>
        {json !== null ? (
          <textarea class="input mono" rows={22} spellcheck={false} aria-label="Listeners, as JSON" data-listener-json value={json} onInput={(e) => setJSON(e.currentTarget.value)} />
        ) : (
          <div data-listener-cards class="stack">
            {drafts.length === 0 && bundle && <p class="muted">No listeners yet.</p>}
            {drafts.map((d, i) => (
              <ListenerCard key={i} d={d} i={i} set={(x) => setDrafts(drafts.map((y, n) => (n === i ? x : y)))} remove={() => setDrafts(drafts.filter((_, n) => n !== i))} />
            ))}
          </div>
        )}
        <div class="row sticky-actions">
          {json === null && (
            <Button icon="plus" data-listener-add onClick={() => setDrafts([...drafts, toDraft({ name: "", protocol: "" })])}>
              Add a listener
            </Button>
          )}
          <Button type="submit" variant="primary" disabled={state.pending}>
            Sign and save
          </Button>
          <Button variant="ghost" data-edge-close onClick={() => go(["fleet", "edges", edge])}>
            Close
          </Button>
          <Said state={state} id="edge-said" />
        </div>
      </form>}
    </Page>
  );
}

export { Card, IconButton };
