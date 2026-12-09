// Settings: appearance, privacy mode, who you are, the archive, what the
// server holds, notifications, saved views and (for an admin) what's been
// changed. Server settings live in its flags and files; this shows them.
import { useEffect, useState } from "preact/hooks";
import { api, signOut } from "../../core/api";
import { can, me } from "../../core/auth";
import { ago, bytes, stamp } from "../../core/format";
import { theme } from "../../core/prefs";
import { loadRange, range } from "../../core/range";
import { keys, storage } from "../../core/storage";
import { useApi } from "../../core/useApi";
import { Button } from "../../ui/Button";
import { Card } from "../../ui/Card";
import { toast } from "../../ui/Toast";
import { privacyOn } from "./privacy";

// What a change was, from the route it came through.
const auditWords: Record<string, string> = {
  "DELETE annotations/{id}": "Deleted a note", "DELETE anomalies/mute": "Unmuted an anomaly", "DELETE blocklists/{id}": "Deleted a blocklist",
  "DELETE bookmarks/{id}": "Deleted a bookmark", "DELETE incidents/{id}": "Deleted an incident", "DELETE map/pins": "Unpinned map nodes",
  "DELETE network-triggers/{id}": "Deleted a network trigger", "DELETE policies/{id}": "Deleted a policy", "DELETE profiles/{id}": "Deleted a profile",
  "DELETE purposes/{id}": "Deleted a purpose", "DELETE dns/rules/{id}": "Deleted a DNS rule",
  "PATCH blocklists/{id}/entries/{entry}": "Changed a blocklist entry", "PATCH findings/{id}": "Changed a finding", "PATCH incidents/{id}": "Changed an incident",
  "POST annotations": "Added a note", "POST anomalies/mute": "Muted an anomaly", "POST blocklists": "Added a blocklist",
  "POST blocklists/{id}/import": "Imported a blocklist", "POST blocklists/{id}/update": "Updated a blocklist", "POST bookmarks": "Added a bookmark",
  "POST decisions/expire": "Expired decisions", "POST decisions/{id}/allow": "Allowed a decision", "POST decisions/{id}/deny": "Denied a decision",
  "POST decisions/{id}/reset": "Reopened a decision", "POST decisions/{id}/rule": "Made a rule from a decision", "POST decisions/scan": "Scanned for decisions",
  "POST devices/{mac}/link": "Answered a device link", "POST findings/{id}/fine": "Marked a finding fine", "POST findings/seen": "Marked findings seen",
  "POST incidents": "Opened an incident", "POST incidents/{id}/pin": "Pinned evidence to an incident", "POST network-triggers": "Added a network trigger",
  "POST notify/test": "Sent a test notification", "POST policies": "Saved a policy", "POST policies/{id}/activate": "Activated a policy",
  "POST policy/bundle": "Restored a policy bundle", "POST profiles": "Added a profile", "POST profiles/evaluate": "Re-evaluated profiles",
  "POST profiles/{id}/activate": "Activated a profile", "POST purposes": "Added a purpose", "POST rule-groups": "Saved a rule group",
  "POST dns/rules": "Added a DNS rule", "POST dns/block": "Blocked or allowed a name", "PUT dns/rules/{id}": "Changed a DNS rule",
  "PUT blocklists/{id}": "Changed a blocklist", "PUT devices/{mac}/label": "Renamed a device", "PUT devices/{mac}/profile": "Changed a device's type, owner or groups",
  "PUT map/pins": "Moved map nodes", "PUT policies/{id}": "Changed a policy", "PUT profiles/{id}": "Changed a profile", "PUT sensors/{name}/config": "Changed a sensor's settings",
  "DELETE sensors/{name}": "Forgot a sensor", "DELETE agents/{name}": "Forgot a host agent", "DELETE edges/{id}": "Forgot an edge",
  "POST clients/{name}/enrollment": "Made a machine's link", "PUT clients/{name}": "Changed a machine's roles", "DELETE clients/{name}": "Forgot a machine",
  "PUT links": "Linked two sensors", "DELETE links": "Unlinked two sensors",
  "PUT clients/{name}/vpn": "Connected a machine's VPN", "DELETE clients/{name}/vpn": "Disconnected a machine's VPN", "PUT edges/{id}/config": "Signed an edge's listeners",
  "POST edges/{id}/enrollment": "Enrolled an edge", "POST vpn/sessions/{id}/disconnect": "Disconnected a VPN session", "PUT vpn/users/{name}": "Changed a VPN user", "DELETE vpn/users/{name}": "Deleted a VPN user",
};
export const auditWhat = (action: string) => {
  const k = action.replace("/api/v1/", "");
  return auditWords[k] ?? k;
};

function Seg<T extends string>({ value, options, onChange, label }: { value: T; options: Array<[T, string]>; onChange: (v: T) => void; label: string }) {
  return (
    <div class="segmented" role="group" aria-label={label}>
      {options.map(([v, l]) => (
        <button key={v} type="button" data-theme-set={v} aria-pressed={value === v} onClick={() => onChange(v)}>
          {l}
        </button>
      ))}
    </div>
  );
}

function Archive() {
  const a = useApi<{ enabled?: boolean; files?: number; bytes?: number; oldest?: number; newest?: number }>("archive");
  if (a.error) return <p class="muted">Can't read it.</p>;
  if (!a.data) return <p class="muted">Reading…</p>;
  const d = a.data;
  const held = d.files ? `${d.files} ${d.files === 1 ? "file" : "files"}, ${bytes(d.bytes)}, from ${stamp(d.oldest ?? 0).slice(0, 10)} to ${stamp(d.newest ?? 0).slice(0, 10)}.` : "Nothing in it yet.";
  return <p id="settings-archive">{d.enabled ? `On. ${held} Read it with netgraph archive; these pages don't show it.` : d.files ? `Off, with what was kept still there. ${held}` : "Off. With -archive-dir, what passes retention is kept in files instead of deleted."}</p>;
}

function Notify() {
  const n = useApi<{ channels: Array<{ name: string; min?: string; kinds?: string[]; quiet?: string }> }>("notify");
  const [said, setSaid] = useState<Record<string, string>>({});
  if (n.error) return <p class="muted">Can't read them.</p>;
  if (!n.data) return <p class="muted">Reading…</p>;
  if (!n.data.channels.length)
    return (
      <p>
        None set up. Start the server with <code>-notify-file</code>, a file of channel URLs: <code>ntfy://</code>, <code>gotify://</code>, <code>telegram://</code>, <code>smtp://</code> or <code>https://</code>.
      </p>
    );
  return (
    <ul class="saved-list" id="settings-notify">
      {n.data.channels.map((c) => (
        <li key={c.name}>
          <span>
            <b>{c.name}</b> <span class="muted">{[c.min && `${c.min} and up`, c.kinds?.join(", "), c.quiet && `quiet ${c.quiet}`].filter(Boolean).join(" · ")}</span>
          </span>
          <span class="row">
            <output class="muted">{said[c.name]}</output>
            {can("operator") && (
              <Button
                size="sm"
                data-notify-test={c.name}
                onClick={() => {
                  setSaid({ ...said, [c.name]: "Sending…" });
                  api
                    .post<{ ok: boolean; error?: string }>("notify/test", { name: c.name })
                    .then((r) => setSaid({ ...said, [c.name]: r.ok ? "Sent" : (r.error ?? "Failed") }))
                    .catch((e: unknown) => setSaid({ ...said, [c.name]: String(e) }));
                }}
              >
                Send a test
              </Button>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}

function Audit() {
  const a = useApi<Array<{ ts: number; actor: string; action: string; target: string }>>("audit", { query: { limit: 50 } });
  if (a.error) return <p class="muted">Can't read it.</p>;
  if (!a.data) return <p class="muted">Reading…</p>;
  if (!a.data.length) return <p class="muted">Nothing yet.</p>;
  return (
    <div class="table-scroll" id="settings-audit">
      <table class="data mini">
        <thead>
          <tr>
            <th>When</th>
            <th>Who</th>
            <th>What</th>
            <th>On</th>
          </tr>
        </thead>
        <tbody>
          {a.data.map((x, i) => (
            <tr key={i}>
              <td>{stamp(x.ts)}</td>
              <td>{x.actor}</td>
              <td title={x.action}>{auditWhat(x.action)}</td>
              <td class="mono">{x.target}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function SavedViews() {
  const read = () => {
    try {
      const v = JSON.parse(storage.get(keys.views) ?? "[]") as Array<{ name: string; tab?: string; path?: string[]; filter?: string }>;
      return Array.isArray(v) ? v : [];
    } catch {
      return [];
    }
  };
  const [views, setViews] = useState(read);
  if (!views.length) return <p class="muted">None yet. The + beside “Saved views” keeps a view's filter and window length, in this browser.</p>;
  return (
    <ul class="saved-list">
      {views.map((v, i) => (
        <li key={v.name}>
          <span>
            <b>{v.name}</b>{" "}
            <span class="muted">
              {(v.path ?? [v.tab ?? ""]).join("/")}
              {v.filter ? ` · ${v.filter}` : ""}
            </span>
          </span>
          <Button
            size="sm"
            data-view-delete={i}
            onClick={() => {
              const next = views.filter((_, n) => n !== i);
              storage.set(keys.views, JSON.stringify(next));
              setViews(next);
            }}
          >
            Delete
          </Button>
        </li>
      ))}
    </ul>
  );
}

export function Settings() {
  const m = me.value;
  const r = range.value as { first_ms?: number; last_ms?: number; raw_from_ms?: number; rollup_from_ms?: number } | null;
  const version = useApi<{ version: string; commit?: string }>("version").data;
  useEffect(() => void loadRange(true), []);
  const via: Record<string, string> = { proxy: ", as your login proxy says", token: ", with a token", session: ", signed in with a token", open: ": this server needs no sign-in" };
  return (
    <div class="settings grid-2" id="settings-body">
      <Card title="Appearance">
        <Seg
          label="Theme"
          value={theme.value}
          onChange={(v) => (theme.value = v)}
          options={[
            ["", "Match the system"],
            ["light", "Light"],
            ["dark", "Dark"],
          ]}
        />
      </Card>
      <Card title="You">
        <p>
          {m ? (
            <>
              {m.user ? (
                <>
                  <b>{m.user}</b>, a
                </>
              ) : (
                "A"
              )}{" "}
              {m.role}
              {via[m.via ?? ""] ?? ""}.
            </>
          ) : (
            "Reading…"
          )}
        </p>
        <div class="row">
          <Button size="sm" data-sign-out disabled={!(m?.via === "session" || m?.via === "token")} onClick={() => void signOut().finally(() => location.reload())}>
            Sign out of this browser
          </Button>
          <Button size="sm" data-forget-visit onClick={() => (storage.remove(keys.visit), toast("Last visit forgotten", "ok"))}>
            Forget my last visit
          </Button>
        </div>
      </Card>
      <Card title="Privacy mode">
        <p class="muted">For screenshots and demos: names and addresses become stand-ins, in this browser. Best effort, so check before you share. Exports that come straight from the server are turned off while it's on.</p>
        <Button size="sm" data-privacy-toggle onClick={() => (privacyOn.value = !privacyOn.peek())}>
          {privacyOn.value ? "Turn off privacy mode" : "Turn on privacy mode"}
        </Button>
      </Card>
      <Card title="What the server holds">
        {r?.last_ms ? (
          <dl class="kv">
            <div>
              <dt>Oldest data</dt>
              <dd>{stamp(r.first_ms ?? 0)}</dd>
            </div>
            <div>
              <dt>Newest data</dt>
              <dd>
                {stamp(r.last_ms)}, {ago(Date.now() - r.last_ms)}
              </dd>
            </div>
            <div>
              <dt>Raw records since</dt>
              <dd>{stamp(r.raw_from_ms ?? 0)}</dd>
            </div>
            <div>
              <dt>Hourly totals since</dt>
              <dd>{stamp(r.rollup_from_ms ?? 0)}</dd>
            </div>
          </dl>
        ) : (
          <p class="muted">Nothing yet.</p>
        )}
        <p class="muted" id="settings-version">
          {version ? `netgraph ${version.version}${version.commit ? ` (${version.commit.slice(0, 12)})` : ""}` : ""}
        </p>
      </Card>
      <Card title="Long-term archive">
        <Archive />
      </Card>
      <Card title="Notifications">
        <Notify />
      </Card>
      <Card title="Saved views">
        <SavedViews />
      </Card>
      {can("admin") && m && (
        <Card title="What's been changed" class="wide">
          <Audit />
        </Card>
      )}
    </div>
  );
}
