// netgraph's own DNS server (serve -dns-listen): how it's doing, and its rules.
// It refuses only what a blocklist or a rule here names.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { stamp } from "../../core/format";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout, Card, Stat } from "../../ui/Card";
import { Said } from "../../ui/Said";
import { useAction } from "../../ui/action";
import { toast } from "../../ui/Toast";

export interface DNSStatus {
  enabled?: boolean;
  queries: number;
  blocked: number;
  cache_hits: number;
  refused: number;
  listen?: string[];
  block_mode?: string;
  rules: number;
  list_entries: number;
  rules_at?: number;
  rules_error?: string;
  upstreams?: Array<{ name: string; healthy: boolean; answered: number; failed: number; latency_ms?: number }>;
  top_blocked?: Array<{ name: string; count: number }>;
  error?: string;
}
interface DNSSettingsView {
  configured_by: "flags" | "settings";
  enabled: boolean;
  listen: string;
  allow: string[];
  block_mode: string;
  upstream: string;
  upstream_fixed: boolean;
  upstreams: string[];
  presets: string[];
  error?: string;
}
const presetLabel: Record<string, string> = { cloudflare: "Cloudflare (1.1.1.1, over TLS)", quad9: "Quad9 (9.9.9.9, over TLS)", google: "Google (8.8.8.8, over TLS)" };
interface DNSRule {
  id: number;
  action: string;
  pattern: string;
  scope: string;
  scope_value?: string;
  note?: string;
}

// blockedBy reads "rule:12" or "list:AdGuard DNS filter" as words.
export function blockedBy(by?: string): string {
  if (!by) return "";
  const [kind, ...rest] = by.split(":");
  const v = rest.join(":");
  return kind === "rule" ? `rule ${v}` : kind === "list" ? `list ${v}` : by;
}

export function DNSServer({ st }: { st: DNSStatus | undefined }) {
  if (!st) return null;
  if (!st.enabled)
    return (
      <>
        {st.error && <Callout tone="err">Not running: {st.error}</Callout>}
        <p>
          Off. Turned on, netgraph answers your network's lookups itself: it records every one, and refuses names a blocklist or a DNS rule blocks. It answers only private addresses unless told otherwise. Point your DHCP server's DNS option at this machine.
        </p>
      </>
    );
  const pct = st.queries ? Math.round((st.blocked / st.queries) * 100) : 0;
  const mode = ({ null: "0.0.0.0 and ::", nxdomain: "“no such name”", refused: "REFUSED" } as Record<string, string>)[st.block_mode ?? ""] ?? st.block_mode;
  return (
    <>
      <div class="stats">
        <Stat label="lookups answered" value={st.queries} />
        <Stat label={`refused (${pct}%)`} value={st.blocked} />
        <Stat label="from the cache" value={st.cache_hits} />
        <Stat label="from outside, refused" value={st.refused} />
      </div>
      <p class="muted">
        Listening on {(st.listen ?? []).join(", ")}. A blocked name is answered {mode}. {st.rules} rules and {st.list_entries} blocklist entries in force{st.rules_at ? `, read ${stamp(st.rules_at)}` : ""}.
      </p>
      {st.rules_error && <Callout tone="err">Can't read the rules: {st.rules_error}</Callout>}
      {st.error && <Callout tone="err">{st.error}</Callout>}
      <table class="data mini">
        <thead>
          <tr>
            <th>Upstream</th>
            <th />
            <th class="num">Answered</th>
            <th class="num">Failed</th>
            <th class="num">Takes</th>
          </tr>
        </thead>
        <tbody>
          {(st.upstreams ?? []).map((u) => (
            <tr key={u.name}>
              <td class="mono">{u.name}</td>
              <td>{u.healthy ? "answering" : <Badge tone="err">failing</Badge>}</td>
              <td class="num">{u.answered}</td>
              <td class="num">{u.failed}</td>
              <td class="num">{u.latency_ms ? `${u.latency_ms.toFixed(1)} ms` : ""}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </>
  );
}

// DNSServerSettings turns the DNS server on and off and sets it, unless
// -dns-listen does. A custom upstream is stored but never shown again.
function DNSServerSettings({ onSaved }: { onSaved: () => void }) {
  const cfg = useApi<DNSSettingsView>("dns/server/settings");
  const v = cfg.data;
  const [f, setF] = useState({ enabled: false, listen: ":53", allow: "", block_mode: "null", upstream: "quad9", custom: "" });
  useEffect(() => {
    if (v) setF({ enabled: v.enabled, listen: v.listen || ":53", allow: v.allow.join(", "), block_mode: v.block_mode || "null", upstream: v.upstream || (v.upstream_fixed ? "" : "quad9"), custom: "" });
  }, [v && JSON.stringify(v)]);
  const [state, save] = useAction(async () => {
    const allow = f.allow.split(",").map((x) => x.trim()).filter(Boolean);
    await api.put("dns/server/settings", { enabled: f.enabled, listen: f.listen.trim(), allow, block_mode: f.block_mode, upstream: f.upstream, ...(f.upstream === "custom" && f.custom.trim() ? { custom: f.custom.trim() } : {}) });
    cfg.reload();
    // It binds in a moment: look again as it does.
    for (const ms of [300, 1000, 2500]) setTimeout(onSaved, ms);
    return f.enabled ? "Saved. It answers on the new settings within a second." : "Saved. It's off.";
  });
  if (cfg.error) return null;
  if (!v) return null;
  if (v.configured_by === "flags")
    return (
      <p class="muted" data-dns-flags>
        Set by the server's <code>-dns-listen</code> flags: change them to change it.
      </p>
    );
  const admin = can("admin");
  return (
    <form class="form" data-dns-settings onSubmit={(e) => (e.preventDefault(), void save())}>
      <label class="role-choice">
        <input type="checkbox" name="enabled" disabled={!admin} checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.currentTarget.checked })} />
        <span>
          <b>Run netgraph's DNS server</b>
        </span>
      </label>
      <div class="grid-form">
        <label class="field">
          <span>Listen on</span>
          <input name="listen" class="input mono" disabled={!admin} value={f.listen} placeholder=":53" autoComplete="off" onInput={(e) => setF({ ...f, listen: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>Answer</span>
          <input name="allow" class="input mono" disabled={!admin} value={f.allow} placeholder="the private ranges" autoComplete="off" onInput={(e) => setF({ ...f, allow: e.currentTarget.value })} />
        </label>
        <label class="field">
          <span>A blocked name gets</span>
          <select name="block_mode" class="input" disabled={!admin} value={f.block_mode} onChange={(e) => setF({ ...f, block_mode: e.currentTarget.value })}>
            <option value="null">0.0.0.0 and ::</option>
            <option value="nxdomain">“no such name”</option>
            <option value="refused">REFUSED</option>
          </select>
        </label>
        <label class="field">
          <span>Upstream</span>
          {v.upstream_fixed ? (
            <span class="mono" data-dns-upstream-fixed>
              {v.upstreams.join(", ")} <span class="muted">(from the server's file or environment)</span>
            </span>
          ) : (
            <select name="upstream" class="input" disabled={!admin} value={f.upstream} onChange={(e) => setF({ ...f, upstream: e.currentTarget.value })}>
              {v.presets.map((p) => (
                <option key={p} value={p}>
                  {presetLabel[p] ?? p}
                </option>
              ))}
              <option value="custom">Custom</option>
            </select>
          )}
        </label>
      </div>
      {!v.upstream_fixed && f.upstream === "custom" && (
        <label class="field">
          <span>Custom upstreams</span>
          <input name="custom" class="input mono" disabled={!admin} value={f.custom} autoComplete="off" placeholder={v.upstream === "custom" && v.upstreams.length ? `${v.upstreams.join(", ")}: kept; type to replace` : "tls://9.9.9.9#dns.quad9.net, https://dns.example/dns-query"} onInput={(e) => setF({ ...f, custom: e.currentTarget.value })} />
          <span class="muted">Stored, and shown again only by scheme and host: a URL's path can hold an account's ID.</span>
        </label>
      )}
      {v.error && <Callout tone="err">{v.error}</Callout>}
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

export function DNSRules() {
  const status = useApi<DNSStatus>("dns/server");
  const rules = useApi<DNSRule[]>("dns/rules");
  const devs = useApi<Array<{ id: string; label: string }>>("devices", { query: { from: "-30d", limit: 1000 } });
  const names = Object.fromEntries((devs.data ?? []).map((d) => [d.id, d.label]));
  const [f, setF] = useState({ action: "block", pattern: "", scope: "all", scope_value: "", note: "" });
  const write = can("operator");
  const scopeName = (r: DNSRule) => (r.scope === "all" ? "Everyone" : r.scope === "group" ? `Group ${r.scope_value}` : (names[`device:${r.scope_value}`] ?? r.scope_value));
  return (
    <div class="stack" id="settings-dns">
      <Card title="DNS server">
        <DNSServer st={status.data} />
        <DNSServerSettings onSaved={status.reload} />
      </Card>
      <Card title="DNS rules">
        <p class="muted">A name covers its subdomains. The most specific say wins: a device's own rules, then its groups', then everyone's, then the blocklists. Allow beats block within one.</p>
        {(rules.data ?? []).length ? (
          <table class="data mini">
            <thead>
              <tr>
                <th>For</th>
                <th />
                <th>Name</th>
                <th>Why</th>
                <th />
              </tr>
            </thead>
            <tbody>
              {rules.data!.map((r) => (
                <tr key={r.id}>
                  <td>{scopeName(r)}</td>
                  <td>{r.action === "block" ? <Badge tone="err">block</Badge> : <Badge>allow</Badge>}</td>
                  <td class="mono">{r.pattern === "*" ? "every name" : r.pattern}</td>
                  <td class="muted">{r.note}</td>
                  <td>
                    {write && (
                      <Button
                        size="sm"
                        data-dns-delete={r.id}
                        aria-label={`Delete the rule for ${r.pattern}`}
                        onClick={() =>
                          api
                            .del(`dns/rules/${r.id}`)
                            .then(() => (toast("Rule deleted", "ok"), rules.reload()))
                            .catch((e: unknown) => toast(String(e), "err"))
                        }
                      >
                        Delete
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        ) : (
          <p class="muted">No rules yet: blocklists alone decide.</p>
        )}
        {write && (
          <form
            class="row dns-add"
            data-dns-add
            onSubmit={async (e) => {
              e.preventDefault();
              try {
                await api.post("dns/rules", { ...f, scope_value: f.scope === "all" ? "" : f.scope_value });
                toast(`${f.action === "block" ? "Blocking" : "Allowing"} ${f.pattern}`, "ok");
                setF({ ...f, pattern: "", note: "" });
                rules.reload();
              } catch (err) {
                toast(err instanceof Error ? err.message : String(err), "err");
              }
            }}
          >
            <select name="action" class="input" aria-label="Block or allow" value={f.action} onChange={(e) => setF({ ...f, action: e.currentTarget.value })}>
              <option value="block">Block</option>
              <option value="allow">Allow</option>
            </select>
            <input name="pattern" class="input" placeholder="ads.example.com" aria-label="Name" required maxLength={253} value={f.pattern} onInput={(e) => setF({ ...f, pattern: e.currentTarget.value })} />
            <select name="scope" class="input" aria-label="For whom" value={f.scope} onChange={(e) => setF({ ...f, scope: e.currentTarget.value })}>
              <option value="all">for everyone</option>
              <option value="device">for one device (MAC)</option>
              <option value="group">for a group</option>
            </select>
            {f.scope !== "all" && <input name="scope_value" class="input" placeholder="MAC or group" aria-label="Device MAC or group" maxLength={64} value={f.scope_value} onInput={(e) => setF({ ...f, scope_value: e.currentTarget.value })} />}
            <input name="note" class="input grow" placeholder="why (optional)" aria-label="Why" maxLength={200} value={f.note} onInput={(e) => setF({ ...f, note: e.currentTarget.value })} />
            <Button type="submit" variant="primary">
              Add
            </Button>
          </form>
        )}
      </Card>
    </div>
  );
}
