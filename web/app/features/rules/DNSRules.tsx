// netgraph's own DNS server (serve -dns-listen): how it's doing, and its rules.
// It refuses only what a blocklist or a rule here names.
import { useState } from "preact/hooks";
import { api } from "../../core/api";
import { can } from "../../core/auth";
import { stamp } from "../../core/format";
import { useApi } from "../../core/useApi";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { Callout, Card, Stat } from "../../ui/Card";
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
}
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

export function DNSServer() {
  const st = useApi<DNSStatus>("dns/server").data;
  if (!st) return null;
  if (!st.enabled)
    return (
      <p>
        Off. With <code>-dns-listen :53</code> and <code>-dns-upstream-file</code> (a file of resolvers such as <code>tls://9.9.9.9#dns.quad9.net</code>), netgraph answers your network's lookups itself: it records every one, and refuses names a blocklist or a DNS rule blocks. It
        answers only private addresses unless <code>-dns-allow</code> says otherwise. Point your DHCP server's DNS option at this machine.
      </p>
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

export function DNSRules() {
  const rules = useApi<DNSRule[]>("dns/rules");
  const devs = useApi<Array<{ id: string; label: string }>>("devices", { query: { from: "-30d", limit: 1000 } });
  const names = Object.fromEntries((devs.data ?? []).map((d) => [d.id, d.label]));
  const [f, setF] = useState({ action: "block", pattern: "", scope: "all", scope_value: "", note: "" });
  const write = can("operator");
  const scopeName = (r: DNSRule) => (r.scope === "all" ? "Everyone" : r.scope === "group" ? `Group ${r.scope_value}` : (names[`device:${r.scope_value}`] ?? r.scope_value));
  return (
    <div class="stack" id="settings-dns">
      <Card title="DNS server">
        <DNSServer />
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
