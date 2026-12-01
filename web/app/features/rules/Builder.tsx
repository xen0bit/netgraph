// The policy builder: try a firewall policy against what really happened in
// the window. It changes nothing: the draft lives in this browser, and an
// export is configuration for a person to read and apply.
import { useEffect, useState } from "preact/hooks";
import { api } from "../../core/api";
import { download } from "../../core/csv";
import { useApi } from "../../core/useApi";
import { win } from "../../core/workspace";
import { Button, IconButton } from "../../ui/Button";
import { Callout, Card } from "../../ui/Card";
import type { Device } from "../devices/Devices";
import { Impact, type ImpactResult } from "./Impact";
import { draft, emptyPolicy, type Policy, type Rule, saveDraft } from "./policy";

const windowBody = () => {
  const w = win.peek();
  return { from: String(Math.round(w.from)), to: String(Math.round(w.to)) };
};

function Select({ value, onChange, label }: { value: string; onChange: (v: string) => void; label: string }) {
  return (
    <select class="input" aria-label={label} value={value} onChange={(e) => onChange(e.currentTarget.value)}>
      <option value="allow">Allow</option>
      <option value="deny">Deny</option>
    </select>
  );
}

export function Builder() {
  const p = draft.value;
  const w = win.value;
  const devices = useApi<Device[]>("devices", { window: true });
  const [impact, setImpact] = useState<ImpactResult | string | null>(null);
  const [learnFrom, setLearnFrom] = useState("");
  const [learned, setLearned] = useState<{ text: string; gaps: string[] } | null>(null);
  const [format, setFormat] = useState("nftables");
  const [exp, setExp] = useState<{ config: string; filename: string; warnings: string[] } | string | null>(null);
  const change = (next: Policy) => {
    saveDraft(next);
    setExp(null);
  };
  const edit = (f: (q: Policy) => void) => {
    const q = structuredClone(p);
    f(q);
    change(q);
  };
  // What it would do: again after every edit, and when the window moves.
  useEffect(() => {
    let live = true;
    setImpact(null);
    const t = setTimeout(() => {
      api
        .post<ImpactResult>("whatif", { policy: p, ...windowBody() })
        .then((r) => live && setImpact(r))
        // A half-typed rule is the usual cause: say what's wrong, and wait for the next edit.
        .catch((e: unknown) => live && setImpact(e instanceof Error ? e.message : String(e)));
    }, 300);
    return () => ((live = false), clearTimeout(t));
  }, [p, Math.round(w.from), Math.round(w.to)]);
  const rule = (i: number, k: keyof Rule, v: string) =>
    edit((q) => {
      const r = q.rules[i]!;
      if (k === "ports") r.ports = v.split(",").map((x) => x.trim()).filter(Boolean);
      else r[k] = v;
    });
  const swap = (a: number, b: number) => edit((q) => ([q.rules[a], q.rules[b]] = [q.rules[b]!, q.rules[a]!]));
  return (
    <div id="policy-body" class="stack">
      <p class="muted">Try out a firewall policy against what really happened in this window. This changes nothing: the draft lives in this browser, and you apply any export yourself. Add rules here, or with Allow and Deny on any connection on the map.</p>
      <Card title="Learn from a device">
        <p class="muted">Proposes the least it needs: what it did in the last two weeks is allowed, and the rest denied.</p>
        <form
          id="policy-learn"
          class="row"
          onSubmit={async (e) => {
            e.preventDefault();
            if (!learnFrom) return;
            setLearned({ text: "Reading what it did…", gaps: [] });
            try {
              const l = await api.get<{ policy: Policy; connections: number; gaps?: string[] }>("policy/learn", { query: { device: learnFrom } });
              change({ ...emptyPolicy(), ...l.policy });
              setLearned({ text: `From ${l.connections} connections: ${l.policy.rules.length} rules.`, gaps: l.gaps ?? [] });
            } catch (err) {
              setLearned({ text: err instanceof Error ? err.message : String(err), gaps: [] });
            }
          }}
        >
          <select name="device" class="input grow" aria-label="Device" required value={learnFrom} onChange={(e) => setLearnFrom(e.currentTarget.value)}>
            <option value="">Choose a device</option>
            {(devices.data ?? []).map((d) => (
              <option key={d.id} value={d.id}>
                {d.label}
                {d.ips?.length ? ` (${d.ips[0]})` : ""}
              </option>
            ))}
          </select>
          <Button type="submit">Learn</Button>
          <Button data-policy-clear onClick={() => (change(emptyPolicy()), setLearned(null))}>
            Start over
          </Button>
        </form>
        <div id="policy-gaps">
          {learned && <p>{learned.text}</p>}
          {learned?.gaps.map((g) => (
            <p key={g} class="muted">
              {g}
            </p>
          ))}
        </div>
      </Card>
      <Card title="Rules">
        {p.rules.length ? (
          <div class="table-scroll">
            <table class="data policy-rules">
              <thead>
                <tr>
                  <th>Name</th>
                  <th>From</th>
                  <th>To</th>
                  <th>Ports</th>
                  <th>Action</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {p.rules.map((r, i) => (
                  <tr key={i} data-rule={i}>
                    <td>
                      <input class="input" data-r="name" aria-label="Rule name" value={r.name} onChange={(e) => rule(i, "name", e.currentTarget.value)} />
                    </td>
                    <td>
                      <input class="input mono" data-r="from" aria-label="From" spellcheck={false} value={r.from} onChange={(e) => rule(i, "from", e.currentTarget.value)} />
                    </td>
                    <td>
                      <input class="input mono" data-r="to" aria-label="To" spellcheck={false} value={r.to} onChange={(e) => rule(i, "to", e.currentTarget.value)} />
                    </td>
                    <td>
                      <input class="input mono" data-r="ports" aria-label="Ports" placeholder="any" spellcheck={false} value={(r.ports ?? []).join(", ")} onChange={(e) => rule(i, "ports", e.currentTarget.value)} />
                    </td>
                    <td>
                      <Select label="Action" value={r.action} onChange={(v) => rule(i, "action", v)} />
                    </td>
                    <td class="row nowrap">
                      <IconButton icon="arrowUp" label="Earlier: the first to match decides" data-rule-up disabled={i === 0} onClick={() => swap(i, i - 1)} />
                      <IconButton icon="arrowDown" label="Later" data-rule-down disabled={i === p.rules.length - 1} onClick={() => swap(i, i + 1)} />
                      <IconButton icon="close" label="Remove this rule" data-rule-del onClick={() => edit((q) => q.rules.splice(i, 1))} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <p class="muted">No rules yet.</p>
        )}
        <div class="row">
          <Button size="sm" icon="plus" data-rule-add onClick={() => edit((q) => q.rules.push({ name: "new rule", from: "any", to: "any", ports: [], action: "deny" }))}>
            Add a rule
          </Button>
          <span class="muted">The first rule to match decides.</span>
        </div>
        <div class="row">
          <label class="field-inline">
            Otherwise, leaving a zone <Select label="egress" value={p.defaults.egress} onChange={(v) => edit((q) => (q.defaults.egress = v))} />
          </label>
          <label class="field-inline">
            entering one <Select label="ingress" value={p.defaults.ingress} onChange={(v) => edit((q) => (q.defaults.ingress = v))} />
          </label>
          <label class="field-inline">
            within one <Select label="intra_zone" value={p.defaults.intra_zone} onChange={(v) => edit((q) => (q.defaults.intra_zone = v))} />
          </label>
        </div>
        <p class="muted">{p.zones.length ? `${p.zones.length} ${p.zones.length === 1 ? "zone" : "zones"}. Devices in none aren't affected, and show as unknown below.` : "No zones yet: nothing is affected until a rule names a device."}</p>
      </Card>
      <Card title="What this would do">
        <div id="policy-impact" aria-live="polite">
          {impact === null ? <p class="muted">Working it out…</p> : typeof impact === "string" ? <p class="muted">{impact}</p> : <Impact r={impact} />}
        </div>
      </Card>
      <Card title="Export">
        <p class="muted">Writes configuration for you to read and apply. netgraph never touches a firewall.</p>
        <div class="row">
          <select class="input" data-p="format" aria-label="format" value={format} onChange={(e) => setFormat(e.currentTarget.value)}>
            <option value="nftables">nftables</option>
            <option value="openwrt">OpenWrt (fw4)</option>
            <option value="opnsense">OPNsense</option>
          </select>
          <Button
            data-policy-export
            onClick={async () => {
              setExp("Writing it…");
              try {
                const x = await api.post<{ config: string; filename: string; warnings?: string[] }>("policy/export", { policy: p, format, ...windowBody() });
                setExp({ config: x.config, filename: x.filename, warnings: x.warnings ?? [] });
              } catch (err) {
                setExp(err instanceof Error ? err.message : String(err));
              }
            }}
          >
            Generate
          </Button>
          {exp && typeof exp !== "string" && (
            <Button data-policy-download onClick={() => download(exp.filename, exp.config, "text/plain")}>
              Download
            </Button>
          )}
        </div>
        <div id="policy-warnings">
          {typeof exp === "string" && <p class="muted">{exp}</p>}
          {exp &&
            typeof exp !== "string" &&
            exp.warnings.map((w) =>
              /NOT DENIED|MISSING/.test(w) ? (
                <Callout key={w} tone="err">
                  {w}
                </Callout>
              ) : (
                <p key={w} class="muted">
                  {w}
                </p>
              ),
            )}
        </div>
        {exp && typeof exp !== "string" && <textarea id="policy-config" class="input" readOnly rows={16} spellcheck={false} aria-label="Generated configuration" value={exp.config} />}
      </Card>
    </div>
  );
}
