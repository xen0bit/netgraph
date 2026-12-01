// An autopsy: an anomaly's or a saved incident's story in scenes, each a
// moment to open in the Recorder. A saved incident adds its status and notes.
import { signal } from "@preact/signals";
import { useState } from "preact/hooks";
import { api } from "../../core/api";
import { download } from "../../core/csv";
import { stamp } from "../../core/format";
import { refresh } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { confirm, Dialog } from "../../ui/Dialog";
import { toast } from "../../ui/Toast";
import { setAt, startRecorder } from "../recorder/state";
import type { Anomaly } from "../map/state";

export interface AutopsyData {
  anomaly?: Anomaly;
  incident?: number;
  from: number;
  to: number;
  scenes?: Array<{ at: number; title: string; narrative: string; evidence?: Array<{ kind: string; text?: string; id?: string }> }>;
  gaps?: string[];
}
export interface Incident {
  id: number;
  status: string;
  title: string;
  notes?: Array<{ ts: number; body: string }>;
}

export const autopsy = signal<{ a: AutopsyData; incident?: Incident } | null>(null);

const fail = (e: unknown) => toast(e instanceof Error ? e.message : String(e), "err");

export async function openIncident(id: number): Promise<void> {
  try {
    const [a, d] = await Promise.all([api.get<AutopsyData>(`incidents/${id}/autopsy`), api.get<Incident>(`incidents/${id}`)]);
    autopsy.value = { a, incident: d };
  } catch (e) {
    fail(e);
  }
}

export async function openAutopsy(an: Anomaly): Promise<void> {
  try {
    const a = await api.get<AutopsyData>("autopsy", {
      query: { kind: an.kind, severity: an.severity, ts: an.ts, device: an.device ?? "", entity: an.entity ?? "", summary: an.summary ?? "", evidence: JSON.stringify(an.evidence ?? {}) },
    });
    autopsy.value = { a };
  } catch (e) {
    fail(e);
  }
}

function IncidentTools({ d }: { d: Incident }) {
  const [note, setNote] = useState("");
  const update = async (body: Record<string, string>) => {
    try {
      await api.patch(`incidents/${d.id}`, body);
      await openIncident(d.id);
      refresh();
    } catch (e) {
      fail(e);
    }
  };
  const next: Array<[string, string]> = [
    ["Acknowledge", "acknowledged"],
    ["Resolve", "resolved"],
    ["Reopen", "open"],
  ];
  return (
    <div class="incident-tools">
      <p>
        <Badge>{d.status}</Badge> {d.title}
      </p>
      {!!d.notes?.length && (
        <ul class="evidence">
          {d.notes.map((n, i) => (
            <li key={i}>
              <time>{stamp(n.ts)}</time> {n.body}
            </li>
          ))}
        </ul>
      )}
      <div class="row">
        {next
          .filter(([, s]) => s !== d.status)
          .map(([verb, s]) => (
            <Button key={s} size="sm" data-status={s} onClick={() => void update({ status: s })}>
              {verb}
            </Button>
          ))}
        <input id="incident-note" class="input grow" aria-label="Add a note to this incident" placeholder="Add a note" value={note} onInput={(e) => setNote(e.currentTarget.value)} />
        <Button size="sm" id="incident-note-save" onClick={() => note.trim() && void update({ note: note.trim(), author: "web" }).then(() => setNote(""))}>
          Add note
        </Button>
        <Button size="sm" id="incident-export" onClick={async () => download(`netgraph-incident-${d.id}.json`, await api.get<string>(`incidents/${d.id}/export`, { text: true }), "application/json")}>
          Export
        </Button>
        <Button
          size="sm"
          variant="danger"
          id="incident-delete"
          onClick={async () => {
            if (!(await confirm(`Delete incident #${d.id}?`, { body: "Its notes and pinned evidence go with it.", ok: "Delete", danger: true }))) return;
            try {
              await api.del(`incidents/${d.id}`);
              autopsy.value = null;
              refresh();
            } catch (e) {
              fail(e);
            }
          }}
        >
          Delete
        </Button>
      </div>
    </div>
  );
}

export function AutopsyDialog() {
  const v = autopsy.value;
  const a = v?.a;
  const title = a?.anomaly?.kind?.replaceAll("_", " ") ?? (a?.incident ? `Incident #${a.incident}` : "Incident");
  return (
    <Dialog id="autopsy-dialog" wide open={!!v} title={<span id="autopsy-title">{title} autopsy</span>} onClose={() => (autopsy.value = null)} footer={<Button onClick={() => (autopsy.value = null)}>Close</Button>}>
      {a && (
        <div id="autopsy-body" class="autopsy">
          <p id="autopsy-meta" class="muted">
            {stamp(a.from)} → {stamp(a.to)} · {a.scenes?.length ?? 0} scenes
          </p>
          {v.incident && <IncidentTools d={v.incident} />}
          {(a.scenes ?? []).map((s, i) => (
            <article key={i} class="scene" data-at={s.at}>
              <h3>
                {i + 1}. {s.title}
              </h3>
              <p>{s.narrative}</p>
              {!!s.evidence?.length && (
                <ul class="evidence">
                  {s.evidence.map((e, j) => (
                    <li key={j}>
                      <Badge>{e.kind}</Badge> {e.text || e.id}
                    </li>
                  ))}
                </ul>
              )}
              <Button
                size="sm"
                data-open={s.at}
                onClick={() => {
                  autopsy.value = null;
                  startRecorder();
                  setAt(s.at);
                }}
              >
                Open this moment
              </Button>
            </article>
          ))}
          {(a.gaps ?? []).map((g) => (
            <p key={g} class="muted">
              gap: {g}
            </p>
          ))}
        </div>
      )}
    </Dialog>
  );
}
