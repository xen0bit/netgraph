// The dialogs any view can open: a note on a moment, and What-if.
import { signal } from "@preact/signals";
import { useEffect, useRef, useState } from "preact/hooks";
import { api } from "../../core/api";
import { stamp } from "../../core/format";
import { go } from "../../core/route";
import { keys, storage } from "../../core/storage";
import { refresh, win } from "../../core/workspace";
import { Button } from "../../ui/Button";
import { Dialog } from "../../ui/Dialog";
import { toast } from "../../ui/Toast";
import { asDraft, saveDraft } from "../rules/policy";
import { Impact, type ImpactResult } from "../rules/Impact";

// --- notes -------------------------------------------------------------------

export const noting = signal<{ entity: string; at: number } | null>(null);
const noteText = signal("");
const noteEntity = signal("");
const noteSaid = signal("");
// openNote clears the fields as it opens, not when the dialog draws: typing
// can start first.
export function openNote(entity = ""): void {
  const at = Math.round(win.peek().to);
  noteText.value = "";
  noteEntity.value = entity;
  noteSaid.value = stamp(at);
  noting.value = { entity, at };
}

export function NoteDialog() {
  const n = noting.value;
  const text = noteText.value;
  const entity = noteEntity.value;
  const said = noteSaid.value;
  const setText = (v: string) => (noteText.value = v);
  const setEntity = (v: string) => (noteEntity.value = v);
  const setSaid = (v: string) => (noteSaid.value = v);
  const textBox = useRef<HTMLTextAreaElement>(null);
  const entityBox = useRef<HTMLInputElement>(null);
  const save = async () => {
    // What's in the fields now, not the last render's idea of it.
    const body = (textBox.current?.value ?? text).trim();
    const about = (entityBox.current?.value ?? entity).trim();
    if (!body) return setSaid("Write something first");
    try {
      await api.post("annotations", { ts: n!.at, entity: about, kind: "note", text: body, author: "web" });
      noting.value = null;
      toast("Note saved", "ok");
      refresh();
    } catch (e) {
      setSaid(e instanceof Error ? e.message : String(e));
    }
  };
  return (
    <Dialog
      id="note-dialog"
      open={!!n}
      title="Add a note"
      onClose={() => (noting.value = null)}
      footer={
        <>
          <Button onClick={() => (noting.value = null)}>Cancel</Button>
          <Button id="note-save" variant="primary" onClick={() => void save()}>
            Save note
          </Button>
        </>
      }
    >
      <label class="field">
        <span>About</span>
        <input id="note-entity" ref={entityBox} class="input mono" value={entity} placeholder="Anything: leave empty for the moment itself" onInput={(e) => setEntity(e.currentTarget.value)} />
      </label>
      <label class="field">
        <span>Note</span>
        <textarea id="note-text" ref={textBox} class="input" rows={4} value={text} onInput={(e) => setText(e.currentTarget.value)} autoFocus />
      </label>
      <p id="note-status" class="said">
        {said}
      </p>
    </Dialog>
  );
}

// --- what-if -----------------------------------------------------------------

const example = {
  version: 1,
  zones: [{ name: "all", devices: ["any"] }],
  defaults: { egress: "deny", ingress: "deny", intra_zone: "allow", dns: "allow" },
  rules: [
    { name: "web", from: "zone:all", to: "any", ports: ["443/tcp", "80/tcp"], action: "allow" },
    { name: "dns", from: "zone:all", to: "any", ports: ["53/tcp", "53/udp"], action: "allow" },
  ],
  dns: { block: [], allow: [] },
};

export const whatIf = signal<{ text: string } | null>(null);

// openWhatIf opens the dialog on a policy, or on what it last held: closing
// it doesn't throw away an unfinished policy.
export function openWhatIf(policy?: unknown): void {
  const text = policy ? JSON.stringify(policy, null, 2) : (storage.get(keys.whatif) ?? JSON.stringify(example, null, 2));
  storage.set(keys.whatif, text);
  whatIf.value = { text };
}

export function WhatIfDialog() {
  const w = whatIf.value;
  const [text, setText] = useState("");
  const [status, setStatus] = useState("");
  const [result, setResult] = useState<ImpactResult | null>(null);
  useEffect(() => {
    setText(w?.text ?? "");
    setStatus("");
    setResult(null);
  }, [w]);
  const parse = () => {
    storage.set(keys.whatif, text);
    try {
      return JSON.parse(text) as unknown;
    } catch (e) {
      setStatus(`Invalid JSON: ${e instanceof Error ? e.message : e}`);
      return undefined;
    }
  };
  const run = async () => {
    const policy = parse();
    if (policy === undefined) return;
    setStatus("Simulating…");
    setResult(null);
    const v = win.peek();
    try {
      const r = await api.post<ImpactResult>("whatif", { policy, from: String(Math.round(v.from)), to: String(Math.round(v.to)) });
      setStatus(`${r.summary?.connections ?? 0} connections evaluated`);
      setResult(r);
    } catch (e) {
      setStatus(e instanceof Error ? e.message : String(e));
    }
  };
  const toBuilder = () => {
    const parsed = parse();
    if (parsed === undefined) return;
    const p = asDraft(parsed);
    if (!p) return setStatus("Not a policy: it needs zones, defaults and rules.");
    saveDraft(p);
    whatIf.value = null;
    toast("Policy loaded into the builder", "ok");
    go(["rules"]);
  };
  return (
    <Dialog
      id="whatif-dialog"
      wide
      open={!!w}
      title="What if"
      onClose={() => (storage.set(keys.whatif, text), (whatIf.value = null))}
      footer={
        <>
          <Button id="whatif-to-policy" onClick={toBuilder}>
            Open in the policy builder
          </Button>
          <Button onClick={() => (whatIf.value = null)}>Close</Button>
          <Button id="whatif-run" variant="primary" onClick={() => void run()}>
            Simulate
          </Button>
        </>
      }
    >
      <p class="muted">Test a policy against what really happened in this window. This changes nothing.</p>
      <textarea id="whatif-policy" class="input" rows={14} spellcheck={false} aria-label="Policy (JSON)" value={text} onInput={(e) => setText(e.currentTarget.value)} />
      <p id="whatif-status" class="said">
        {status}
      </p>
      <div id="whatif-result">{result && <Impact r={result} />}</div>
    </Dialog>
  );
}

export function Dialogs() {
  return (
    <>
      <NoteDialog />
      <WhatIfDialog />
    </>
  );
}
