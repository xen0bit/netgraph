// Ask: a question in words, answered from netgraph's read-only tools, with the
// evidence each claim rests on. A model, if the server has one, is off until
// asked for, and one off the network says what it would be sent first.
import { signal } from "@preact/signals";
import { useEffect, useRef, useState } from "preact/hooks";
import { api } from "../../core/api";
import { stamp } from "../../core/format";
import { theme } from "../../core/prefs";
import { setQuery } from "../../core/route";
import { win } from "../../core/workspace";
import { LivingMap } from "../../map/map.js";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { confirm, Dialog } from "../../ui/Dialog";
import { setAt, startRecorder } from "../recorder/state";
import { openThing } from "./Search";

export const asking = signal(false);
const question = signal("");
// openAsk clears the question as it opens, not when the dialog draws.
export function openAsk(): void {
  question.value = "";
  asking.value = true;
}

interface Answer {
  answer?: string;
  model?: string;
  from?: number;
  to?: number;
  confidence?: string;
  focus?: string;
  claims?: Array<{ text: string; evidence?: Array<{ kind: string; id: string; ts?: number }> }>;
  gaps?: string[];
  plan?: Array<{ tool: string; args?: Record<string, unknown> }>;
  followups?: string[];
}
interface AskConfig {
  llm?: { model: string; host: string; local?: boolean };
}

// AskMap is a small map of what an answer is about.
function AskMap({ a }: { a: Answer }) {
  const box = useRef<HTMLDivElement>(null);
  const [shown, setShown] = useState(false);
  useEffect(() => {
    if (!a.focus || !box.current) return setShown(false);
    const m = new LivingMap(box.current, { onSelect: (id: string) => ((asking.value = false), openThing(id)) });
    m.setTheme(theme.peek() || (matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light"));
    api
      .get<{ nodes?: unknown[] }>("graph", { query: { from: a.from, to: a.to, device: a.focus.slice("device:".length), top: 8, collapse: "1", sites: "1", dns: "0", anomalies: "0", networks: "1" } })
      .then((g) => {
        if (!g?.nodes?.length) return;
        setShown(true);
        m.show(g);
        m.fit();
      })
      .catch(() => undefined);
    return () => box.current?.replaceChildren();
  }, [a]);
  return <div id="ask-map" class="ask-map" ref={box} hidden={!shown} />;
}

export function AskDialog() {
  const open = asking.value;
  const q = question.value;
  const setQ = (v: string) => (question.value = v);
  const [a, setA] = useState<Answer | null>(null);
  const [said, setSaid] = useState("");
  const [cfg, setCfg] = useState<AskConfig | null>(null);
  const [llm, setLLM] = useState(false);
  useEffect(() => {
    if (!open) return;
    setA(null);
    setSaid("");
    setLLM(false);
    if (!cfg) api.get<AskConfig>("ask/config").then(setCfg).catch(() => undefined);
  }, [open]);
  const ask = async (question: string) => {
    if (!question.trim()) return;
    setSaid("Thinking…");
    setA(null);
    const w = win.peek();
    try {
      const r = await api.post<Answer>("ask", { q: question.trim(), from: String(Math.round(w.from)), to: String(Math.round(w.to)), tz: -new Date().getTimezoneOffset(), llm });
      setA(r);
      setSaid("");
    } catch (e) {
      setSaid(e instanceof Error ? e.message : String(e));
    }
  };
  const c = cfg?.llm;
  return (
    <Dialog id="ask-dialog" wide open={open} title="Ask netgraph" onClose={() => (asking.value = false)} footer={<Button onClick={() => (asking.value = false)}>Close</Button>}>
      <form id="ask-form" class="row" onSubmit={(e) => (e.preventDefault(), void ask(q))}>
        <input id="ask-q" class="input grow" aria-label="Question" placeholder="What did alice-iphone do last night?" value={q} onInput={(e) => setQ(e.currentTarget.value)} autoFocus />
        <Button type="submit" variant="primary">
          Ask
        </Button>
      </form>
      {c && (
        <div id="ask-model">
          <label class="check">
            <input
              id="ask-llm"
              type="checkbox"
              checked={llm}
              onChange={async (e) => {
                const on = e.currentTarget.checked;
                if (on && !c.local) {
                  const ok = await confirm(`Send network data to ${c.host}?`, { body: `${c.host} isn't on your network. Answering with ${c.model} sends it device names, addresses and what they connect to. Nothing is sent until you ask a question.`, ok: "Send it", danger: true });
                  setLLM(ok);
                  return;
                }
                setLLM(on);
              }}
            />{" "}
            <span id="ask-llm-name">
              Use {c.model} on {c.host}
            </span>
          </label>
          {llm && (
            <p id="ask-llm-warn" class="muted">
              Questions asked this way send data about your network, such as device names and what they connect to, to {c.host}.
            </p>
          )}
        </div>
      )}
      <div id="ask-answer" aria-live="polite">
        {!a && <p class="muted">{said || "Ask about a device, a name, a moment, an anomaly, or what changed."}</p>}
        {a && (
          <>
            <p>
              <b>{a.answer || "No answer."}</b>
            </p>
            {a.model && <p class="muted">Written by the model {a.model}, not by netgraph. Check what matters.</p>}
            {a.from && a.to && (
              <p class="muted">
                From {stamp(a.from)} to {stamp(a.to)}
                {a.confidence ? ` · ${a.confidence} confidence` : ""}
              </p>
            )}
            {(a.claims ?? []).map((cl, i) => (
              <p key={i}>
                {cl.text}{" "}
                {(cl.evidence ?? []).map((ev, j) => (
                  <button
                    key={j}
                    type="button"
                    class="cite"
                    data-kind={ev.kind}
                    data-id={ev.id}
                    onClick={() => {
                      // A model's citation is a read it made; the plan shows which.
                      if (ev.kind === "tool") return;
                      asking.value = false;
                      if (ev.kind === "entity") openThing(ev.id);
                      else if (ev.ts) (startRecorder(), setAt(ev.ts));
                    }}
                  >
                    {ev.kind}
                  </button>
                ))}
              </p>
            ))}
            {!!a.gaps?.length && <p class="muted">Gaps: {a.gaps.join("; ")}</p>}
            {!!a.plan?.length && (
              <details>
                <summary>How I answered</summary>
                <ol>
                  {a.plan.map((p, i) => (
                    <li key={i}>
                      <Badge>{p.tool}</Badge>{" "}
                      {Object.entries(p.args ?? {})
                        .map(([k, v]) => `${k}=${String(v)}`)
                        .join(" ")}
                    </li>
                  ))}
                </ol>
              </details>
            )}
            {!!a.followups?.length && (
              <p class="muted">
                Try:{" "}
                {a.followups.map((f, i) => (
                  <span key={f}>
                    {i > 0 && " · "}
                    <a href="#" onClick={(e) => (e.preventDefault(), setQ(f), void ask(f))}>
                      {f}
                    </a>
                  </span>
                ))}
              </p>
            )}
            <AskMap a={a} />
          </>
        )}
      </div>
    </Dialog>
  );
}

export { setQuery };
