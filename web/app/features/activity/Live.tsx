// Live (the Pulse): new connections and DHCP as they arrive, off the live
// feed. A busy network can send thousands at once: only what fits is kept,
// and the rest is counted, not hidden.
import { useEffect, useRef, useState } from "preact/hooks";
import { listen, type LiveEvent } from "../../core/live";
import { clock } from "../../core/format";
import { setQuery } from "../../core/route";
import { Badge } from "../../ui/Badge";
import { Button } from "../../ui/Button";
import { EmptyState } from "../../ui/Card";

const maxLines = 500;
interface Line {
  n: number;
  ts: number;
  type: string;
  entity?: string;
  label?: string;
  detail?: string;
}

export function Live() {
  const [lines, setLines] = useState<Line[]>([]);
  const [paused, setPaused] = useState(false);
  const [q, setQ] = useState("");
  const [type, setType] = useState("");
  const [dropped, setDropped] = useState(0);
  const held = useRef<Line[]>([]);
  const n = useRef(0);
  const opts = useRef({ paused, q, type });
  opts.current = { paused, q, type };
  useEffect(
    () =>
      listen((kind, evs) => {
        if (kind !== "ingest") return;
        const o = opts.current;
        const use = (evs as Array<LiveEvent & Line>)
          .filter((e) => (!o.type || e.type === o.type) && (!o.q || `${e.label ?? ""} ${e.detail ?? ""}`.toLowerCase().includes(o.q)))
          .map((e) => ({ n: n.current++, ts: Number(e.ts), type: String(e.type), entity: e.entity ? String(e.entity) : undefined, label: e.label ? String(e.label) : undefined, detail: e.detail ? String(e.detail) : undefined }));
        if (!use.length) return;
        if (o.paused) {
          held.current.push(...use);
          if (held.current.length > maxLines) {
            setDropped((d) => d + held.current.length - maxLines);
            held.current.splice(0, held.current.length - maxLines);
          }
          setDropped((d) => d);
          return;
        }
        if (use.length > maxLines) setDropped((d) => d + use.length - maxLines);
        setLines((ls) => [...use.slice(-maxLines).reverse(), ...ls].slice(0, maxLines));
      }),
    [],
  );
  const resume = () => {
    setPaused(false);
    const h = held.current;
    held.current = [];
    if (h.length) setLines((ls) => [...h.reverse(), ...ls].slice(0, maxLines));
  };
  return (
    <div class="pulse stack" id="pulse-body">
      <div class="row">
        <Button size="sm" id="pulse-pause" aria-pressed={paused} onClick={() => (paused ? resume() : setPaused(true))}>
          {paused ? "Resume" : "Pause"}
        </Button>
        <input id="pulse-q" class="input" type="search" aria-label="Only lines containing" placeholder="Only lines containing…" value={q} onInput={(e) => setQ(e.currentTarget.value.toLowerCase())} />
        <select id="pulse-type" class="input" aria-label="Kind" value={type} onChange={(e) => setType(e.currentTarget.value)}>
          <option value="">Everything</option>
          <option value="flow">Connections</option>
          <option value="dhcp">DHCP</option>
        </select>
        <Button size="sm" variant="ghost" id="pulse-clear" onClick={() => (setLines([]), setDropped(0), (held.current = []))}>
          Clear
        </Button>
        <span id="pulse-count" class="muted">
          {[`${lines.length} ${lines.length === 1 ? "line" : "lines"}`, held.current.length ? `${held.current.length} waiting` : "", dropped ? `${dropped} too many to show` : ""].filter(Boolean).join(" · ")}
        </span>
      </div>
      {!lines.length && (
        <div id="pulse-empty">
          <EmptyState title="Waiting for traffic">New connections and DHCP appear here as sensors report them.</EmptyState>
        </div>
      )}
      <ul id="pulse-list" class="pulse-list" aria-live="off">
        {lines.map((e) => (
          <li key={e.n}>
            <time>{clock(e.ts)}</time> <Badge>{e.type === "flow" ? "connection" : e.type}</Badge>{" "}
            {e.entity && (
              <button type="button" class="pulse-who" data-entity={e.entity} onClick={() => setQuery({ open: e.entity! })}>
                {e.label || e.entity}
              </button>
            )}{" "}
            <span class="pulse-detail">{e.detail}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}
