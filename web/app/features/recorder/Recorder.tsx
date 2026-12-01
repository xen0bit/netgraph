// The Flight Recorder's bar: play, step, the track (traffic, marks, the loop
// and the stretch only hourly rollups can answer), speed and frame, marks to
// jump between, a loop, notes, bookmarks, a capsule, a diff of two moments,
// and following one thing. Under it, the events around the head.
import { useEffect, useRef, useState } from "preact/hooks";
import { api } from "../../core/api";
import { download, fileStamp } from "../../core/csv";
import { stamp, units } from "../../core/format";
import { range } from "../../core/range";
import { route, setQuery } from "../../core/route";
import { can } from "../../core/auth";
import { filter, following, refresh, tick, when, win } from "../../core/workspace";
import { Badge } from "../../ui/Badge";
import { Button, IconButton } from "../../ui/Button";
import { prompt } from "../../ui/Dialog";
import { toast } from "../../ui/Toast";
import { openNote } from "../dialogs/dialogs";
import { diff, diffA, head, loop, playing, scrubTo, setAt, speed, stopRecorder, togglePlay, track, trackOf } from "./state";

interface Marker {
  ts: number;
  kind: string;
  severity?: string;
  title: string;
}
interface Series {
  step: number;
  buckets: Array<{ ts: number; bytes_in: number; bytes_out: number }>;
}

const css = (n: string, f: string) => getComputedStyle(document.documentElement).getPropertyValue(n).trim() || f;
const onMap = () => route.peek().path[0] === "map";

export function RecorderBar() {
  const w = win.value;
  const t = tick.value;
  const f = filter.value;
  const fol = following.value;
  const at = head.value || w.to;
  const v = track.value ?? trackOf();
  const canvas = useRef<HTMLCanvasElement>(null);
  const [data, setData] = useState<{ key: string; series: Series | null; markers: Marker[] }>({ key: "", series: null, markers: [] });
  useEffect(() => {
    if (!playing.peek()) head.value = w.to;
  }, [w.to]);

  // The track's traffic and marks, once a minute for a stretch of time.
  const key = `${v.from}|${v.to}|${f}|${fol}`;
  useEffect(() => {
    const c = canvas.current;
    const buckets = Math.max(Math.floor((c?.clientWidth ?? 600) / 3), 30);
    const step = Math.max(Math.ceil((v.to - v.from) / buckets / 1000), 10);
    void Promise.all([
      api.get<Series>("timeseries", { window: true, query: { from: v.from, to: v.to, step: `${step}s` } }).catch(() => null),
      api.get<Marker[]>("reel/markers", { window: true, query: { from: v.from, to: v.to } }).catch(() => []),
    ]).then(([series, markers]) => setData({ key, series, markers: markers ?? [] }));
  }, [key, Math.floor(Date.now() / 60_000), t]);

  useEffect(() => {
    const c = canvas.current;
    if (!c) return;
    const dpr = devicePixelRatio || 1;
    const W = c.clientWidth;
    const H = c.clientHeight;
    c.width = W * dpr;
    c.height = H * dpr;
    const g = c.getContext("2d")!;
    g.scale(dpr, dpr);
    if (v.to <= v.from) return;
    const x = (ts: number) => ((ts - v.from) / (v.to - v.from)) * W;
    const raw = (range.value as { raw_from_ms?: number } | null)?.raw_from_ms;
    if (raw && raw > v.from) {
      g.fillStyle = css("--surface-3", "#ddd");
      g.fillRect(0, 0, x(Math.min(raw, v.to)), H);
    }
    const l = loop.value;
    if (l?.a) {
      g.fillStyle = css("--info-soft", "#e7ecfd");
      const end = l.b ?? at;
      g.fillRect(x(Math.min(l.a, end)), 0, Math.max(Math.abs(x(end) - x(l.a)), 1), H);
    }
    const bs = data.series?.buckets;
    if (bs?.length) {
      const peak = Math.max(1, ...bs.map((b) => b.bytes_in + b.bytes_out));
      g.fillStyle = css("--accent", "#2457d6");
      for (const b of bs) {
        const val = b.bytes_in + b.bytes_out;
        if (!val) continue;
        // Square-rooted: one huge transfer must not flatten every other moment.
        const h = Math.max(2, Math.sqrt(val / peak) * (H - 8));
        g.fillRect(x(b.ts), H - h, Math.max(x(b.ts + data.series!.step) - x(b.ts), 1), h);
      }
    }
    const colors: Record<string, string> = { anomaly: css("--err", "#b42318"), annotation: css("--info", "#3b5bdb"), bookmark: css("--info", "#3b5bdb"), device_new: css("--ok", "#157f3b") };
    for (const m of data.markers) {
      g.fillStyle = m.severity === "low" ? css("--warn", "#a15c07") : (colors[m.kind] ?? css("--fg-3", "#6b7280"));
      g.fillRect(x(m.ts) - 1, 0, 2, 7);
    }
  }, [data, v.from, v.to, loop.value, at]);

  const jump = (dir: 1 | -1) => {
    const ms = data.markers;
    const m = dir > 0 ? ms.find((x) => x.ts > at + 500) : [...ms].reverse().find((x) => x.ts < at - 500);
    if (!m) return toast(dir > 0 ? "No later marks in view" : "No earlier marks in view");
    toast(m.title);
    // A little after the moment, so its traffic is in the frame.
    setAt(Math.min(m.ts + 1000, v.to));
  };
  // A wheel over the track zooms it around the pointer.
  const zoom = (e: WheelEvent) => {
    e.preventDefault();
    const r = canvas.current!.getBoundingClientRect();
    const p = v.from + ((e.clientX - r.left) / r.width) * (v.to - v.from);
    const k = Math.exp(e.deltaY * 0.002);
    const now = Date.now();
    const floor = Math.min(range.peek()?.first_ms ?? now - 90 * units.d, at);
    const span = Math.min(Math.max((v.to - v.from) * k, Math.max(10 * units.m, w.span * 2)), Math.max(now, at) - floor);
    let from = p - ((p - v.from) / (v.to - v.from)) * span;
    from = Math.max(floor, Math.min(from, at));
    const to = Math.max(Math.min(from + span, Math.max(now, at)), at);
    track.value = { from: Math.min(from, to - span), to };
  };
  const bookmark = async () => {
    const name = await prompt("Bookmark this moment", { label: "What is this moment?" }, { body: stamp(at), ok: "Save bookmark" });
    if (!name) return;
    try {
      await api.post("bookmarks", { ts: at, entity: fol || route.peek().query.get("open") || "", name });
      toast("Bookmark saved", "ok");
      refresh();
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  };
  const capsule = async () => {
    try {
      const html = await api.get<string>("capsule", { window: true, text: true, query: { from: Math.round(w.from), to: Math.round(w.to) } });
      download(`netgraph-capsule-${fileStamp(w.to)}.html`, html, "text/html");
      toast("Capsule downloaded", "ok");
    } catch (e) {
      toast(e instanceof Error ? e.message : String(e), "err");
    }
  };
  const write = can("operator");
  const l = loop.value;
  return (
    <section class="recorder" id="recorder-bar" aria-label="Flight Recorder">
      <IconButton id="rec-play" icon={playing.value ? "pause" : "play"} label={playing.value ? "Pause" : "Play"} variant="secondary" onClick={() => togglePlay(onMap())} />
      <IconButton id="rec-back" icon="chevronLeft" label="Step back" onClick={() => setAt(at - w.span / 2)} />
      <IconButton id="rec-fwd" icon="chevronRight" label="Step forward" onClick={() => setAt(Math.min(Date.now(), at + w.span / 2))} />
      <div class="rec-track" onWheel={zoom}>
        <canvas ref={canvas} id="rec-density" aria-hidden="true" />
        <input
          type="range"
          id="rec-head"
          aria-label="Recorded moment"
          min={v.from}
          max={v.to}
          step={1000}
          value={at}
          onInput={(e) => scrubTo(Number(e.currentTarget.value))}
        />
      </div>
      <span id="rec-time" class="mono">
        {stamp(at)}
      </span>
      <select id="rec-speed" class="input" aria-label="Playback speed" value={String(speed.value)} onChange={(e) => (speed.value = Number(e.currentTarget.value))}>
        {[1, 10, 60, 600].map((s) => (
          <option key={s} value={s}>
            {s}×
          </option>
        ))}
      </select>
      <select id="rec-lookback" class="input" aria-label="Frame lookback" value={String(w.span)} onChange={(e) => setQuery({ rec_lookback: e.currentTarget.value })}>
        <option value={String(5 * units.m)}>5m</option>
        <option value={String(15 * units.m)}>15m</option>
        <option value={String(units.h)}>1h</option>
        {![5 * units.m, 15 * units.m, units.h].includes(w.span) && <option value={String(w.span)}>{Math.round(w.span / units.m)}m</option>}
      </select>
      <IconButton id="rec-prev" icon="skipBack" label="Previous mark" onClick={() => jump(-1)} />
      <IconButton id="rec-next" icon="skipForward" label="Next mark" onClick={() => jump(1)} />
      <Button size="sm" id="rec-loop" aria-pressed={!!l?.b} title="Set where a loop starts, then where it ends" onClick={() => (loop.value = l?.b ? null : l ? { a: l.a, b: at } : { a: at })}>
        {l?.b ? "Loop ✕" : l ? "Loop end" : "Loop"}
      </Button>
      <Button size="sm" id="rec-now" onClick={() => setAt(Date.now())}>
        Now
      </Button>
      {write && (
        <Button size="sm" id="rec-note" onClick={() => openNote(fol || route.peek().query.get("open") || "")}>
          Note
        </Button>
      )}
      {write && (
        <Button size="sm" id="rec-bookmark" onClick={() => void bookmark()}>
          Mark
        </Button>
      )}
      <Button size="sm" id="rec-capsule" title="Download this window as a static HTML capsule" onClick={() => void capsule()}>
        Capsule
      </Button>
      <Button
        size="sm"
        id="rec-diff"
        title="Mark A, then compare the current moment"
        onClick={() => {
          if (!diffA.peek()) {
            diffA.value = at;
            toast(`Diff A marked at ${stamp(at)}`);
          } else {
            diff.value = { a: diffA.peek(), b: at };
            diffA.value = 0;
          }
        }}
      >
        {diffA.value ? "Diff B" : "Diff A"}
      </Button>
      {fol && (
        <>
          <span id="rec-follow" class="muted">
            Following {fol}
          </span>
          <Button size="sm" id="rec-unfollow" onClick={() => setQuery({ follow: null })}>
            Unfollow
          </Button>
        </>
      )}
      <span class="spacer" />
      <Button size="sm" variant="ghost" onClick={stopRecorder}>
        Leave the Recorder
      </Button>
    </section>
  );
}

interface RailEvent {
  ts: number;
  kind: string;
  title: string;
  entity?: string;
}
interface DiffLine {
  kind: string;
  label?: string;
  key?: string;
  before?: string;
  after?: string;
}

// EventRail is what happened in the day before the head, or a diff's answer.
export function EventRail() {
  const w = win.value;
  const t = tick.value;
  const fol = following.value;
  const d = diff.value;
  const [mode, setMode] = useState<"changes" | "all">("changes");
  const [events, setEvents] = useState<RailEvent[] | null>(null);
  const [error, setError] = useState("");
  const [dres, setDres] = useState<{ added?: DiffLine[]; removed?: DiffLine[]; changed?: DiffLine[]; gaps?: string[] } | null>(null);
  useEffect(() => {
    if (d) return;
    const ctl = new AbortController();
    const to = Math.round(w.to);
    // Flows and lookups are the bulk of the rail and would push a note out of
    // the last forty events within seconds on a busy network.
    const kinds = mode === "all" ? "" : "annotation,bookmark,device_new,observation";
    void Promise.all([
      api.get<{ events?: RailEvent[] }>("timeline", { signal: ctl.signal, query: { from: to - units.d, to: to + 1, limit: 40, entity: fol, kinds } }),
      api.get<{ findings?: Array<{ last_seen: number; summary: string; device?: string; entity?: string }> }>("findings", { signal: ctl.signal, query: { since: to - units.d, to: to + 1, limit: 40, ...(fol.startsWith("device:") ? { device: fol } : {}) } }).catch(() => null),
    ])
      .then(([page, found]) => {
        const evs = [...(page?.events ?? [])];
        // Findings belong on the rail too, whatever their status.
        for (const f of found?.findings ?? []) if (f.last_seen <= to) evs.push({ ts: f.last_seen, kind: "finding", title: f.summary, entity: f.device || f.entity || "" });
        evs.sort((a, b) => b.ts - a.ts);
        setEvents(evs);
        setError("");
      })
      .catch((e: unknown) => !ctl.signal.aborted && setError(e instanceof Error ? e.message : String(e)));
    return () => ctl.abort();
  }, [Math.round(w.to), mode, fol, t, d]);
  useEffect(() => {
    if (!d) return setDres(null);
    setDres(null);
    api
      .get<typeof dres>("diff", { query: { at_a: d.a, at_b: d.b, lookback: `${Math.round(w.span / 1000)}s` } })
      .then(setDres)
      .catch((e: unknown) => setError(e instanceof Error ? e.message : String(e)));
  }, [d]);
  if (d) {
    const lines = [...(dres?.added ?? []).map((x) => ["added", x] as const), ...(dres?.removed ?? []).map((x) => ["removed", x] as const), ...(dres?.changed ?? []).map((x) => ["changed", x] as const)];
    return (
      <section class="event-rail" id="event-rail" aria-label="Diff">
        <div class="rail-head">
          <b>Diff</b>
          <span class="muted">
            {stamp(d.a)} → {stamp(d.b)}
          </span>
          <Button size="sm" id="diff-clear" onClick={() => (diff.value = null)}>
            Clear
          </Button>
        </div>
        {!dres ? (
          <p class="muted">{error || "Comparing…"}</p>
        ) : lines.length ? (
          <ul class="rail-list">
            {lines.map(([k, x], i) => (
              <li key={i}>
                <Badge>{k}</Badge> <b>{x.kind}</b> {x.label || x.key}{" "}
                {(x.before || x.after) && (
                  <span class="muted">
                    {x.before}
                    {x.before && x.after ? " → " : ""}
                    {x.after}
                  </span>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <p class="muted">No differences in devices, destinations, DNS, Wi-Fi, sensors or anomalies.</p>
        )}
        {(dres?.gaps ?? []).map((g) => (
          <p key={g} class="muted">
            gap: {g}
          </p>
        ))}
      </section>
    );
  }
  return (
    <section class="event-rail" id="event-rail" aria-label="Events around this moment">
      <div class="rail-head">
        <b>Events</b>
        <span class="muted">{events?.length ? "last day · click to jump" : "nothing recorded in the last day"}</span>
        <select id="rec-rail" class="input" aria-label="Events on the rail" value={mode} onChange={(e) => setMode(e.currentTarget.value as "changes" | "all")}>
          <option value="changes">Changes</option>
          <option value="all">All events</option>
        </select>
      </div>
      {error && <p class="muted">{error}</p>}
      {!!events?.length && (
        <ul class="rail-list">
          {events.map((e, i) => (
            <li key={i}>
              <button
                type="button"
                class="rail-event"
                data-ts={e.ts}
                onClick={() => {
                  if (e.ts) setAt(e.ts);
                  if (e.entity) setQuery({ open: e.entity });
                }}
              >
                <time>{when(e.ts)}</time> <Badge>{e.kind}</Badge> {e.title}
              </button>
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}
