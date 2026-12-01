// The timeline: traffic over the window (drag across it to zoom into a slice),
// and under it everything the server holds, with the window marked (click or
// drag there to move the window, keeping its length).
import { useEffect, useRef, useState } from "preact/hooks";
import { api } from "../core/api";
import { bytes, fmtSpan, stamp, units } from "../core/format";
import { range } from "../core/range";
import { filter, setWindow, tick, win } from "../core/workspace";

interface Series {
  step: number;
  precision?: string;
  buckets: Array<{ ts: number; bytes_in: number; bytes_out: number }>;
}

const css = (name: string, fallback: string) => getComputedStyle(document.documentElement).getPropertyValue(name).trim() || fallback;

function canvas2d(c: HTMLCanvasElement) {
  const dpr = devicePixelRatio || 1;
  c.width = c.clientWidth * dpr;
  c.height = c.clientHeight * dpr;
  const g = c.getContext("2d")!;
  g.scale(dpr, dpr);
  g.clearRect(0, 0, c.clientWidth, c.clientHeight);
  return { g, W: c.clientWidth, H: c.clientHeight };
}

export function Timeline() {
  const w = win.value;
  const f = filter.value;
  const t = tick.value;
  const spark = useRef<HTMLCanvasElement>(null);
  const over = useRef<HTMLCanvasElement>(null);
  const [series, setSeries] = useState<Series | null>(null);
  const [all, setAll] = useState<{ key: string; s: Series | null }>({ key: "", s: null });
  const [brush, setBrush] = useState<[number, number] | null>(null);
  const [drag, setDrag] = useState<number | null>(null);

  // The window's traffic: about one bar for every 3 pixels.
  useEffect(() => {
    const c = spark.current;
    const cols = Math.max(Math.floor((c?.clientWidth ?? 900) / 3), 30);
    const step = `${Math.max(Math.floor(w.span / cols / 1000), 1)}s`;
    const ctl = new AbortController();
    api
      .get<Series>("timeseries", { window: true, query: { step }, signal: ctl.signal })
      .then(setSeries)
      .catch(() => undefined);
    return () => ctl.abort();
  }, [Math.round(w.from), Math.round(w.to), f, t]);

  // Everything held: fetched once an hour, unfiltered.
  const first = Math.min(range.value?.first_ms ?? Date.now() - units.d, w.from);
  const end = Math.max(Date.now(), w.to);
  useEffect(() => {
    const key = `${first}|${Math.floor(end / units.h)}`;
    if (all.key === key) return;
    const c = over.current;
    const step = Math.max(units.m, Math.ceil((end - first) / Math.max(30, (c?.clientWidth ?? 900) / 3) / units.m) * units.m);
    api
      .get<Series>("timeseries", { query: { from: first, to: end, step: `${step / 1000}s` } })
      .then((s) => setAll({ key, s }))
      .catch(() => setAll({ key, s: null }));
  }, [first, Math.floor(end / units.h)]);

  // Draw the window's traffic, and a slice being brushed.
  useEffect(() => {
    const c = spark.current;
    if (!c) return;
    const { g, W, H } = canvas2d(c);
    const x = (ts: number) => ((ts - w.from) / w.span) * W;
    if (series?.buckets?.length) {
      const peak = Math.max(1, ...series.buckets.map((b) => b.bytes_in + b.bytes_out));
      g.fillStyle = css("--accent", "#2457d6");
      for (const b of series.buckets) {
        const v = b.bytes_in + b.bytes_out;
        if (!v) continue;
        const h = Math.max(1, (v / peak) * (H - 6));
        const x0 = x(b.ts);
        g.fillRect(Math.max(x0, 0), H - h, Math.max(x(b.ts + series.step) - x0 - 0.5, 1), h);
      }
    }
    if (brush) {
      const [a, b] = [Math.min(...brush), Math.max(...brush)];
      g.fillStyle = css("--accent-soft", "#e6edfc");
      g.globalAlpha = 0.7;
      g.fillRect(a * W, 0, (b - a) * W, H);
      g.globalAlpha = 1;
    }
  }, [series, brush, w.from, w.span]);

  // Draw everything held, and the window on it.
  const shownTo = drag ?? w.to;
  useEffect(() => {
    const c = over.current;
    if (!c) return;
    const { g, W, H } = canvas2d(c);
    const x = (ts: number) => ((ts - first) / (end - first)) * W;
    const s = all.s;
    if (s?.buckets?.length) {
      const peak = Math.max(1, ...s.buckets.map((b) => b.bytes_in + b.bytes_out));
      g.fillStyle = css("--fg-3", "#888");
      g.globalAlpha = 0.45;
      for (const b of s.buckets) {
        const v = b.bytes_in + b.bytes_out;
        if (!v) continue;
        // A square root, so a quiet week still shows beside a busy day.
        const h = Math.max(1, Math.sqrt(v / peak) * (H - 2));
        g.fillRect(x(b.ts), H - h, Math.max(x(b.ts + s.step) - x(b.ts) - 0.5, 1), h);
      }
      g.globalAlpha = 1;
    }
    const a = x(shownTo - w.span);
    const width = Math.max(x(shownTo) - a, 4);
    const left = Math.max(0, Math.min(a, W - width));
    g.fillStyle = css("--accent-soft", "#e6edfc");
    g.globalAlpha = 0.6;
    g.fillRect(left, 0, width, H);
    g.globalAlpha = 1;
    g.strokeStyle = css("--accent", "#2457d6");
    g.lineWidth = 1.5;
    g.strokeRect(left + 0.75, 0.75, width - 1.5, H - 1.5);
  }, [all, shownTo, w.span, first, end]);

  const at = (e: PointerEvent, c: HTMLCanvasElement) => Math.min(1, Math.max(0, (e.clientX - c.getBoundingClientRect().left) / c.clientWidth));
  const overAt = (e: PointerEvent) => {
    const c = over.current!;
    const t0 = first + at(e, c) * (end - first);
    return Math.min(Date.now(), Math.max(first + w.span, t0 + w.span / 2));
  };
  const peak = series?.buckets?.length ? Math.max(1, ...series.buckets.map((b) => b.bytes_in + b.bytes_out)) : 0;
  return (
    <section class="timeline" aria-label="Traffic over the window">
      <canvas
        ref={spark}
        id="spark"
        role="img"
        aria-label={peak ? `Traffic from ${stamp(w.from)} to ${stamp(w.to)}, peak ${bytes(peak)} per ${fmtSpan(series!.step)}` : "Traffic over the window"}
        onPointerDown={(e) => {
          const c = e.currentTarget;
          c.setPointerCapture?.(e.pointerId);
          const p = at(e, c);
          setBrush([p, p]);
        }}
        onPointerMove={(e) => brush && setBrush([brush[0], at(e, e.currentTarget)])}
        onPointerUp={(e) => {
          if (!brush) return;
          const p = at(e, e.currentTarget);
          const [a, b] = [Math.min(brush[0], p), Math.max(brush[0], p)];
          setBrush(null);
          if (b - a >= 0.01) setWindow(w.from + b * w.span, (b - a) * w.span);
        }}
      />
      <canvas
        ref={over}
        id="overview"
        role="img"
        aria-label="Everything held, with the window marked; click or drag to move the window"
        title="Everything held: click or drag to move the window here"
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture?.(e.pointerId);
          setDrag(overAt(e));
        }}
        onPointerMove={(e) => drag !== null && setDrag(overAt(e))}
        onPointerUp={(e) => {
          if (drag === null) return;
          setDrag(null);
          setWindow(overAt(e), w.span);
        }}
      />
      <div class="timeline-meta">
        <span id="spark-label">{peak ? `${stamp(w.from)} – ${stamp(w.to)} · peak ${bytes(peak)} per ${fmtSpan(series!.step)}${series!.precision ? ` · ${series!.precision}` : ""}` : ""}</span>
        <span class="muted">drag to zoom into a slice</span>
      </div>
    </section>
  );
}
