// The Flight Recorder: the window as a moment (rec_at) and the frame before
// it (rec_lookback), on a track of time it can scrub. The map draws the head
// from a reel fetched once per stretch of track, so scrubbing and playing ask
// the server nothing; the other views catch up when the head stops.
import { computed, signal } from "@preact/signals";
import { api } from "../../core/api";
import { units } from "../../core/format";
import { range } from "../../core/range";
import { route, setQuery } from "../../core/route";
import { filter, following, recording, win } from "../../core/workspace";
import { graphQuery } from "../map/state";

export interface Reel {
  from: number;
  to: number;
  step: number;
  graph: import("../map/state").Graph;
  series: Array<{ points: Array<[number, number, number]> }>;
}

// head is where the head is drawn, ahead of the link while it moves.
export const head = signal<number>(0);
export const playing = signal(false);
export const speed = signal(60);
export const reel = signal<Reel | null>(null);
// track is the stretch of time the slider shows and the reel covers. It holds
// still as the head moves: the timeline is a map of time.
export const track = signal<{ from: number; to: number } | null>(null);
export const loop = signal<{ a: number; b?: number } | null>(null);
export const diffA = signal(0);
export const diff = signal<{ a: number; b: number } | null>(null);

export const lookback = computed(() => win.value.span);

export function trackOf(): { from: number; to: number } {
  const v = track.peek();
  const w = win.peek();
  const now = Date.now();
  if (v && w.to >= v.from && w.to <= v.to) return v;
  const first = range.peek()?.first_ms ?? now - units.d;
  const to = Math.max(now, w.to);
  // The track shows the window, or six hours if it's shorter.
  const from = Math.min(w.to - w.span, Math.max(first, w.to - Math.max(6 * units.h, w.span)));
  track.value = { from, to };
  return track.value;
}

let reelKey = "";
let reelLoad: Promise<Reel> | null = null;
export function loadReel(): Promise<Reel> {
  const v = trackOf();
  const opts = { ...graphQuery(), anomalies: "0" };
  const key = JSON.stringify([v, opts, filter.peek(), following.peek()]);
  if (key === reelKey && reel.peek()) return Promise.resolve(reel.peek()!);
  if (key === reelKey && reelLoad) return reelLoad;
  reelKey = key;
  const load = api.get<Reel>("reel", { window: true, query: { ...opts, from: v.from, to: v.to } }).then((r) => {
    if (reelKey === key) reel.value = r;
    return r;
  });
  reelLoad = load.finally(() => {
    if (reelLoad === load) reelLoad = null;
  });
  return load;
}

let settle: ReturnType<typeof setTimeout> | undefined;

// scrubTo moves the head; the link (and every view but the map) follows when
// it stops.
export function scrubTo(ts: number, commit = true): void {
  const v = trackOf();
  const t = Math.round(Math.min(Math.max(ts, v.from), Math.min(v.to, Date.now())));
  head.value = t;
  if (diff.peek()) diff.value = null;
  clearTimeout(settle);
  if (commit) settle = setTimeout(() => setQuery({ rec_at: String(t) }), 250);
}

export function setAt(ts: number): void {
  clearTimeout(settle);
  head.value = Math.round(ts);
  setQuery({ rec_at: String(Math.round(ts)) });
}

// The smallest frame that still holds the window on screen: narrowing an hour
// with data in it to its last five minutes could show nothing.
const frameFor = (span: number) => [5, 15, 60].map((m) => m * units.m).find((v) => v >= span) ?? units.h;

export function startRecorder(followId = ""): void {
  const w = win.peek();
  const at = Math.min(w.to, Date.now());
  head.value = at;
  track.value = null;
  setQuery({
    rec: "1",
    rec_at: String(Math.round(at)),
    rec_lookback: String(followId && w.span <= units.h ? w.span : frameFor(w.span)),
    follow: followId || route.peek().query.get("follow") || null,
    from: null,
    to: null,
    live: null,
    span: null,
  });
}

export function stopRecorder(): void {
  const w = win.peek();
  playing.value = false;
  loop.value = null;
  diff.value = null;
  diffA.value = 0;
  setQuery({ rec: null, rec_at: null, rec_lookback: null, follow: null, from: String(Math.round(w.from)), to: String(Math.round(w.to)) });
}

export const follow = (id: string) => (recording.peek() ? setQuery({ follow: id }) : startRecorder(id));

let playRun = 0;

// togglePlay runs the head forward by real time times the speed: on the map
// every animation frame, from the reel; elsewhere a step a second, waiting
// for each answer.
export function togglePlay(onMap: boolean): void {
  if (playing.peek()) {
    playing.value = false;
    playRun++;
    setAt(head.peek());
    return;
  }
  playing.value = true;
  const run = ++playRun;
  const end = () => Math.min(trackOf().to, Date.now());
  if (head.peek() >= end()) head.value = loop.peek()?.a ?? trackOf().from;
  let last = performance.now();
  const advance = (now: number) => {
    let next = head.peek() + (now - last) * speed.peek();
    last = now;
    const l = loop.peek();
    if (l?.b && next >= Math.max(l.a, l.b)) next = Math.min(l.a, l.b);
    return next;
  };
  const stop = (t: number) => {
    playing.value = false;
    setAt(t);
  };
  if (onMap) {
    const frame = (now: number) => {
      if (run !== playRun) return;
      const next = advance(now);
      if (next >= end()) return stop(end());
      scrubTo(next, false);
      requestAnimationFrame(frame);
    };
    requestAnimationFrame(frame);
    return;
  }
  const tick = () => {
    if (run !== playRun) return;
    const next = advance(performance.now());
    if (next >= end()) return stop(end());
    setAt(next);
    setTimeout(tick, 1000);
  };
  setTimeout(tick, 1000);
}
