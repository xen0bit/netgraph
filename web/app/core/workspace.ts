// The window and filter on screen. The route's query is the source of truth,
// so a link, Back and a saved view all hold them: no from/to is Live, ending
// now; from/to is a fixed window.
import { computed, effect, signal } from "@preact/signals";
import { hooks } from "./api";
import { filterParams } from "./filters";
import { parseSpan, units } from "./format";
import { route, setQuery } from "./route";

export const minSpan = 10_000;
export const defaultSpan = units.h;

// now moves while Live: each tick asks every view again.
export const now = signal(Date.now());
// tick asks every view again without moving the window (Refresh).
export const tick = signal(0);

export interface Win {
  live: boolean;
  from: number;
  to: number;
  span: number;
}

export function readWindow(q: URLSearchParams, at: number): Win {
  const to = Number(q.get("to"));
  const from = Number(q.get("from"));
  const live = !(to > 0) || q.get("live") === "1";
  let span = Number(q.get("span")) || (from > 0 && to > from ? to - from : defaultSpan);
  span = Math.max(minSpan, span);
  return live ? { live, span, to: at, from: at - span } : { live, span, to, from: to - span };
}

export const win = computed(() => readWindow(route.value.query, now.value));
export const filter = computed(() => route.value.query.get("q") ?? "");

// setWindow fixes the window to end at to.
export function setWindow(to: number, span: number): void {
  const s = Math.max(minSpan, Math.round(span));
  const t = Math.round(to);
  setQuery({ from: String(t - s), to: String(t), live: null, span: null });
}

// setLive follows now with a window this long.
export function setLive(span: number): void {
  now.value = Date.now();
  setQuery({ from: null, to: null, live: null, span: span === defaultSpan ? null : String(Math.max(minSpan, Math.round(span))) });
}

export function setSpan(preset: string, first?: number): void {
  const w = win.value;
  const span = preset === "all" ? (first ? Math.max(units.h, Date.now() - first) : 90 * units.d) : (parseSpan(preset) ?? defaultSpan);
  if (w.live || preset === "all") setLive(span);
  else setWindow(w.to, span);
}

// shift moves a fixed window by half its length, or out of Live into one.
export function shift(dir: -1 | 1): void {
  const w = win.value;
  const to = w.to + (dir * w.span) / 2;
  if (dir > 0 && to >= Date.now()) setLive(w.span);
  else setWindow(to, w.span);
}

export function zoomOut(): void {
  const w = win.value;
  if (w.live) setLive(w.span * 2);
  else setWindow(Math.min(Date.now(), w.to + w.span / 2), w.span * 2);
}

export function setFilter(q: string): void {
  setQuery({ q: q.trim() || null });
}

export function refresh(): void {
  if (win.peek().live) now.value = Date.now();
  tick.value++;
}

// windowQuery is what a windowed read sends: the window and the filter.
export function windowQuery(): URLSearchParams {
  const w = win.peek();
  return new URLSearchParams({ from: String(Math.round(w.from)), to: String(Math.round(w.to)), ...filterParams(filter.peek()) });
}
hooks.windowParams = windowQuery;

// While Live, the window moves on every 30 s; the live feed moves it sooner.
let timer: ReturnType<typeof setInterval> | undefined;
effect(() => {
  const live = win.value.live;
  if (timer) clearInterval(timer);
  timer = live ? setInterval(() => (now.value = Date.now()), 30_000) : undefined;
});

// when is a time in a row or a list: the time of day when the window makes
// the date obvious, else with it. A carried connection opened yesterday, or
// any row of a window several days long, would otherwise read as today.
const dayOf = (ms: number) => {
  const d = new Date(ms);
  return `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`;
};
export function when(ms: number, w: Win = win.peek()): string {
  const end = dayOf(w.to);
  const d = new Date(ms);
  const p = (n: number) => String(n).padStart(2, "0");
  const clock = `${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
  if (dayOf(w.from) === end && dayOf(ms) === end) return clock;
  return `${d.getFullYear() === new Date(w.to).getFullYear() ? "" : `${d.getFullYear()}-`}${p(d.getMonth() + 1)}-${p(d.getDate())} ${clock}`;
}
